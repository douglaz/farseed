//! The any-address pass: loading, admission, the new-destination window, the per-key
//! connection cap, limit lines and reload. Public addresses are synthetic dialer inputs.
mod common;
use common::*;
use futures_util::SinkExt;
use serde_json::json;
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tau_relay::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_tungstenite::tungstenite::Message;

const DAY: u64 = 86_400;

fn any_record(secret: u8, expiry: u64, extra: &str) -> String {
    format!(
        "[[passes]]\nkey={:?}\nhosts=[]\nany_host=true\nexpiry={expiry}\n{extra}",
        key(secret)
    )
}
fn host_record(secret: u8, hosts: &[&str], expiry: u64) -> String {
    format!(
        "[[passes]]\nkey={:?}\nhosts={hosts:?}\nexpiry={expiry}\n",
        key(secret)
    )
}
async fn load(text: &str, now: u64) -> Result<HashMap<String, Pass>, &'static str> {
    load_passes_at(text, &policy::Policy::default(), &Answers::new(), now).await
}
async fn any_fixture(extra: &str) -> Fixture {
    let f = Fixture::new();
    f.relay
        .reload_passes(&any_record(7, NOW + DAY, extra))
        .await
        .unwrap();
    f
}
fn tick(f: &Fixture, seconds: u64) {
    f.clock.0.store(NOW + seconds, Ordering::SeqCst);
}
async fn held<'a>(
    relay: &'a Relay,
    secret: u8,
    host: &str,
    port: u16,
) -> Result<(SocketAddr, Session<'a>), &'static str> {
    let now = relay.clock.wall();
    let auth = serde_json::from_value(signed("c", host, port, now, secret)).unwrap();
    let dest = policy::destination(&format!("/v1/tcp/{host}/{port}")).unwrap();
    relay.admit_session(&auth, "c", &dest).await
}
async fn admission(relay: &Relay, host: &str) -> Result<SocketAddr, &'static str> {
    held(relay, 7, host, 22).await.map(|(address, _)| address)
}
fn sessions(relay: &Relay, secret: u8) -> usize {
    relay.pace.lock().unwrap().sessions(&key(secret))
}
fn tracked(relay: &Relay) -> usize {
    relay.pace.lock().unwrap().tracked_destinations()
}
fn capture(relay: &Relay) -> Arc<Mutex<Vec<&'static str>>> {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = lines.clone();
    relay
        .pace
        .lock()
        .unwrap()
        .set_limit_log(Arc::new(move |line| sink.lock().unwrap().push(line)));
    lines
}
fn public(i: u32) -> String {
    IpAddr::from(std::net::Ipv4Addr::from(0x0808_0000 + i)).to_string()
}

#[tokio::test]
async fn loading_accepts_explicit_any_address_records_and_keeps_old_files() {
    let passes = load(&any_record(7, NOW + DAY, ""), NOW).await.unwrap();
    let pass = &passes[&key(7)];
    assert!(pass.hosts.is_empty());
    assert_eq!(
        pass.any_host,
        Some(AnyHost {
            new_destinations: 30,
            window: Duration::from_secs(900),
            connections: 16,
        })
    );
    for (extra, expected) in [
        (
            "new_destinations=1\nnew_destination_window=900\nconnections=1\n",
            (1, 900, 1),
        ),
        (
            "new_destinations=60\nnew_destination_window=86400\nconnections=32\n",
            (60, 86_400, 32),
        ),
        ("connections=4\n", (30, 900, 4)),
    ] {
        let passes = load(&any_record(7, NOW + DAY, extra), NOW).await.unwrap();
        assert_eq!(
            passes[&key(7)].any_host,
            Some(AnyHost {
                new_destinations: expected.0,
                window: Duration::from_secs(expected.1),
                connections: expected.2,
            }),
            "{extra}"
        );
    }
    // The lifetime bound is inclusive and counted from the load that validates the record.
    let latest = NOW + AnyHostLimits::LIFETIME;
    assert!(load(&any_record(7, latest, ""), NOW).await.is_ok());
    assert!(load(&any_record(7, latest + 1, ""), NOW).await.is_err());
    assert!(load(&any_record(7, latest + 1, ""), NOW + 1).await.is_ok());
    // Revoked and expired any-address records load, as other records do.
    assert!(
        load(&any_record(7, NOW + DAY, "revoked=true\n"), NOW)
            .await
            .unwrap()[&key(7)]
            .revoked
    );
    assert!(load(&any_record(7, NOW - 1, ""), NOW).await.is_ok());
    // An existing pass file keeps its meaning: no record becomes an any-address pass.
    let old = host_record(7, &["8.8.8.8", HOST], NOW + 100)
        + "revoked=false\n"
        + &host_record(8, &["other.example.net"], NOW - 1);
    let resolver = Answers::new();
    let passes = load_passes_at(&old, &policy::Policy::default(), &resolver, NOW)
        .await
        .unwrap();
    assert_eq!(passes.len(), 2);
    assert_eq!(passes[&key(7)].hosts, ["8.8.8.8", HOST]);
    assert_eq!(passes[&key(7)].expiry, NOW + 100);
    assert_eq!(passes[&key(8)].hosts, ["other.example.net"]);
    assert!(passes.values().all(|p| p.any_host.is_none() && !p.revoked));
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 2);
    // A mixed file: the any-address record resolves nothing.
    let resolver = Answers::new();
    let mixed = any_record(7, NOW + DAY, "") + &host_record(8, &["8.8.8.8"], NOW + 100);
    let passes = load_passes_at(&mixed, &policy::Policy::default(), &resolver, NOW)
        .await
        .unwrap();
    assert!(passes[&key(7)].any_host.is_some());
    assert!(passes[&key(8)].any_host.is_none());
    assert_eq!(resolver.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn loading_refuses_every_malformed_or_unbounded_record() {
    let valid = any_record(7, NOW + DAY, "");
    let expiry = format!("expiry={}\n", NOW + DAY);
    let cases = vec![
        (
            "any_host false",
            valid.replace("any_host=true", "any_host=false"),
            "invalid any-address pass",
        ),
        (
            "any_host string",
            valid.replace("any_host=true", "any_host=\"true\""),
            "invalid pass file",
        ),
        (
            "any_host capitalised",
            valid.replace("any_host=true", "any_host=True"),
            "invalid pass file",
        ),
        (
            "any_host with a host",
            valid.replace("hosts=[]", "hosts=[\"8.8.8.8\"]"),
            "invalid any-address pass",
        ),
        (
            "any_host with a wildcard host",
            valid.replace("hosts=[]", "hosts=[\"*\"]"),
            "invalid any-address pass",
        ),
        (
            "any_host without hosts",
            valid.replace("hosts=[]\n", ""),
            "invalid pass file",
        ),
        (
            "any_host without expiry",
            valid.replace(&expiry, ""),
            "invalid pass file",
        ),
        (
            "any_host zero expiry",
            any_record(7, 0, ""),
            "invalid pass record",
        ),
        (
            "any_host expiry past the lifetime",
            any_record(7, NOW + AnyHostLimits::LIFETIME + 1, ""),
            "invalid any-address pass",
        ),
        (
            "any_host largest expiry",
            any_record(7, i64::MAX as u64, ""),
            "invalid any-address pass",
        ),
        (
            "new_destinations 0",
            any_record(7, NOW + DAY, "new_destinations=0\n"),
            "invalid any-address pass",
        ),
        (
            "new_destinations 61",
            any_record(7, NOW + DAY, "new_destinations=61\n"),
            "invalid any-address pass",
        ),
        (
            "window 899",
            any_record(7, NOW + DAY, "new_destination_window=899\n"),
            "invalid any-address pass",
        ),
        (
            "window 86401",
            any_record(7, NOW + DAY, "new_destination_window=86401\n"),
            "invalid any-address pass",
        ),
        (
            "connections 0",
            any_record(7, NOW + DAY, "connections=0\n"),
            "invalid any-address pass",
        ),
        (
            "connections 33",
            any_record(7, NOW + DAY, "connections=33\n"),
            "invalid any-address pass",
        ),
        (
            "negative limit",
            any_record(7, NOW + DAY, "connections=-1\n"),
            "invalid pass file",
        ),
        (
            "fractional limit",
            any_record(7, NOW + DAY, "new_destinations=1.5\n"),
            "invalid pass file",
        ),
        (
            "string limit",
            any_record(7, NOW + DAY, "new_destinations=\"30\"\n"),
            "invalid pass file",
        ),
        (
            "unknown field beside any_host",
            any_record(7, NOW + DAY, "ports=[22]\n"),
            "invalid pass file",
        ),
        (
            "invalid key",
            valid.replace(&key(7), &"f".repeat(64)),
            "invalid pass record",
        ),
        (
            "two any-address passes for one key",
            valid.clone() + &any_record(7, NOW + DAY, "connections=2\n"),
            "duplicate pass",
        ),
        (
            "an any-address and a host pass for one key",
            valid.clone() + &host_record(7, &["8.8.8.8"], NOW + 100),
            "duplicate pass",
        ),
        (
            "empty hosts without any_host",
            host_record(7, &[], NOW + 100),
            "invalid pass record",
        ),
        (
            "limit on a host pass",
            host_record(7, &["8.8.8.8"], NOW + 100) + "connections=4\n",
            "invalid any-address pass",
        ),
        (
            "window on a host pass",
            host_record(7, &["8.8.8.8"], NOW + 100) + "new_destination_window=900\n",
            "invalid any-address pass",
        ),
        (
            "new_destinations on a host pass",
            host_record(7, &["8.8.8.8"], NOW + 100) + "new_destinations=30\n",
            "invalid any-address pass",
        ),
        (
            "star host",
            host_record(7, &["*"], NOW + 100),
            "invalid recorded host",
        ),
        (
            "IPv4 everything",
            host_record(7, &["0.0.0.0/0"], NOW + 100),
            "invalid recorded host",
        ),
        (
            "IPv6 everything",
            host_record(7, &["::/0"], NOW + 100),
            "invalid recorded host",
        ),
        (
            "wildcard label",
            host_record(7, &["*.example.net"], NOW + 100),
            "invalid recorded host",
        ),
    ];
    for (case, text, error) in cases {
        assert_eq!(load(&text, NOW).await.err(), Some(error), "{case}");
        // A refused reload keeps the whole previous set.
        let f = Fixture::new();
        let old = f.relay.passes.read().unwrap().clone();
        assert!(f.relay.reload_passes(&text).await.is_err(), "{case}");
        assert!(Arc::ptr_eq(&old, &f.relay.passes.read().unwrap()), "{case}");
    }
}

#[tokio::test]
async fn any_address_admits_port_22_literals_only_without_resolving() {
    let f = any_fixture("").await;
    assert_eq!(
        admission(&f.relay, "8.8.8.8").await,
        Ok("8.8.8.8:22".parse().unwrap())
    );
    tick(&f, 1);
    assert_eq!(
        admission(&f.relay, "2001:4860:4860::8888").await,
        Ok("[2001:4860:4860::8888]:22".parse().unwrap())
    );
    for port in [2222, 443, 80, 1, 65535] {
        assert_eq!(
            held(&f.relay, 7, "8.8.4.4", port).await.err(),
            Some("destination"),
            "{port}"
        );
    }
    for host in [HOST, "dns.google", "xn--bcher-kva.example"] {
        assert_eq!(
            admission(&f.relay, host).await,
            Err("destination"),
            "{host}"
        );
    }
    assert_eq!(f.resolver.calls.load(Ordering::SeqCst), 0);
    assert_eq!(tracked(&f.relay), 2);
    assert_eq!(sessions(&f.relay, 7), 0);
    assert!(f.dialer.addresses.lock().unwrap().is_empty());
}

#[tokio::test]
async fn any_address_refuses_every_forbidden_range_including_mapped_forms() {
    let mut f = any_fixture("").await;
    f.relay.policy = policy::Policy::new([
        "9.9.9.9".parse().unwrap(),
        "2606:4700::1111".parse().unwrap(),
    ]);
    let forbidden = [
        // IPv4: unspecified, loopback, private, CGNAT, link-local and metadata, multicast,
        // reserved, broadcast, documentation, benchmarking, IETF and the relay's own address.
        "0.0.0.0",
        "127.0.0.1",
        "127.255.255.254",
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.254",
        "169.254.169.254",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "198.18.0.1",
        "192.0.0.9",
        "192.88.99.1",
        "9.9.9.9",
        // IPv6 equivalents and the relay's own IPv6 address.
        "::",
        "::1",
        "fe80::1",
        "fc00::1",
        "fd00:ec2::254",
        "ff02::1",
        "2001:db8::1",
        "100::1",
        "2001::1",
        "2001:10::1",
        "3fff::1",
        "5f00::1",
        "2606:4700::1111",
        // Mapped, translated and embedded IPv4 forms, public and forbidden alike.
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:100.64.0.1",
        "::ffff:8.8.8.8",
        "::ffff:9.9.9.9",
        "::ffff:0:7f00:1",
        "::ffff:0:808:808",
        "::127.0.0.1",
        "::8.8.8.8",
        "64:ff9b::7f00:1",
        "64:ff9b::808:808",
        "64:ff9b::909:909",
        "64:ff9b:1::a00:1",
        "2002:7f00:1::1",
        "2002:808:808::1",
        "2002:909:909::1",
        "2001:0:4136:e378:8000:63bf:f5ff:fffe",
    ];
    for text in forbidden {
        let ip: IpAddr = text.parse().unwrap();
        let host = ip.to_string();
        assert!(
            policy::destination(&format!("/v1/tcp/{host}/22")).is_some(),
            "{text} canonical as {host}"
        );
        assert_eq!(admission(&f.relay, &host).await, Err("address"), "{text}");
    }
    // Alternate spellings never reach the pass check: the path grammar refuses them.
    for host in [
        "127.1",
        "0x7f000001",
        "2130706433",
        "0177.0.0.1",
        "::FFFF:127.0.0.1",
        "::ffff:7f00:1",
        "0:0:0:0:0:ffff:7f00:1",
        "[::1]",
        "fe80::1%eth0",
    ] {
        assert!(
            policy::destination(&format!("/v1/tcp/{host}/22")).is_none(),
            "{host}"
        );
    }
    assert_eq!(f.resolver.calls.load(Ordering::SeqCst), 0);
    assert_eq!(tracked(&f.relay), 0);
    assert_eq!(sessions(&f.relay, 7), 0);
    assert!(f.dialer.addresses.lock().unwrap().is_empty());
}

#[tokio::test]
async fn new_destination_window_edges_repeats_and_reloads() {
    let f = any_fixture("new_destinations=3\n").await;
    let lines = capture(&f.relay);
    let (a, b, c, d, e, g) = (
        public(1),
        public(2),
        public(3),
        public(4),
        public(5),
        public(6),
    );
    for host in [&a, &b, &c] {
        assert!(admission(&f.relay, host).await.is_ok(), "{host}");
    }
    assert_eq!(admission(&f.relay, &d).await, Err("destination"));
    assert_eq!(*lines.lock().unwrap(), ["limit reached: new destinations"]);
    // A destination already admitted in the window does not count again.
    tick(&f, 1);
    assert!(admission(&f.relay, &a).await.is_ok());
    tick(&f, 899);
    assert_eq!(admission(&f.relay, &d).await, Err("destination"));
    // At the window's edge b and c (admitted at 0) leave it; a (last admitted at 1) stays.
    tick(&f, 900);
    assert!(admission(&f.relay, &d).await.is_ok());
    assert!(admission(&f.relay, &e).await.is_ok());
    assert_eq!(admission(&f.relay, &g).await, Err("destination"));
    assert_eq!(f.relay.pace.lock().unwrap().new_destinations(&key(7)), 3);
    tick(&f, 901);
    assert!(admission(&f.relay, &g).await.is_ok());
    // A reload keeps the window: re-issuing the pass refunds nothing.
    tick(&f, 902);
    let full = |n: u32| any_record(7, NOW + DAY, &format!("new_destinations={n}\n"));
    f.relay.reload_passes(&full(3)).await.unwrap();
    assert_eq!(admission(&f.relay, &public(7)).await, Err("destination"));
    // Lowering the limit below the tracked count admits repeats only.
    f.relay.reload_passes(&full(2)).await.unwrap();
    assert_eq!(admission(&f.relay, &public(7)).await, Err("destination"));
    assert!(admission(&f.relay, &d).await.is_ok());
    // Dropping the pass and adding it back keeps the window too.
    f.relay.reload_passes("passes=[]").await.unwrap();
    assert_eq!(admission(&f.relay, &public(7)).await, Err("pass"));
    f.relay.reload_passes(&full(3)).await.unwrap();
    tick(&f, 903);
    assert_eq!(admission(&f.relay, &public(7)).await, Err("destination"));
    // A refused reload changes nothing; raising the limit admits new destinations.
    assert!(f.relay.reload_passes("[[passes]").await.is_err());
    assert_eq!(admission(&f.relay, &public(7)).await, Err("destination"));
    f.relay.reload_passes(&full(4)).await.unwrap();
    assert!(admission(&f.relay, &public(7)).await.is_ok());
    // Another key has its own window.
    let both = full(4) + &any_record(8, NOW + DAY, "new_destinations=1\n");
    f.relay.reload_passes(&both).await.unwrap();
    assert!(held(&f.relay, 8, &public(9), 22).await.is_ok());
    assert_eq!(
        held(&f.relay, 8, &public(10), 22).await.err(),
        Some("destination")
    );
    // Destinations of a key whose pass is gone leave with the normal sweep.
    f.relay
        .pace
        .lock()
        .unwrap()
        .prune(Duration::from_secs(NOW + 903 + 900), &f.relay.timing);
    assert_eq!(tracked(&f.relay), 0);
}

#[tokio::test]
async fn longer_window_and_per_destination_pacing_still_apply() {
    let f = any_fixture("new_destinations=1\nnew_destination_window=3600\n").await;
    assert!(admission(&f.relay, &public(1)).await.is_ok());
    // Per-destination spacing still refuses with pace, and counts nothing new.
    assert_eq!(admission(&f.relay, &public(1)).await, Err("pace"));
    tick(&f, 3599);
    assert_eq!(admission(&f.relay, &public(2)).await, Err("destination"));
    assert!(admission(&f.relay, &public(1)).await.is_ok());
    tick(&f, 3599 + 3600);
    assert!(admission(&f.relay, &public(2)).await.is_ok());
}

#[tokio::test]
async fn reloaded_window_applies_to_remembered_destinations() {
    let f = any_fixture("new_destination_window=3600\n").await;
    assert!(admission(&f.relay, &public(1)).await.is_ok());
    let prune = |t| {
        f.relay
            .pace
            .lock()
            .unwrap()
            .prune(Duration::from_secs(NOW + t), &f.relay.timing)
    };
    prune(900);
    assert_eq!(tracked(&f.relay), 1);
    f.relay
        .reload_passes(&any_record(7, NOW + DAY, ""))
        .await
        .unwrap();
    prune(900);
    assert_eq!(tracked(&f.relay), 0);
}

#[tokio::test]
async fn refused_requests_never_grow_the_window_table() {
    let mut f = any_fixture("new_destinations=2\n").await;
    f.relay.policy = policy::Policy::new(["9.9.9.9".parse().unwrap()]);
    assert!(admission(&f.relay, &public(1)).await.is_ok());
    for i in 0..200u32 {
        let forbidden = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i)).to_string();
        assert_eq!(admission(&f.relay, &forbidden).await, Err("address"));
        assert_eq!(
            held(&f.relay, 7, &public(100 + i), 2222).await.err(),
            Some("destination")
        );
        assert_eq!(
            held(&f.relay, 10, &public(300 + i), 22).await.err(),
            Some("pass")
        );
        let auth = serde_json::from_value(signed("c", &public(500 + i), 22, NOW, 7)).unwrap();
        let dest = policy::destination(&format!("/v1/tcp/{}/22", public(500 + i))).unwrap();
        assert_eq!(f.relay.admit(&auth, "wrong", &dest).await, Err("auth"));
    }
    assert_eq!(admission(&f.relay, "9.9.9.9").await, Err("address"));
    assert_eq!(admission(&f.relay, HOST).await, Err("destination"));
    assert_eq!(tracked(&f.relay), 1);
    // Window-full refusals add nothing either.
    assert!(admission(&f.relay, &public(2)).await.is_ok());
    for i in 3..100 {
        assert_eq!(admission(&f.relay, &public(i)).await, Err("destination"));
    }
    assert_eq!(tracked(&f.relay), 2);
    assert_eq!(f.resolver.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn window_table_has_a_whole_relay_bound() {
    let timing = Timing::default();
    let mut pace = Pace::default();
    let limits = AnyHost {
        new_destinations: 60,
        window: Duration::from_secs(900),
        connections: 32,
    };
    let mut admitted = 0;
    let mut refused = Vec::new();
    for k in 0..(PocLimits::PASSES as u32 + 2) {
        let pass = Pass {
            key: format!("key-{k}"),
            hosts: vec![],
            expiry: u64::MAX,
            revoked: false,
            any_host: Some(limits.clone()),
        };
        for i in 0..61 {
            let ip = IpAddr::from(std::net::Ipv4Addr::from(0x0800_0000 + k * 256 + i));
            match pace.admit_session(&pass, &ip.to_string(), ip, Duration::ZERO, &timing) {
                Ok(()) => {
                    admitted += 1;
                    pace.release(&pass.key);
                }
                Err(limit) => refused.push(limit),
            }
            assert!(pace.new_destinations(&pass.key) <= 60);
        }
    }
    assert_eq!(admitted, AnyHostLimits::TABLE);
    assert_eq!(pace.tracked_destinations(), AnyHostLimits::TABLE);
    assert!(refused.iter().all(|l| *l == Limit::NewDestinations));
    assert_eq!(
        refused.len(),
        (PocLimits::PASSES + 2) * 61 - AnyHostLimits::TABLE
    );
    pace.prune(Duration::from_secs(900), &timing);
    assert_eq!(pace.tracked_destinations(), 0);
}

#[tokio::test]
async fn connection_cap_counts_live_sessions_per_key() {
    let f = any_fixture("connections=2\n").await;
    let lines = capture(&f.relay);
    let first = held(&f.relay, 7, &public(1), 22).await.unwrap();
    let second = held(&f.relay, 7, &public(2), 22).await.unwrap();
    assert_eq!(sessions(&f.relay, 7), 2);
    assert_eq!(held(&f.relay, 7, &public(3), 22).await.err(), Some("pace"));
    // Refused by the cap, the destination is not counted in the window either.
    assert_eq!(f.relay.pace.lock().unwrap().new_destinations(&key(7)), 2);
    assert_eq!(*lines.lock().unwrap(), ["limit reached: connections"]);
    drop(first);
    assert_eq!(sessions(&f.relay, 7), 1);
    let third = held(&f.relay, 7, &public(3), 22).await.unwrap();
    assert_eq!(sessions(&f.relay, 7), 2);
    // Lowering the cap by reload leaves open sessions alone and refuses new ones.
    f.relay
        .reload_passes(&any_record(7, NOW + DAY, "connections=1\n"))
        .await
        .unwrap();
    drop(second);
    tick(&f, 1);
    assert_eq!(held(&f.relay, 7, &public(1), 22).await.err(), Some("pace"));
    drop(third);
    assert_eq!(sessions(&f.relay, 7), 0);
    assert!(held(&f.relay, 7, &public(1), 22).await.is_ok());
    assert_eq!(sessions(&f.relay, 7), 0);
    // Host passes keep their meaning: no connection cap applies to them.
    let hosts = (0..20).map(public).collect::<Vec<_>>();
    let hosts = hosts.iter().map(String::as_str).collect::<Vec<_>>();
    f.relay
        .reload_passes(
            &(any_record(7, NOW + DAY, "connections=1\n")
                + &host_record(8, &hosts[..16], NOW + DAY)),
        )
        .await
        .unwrap();
    let mut open = Vec::new();
    for host in &hosts[..16] {
        open.push(held(&f.relay, 8, host, 22).await.unwrap());
    }
    assert_eq!(sessions(&f.relay, 8), 16);
    let any = held(&f.relay, 7, &public(21), 22).await.unwrap();
    assert_eq!(held(&f.relay, 7, &public(22), 22).await.err(), Some("pace"));
    drop(open);
    drop(any);
    assert_eq!(sessions(&f.relay, 8), 0);
    assert_eq!(sessions(&f.relay, 7), 0);
}

#[test]
fn limit_lines_are_rate_limited_per_limit_and_name_only_the_limit() {
    let mut pace = Pace::default();
    let seconds = Duration::from_secs;
    let line = |pace: &mut Pace, limit, t| pace.limit_line(limit, seconds(t)).map(|(l, _)| l);
    assert_eq!(line(&mut pace, Limit::Pace, 0), None);
    assert_eq!(
        line(&mut pace, Limit::NewDestinations, 100),
        Some("limit reached: new destinations")
    );
    assert_eq!(line(&mut pace, Limit::NewDestinations, 159), None);
    assert_eq!(
        line(&mut pace, Limit::Connections, 159),
        Some("limit reached: connections")
    );
    assert_eq!(
        line(&mut pace, Limit::NewDestinations, 160),
        Some("limit reached: new destinations")
    );
    assert_eq!(line(&mut pace, Limit::Connections, 218), None);
    assert_eq!(
        line(&mut pace, Limit::Connections, 219),
        Some("limit reached: connections")
    );
    assert_eq!(Limit::NewDestinations.reason(), "destination");
    assert_eq!(Limit::Connections.reason(), "pace");
    assert_eq!(Limit::Pace.reason(), "pace");
}

#[tokio::test]
async fn limit_lines_carry_no_key_or_address() {
    let f = any_fixture("new_destinations=1\nconnections=1\n").await;
    let lines = capture(&f.relay);
    let open = held(&f.relay, 7, &public(1), 22).await.unwrap();
    for t in 1..=59 {
        tick(&f, t);
        assert_eq!(admission(&f.relay, &public(2)).await, Err("destination"));
        assert_eq!(admission(&f.relay, &public(1)).await, Err("pace"));
    }
    // The first lines were written at 1, so the next one is due at 61.
    tick(&f, 60);
    assert_eq!(admission(&f.relay, &public(2)).await, Err("destination"));
    tick(&f, 61);
    assert_eq!(admission(&f.relay, &public(2)).await, Err("destination"));
    drop(open);
    assert_eq!(
        *lines.lock().unwrap(),
        [
            "limit reached: new destinations",
            "limit reached: connections",
            "limit reached: new destinations",
        ]
    );
}

/// A dialer that hands out a fresh stream per dial, or fails, or never answers.
#[derive(Default)]
struct Streams {
    peers: Mutex<Vec<DuplexStream>>,
    fail: AtomicBool,
    hang: AtomicBool,
    entered: tokio::sync::Notify,
}
impl Dialer for Streams {
    fn dial(&self, _: SocketAddr) -> BoxFuture<'_, io::Result<Tcp>> {
        Box::pin(async move {
            if self.hang.load(Ordering::SeqCst) {
                self.entered.notify_one();
                std::future::pending::<()>().await;
            }
            if self.fail.load(Ordering::SeqCst) {
                return Err(io::Error::other("fixture dial failure"));
            }
            let (relay_side, peer) = tokio::io::duplex(4096);
            self.peers.lock().unwrap().push(peer);
            Ok(Box::new(relay_side) as Tcp)
        })
    }
}
async fn cap_relay(extra: &str) -> (Arc<Relay>, Arc<Streams>) {
    let mut f = any_fixture(extra).await;
    let streams = Arc::new(Streams::default());
    f.relay.dialer = streams.clone();
    (Arc::new(f.relay), streams)
}
async fn open(relay: &Arc<Relay>, host: &str) -> (Client, tokio::task::JoinHandle<()>) {
    let (mut ws, task) = connected(relay.clone(), &format!("/v1/tcp/{host}/22")).await;
    let c = challenge(&mut ws).await;
    send(&mut ws, signed(&c, host, 22, relay.clock.wall(), 7)).await;
    (ws, task)
}

#[tokio::test]
async fn connection_slots_are_released_on_close_error_and_eof() {
    let (relay, streams) = cap_relay("connections=1\n").await;
    // Client close.
    let (mut ws, task) = open(&relay, "8.8.8.8").await;
    verdict(&mut ws, json!({"ok":true})).await;
    assert_eq!(sessions(&relay, 7), 1);
    let (mut refused_ws, refused_task) = open(&relay, "8.8.4.4").await;
    verdict(&mut refused_ws, refused("pace")).await;
    closed(&mut refused_ws, 1008).await;
    refused_task.await.unwrap();
    ws.close(None).await.unwrap();
    task.await.unwrap();
    assert_eq!(sessions(&relay, 7), 0);
    // Protocol error after OK.
    let (mut ws, task) = open(&relay, "8.8.4.4").await;
    verdict(&mut ws, json!({"ok":true})).await;
    ws.send(Message::text("bad")).await.unwrap();
    closed(&mut ws, 1002).await;
    task.await.unwrap();
    assert_eq!(sessions(&relay, 7), 0);
    // Destination EOF, after the session relayed bytes both ways.
    let (mut ws, task) = open(&relay, "1.1.1.1").await;
    verdict(&mut ws, json!({"ok":true})).await;
    let mut peer = streams.peers.lock().unwrap().pop().unwrap();
    ws.send(Message::binary(b"ping".to_vec())).await.unwrap();
    let mut data = [0; 4];
    peer.read_exact(&mut data).await.unwrap();
    peer.write_all(b"pong").await.unwrap();
    assert_eq!(frame(&mut ws).await, Message::binary(b"pong".to_vec()));
    drop(peer);
    closed(&mut ws, 1000).await;
    task.await.unwrap();
    assert_eq!(sessions(&relay, 7), 0);
    // Dial failure.
    streams.fail.store(true, Ordering::SeqCst);
    let (mut ws, task) = open(&relay, "1.0.0.1").await;
    verdict(&mut ws, refused("dial")).await;
    closed(&mut ws, 1011).await;
    task.await.unwrap();
    assert_eq!(sessions(&relay, 7), 0);
}

#[tokio::test(start_paused = true)]
async fn connection_slots_are_released_on_idle_and_dial_timeouts() {
    let (relay, streams) = cap_relay("connections=1\n").await;
    let (mut ws, task) = open(&relay, "8.8.8.8").await;
    verdict(&mut ws, json!({"ok":true})).await;
    assert_eq!(sessions(&relay, 7), 1);
    tokio::time::advance(PocLimits::IDLE).await;
    task.await.unwrap();
    assert_eq!(sessions(&relay, 7), 0);
    streams.hang.store(true, Ordering::SeqCst);
    let (mut ws, task) = open(&relay, "8.8.4.4").await;
    streams.entered.notified().await;
    assert_eq!(sessions(&relay, 7), 1);
    tokio::time::advance(PocLimits::CONNECT).await;
    verdict(&mut ws, refused("dial")).await;
    closed(&mut ws, 1011).await;
    task.await.unwrap();
    assert_eq!(sessions(&relay, 7), 0);
    // A client that goes away while its admitted dial is pending releases the slot too.
    let (ws, task) = open(&relay, "1.1.1.1").await;
    streams.entered.notified().await;
    assert_eq!(sessions(&relay, 7), 1);
    drop(ws);
    task.await.unwrap();
    assert_eq!(sessions(&relay, 7), 0);
}

#[tokio::test]
async fn reload_with_and_without_the_any_address_pass() {
    let (relay, streams) = cap_relay("").await;
    let (mut ws, task) = open(&relay, "8.8.8.8").await;
    verdict(&mut ws, json!({"ok":true})).await;
    // Without the pass, new admissions are refused; the open session keeps relaying.
    relay
        .reload_passes(&host_record(7, &[HOST], NOW + DAY))
        .await
        .unwrap();
    assert_eq!(admission(&relay, "8.8.4.4").await, Err("destination"));
    assert!(admission(&relay, HOST).await.is_ok());
    relay.reload_passes("passes=[]").await.unwrap();
    assert_eq!(admission(&relay, "8.8.4.4").await, Err("pass"));
    let mut peer = streams.peers.lock().unwrap().pop().unwrap();
    ws.send(Message::binary(b"after".to_vec())).await.unwrap();
    let mut data = [0; 5];
    peer.read_exact(&mut data).await.unwrap();
    assert_eq!(&data, b"after");
    assert_eq!(sessions(&relay, 7), 1);
    // With it again, admissions resume.
    relay
        .reload_passes(&any_record(7, NOW + DAY, ""))
        .await
        .unwrap();
    assert!(admission(&relay, "8.8.4.4").await.is_ok());
    // A revoked or expired any-address pass admits nothing.
    for record in [
        any_record(7, NOW + DAY, "revoked=true\n"),
        any_record(7, NOW, ""),
    ] {
        relay.reload_passes(&record).await.unwrap();
        assert_eq!(admission(&relay, "1.1.1.1").await, Err("pass"));
    }
    ws.close(None).await.unwrap();
    task.await.unwrap();
    assert_eq!(sessions(&relay, 7), 0);
}

struct Scratch(std::path::PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct Child(std::process::Child);
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn wall() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

#[tokio::test]
async fn spawned_relay_loads_reloads_and_refuses_any_address_requests_quietly() {
    use std::io::{BufRead, BufReader, Read};
    let dns = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dns_address = dns.local_addr().unwrap();
    let queries = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let dns_task = tokio::spawn({
        let queries = queries.clone();
        async move {
            let mut packet = [0; 512];
            while dns.recv_from(&mut packet).await.is_ok() {
                queries.fetch_add(1, Ordering::SeqCst);
            }
        }
    });
    let root = std::env::var_os("TMPDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| env!("CARGO_TARGET_TMPDIR").into());
    let mut random = [0; 16];
    getrandom::fill(&mut random).unwrap();
    let scratch = Scratch(root.join(format!("any-host-{}", hex::encode(random))));
    std::fs::create_dir_all(&scratch.0).unwrap();
    let passes = scratch.0.join("passes.toml");
    let config = scratch.0.join("config.toml");
    std::fs::write(&passes, any_record(7, wall() + DAY, "")).unwrap();
    std::fs::write(
        &config,
        format!(
            "listen=\"127.0.0.1:0\"\npublic_url={URL:?}\npass_file={:?}\ndns_server={:?}\nown_public=[\"1.1.1.1\"]\n",
            passes.to_str().unwrap(),
            dns_address.to_string()
        ),
    )
    .unwrap();
    let mut child = Child(
        std::process::Command::new(env!("CARGO_BIN_EXE_tau-relay"))
            .arg(&config)
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let stdout = child.0.stdout.take().unwrap();
    let (mut stdout, line) = tokio::task::spawn_blocking(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        (reader, line)
    })
    .await
    .unwrap();
    let address = line.strip_prefix("listening ").unwrap().trim().to_owned();
    let stderr = child.0.stderr.take().unwrap();
    let (lines, mut logged) = tokio::sync::mpsc::unbounded_channel();
    let log_task = tokio::task::spawn_blocking(move || {
        let mut all = String::new();
        for line in BufReader::new(stderr).lines() {
            let line = line.unwrap();
            all.push_str(&line);
            all.push('\n');
            let _ = lines.send(line);
        }
        all
    });
    let attempt = |host: &'static str, port: u16, secret: u8, reason: &'static str| {
        let address = address.clone();
        async move {
            let (mut ws, _) =
                tokio_tungstenite::connect_async(format!("ws://{address}/v1/tcp/{host}/{port}"))
                    .await
                    .unwrap();
            let c = challenge(&mut ws).await;
            send(&mut ws, signed(&c, host, port, wall(), secret)).await;
            verdict(&mut ws, refused(reason)).await;
            closed(&mut ws, 1008).await;
        }
    };
    // This child dials for real, so every request names loopback: even a regression in the
    // checks under test could only dial this host. Public, private and own addresses are
    // covered above with the synthetic dialer. The DNS fixture never answers, so a regression
    // that resolved the name would time out instead of dialing.
    for (host, port, reason) in [
        ("127.0.0.1", 2222, "destination"),
        ("::1", 443, "destination"),
        (HOST, 22, "destination"),
        ("127.0.0.1", 22, "address"),
        ("127.255.255.254", 22, "address"),
        ("::1", 22, "address"),
        ("::ffff:127.0.0.1", 22, "address"),
    ] {
        attempt(host, port, 7, reason).await;
    }
    let hup = |child: &Child| {
        // SAFETY: signal only the child owned by this test, which is not reaped yet.
        assert_eq!(
            unsafe { libc::kill(child.0.id() as libc::pid_t, libc::SIGHUP) },
            0
        );
    };
    let outcome = async |logged: &mut tokio::sync::mpsc::UnboundedReceiver<String>| {
        tokio::time::timeout(Duration::from_secs(3), logged.recv())
            .await
            .unwrap()
            .unwrap()
    };
    let expiry = wall() + DAY;
    let both = any_record(7, expiry, "connections=4\n") + &host_record(8, &["8.8.8.8"], expiry);
    std::fs::write(&passes, &both).unwrap();
    hup(&child);
    assert_eq!(outcome(&mut logged).await, applied(2, 2, both.as_bytes()));
    attempt("127.0.0.2", 2222, 7, "destination").await;
    std::fs::write(
        &passes,
        any_record(7, expiry, "new_destination_window=899\n"),
    )
    .unwrap();
    hup(&child);
    assert_eq!(outcome(&mut logged).await, RELOAD_REFUSED);
    let machine = host_record(8, &["8.8.8.8"], expiry);
    std::fs::write(&passes, &machine).unwrap();
    hup(&child);
    assert_eq!(
        outcome(&mut logged).await,
        applied(1, 1, machine.as_bytes())
    );
    attempt("127.0.0.1", 22, 7, "pass").await;
    attempt("127.0.0.1", 22, 8, "destination").await;
    assert_eq!(queries.load(Ordering::SeqCst), 0);
    // The deploy scripts check the running executable for this refusal text before they
    // publish an any-address record.
    let executable = std::fs::read(env!("CARGO_BIN_EXE_tau-relay")).unwrap();
    assert!(
        executable
            .windows(ANY_HOST_REFUSED.len())
            .any(|w| w == ANY_HOST_REFUSED.as_bytes())
    );
    // They also check it for the text that precedes the applied file's digest before they
    // confirm a reload by that digest.
    assert!(
        executable
            .windows(RELOAD_APPLIED_SHA256.len())
            .any(|w| w == RELOAD_APPLIED_SHA256.as_bytes())
    );
    child.0.kill().unwrap();
    child.0.wait().unwrap();
    let mut rest = String::new();
    stdout.read_to_string(&mut rest).unwrap();
    assert!(rest.is_empty());
    assert_eq!(
        log_task.await.unwrap(),
        format!(
            "{}\n{RELOAD_REFUSED}\n{}\n",
            applied(2, 2, both.as_bytes()),
            applied(1, 1, machine.as_bytes())
        )
    );
    dns_task.abort();
    let _ = dns_task.await;
}
