//! The relay end to end on loopback, over TLS: browser sessions signed the way the harness signs
//! them (`farseed_relay::relay_auth::auth_event`), a reverse connector, and every refusal.

use farseed_relay::agent;
use farseed_relay::auth::Secret;
use farseed_relay::config::{Config, Target};
use farseed_relay::net::{self, Ws};
use farseed_relay::server::Relay;
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::rustls::RootCertStore;
use tokio_tungstenite::tungstenite::Message;

const BROWSER: [u8; 32] = [7; 32];
const STRANGER: [u8; 32] = [9; 32];
const DIAL_SPACING: Duration = Duration::from_secs(1);
const BANNER: &[u8] = b"SSH-2.0-fixture\r\n";

type Sign<'a> = Box<dyn FnOnce(&str) -> Value + 'a>;

fn public(secret: &[u8; 32]) -> String {
    Secret::from_hex(&hex::encode(secret)).unwrap().public_hex()
}

/// A TCP service that greets like sshd, then echoes, counting connections.
async fn service() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let count = Arc::new(AtomicUsize::new(0));
    let counted = count.clone();
    tokio::spawn(async move {
        while let Ok((mut tcp, _)) = listener.accept().await {
            counted.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = tcp.write_all(BANNER).await;
                let mut buffer = [0u8; 4096];
                while let Ok(n) = tcp.read(&mut buffer).await {
                    if n == 0 || tcp.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (address, count)
}

struct Lab {
    url: String,
    relay: Arc<Relay>,
    roots: Option<Arc<RootCertStore>>,
    ca: PathBuf,
    _directory: Directory,
}

struct Directory(PathBuf);

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let body = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A scratch directory holding a fresh self-signed certificate and its owner-only key.
fn certificate() -> (Directory, PathBuf, PathBuf) {
    let directory = std::env::temp_dir().join(format!(
        "farseed-relay-test-{}",
        Secret::generate().public_hex()
    ));
    certificate_in(directory)
}

fn certificate_in(directory: PathBuf) -> (Directory, PathBuf, PathBuf) {
    std::fs::create_dir_all(&directory).unwrap();
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let (cert_path, key_path) = (directory.join("cert.pem"), directory.join("key.pem"));
    std::fs::write(&cert_path, pem("CERTIFICATE", cert.der())).unwrap();
    std::fs::write(&key_path, pem("PRIVATE KEY", &signing_key.serialize_der())).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    (Directory(directory), cert_path, key_path)
}

/// A relay on a loopback port with a fresh self-signed certificate. `routes` is TOML appended to
/// the configuration; `{direct}` in it is replaced by the service's address.
async fn lab(routes: &str) -> Lab {
    lab_with(routes, |_| {}).await
}

async fn lab_with(routes: &str, adjust: impl FnOnce(&mut Config)) -> Lab {
    let (directory, cert_path, key_path) = certificate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let url = format!("wss://127.0.0.1:{}/", address.port());
    let mut config = Config::parse(&format!(
        "url = \"wss://127.0.0.1:0/\"\nlisten = \"127.0.0.1:0\"\ntls_cert = \"{}\"\ntls_key = \"{}\"\nauth_skew_secs = 60\nmax_sessions_per_client = 2\n{routes}",
        cert_path.display(),
        key_path.display()
    ))
    .unwrap();
    adjust(&mut config);
    let (relay, _task) = Relay::start(listener, config).unwrap();
    let roots = Some(Arc::new(net::roots(Some(&cert_path)).unwrap()));
    Lab {
        url,
        relay,
        roots,
        ca: cert_path,
        _directory: directory,
    }
}

/// Reads frames until the close, returning its code (or `None` if the socket just ended).
async fn close_code(ws: &mut Ws) -> Option<u16> {
    let wait = async {
        while let Some(frame) = ws.next().await {
            match frame {
                Ok(Message::Close(frame)) => return frame.map(|f| u16::from(f.code)),
                Ok(_) => {}
                Err(_) => return None,
            }
        }
        None
    };
    tokio::time::timeout(Duration::from_secs(5), wait)
        .await
        .expect("the relay closed in time")
}

async fn text(ws: &mut Ws) -> Value {
    loop {
        match tokio::time::timeout(Duration::from_secs(12), ws.next())
            .await
            .expect("a frame in time")
        {
            Some(Ok(Message::Text(text))) => return serde_json::from_str(text.as_str()).unwrap(),
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            other => panic!("expected a text frame, got {other:?}"),
        }
    }
}

/// Opens a browser session to `host:port`, answering the challenge with `sign(challenge)`.
async fn open(lab: &Lab, host: &str, port: u16, sign: impl FnOnce(&str) -> Value) -> (Ws, Value) {
    let mut ws = net::connect(&format!("{}v1/tcp/{host}/{port}", lab.url), &lab.roots)
        .await
        .unwrap();
    let challenge = text(&mut ws).await;
    assert_eq!(challenge["relay"], json!(lab.url));
    let auth = sign(challenge["challenge"].as_str().unwrap());
    ws.send(Message::text(auth.to_string())).await.unwrap();
    let verdict = text(&mut ws).await;
    (ws, verdict)
}

fn browser_auth(
    secret: &[u8; 32],
    relay: &str,
    host: &str,
    port: u16,
) -> impl FnOnce(&str) -> Value {
    let (secret, relay, host) = (*secret, relay.to_string(), host.to_string());
    move |challenge| {
        farseed_relay::relay_auth::auth_event(
            &secret,
            &relay,
            challenge,
            &host,
            port,
            farseed_relay::auth::now(),
            &[1; 32],
        )
        .unwrap()
    }
}

async fn echo_round(ws: &mut Ws) {
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
    {
        Some(Ok(Message::Binary(bytes))) => assert_eq!(&bytes[..], BANNER, "the banner follows OK"),
        other => panic!("expected the banner, got {other:?}"),
    }
    ws.send(Message::binary(b"ping".to_vec())).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(5), ws.next())
        .await
        .unwrap()
    {
        Some(Ok(Message::Binary(bytes))) => assert_eq!(&bytes[..], b"ping"),
        other => panic!("expected the echo, got {other:?}"),
    }
}

fn direct_routes(service: &str, port: u16) -> String {
    format!(
        "[[client]]\npubkey = \"{}\"\ndestinations = [\"service.lan:{port}\", \"closed.lan:9\"]\n\
         [[direct]]\ntarget = \"service.lan:{port}\"\naddress = \"{service}\"\n\
         [[direct]]\ntarget = \"closed.lan:9\"\naddress = \"127.0.0.1:9\"\n",
        public(&BROWSER)
    )
}

#[tokio::test]
async fn an_allowlisted_direct_destination_is_bridged_after_ok() {
    let (service, dials) = service().await;
    let lab = lab(&direct_routes(&service, 22)).await;
    let (mut ws, verdict) = open(
        &lab,
        "service.lan",
        22,
        browser_auth(&BROWSER, &lab.url, "service.lan", 22),
    )
    .await;
    assert_eq!(verdict, json!({"ok": true}));
    echo_round(&mut ws).await;
    assert_eq!(dials.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn refusals_come_before_any_dial() {
    let (service, dials) = service().await;
    let lab = lab(&direct_routes(&service, 22)).await;
    let url = lab.url.clone();
    let cases: Vec<(&str, u16, Sign<'_>, &str)> = vec![
        (
            "service.lan",
            22,
            Box::new(browser_auth(&STRANGER, &url, "service.lan", 22)),
            "pass",
        ),
        (
            "service.lan",
            22,
            Box::new(browser_auth(
                &BROWSER,
                "wss://elsewhere.example/",
                "service.lan",
                22,
            )),
            "auth",
        ),
        (
            "service.lan",
            22,
            Box::new(browser_auth(&BROWSER, &url, "service.lan", 2222)),
            "auth",
        ),
        (
            "service.lan",
            22,
            Box::new(|_: &str| {
                browser_auth(&BROWSER, &url, "service.lan", 22)("another-challenge")
            }),
            "auth",
        ),
        (
            "service.lan",
            22,
            Box::new(|challenge: &str| {
                let mut auth = browser_auth(&BROWSER, &url, "service.lan", 22)(challenge);
                auth["sig"] = json!("00".repeat(64));
                auth
            }),
            "auth",
        ),
        (
            "service.lan",
            22,
            Box::new(|challenge: &str| {
                let at = farseed_relay::auth::now() - 3600;
                farseed_relay::relay_auth::auth_event(
                    &BROWSER,
                    &url,
                    challenge,
                    "service.lan",
                    22,
                    at,
                    &[1; 32],
                )
                .unwrap()
            }),
            "auth",
        ),
        // CHN-8: an address the browser's key may not reach, even one the relay could dial.
        (
            "127.0.0.1",
            22,
            Box::new(browser_auth(&BROWSER, &url, "127.0.0.1", 22)),
            "destination",
        ),
        (
            "other.lan",
            22,
            Box::new(browser_auth(&BROWSER, &url, "other.lan", 22)),
            "destination",
        ),
    ];
    for (host, port, sign, reason) in cases {
        let (mut ws, verdict) = open(&lab, host, port, sign).await;
        assert_eq!(
            verdict,
            json!({"ok": false, "reason": reason}),
            "{host}:{port}"
        );
        assert_eq!(close_code(&mut ws).await, Some(1008));
    }
    assert_eq!(
        dials.load(Ordering::SeqCst),
        0,
        "no refused session reached the service"
    );
}

#[tokio::test]
async fn an_auth_is_single_use() {
    let (service, _) = service().await;
    let lab = lab(&direct_routes(&service, 22)).await;
    let captured = Arc::new(std::sync::Mutex::new(Value::Null));
    let keep = captured.clone();
    let url = lab.url.clone();
    let (_first, verdict) = open(&lab, "service.lan", 22, move |challenge| {
        let auth = browser_auth(&BROWSER, &url, "service.lan", 22)(challenge);
        *keep.lock().unwrap() = auth.clone();
        auth
    })
    .await;
    assert_eq!(verdict["ok"], json!(true));
    let replay = captured.lock().unwrap().clone();
    let (mut ws, verdict) = open(&lab, "service.lan", 22, move |_| replay).await;
    assert_eq!(verdict, json!({"ok": false, "reason": "auth"}));
    assert_eq!(close_code(&mut ws).await, Some(1008));
}

#[tokio::test]
async fn binary_before_ok_closes_with_1002() {
    let (service, dials) = service().await;
    let lab = lab(&direct_routes(&service, 22)).await;
    let mut ws = net::connect(&format!("{}v1/tcp/service.lan/22", lab.url), &lab.roots)
        .await
        .unwrap();
    text(&mut ws).await;
    ws.send(Message::binary(b"SSH-2.0-early\r\n".to_vec()))
        .await
        .unwrap();
    assert_eq!(close_code(&mut ws).await, Some(1002));
    assert_eq!(dials.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ok_waits_for_the_upstream_and_a_failed_dial_is_refused() {
    let (service, _) = service().await;
    let lab = lab(&direct_routes(&service, 22)).await;
    let (mut ws, verdict) = open(
        &lab,
        "closed.lan",
        9,
        browser_auth(&BROWSER, &lab.url, "closed.lan", 9),
    )
    .await;
    assert_eq!(verdict, json!({"ok": false, "reason": "dial"}));
    assert_eq!(close_code(&mut ws).await, Some(1011));
}

#[tokio::test]
async fn text_after_ok_and_oversized_frames_end_the_session() {
    let (service, _) = service().await;
    let lab = lab(&direct_routes(&service, 22)).await;
    let (mut ws, _) = open(
        &lab,
        "service.lan",
        22,
        browser_auth(&BROWSER, &lab.url, "service.lan", 22),
    )
    .await;
    echo_round(&mut ws).await;
    ws.send(Message::text("{}")).await.unwrap();
    assert_eq!(close_code(&mut ws).await, Some(1002));

    tokio::time::sleep(DIAL_SPACING).await;
    let (mut ws, _) = open(
        &lab,
        "service.lan",
        22,
        browser_auth(&BROWSER, &lab.url, "service.lan", 22),
    )
    .await;
    echo_round(&mut ws).await;
    let _ = ws.send(Message::binary(vec![0u8; 64 * 1024 + 1])).await;
    let ended = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                Some(Ok(Message::Binary(bytes))) => {
                    assert!(bytes.len() < 64 * 1024, "an oversized frame was echoed")
                }
                Some(Ok(Message::Close(frame))) => return frame.map(|f| u16::from(f.code)),
                None | Some(Err(_)) => return None,
                _ => {}
            }
        }
    });
    assert_ne!(
        ended.await.unwrap(),
        Some(1000),
        "the 64 KiB limit ends the session"
    );
}

#[tokio::test]
async fn sessions_per_key_are_capped() {
    let (service, _) = service().await;
    let lab = lab(&direct_routes(&service, 22)).await;
    let (_a, first) = open(
        &lab,
        "service.lan",
        22,
        browser_auth(&BROWSER, &lab.url, "service.lan", 22),
    )
    .await;
    tokio::time::sleep(DIAL_SPACING).await;
    let (_b, second) = open(
        &lab,
        "service.lan",
        22,
        browser_auth(&BROWSER, &lab.url, "service.lan", 22),
    )
    .await;
    tokio::time::sleep(DIAL_SPACING).await;
    let (mut c, third) = open(
        &lab,
        "service.lan",
        22,
        browser_auth(&BROWSER, &lab.url, "service.lan", 22),
    )
    .await;
    assert_eq!(
        (first["ok"].clone(), second["ok"].clone()),
        (json!(true), json!(true))
    );
    assert_eq!(third, json!({"ok": false, "reason": "pace"}));
    assert_eq!(close_code(&mut c).await, Some(1008));
}

#[tokio::test]
async fn dials_are_paced_per_destination_across_keys() {
    let (other, _) = service().await;
    let (service, dials) = service().await;
    let lab = lab(&format!(
        "{}[[client]]\npubkey = \"{}\"\ndestinations = [\"service.lan:22\", \"other.lan:22\"]\n\
         [[direct]]\ntarget = \"other.lan:22\"\naddress = \"{other}\"\n",
        direct_routes(&service, 22),
        public(&STRANGER)
    ))
    .await;
    let (mut first, verdict) = open(
        &lab,
        "service.lan",
        22,
        browser_auth(&BROWSER, &lab.url, "service.lan", 22),
    )
    .await;
    assert_eq!(verdict, json!({"ok": true}));
    echo_round(&mut first).await;
    drop(first);

    let (mut refused, verdict) = open(
        &lab,
        "service.lan",
        22,
        browser_auth(&STRANGER, &lab.url, "service.lan", 22),
    )
    .await;
    assert_eq!(verdict, json!({"ok": false, "reason": "pace"}));
    assert_eq!(close_code(&mut refused).await, Some(1008));
    assert_eq!(dials.load(Ordering::SeqCst), 1);

    let (_, verdict) = open(
        &lab,
        "other.lan",
        22,
        browser_auth(&STRANGER, &lab.url, "other.lan", 22),
    )
    .await;
    assert_eq!(verdict, json!({"ok": true}));
}

#[tokio::test]
async fn one_address_holds_half_of_the_places_before_authentication() {
    let (service, _) = service().await;
    let lab = lab(&direct_routes(&service, 22)).await;
    let path = format!("{}v1/tcp/service.lan/22", lab.url);
    let mut authenticated = net::connect(&path, &lab.roots).await.unwrap();
    let challenge = text(&mut authenticated).await;
    let address = lab
        .url
        .strip_prefix("wss://")
        .unwrap()
        .trim_end_matches('/');
    let mut stalled = Vec::new();
    for _ in 0..31 {
        stalled.push(TcpStream::connect(address).await.unwrap());
    }
    let last = stalled.last_mut().unwrap();
    let waits = tokio::time::timeout(Duration::from_millis(500), last.read_u8()).await;
    assert!(waits.is_err(), "the last connection of the share stays");
    let mut excess = TcpStream::connect(address).await.unwrap();
    let closed = tokio::time::timeout(Duration::from_secs(2), excess.read_u8()).await;
    assert!(
        closed
            .expect("connections over the share are closed")
            .is_err()
    );
    // A burst of more connections than the relay has places takes none from other addresses.
    for _ in 0..100 {
        stalled.push(TcpStream::connect(address).await.unwrap());
    }
    // Only Linux answers on all of 127.0.0.0/8 without setup.
    #[cfg(target_os = "linux")]
    {
        let other = tokio::net::TcpSocket::new_v4().unwrap();
        other.bind("127.0.0.2:0".parse().unwrap()).unwrap();
        let mut other = other.connect(address.parse().unwrap()).await.unwrap();
        let waits = tokio::time::timeout(Duration::from_millis(500), other.read_u8()).await;
        assert!(waits.is_err(), "another address still gets a place");
    }

    let auth = browser_auth(&BROWSER, &lab.url, "service.lan", 22)(
        challenge["challenge"].as_str().unwrap(),
    );
    authenticated
        .send(Message::text(auth.to_string()))
        .await
        .unwrap();
    assert_eq!(text(&mut authenticated).await, json!({"ok": true}));
    let mut next = net::connect(&path, &lab.roots).await.unwrap();
    assert!(text(&mut next).await["challenge"].is_string());
    echo_round(&mut authenticated).await;
}

fn agent_routes(agent: &Secret) -> String {
    format!(
        "[[client]]\npubkey = \"{}\"\ndestinations = [\"home-lab:22\"]\n\
         [[agent]]\npubkey = \"{}\"\ntargets = [\"home-lab:22\"]\n",
        public(&BROWSER),
        agent.public_hex()
    )
}

async fn connector(
    lab: &Lab,
    secret: Secret,
    target: &str,
    local: &str,
) -> tokio::task::JoinHandle<()> {
    let roots = Some(Arc::new(net::roots(Some(&lab.ca)).unwrap()));
    tokio::spawn(agent::run(agent::Options {
        relay: lab.url.clone(),
        secret,
        target: Target::parse(target).unwrap(),
        local: local.to_string(),
        roots,
    }))
}

async fn registered(lab: &Lab, target: &str) -> bool {
    let target = Target::parse(target).unwrap();
    for _ in 0..50 {
        if lab.relay.is_registered(&target) {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test]
async fn a_reverse_connector_bridges_a_home_lab_behind_nat() {
    let (service, dials) = service().await;
    let agent_key = Secret::generate();
    let lab = lab(&agent_routes(&agent_key)).await;
    let (mut ws, verdict) = open(
        &lab,
        "home-lab",
        22,
        browser_auth(&BROWSER, &lab.url, "home-lab", 22),
    )
    .await;
    assert_eq!(
        verdict,
        json!({"ok": false, "reason": "destination"}),
        "no route before the connector registers"
    );
    assert_eq!(close_code(&mut ws).await, Some(1008));

    let task = connector(&lab, agent_key, "home-lab:22", &service).await;
    assert!(registered(&lab, "home-lab:22").await);
    for index in 0..2 {
        if index > 0 {
            tokio::time::sleep(DIAL_SPACING).await;
        }
        let (mut ws, verdict) = open(
            &lab,
            "home-lab",
            22,
            browser_auth(&BROWSER, &lab.url, "home-lab", 22),
        )
        .await;
        assert_eq!(verdict, json!({"ok": true}));
        echo_round(&mut ws).await;
    }
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    task.abort();
}

#[tokio::test]
async fn a_connector_that_cannot_reach_its_service_fails_the_dial() {
    let agent_key = Secret::generate();
    let lab = lab(&agent_routes(&agent_key)).await;
    let task = connector(&lab, agent_key, "home-lab:22", "127.0.0.1:9").await;
    assert!(registered(&lab, "home-lab:22").await);
    let (mut ws, verdict) = open(
        &lab,
        "home-lab",
        22,
        browser_auth(&BROWSER, &lab.url, "home-lab", 22),
    )
    .await;
    assert_eq!(verdict, json!({"ok": false, "reason": "dial"}));
    assert_eq!(close_code(&mut ws).await, Some(1011));
    task.abort();
}

#[tokio::test]
async fn unauthorized_connectors_are_refused() {
    let (service, dials) = service().await;
    let allowed = Secret::generate();
    let lab = lab(&agent_routes(&allowed)).await;
    // A key not on the agent allowlist, and the browser's own key, cannot register.
    let stranger = connector(&lab, Secret::generate(), "home-lab:22", &service).await;
    let browser = connector(
        &lab,
        Secret::from_hex(&hex::encode(BROWSER)).unwrap(),
        "home-lab:22",
        &service,
    )
    .await;
    // An allowlisted key cannot register a target it was not given.
    let other_target = connector(
        &lab,
        Secret::from_hex(&allowed.to_hex()).unwrap(),
        "other-lab:22",
        &service,
    )
    .await;
    assert!(!registered(&lab, "home-lab:22").await);
    assert!(!registered(&lab, "other-lab:22").await);
    let (mut ws, verdict) = open(
        &lab,
        "home-lab",
        22,
        browser_auth(&BROWSER, &lab.url, "home-lab", 22),
    )
    .await;
    assert_eq!(verdict, json!({"ok": false, "reason": "destination"}));
    assert_eq!(close_code(&mut ws).await, Some(1008));
    assert_eq!(dials.load(Ordering::SeqCst), 0);
    for task in [stranger, browser, other_target] {
        task.abort();
    }
}

#[tokio::test]
async fn a_data_connection_needs_the_offered_key_and_session() {
    let agent_key = Secret::generate();
    let lab = lab(&agent_routes(&agent_key)).await;
    // No pending session: the path itself is refused.
    let mut ws = net::connect(&format!("{}v1/agent/session/unknown", lab.url), &lab.roots)
        .await
        .unwrap();
    assert_eq!(close_code(&mut ws).await, Some(1008));
    // Paths outside the protocol are refused too.
    let mut ws = net::connect(&format!("{}v1/tcp/Home-Lab/22", lab.url), &lab.roots)
        .await
        .unwrap();
    assert_eq!(close_code(&mut ws).await, Some(1008));
    let mut ws = net::connect(&format!("{}v2/anything", lab.url), &lab.roots)
        .await
        .unwrap();
    assert_eq!(close_code(&mut ws).await, Some(1008));
}

fn check_config(path: &Path) -> (Option<i32>, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_farseed-relay"))
        .args(["check-config", "--config"])
        .arg(path)
        .output()
        .unwrap();
    let text = [output.stdout, output.stderr].concat();
    (output.status.code(), String::from_utf8(text).unwrap())
}

#[test]
fn check_config_accepts_a_sound_setup_and_names_each_fault() {
    let (directory, cert, key) = certificate();
    let path = directory.0.join("relay.toml");
    let agent = Secret::generate();
    let (browser, agent) = (public(&BROWSER), agent.public_hex());
    let routes = format!(
        "[[client]]\npubkey = \"{browser}\"\ndestinations = [\"home-lab:22\"]\n\
         [[agent]]\npubkey = \"{agent}\"\ntargets = [\"home-lab:22\"]\n"
    );
    let write = |text: &str| {
        std::fs::write(
            &path,
            format!(
                "url = \"wss://relay.example.org/\"\nlisten = \"127.0.0.1:8443\"\n\
                 tls_cert = \"{}\"\ntls_key = \"{}\"\n{text}",
                cert.display(),
                key.display()
            ),
        )
        .unwrap();
        check_config(&path)
    };
    let (status, summary) = write(&routes);
    assert_eq!(status, Some(0), "{summary}");
    assert!(summary.contains("is valid: wss://relay.example.org/"));
    assert!(summary.contains("destinations behind NAT: 1; idle sessions close after 600 s"));
    assert!(!summary.contains(&browser) && !summary.contains(&agent));

    // The shipped example is refused until its keys are filled in, then accepted.
    let example = include_str!("../../packaging/relay/relay.toml.example")
        .replace("/etc/farseed-relay/fullchain.pem", cert.to_str().unwrap())
        .replace("/etc/farseed-relay/privkey.pem", key.to_str().unwrap());
    std::fs::write(&path, &example).unwrap();
    assert!(
        check_config(&path)
            .1
            .contains("client[0].pubkey: public key")
    );
    let filled = example
        .replace("BROWSER_PUBLIC_KEY", &browser)
        .replace("CONNECTOR_PUBLIC_KEY", &agent);
    std::fs::write(&path, filled).unwrap();
    assert_eq!(check_config(&path).0, Some(0));

    let twice = routes.replace("targets = [", "targets = [\"home-lab:22\", ");
    let faults = [
        ("client = 7\n".into(), "at line 5"),
        (String::new(), "no [[client]] is listed"),
        (twice, "is listed twice"),
        (
            routes.replace("destinations = [\"home-lab:22\"]", "destinations = []"),
            "has no destinations",
        ),
        (
            routes.replace("targets = [\"home-lab:22\"]", "targets = [\"other:22\"]"),
            "no [[direct]] or [[agent]] entry provides it",
        ),
        (routes.replace(&browser, &"f".repeat(64)), "BIP-340"),
        (
            routes.replace("home-lab:22", "invalid-target-fixture"),
            "client[0].destinations[0] is not host:port",
        ),
        (
            format!("idle_timeout_secs = 0\n{routes}"),
            "from 30 to 3600",
        ),
    ];
    for (text, reason) in faults {
        let (status, error) = write(&text);
        assert_eq!(status, Some(2), "{reason}");
        assert!(
            error.contains(reason)
                && error.lines().count() == 1
                && !error.contains("invalid-target-fixture"),
            "{error}"
        );
    }

    // Direct starts and automatic restarts run the same validation before binding a socket.
    write("");
    let mut child = Serve(
        Command::new(env!("CARGO_BIN_EXE_farseed-relay"))
            .args(["serve", "--config"])
            .arg(&path)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut line = String::new();
    BufReader::new(child.0.stderr.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert!(line.contains("no [[client]] is listed"), "{line}");
    assert_eq!(child.0.wait().unwrap().code(), Some(2));

    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    let (status, error) = write(&routes);
    assert_eq!(status, Some(2));
    assert!(error.contains("chmod 600"), "{error}");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::write(&key, "not-a-key-fixture").unwrap();
    let (status, error) = write(&routes);
    assert_eq!(status, Some(2));
    assert!(!error.contains("not-a-key-fixture"), "{error}");
    std::fs::remove_file(&key).unwrap();
    let (status, error) = write(&routes);
    assert_eq!(status, Some(2));
    assert!(error.contains("key.pem"), "{error}");
}

/// One HTTP request over the lab's TLS, read to the end of the connection.
async fn http(lab: &Lab, request: &str) -> String {
    use tokio_rustls::rustls::{ClientConfig, crypto::ring, pki_types::ServerName};
    let address = lab.url.trim_start_matches("wss://").trim_end_matches('/');
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(lab.roots.clone().unwrap())
        .with_no_client_auth();
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("127.0.0.1").unwrap(),
            TcpStream::connect(address).await.unwrap(),
        )
        .await
        .unwrap();
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tls.read_to_end(&mut answer))
        .await
        .expect("the relay closed the request");
    String::from_utf8(answer).unwrap()
}

#[tokio::test]
async fn health_checks_reveal_nothing_and_upgrades_still_authenticate() {
    let (service, dials) = service().await;
    let lab = lab(&direct_routes(&service, 22)).await;
    let answer = http(&lab, "GET /healthz HTTP/1.1\r\nHost: relay\r\n\r\n").await;
    let (head, body) = answer.split_once("\r\n\r\n").unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(body, "ok\n");
    assert!(!answer.contains("service.lan") && !answer.contains(&public(&BROWSER)));
    for request in [
        "GET /v1/tcp/service.lan/22",
        "GET /healthz/x",
        "POST /healthz",
    ] {
        let answer = http(&lab, &format!("{request} HTTP/1.1\r\nHost: relay\r\n\r\n")).await;
        assert!(!answer.contains("200 OK"), "{request}: {answer}");
    }
    // A WebSocket on the health path is refused like any unknown path, and a session still needs
    // an allowlisted key.
    let mut ws = net::connect(&format!("{}healthz", lab.url), &lab.roots)
        .await
        .unwrap();
    assert_eq!(close_code(&mut ws).await, Some(1008));
    let stranger = browser_auth(&STRANGER, &lab.url, "service.lan", 22);
    let (_, verdict) = open(&lab, "service.lan", 22, stranger).await;
    assert_eq!(verdict, json!({"ok": false, "reason": "pass"}));
    assert_eq!(dials.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn idle_and_stalled_sessions_close_and_free_their_slots() {
    let (service, _) = service().await;
    // Accepts and never reads, so a sender fills every buffer and stalls.
    let deaf = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let routes = format!(
        "[[client]]\npubkey = \"{}\"\ndestinations = [\"service.lan:22\", \"deaf.lan:22\"]\n\
         [[direct]]\ntarget = \"service.lan:22\"\naddress = \"{service}\"\n\
         [[direct]]\ntarget = \"deaf.lan:22\"\naddress = \"{}\"\n",
        public(&BROWSER),
        deaf.local_addr().unwrap()
    );
    let held = tokio::spawn(async move { deaf.accept().await.unwrap() });
    let lab = lab_with(&routes, |config| {
        config.idle_timeout = Duration::from_secs(2)
    })
    .await;
    let auth = |host: &'static str| browser_auth(&BROWSER, &lab.url, host, 22);
    let (mut idle, _) = open(&lab, "service.lan", 22, auth("service.lan")).await;
    echo_round(&mut idle).await;
    let (mut stalled, _) = open(&lab, "deaf.lan", 22, auth("deaf.lan")).await;
    let (_, verdict) = open(&lab, "service.lan", 22, auth("service.lan")).await;
    assert_eq!(
        verdict,
        json!({"ok": false, "reason": "pace"}),
        "the key holds its two sessions"
    );

    let flood = async { while stalled.send(Message::binary(vec![0; 60_000])).await.is_ok() {} };
    let ended = tokio::time::timeout(Duration::from_secs(20), flood).await;
    ended.expect("the stalled session was closed");
    assert_eq!(close_code(&mut idle).await, Some(1000));
    for _ in 0..2 {
        let (mut ws, verdict) = open(&lab, "service.lan", 22, auth("service.lan")).await;
        assert_eq!(verdict, json!({"ok": true}), "both slots are free again");
        echo_round(&mut ws).await;
        tokio::time::sleep(DIAL_SPACING).await;
    }
    held.abort();
}

/// `farseed-relay serve` as its own process, killed on drop.
struct Serve(std::process::Child);

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Starts `serve` and returns it with the URL it reports.
fn serve(config: &Path) -> (Serve, String) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_farseed-relay"))
        .args(["serve", "--config"])
        .arg(config)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    stderr.read_line(&mut line).unwrap();
    std::thread::spawn(move || stderr.lines().for_each(drop));
    let url = line.trim().rsplit(' ').next().unwrap().to_string();
    (Serve(child), url)
}

#[tokio::test]
async fn a_connector_reconnects_by_itself_after_the_relay_restarts() {
    let (service, dials) = service().await;
    let (directory, cert, key) = certificate();
    let agent_key = Secret::generate();
    let config = directory.0.join("relay.toml");
    let write = |port: u16| {
        let text = format!(
            "url = \"wss://127.0.0.1:{port}/\"\nlisten = \"127.0.0.1:{port}\"\n\
             tls_cert = \"{}\"\ntls_key = \"{}\"\n{}",
            cert.display(),
            key.display(),
            agent_routes(&agent_key)
        );
        std::fs::write(&config, text).unwrap();
    };
    write(0);
    let (first, url) = serve(&config);
    let roots = Some(Arc::new(net::roots(Some(&cert)).unwrap()));
    let connector = tokio::spawn(agent::run(agent::Options {
        relay: url.clone(),
        secret: Secret::from_hex(&agent_key.to_hex()).unwrap(),
        target: Target::parse("home-lab:22").unwrap(),
        local: service,
        roots: roots.clone(),
    }));
    // Opened at once, before the connector is back: the relay waits for it instead of refusing.
    let session = async || {
        let path = format!("{url}v1/tcp/home-lab/22");
        let mut ws = net::connect(&path, &roots).await.unwrap();
        let challenge = text(&mut ws).await;
        let auth = browser_auth(&BROWSER, &url, "home-lab", 22);
        let auth = auth(challenge["challenge"].as_str().unwrap());
        ws.send(Message::text(auth.to_string())).await.unwrap();
        assert_eq!(text(&mut ws).await, json!({"ok": true}));
        ws
    };
    let mut before = session().await;
    echo_round(&mut before).await;

    drop(first);
    assert_eq!(
        close_code(&mut before).await,
        None,
        "the old session ended with its relay"
    );
    write(
        url.trim_end_matches('/')
            .rsplit(':')
            .next()
            .unwrap()
            .parse()
            .unwrap(),
    );
    let (_second, again) = serve(&config);
    assert_eq!(again, url);
    echo_round(&mut session().await).await;
    assert_eq!(dials.load(Ordering::SeqCst), 2);
    connector.abort();
}

#[test]
fn the_binary_prints_its_release() {
    for flag in ["--version", "-V"] {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_farseed-relay"))
            .arg(flag)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flag}: {out:?}");
        assert_eq!(
            String::from_utf8(out.stdout).unwrap(),
            format!("farseed-relay {}\n", env!("CARGO_PKG_VERSION"))
        );
    }
}

#[test]
fn the_binary_carries_its_licence_texts() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_farseed-relay"))
        .arg("licenses")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        out.stdout == include_bytes!("../THIRD-PARTY-NOTICES.txt"),
        "the notice output differs from the shipped file"
    );
}

/// The platform's own certificate bundle as the connector's trust (on macOS `/etc/ssl/cert.pem`): it
/// loads, it refuses a relay whose certificate no public authority signed, and the same bundle with
/// that certificate added reaches the relay.
#[tokio::test]
async fn the_platform_bundle_decides_which_relay_is_trusted() {
    let bundle = match net::system_bundle(net::SYSTEM_BUNDLES) {
        Ok(bundle) => bundle,
        Err(error) if cfg!(target_os = "macos") => panic!("{error}"),
        Err(_) => return, // A Linux host without ca-certificates.
    };
    let lab = lab("").await;
    let url = format!("{}v1/tcp/service.lan/22", lab.url);
    let platform = net::roots(Some(&bundle)).unwrap();
    assert!(platform.len() > 50, "only {} roots", platform.len());
    let refused = net::connect(&url, &Some(Arc::new(platform))).await;
    let error = refused.err().expect("an unknown authority is refused");
    assert!(error.contains("UnknownIssuer"), "{error}");

    let extended = lab.ca.with_file_name("extended.pem");
    let mut pem = std::fs::read(&bundle).unwrap();
    pem.push(b'\n');
    pem.extend(std::fs::read(&lab.ca).unwrap());
    std::fs::write(&extended, pem).unwrap();
    let roots = net::roots(Some(&extended)).unwrap();
    net::connect(&url, &Some(Arc::new(roots)))
        .await
        .expect("the added certificate is trusted");
}

#[cfg(target_os = "linux")]
#[path = "paid_cluster/load.rs"]
mod paid_cluster;
