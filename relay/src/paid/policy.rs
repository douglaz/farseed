//! DST-3 through DST-6. A dial takes a numeric endpoint only.
use super::*;
use std::{
    collections::VecDeque,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use tokio::time::Instant;

#[derive(Deserialize)]
pub struct Timing {
    #[serde(deserialize_with = "duration")]
    pub auth_skew: Duration,
    #[serde(deserialize_with = "duration")]
    pub min_spacing: Duration,
    #[serde(deserialize_with = "duration")]
    pub window: Duration,
    pub window_cap: usize,
    pub address_cap: usize,
    pub reserved_dials: usize,
    #[serde(deserialize_with = "duration")]
    pub auth_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub dial_timeout: Duration,
    pub max_destinations: usize,
    #[serde(deserialize_with = "duration")]
    pub invoice_lifetime: Duration,
    pub max_pending: usize,
    #[serde(deserialize_with = "duration")]
    pub settlement_poll: Duration,
    pub total_connections: usize,
    pub unauthenticated_connections: usize,
    pub unauthenticated_per_visitor: usize,
    pub unauthenticated_reserve: usize,
    pub sessions_per_pass: usize,
    pub visitor_connections: usize,
    #[serde(deserialize_with = "duration")]
    pub visitor_window: Duration,
    pub visitor_purchases: usize,
    #[serde(deserialize_with = "duration")]
    pub purchase_window: Duration,
    pub visitor_entries: usize,
    pub paced_destinations: usize,
    #[serde(deserialize_with = "duration")]
    pub proxy_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub handshake_timeout: Duration,
    #[serde(deserialize_with = "duration")]
    pub write_stall: Duration,
    pub session_bytes_per_second: usize,
    pub total_bytes_per_second: usize,
    #[serde(deserialize_with = "duration")]
    pub maintenance_poll: Duration,
    #[serde(deserialize_with = "duration")]
    pub inventory_warning: Duration,
    #[serde(deserialize_with = "duration")]
    pub backup_interval: Duration,
    pub backup_keep: usize,
}
fn duration<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    let s = String::deserialize(d)?;
    let (number, unit) = s.split_at(s.len() - 1);
    Ok(Duration::from_secs(
        number.parse::<u64>().map_err(serde::de::Error::custom)?
            * match unit {
                "s" => 1,
                "m" => 60,
                _ => return Err(serde::de::Error::custom("unknown unit")),
            },
    ))
}
pub fn timing() -> &'static Timing {
    #[derive(Deserialize)]
    struct Bundle {
        relay: Timing,
    }
    static B: std::sync::OnceLock<Bundle> = std::sync::OnceLock::new();
    &B.get_or_init(|| toml::from_str(include_str!("../../timing.toml")).expect("relay timing"))
        .relay
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Inventory {
    pub valid_until: u64,
    own: Vec<IpAddr>,
    environment: Vec<Cidr>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(try_from = "String")]
pub struct Cidr {
    network: IpAddr,
    bits: u32,
}

impl TryFrom<String> for Cidr {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value).ok_or("invalid IP prefix")
    }
}

impl Cidr {
    pub fn parse(range: &str) -> Option<Self> {
        let (network, bits) = range.split_once('/')?;
        let network: IpAddr = network.parse().ok()?;
        let bits = bits.parse::<u32>().ok()?;
        let max = if network.is_ipv4() { 32 } else { 128 };
        (network.to_canonical() == network && (1..=max).contains(&bits))
            .then_some(Self { network, bits })
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.network, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => {
                (u32::from(n) ^ u32::from(i)) >> (32 - self.bits) == 0
            }
            (IpAddr::V6(n), IpAddr::V6(i)) => {
                (u128::from(n) ^ u128::from(i)) >> (128 - self.bits) == 0
            }
            _ => false,
        }
    }
}
fn in_range(ip: IpAddr, range: &str) -> bool {
    Cidr::parse(range).is_some_and(|cidr| cidr.contains(ip))
}

// IANA special-purpose registries, 2025-10. Deny special allocations conservatively.
fn public(ip: IpAddr) -> bool {
    let blocked: &[&str] = match ip {
        IpAddr::V4(v4) if v4.is_private() || matches!(v4.octets(), [100, 64..=127, _, _]) => {
            return false;
        }
        IpAddr::V4(_) => &[
            "0.0.0.0/8",
            "127.0.0.0/8",
            "169.254.0.0/16",
            "192.0.0.0/24",
            "192.0.2.0/24",
            "192.31.196.0/24",
            "192.52.193.0/24",
            "192.88.99.0/24",
            "192.175.48.0/24",
            "198.18.0.0/15",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "224.0.0.0/3",
        ],
        IpAddr::V6(_) if in_range(ip, "2000::/3") => &[
            "2001::/23",
            "2001:db8::/32",
            "2002::/16",
            "2620:4f:8000::/48",
            "3fff::/20",
        ],
        _ => return false,
    };
    blocked.iter().all(|net| !in_range(ip, net))
}

pub fn canonical(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return ip.to_string() == host;
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    host.contains('.')
        && !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_hexdigit()))
        && crate::config::Target::new(host, "1").is_some_and(|t| t.host == host)
}

impl Inventory {
    pub fn load(path: &Path) -> Result<Self, Refusal> {
        let inv: Self = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .ok_or(Refusal::Address)?;
        if inv.own.is_empty() || inv.environment.is_empty() {
            return Err(Refusal::Address);
        }
        Ok(inv)
    }

    fn permits(&self, ip: IpAddr, now: u64) -> bool {
        self.valid_until > now
            && !self.own.is_empty()
            && public(ip)
            && !self.own.iter().any(|own| own.to_canonical() == ip)
            && self.environment.iter().all(|range| !range.contains(ip))
    }

    fn ipv4(&self, answers: &[SocketAddr], now: u64) -> Result<SocketAddr, Refusal> {
        if answers.is_empty() || answers.iter().any(|a| !self.permits(a.ip(), now)) {
            return Err(Refusal::Address);
        }
        answers
            .iter()
            .find(|a| a.is_ipv4())
            .copied()
            .ok_or(Refusal::Family)
    }
}

impl Settings {
    pub(super) fn admit(&self, answers: &[SocketAddr]) -> Result<SocketAddr, Refusal> {
        if answers.iter().any(|a| {
            let ip = a.ip().to_canonical();
            ip == IpAddr::V4(self.lnd_host) || self.lnd_service_range.contains(ip)
        }) {
            return Err(Refusal::Address);
        }
        Inventory::load(&self.inventory_file)?.ipv4(answers, auth::now())
    }
}

/// Dials started in the last window (DST-3): each pass has its own budget for a recorded host, and
/// every address a ceiling over all passes and names, which leaves each pass a reserved share.
pub struct Pace {
    ready: Instant,
    budgets: HashMap<(String, String), VecDeque<Instant>>,
    addresses: HashMap<IpAddr, VecDeque<(Instant, String)>>,
}
impl Pace {
    pub fn new(restart: bool) -> Self {
        let mut ready = Instant::now();
        if restart {
            ready += timing().window.max(timing().min_spacing)
        }
        Self {
            ready,
            budgets: HashMap::new(),
            addresses: HashMap::new(),
        }
    }
    pub fn prune(&mut self, now: Instant) {
        let old = |at: Instant| now.duration_since(at) >= timing().window;
        self.budgets.retain(|_, dials| {
            while dials.pop_front_if(|at| old(*at)).is_some() {}
            !dials.is_empty()
        });
        self.addresses.retain(|_, dials| {
            while dials.pop_front_if(|(at, _)| old(*at)).is_some() {}
            !dials.is_empty()
        });
    }
    /// Counts one dial by `pass` to its recorded `host` at `address`, or refuses it.
    pub fn start(
        &mut self,
        pass: &str,
        host: &str,
        address: IpAddr,
        now: Instant,
    ) -> Result<(), Refusal> {
        if now < self.ready {
            return Err(Refusal::Pace);
        }
        self.prune(now);
        let budget = (pass.to_owned(), host.to_owned());
        let within = match self.budgets.get(&budget) {
            Some(dials) => {
                dials.len() < timing().window_cap
                    && dials
                        .back()
                        .is_none_or(|at| now.duration_since(*at) >= timing().min_spacing)
            }
            None => self.budgets.len() < timing().paced_destinations,
        };
        let room = self.addresses.get(&address).is_none_or(|dials| {
            dials.len() < timing().address_cap
                || dials.iter().filter(|(_, by)| by == pass).count() < timing().reserved_dials
        });
        if !within || !room {
            return Err(Refusal::Pace);
        }
        self.budgets.entry(budget).or_default().push_back(now);
        self.addresses
            .entry(address)
            .or_default()
            .push_back((now, pass.to_owned()));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusions() {
        let mut inv = Inventory {
            valid_until: 10,
            own: vec!["8.8.4.4".parse().unwrap()],
            environment: vec![Cidr::parse("9.9.9.0/24").unwrap()],
        };
        let allowed = "8.8.8.8".parse().unwrap();
        assert!(inv.permits(allowed, 9));
        for octets in [
            [10, 1, 2, 3],
            [172, 16, 0, 1],
            [192, 168, 0, 1],
            [100, 64, 0, 1],
        ] {
            assert!(!inv.permits(IpAddr::from(octets), 9));
        }
        for ip in [
            "127.0.0.1",
            "224.1.1.1",
            "169.254.169.254",
            "::",
            "::1",
            "::ffff:8.8.8.8",
            "fe80::1",
            "fc00::1",
            "2001:db8::1",
            "8.8.4.4",
            "9.9.9.9",
        ] {
            assert!(!inv.permits(ip.parse().unwrap(), 9), "{ip}");
        }
        for name in [
            "127.1",
            "2130706433",
            "0x7f.0x1",
            "0177.0.0.1",
            "a.b.",
            "a%2eb",
            "ABC.test",
        ] {
            assert!(!canonical(name), "{name}")
        }
        assert!(!inv.permits(allowed, 10));
        assert!(Cidr::parse("2001:db8::/129").is_none());
        let v4 = (allowed, 22).into();
        let v6: SocketAddr = "[2001:4860::1]:22".parse().unwrap();
        let blocked: SocketAddr = "[2001:db8::1]:22".parse().unwrap();
        assert_eq!(inv.ipv4(&[v6, v4], 9), Ok(v4));
        assert_eq!(inv.ipv4(&[v6], 9), Err(Refusal::Family));
        assert_eq!(inv.ipv4(&[v4, blocked], 9), Err(Refusal::Address));

        let mapped = std::net::Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped();
        inv.own.push(mapped.into());
        assert!(!inv.permits(allowed, 9));
        inv.own.clear();
        assert!(!inv.permits(allowed, 9));
    }
    #[test]
    fn all_exclusions_apply_to_literal_and_resolved_addresses() {
        let inv = Inventory {
            valid_until: u64::MAX,
            own: vec![
                IpAddr::from([11, 93, 74, 4]),
                "2001:4860::2".parse().unwrap(),
            ],
            environment: vec![
                Cidr::parse("11.93.73.0/24").unwrap(),
                Cidr::parse("2001:4860:1::/48").unwrap(),
            ],
        };
        let v4 = [
            [0, 0, 0, 0],
            [10, 1, 2, 3],
            [100, 64, 0, 1],
            [127, 0, 0, 1],
            [169, 254, 169, 254],
            [172, 16, 0, 1],
            [192, 0, 0, 1],
            [192, 0, 2, 4],
            [192, 31, 196, 1],
            [192, 52, 193, 1],
            [192, 88, 99, 1],
            [192, 168, 0, 1],
            [192, 175, 48, 1],
            [198, 18, 0, 1],
            [198, 51, 100, 1],
            [203, 0, 113, 1],
            [224, 0, 0, 1],
            [240, 0, 0, 1],
            [255, 255, 255, 255],
            [11, 93, 74, 4],
            [11, 93, 73, 1],
        ]
        .into_iter()
        .map(IpAddr::from);
        let v6 = [
            "::",
            "::1",
            "::ffff:b5d:4a08",
            "64:ff9b::1",
            "100::1",
            "2001::1",
            "2001:db8::1",
            "2002::1",
            "2620:4f:8000::1",
            "3fff::1",
            "fc00::1",
            "fe80::1",
            "ff00::1",
            "2001:4860::2",
            "2001:4860:1::1",
        ]
        .into_iter()
        .map(|ip| ip.parse().unwrap());
        let outside = (IpAddr::from([11, 93, 74, 8]), 22).into();
        for excluded in v4.chain(v6) {
            let canonical = excluded.to_string();
            assert!(super::canonical(&canonical));
            let literal = (canonical.parse::<IpAddr>().unwrap(), 22).into();
            assert_eq!(
                inv.ipv4(&[literal], 9),
                Err(Refusal::Address),
                "{canonical}"
            );
            assert_eq!(
                inv.ipv4(&[outside, literal], 9),
                Err(Refusal::Address),
                "{canonical}"
            );
        }
        assert_eq!(inv.ipv4(&[outside], 9), Ok(outside));
    }

    #[tokio::test]
    #[ignore = "uses named synthetic answers in an isolated resolver"]
    async fn named_answers_apply_the_same_policy() {
        let table = std::env::var_os("FARSEED_TEST_DNS_CASES").unwrap();
        let table = std::fs::read_to_string(table).unwrap();
        let inv = Inventory {
            valid_until: u64::MAX,
            own: vec![
                IpAddr::from([11, 93, 74, 4]),
                "2001:4860::2".parse().unwrap(),
            ],
            environment: vec![
                Cidr::parse("11.93.73.0/24").unwrap(),
                Cidr::parse("2001:4860:1::/48").unwrap(),
            ],
        };
        for record in table.lines() {
            let mut cols = record.split_whitespace();
            let name = cols.next().unwrap();
            let expectation = cols.next().unwrap();
            let addresses: BTreeSet<_> = cols.map(|ip| ip.parse::<IpAddr>().unwrap()).collect();
            let answers = dns::resolve(name, 22)
                .await
                .unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(
                answers.iter().map(|a| a.ip()).collect::<BTreeSet<_>>(),
                addresses,
                "{name}"
            );
            let expected = match expectation {
                "forbidden" => Err(Refusal::Address),
                "ipv6" => Err(Refusal::Family),
                "ipv4" => Ok((addresses.into_iter().find(IpAddr::is_ipv4).unwrap(), 22).into()),
                _ => panic!("invalid fixture"),
            };
            assert_eq!(inv.ipv4(&answers, 9), expected, "{name}");
        }
    }

    const ADDRESS: IpAddr = IpAddr::V4(std::net::Ipv4Addr::new(8, 8, 8, 8));

    #[test]
    fn window_and_spacing() {
        let mut p = Pace::new(true);
        assert_eq!(
            p.start("pass", "a", ADDRESS, Instant::now()),
            Err(Refusal::Pace)
        );
        let t = p.ready;
        for i in 0..timing().window_cap {
            let now = t + timing().min_spacing * i as u32;
            p.start("pass", "a", ADDRESS, now).unwrap();
            assert_eq!(p.start("pass", "a", ADDRESS, now), Err(Refusal::Pace));
            // Another pass with the same host has a spacing and a budget of its own.
            p.start("other", "a", ADDRESS, now).unwrap();
        }
        assert_eq!(
            p.start(
                "pass",
                "a",
                ADDRESS,
                t + timing().window - Duration::from_secs(1)
            ),
            Err(Refusal::Pace)
        );
        p.start("pass", "a", ADDRESS, t + timing().window).unwrap();
        p.prune(t + timing().window * 3);
        assert!(p.budgets.is_empty() && p.addresses.is_empty());
    }

    #[test]
    fn a_busy_address_keeps_a_share_for_every_pass() {
        let mut p = Pace::new(false);
        let mut now = p.ready;
        let mut started = 0;
        let names = ["a", "b", "c", "d"];
        for _ in 0..timing().window_cap {
            for name in names {
                started += p.start("greedy", name, ADDRESS, now).is_ok() as usize;
            }
            now += timing().min_spacing;
        }
        assert_eq!(started, timing().address_cap);
        for pass in ["second", "third"] {
            for _ in 0..timing().reserved_dials {
                p.start(pass, "a", ADDRESS, now).unwrap();
                assert!(p.start("greedy", "e", ADDRESS, now).is_err());
                now += timing().min_spacing;
            }
            assert_eq!(p.start(pass, "a", ADDRESS, now), Err(Refusal::Pace));
            // Only that address is full, and a refused dial is not counted.
            p.start(pass, "a", [8, 8, 4, 4].into(), now).unwrap();
        }
        let most = timing().address_cap + 2 * timing().reserved_dials;
        assert_eq!(p.addresses[&ADDRESS].len(), most);
    }
}
