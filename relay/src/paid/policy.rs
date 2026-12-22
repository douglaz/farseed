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
struct Inventory {
    valid_until: u64,
    own: Vec<IpAddr>,
    environment: Vec<String>,
}
fn in_range(ip: IpAddr, range: &str) -> Option<bool> {
    let (network, bits) = range.split_once('/')?;
    let bits = bits.parse::<u32>().ok()?;
    match (network.parse().ok()?, ip) {
        (IpAddr::V4(n), IpAddr::V4(i)) if (1..=32).contains(&bits) => {
            Some((u32::from(n) ^ u32::from(i)) >> (32 - bits) == 0)
        }
        (IpAddr::V6(n), IpAddr::V6(i)) if (1..=128).contains(&bits) => {
            Some((u128::from(n) ^ u128::from(i)) >> (128 - bits) == 0)
        }
        (IpAddr::V6(_), IpAddr::V4(_)) if (1..=128).contains(&bits) => Some(false),
        (IpAddr::V4(_), IpAddr::V6(_)) if (1..=32).contains(&bits) => Some(false),
        _ => None,
    }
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
        IpAddr::V6(_) if in_range(ip, "2000::/3") == Some(true) => &[
            "2001::/23",
            "2001:db8::/32",
            "2002::/16",
            "2620:4f:8000::/48",
            "3fff::/20",
        ],
        _ => return false,
    };
    blocked.iter().all(|net| in_range(ip, net) == Some(false))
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
    fn permits(&self, ip: IpAddr, now: u64) -> bool {
        self.valid_until > now
            && !self.own.is_empty()
            && !self.environment.is_empty()
            && public(ip)
            && !self.own.iter().any(|own| own.to_canonical() == ip)
            && self
                .environment
                .iter()
                .all(|r| in_range(ip, r) == Some(false))
    }
}
pub fn admit(path: &Path, answers: &[SocketAddr]) -> Result<SocketAddr, Refusal> {
    let inv: Inventory = std::fs::read(path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or(Refusal::Address)?;
    if answers.iter().any(|a| !inv.permits(a.ip(), auth::now())) {
        return Err(Refusal::Address);
    }
    answers.first().copied().ok_or(Refusal::Address)
}
pub async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, Refusal> {
    if !canonical(host) {
        return Err(Refusal::Address);
    }
    if let Ok(ip) = host.parse() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    tokio::net::lookup_host((format!("{host}."), port))
        .await
        .map(|a| a.collect())
        .map_err(|_| Refusal::Address)
}

pub struct Pace {
    ready: Instant,
    slots: HashMap<String, VecDeque<Instant>>,
}
impl Pace {
    pub fn new(restart: bool) -> Self {
        let mut ready = Instant::now();
        if restart {
            ready += timing().window.max(timing().min_spacing)
        }
        Self {
            ready,
            slots: HashMap::new(),
        }
    }
    pub fn prune(&mut self, now: Instant) {
        self.slots.retain(|_, times| {
            while times
                .front()
                .is_some_and(|t| now.duration_since(*t) >= timing().window)
            {
                times.pop_front();
            }
            !times.is_empty()
        });
    }
    pub fn start(&mut self, host: &str, now: Instant) -> Result<(), Refusal> {
        if now < self.ready {
            return Err(Refusal::Pace);
        }
        self.prune(now);
        let times = self.slots.entry(host.to_owned()).or_default();
        if times.len() >= timing().window_cap
            || times
                .back()
                .is_some_and(|t| now.duration_since(*t) < timing().min_spacing)
        {
            return Err(Refusal::Pace);
        }
        times.push_back(now);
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
            environment: vec!["9.9.9.0/24".into()],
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
        inv.environment.push("2001:db8::/129".into());
        assert!(!inv.permits(allowed, 9));
        inv.environment.pop();
        let mapped = std::net::Ipv4Addr::new(8, 8, 8, 8).to_ipv6_mapped();
        inv.own.push(mapped.into());
        assert!(!inv.permits(allowed, 9));
        inv.own.clear();
        assert!(!inv.permits(allowed, 9));
    }
    #[test]
    fn window_and_spacing() {
        let mut p = Pace::new(true);
        assert_eq!(p.start("a", Instant::now()), Err(Refusal::Pace));
        let t = p.ready;
        for i in 0..timing().window_cap {
            let now = t + timing().min_spacing * i as u32;
            p.start("a", now).unwrap();
            assert_eq!(p.start("a", now), Err(Refusal::Pace));
        }
        assert_eq!(
            p.start("a", t + timing().window - Duration::from_secs(1)),
            Err(Refusal::Pace)
        );
        p.start("a", t + timing().window).unwrap();
    }
}
