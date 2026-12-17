//! The relay's TOML configuration: who may connect, and to what. Nothing outside these
//! allowlists is ever dialled (`CHN-8`: never a generic open proxy).

use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The longest a session may stay open with no data crossing it.
pub const MAX_IDLE: Duration = Duration::from_secs(3600);

/// A destination as the browser names it in `/v1/tcp/<host>/<port>`: a DNS name, a logical
/// home-lab name or an IPv4 address, and a port.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Target {
    pub host: String,
    pub port: u16,
}

impl Target {
    pub fn new(host: &str, port: &str) -> Option<Target> {
        let label = |part: &str| {
            !part.is_empty()
                && part.len() <= 63
                && part.as_bytes()[0].is_ascii_alphanumeric()
                && part.as_bytes()[part.len() - 1].is_ascii_alphanumeric()
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        let port_ok = !port.is_empty()
            && port.len() <= 5
            && port.bytes().all(|b| b.is_ascii_digit())
            && !port.starts_with('0');
        let port = port.parse::<u16>().ok().filter(|_| port_ok)?;
        (host.len() <= 253 && host.split('.').all(label)).then(|| Target {
            host: host.to_ascii_lowercase(),
            port,
        })
    }

    pub fn parse(text: &str) -> Option<Target> {
        let (host, port) = text.rsplit_once(':')?;
        Target::new(host, port)
    }
}

impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.host, self.port)
    }
}

/// An x-only BIP-340 public key, hex encoded, checked to be a curve point.
pub fn public_key(text: &str) -> Result<String, String> {
    let bytes = hex::decode(text).map_err(|_| "public key is not hex")?;
    if text.len() != 64 || text.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err("public key must be 64 lowercase hex digits".into());
    }
    k256::schnorr::VerifyingKey::from_bytes(&bytes)
        .map_err(|_| "public key is not a valid BIP-340 key")?;
    Ok(text.to_string())
}

/// A local TLS listener may advertise its OS-assigned port.
pub(crate) const LOCAL_BOUND_URL: &str = "wss://127.0.0.1:0/";

/// The public relay URL: `wss://`, ending in `/`. The AUTH's `relay` tag must equal it, and its
/// path is the prefix every request path starts with.
pub fn relay_url(text: &str) -> Result<(String, String), String> {
    let rest = text
        .strip_prefix("wss://")
        .filter(|_| text.ends_with('/') && text.len() <= 2048)
        .ok_or("url must start with wss:// and end with /")?;
    if text
        .bytes()
        .any(|b| !(0x21..0x7f).contains(&b) || b"\\?#@%".contains(&b))
    {
        return Err("url must be plain ASCII without query, fragment, user or escapes".into());
    }
    let (authority, path) = rest.split_once('/').ok_or("url has no path")?;
    let (host, port) = authority.rsplit_once(':').unwrap_or((authority, "443"));
    Target::new(host, port).ok_or("url host or port is invalid")?;
    if path
        .split('/')
        .any(|segment| segment == "." || segment == "..")
    {
        return Err("url path must not contain dot segments".into());
    }
    Ok((text.to_string(), format!("/{path}")))
}

/// Opens a secret's file, refusing one that anyone but its owner can read.
pub fn owner_only(path: &Path) -> Result<std::fs::File, String> {
    use std::os::unix::fs::PermissionsExt;
    let named = |e: std::io::Error| format!("{}: {e}", path.display());
    let file = std::fs::File::open(path).map_err(named)?;
    let metadata = file.metadata().map_err(named)?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "{} must be a regular file with owner-only permissions (chmod 600)",
            path.display()
        ));
    }
    Ok(file)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    url: String,
    listen: SocketAddr,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
    #[serde(default = "default_skew")]
    auth_skew_secs: u64,
    #[serde(default = "default_sessions")]
    max_sessions_per_client: usize,
    #[serde(default = "default_idle")]
    idle_timeout_secs: u64,
    #[serde(default)]
    client: Vec<ClientFile>,
    #[serde(default)]
    direct: Vec<DirectFile>,
    #[serde(default)]
    agent: Vec<AgentFile>,
}

fn default_skew() -> u64 {
    120
}

fn default_sessions() -> usize {
    16
}

/// Longer than the five minutes the page lets one silent command hold its SSH session.
fn default_idle() -> u64 {
    600
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientFile {
    pubkey: String,
    destinations: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectFile {
    target: String,
    address: Option<SocketAddr>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgentFile {
    pubkey: String,
    targets: Vec<String>,
}

/// A browser key and the destinations it may reach.
#[derive(Clone, Debug)]
pub struct Client {
    pub pubkey: String,
    pub destinations: BTreeSet<Target>,
}

/// A destination the relay dials itself.
#[derive(Clone, Debug)]
pub struct Direct {
    pub target: Target,
    pub address: String,
}

/// A reverse connector's key and the logical targets it may register.
#[derive(Clone, Debug)]
pub struct Agent {
    pub pubkey: String,
    pub targets: BTreeSet<Target>,
}

#[derive(Clone)]
pub struct Tls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone)]
pub struct Config {
    pub url: String,
    /// The URL's path, `/…/`: every request path must start with it.
    pub prefix: String,
    pub listen: SocketAddr,
    pub tls: Option<Tls>,
    pub auth_skew_secs: u64,
    pub max_sessions_per_client: usize,
    pub idle_timeout: Duration,
    pub clients: Vec<Client>,
    pub direct: Vec<Direct>,
    pub agents: Vec<Agent>,
}

fn targets(list: &[String], what: &str) -> Result<BTreeSet<Target>, String> {
    let mut set = BTreeSet::new();
    for text in list {
        let target =
            Target::parse(text).ok_or_else(|| format!("{what} {text:?} is not host:port"))?;
        if !set.insert(target) {
            return Err(format!("{what} {text:?} is listed twice"));
        }
    }
    Ok(set)
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        let named = |e: String| format!("{}: {e}", path.display());
        let text = std::fs::read_to_string(path).map_err(|e| named(e.to_string()))?;
        Config::parse(&text).map_err(named)
    }

    /// What `check-config` asks beyond `parse`: that the TLS files work and only their owner reads
    /// the key, and that every listed key can reach something. Returns a summary without keys.
    pub fn check(&self) -> Result<String, String> {
        if let Some(tls) = &self.tls {
            owner_only(&tls.key)?;
            crate::net::acceptor(&tls.cert, &tls.key)?;
        }
        if self.clients.is_empty() {
            return Err("no [[client]] is listed, so no browser could use this relay".into());
        }
        let reverse: BTreeSet<&Target> = self.agents.iter().flat_map(|a| &a.targets).collect();
        for client in &self.clients {
            let key = &client.pubkey[..12];
            if client.destinations.is_empty() {
                return Err(format!("client {key}… has no destinations"));
            }
            for target in &client.destinations {
                if !reverse.contains(target) && !self.direct.iter().any(|d| d.target == *target) {
                    return Err(format!(
                        "client {key}… may reach {target}, but no [[direct]] or [[agent]] entry provides it"
                    ));
                }
            }
        }
        for agent in &self.agents {
            if agent.targets.is_empty() {
                return Err(format!("agent {}… has no targets", &agent.pubkey[..12]));
            }
        }
        Ok(format!(
            "{} on {} ({}); browser keys: {}; direct destinations: {}; destinations behind NAT: {}; idle sessions close after {} s",
            self.url,
            self.listen,
            if self.tls.is_some() {
                "TLS"
            } else {
                "no TLS, for a local reverse proxy"
            },
            self.clients.len(),
            self.direct.len(),
            reverse.len(),
            self.idle_timeout.as_secs()
        ))
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let file: File = toml::from_str(text).map_err(|error: toml::de::Error| {
            // TOML errors can include the original line, including its value.
            match error.span() {
                Some(span) => format!(
                    "invalid relay configuration at line {}",
                    text[..span.start].matches('\n').count() + 1
                ),
                None => "invalid relay configuration".into(),
            }
        })?;
        let tls = match (file.tls_cert, file.tls_key) {
            (Some(cert), Some(key)) => Some(Tls { cert, key }),
            (None, None) => None,
            _ => return Err("tls_cert and tls_key go together".into()),
        };
        if tls.is_none() && !file.listen.ip().is_loopback() {
            return Err(
                "without tls_cert and tls_key the relay listens on loopback only, behind a TLS proxy"
                    .into(),
            );
        }
        let (url, prefix) = if file.url == LOCAL_BOUND_URL {
            if file.listen != SocketAddr::from(([127, 0, 0, 1], 0)) || tls.is_none() {
                return Err("url wss://127.0.0.1:0/ requires a TLS listener on 127.0.0.1:0".into());
            }
            (file.url, "/".into())
        } else {
            relay_url(&file.url)?
        };
        if !(1..=3600).contains(&file.auth_skew_secs) {
            return Err("auth_skew_secs must be from 1 to 3600".into());
        }
        if !(1..=1024).contains(&file.max_sessions_per_client) {
            return Err("max_sessions_per_client must be from 1 to 1024".into());
        }
        if !(30..=MAX_IDLE.as_secs()).contains(&file.idle_timeout_secs) {
            return Err("idle_timeout_secs must be from 30 to 3600".into());
        }
        let mut keys = BTreeSet::new();
        let mut clients = Vec::new();
        for client in &file.client {
            let pubkey = public_key(&client.pubkey).map_err(|e| format!("[[client]] {e}"))?;
            if !keys.insert(pubkey.clone()) {
                return Err("a public key is listed twice".into());
            }
            let destinations = targets(&client.destinations, "client destination")?;
            clients.push(Client {
                pubkey,
                destinations,
            });
        }
        let mut routes = BTreeSet::new();
        let mut direct = Vec::new();
        for entry in &file.direct {
            let target = Target::parse(&entry.target)
                .ok_or_else(|| format!("direct target {:?} is not host:port", entry.target))?;
            if !routes.insert(target.clone()) {
                return Err(format!("route {target} is listed twice"));
            }
            let address = entry
                .address
                .map_or_else(|| target.to_string(), |a| a.to_string());
            direct.push(Direct { target, address });
        }
        let mut agents = Vec::new();
        for agent in &file.agent {
            let pubkey = public_key(&agent.pubkey).map_err(|e| format!("[[agent]] {e}"))?;
            if !keys.insert(pubkey.clone()) {
                return Err("a public key is listed twice".into());
            }
            let targets = targets(&agent.targets, "agent target")?;
            for target in &targets {
                if !routes.insert(target.clone()) {
                    return Err(format!("route {target} is listed twice"));
                }
            }
            agents.push(Agent { pubkey, targets });
        }
        Ok(Config {
            url,
            prefix,
            listen: file.listen,
            tls,
            auth_skew_secs: file.auth_skew_secs,
            max_sessions_per_client: file.max_sessions_per_client,
            idle_timeout: Duration::from_secs(file.idle_timeout_secs),
            clients,
            direct,
            agents,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_A: &str = "4f355bdcb7cc0af728ef3cceb9615d90684bb5b2ca5f859ab0f0b704075871aa";
    const KEY_B: &str = "466d7fcae563e5cb09a0d1870bb580344804617879a14949cf22285f1bae3f27";

    fn config(extra: &str) -> Result<Config, String> {
        Config::parse(&format!(
            "url = \"wss://relay.example.org/farseed/\"\nlisten = \"127.0.0.1:8443\"\n{extra}"
        ))
    }

    #[test]
    fn targets_are_strict() {
        assert_eq!(
            Target::parse("Home-Lab:22"),
            Some(Target {
                host: "home-lab".into(),
                port: 22
            })
        );
        for bad in [
            "home-lab",
            "home-lab:0",
            "home-lab:022",
            "-x:22",
            "a..b:22",
            "a:65536",
            "a b:22",
            "[::1]:22",
        ] {
            assert_eq!(Target::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_full_config_parses() {
        let config = config(&format!(
            "[[client]]\npubkey = \"{KEY_A}\"\ndestinations = [\"home-lab:22\", \"203.0.113.7:22\"]\n\
             [[direct]]\ntarget = \"203.0.113.7:22\"\n\
             [[agent]]\npubkey = \"{KEY_B}\"\ntargets = [\"home-lab:22\"]\n"
        ))
        .unwrap();
        assert_eq!(config.prefix, "/farseed/");
        assert_eq!(config.direct[0].address, "203.0.113.7:22");
        assert_eq!(config.clients[0].destinations.len(), 2);
        assert_eq!(config.agents[0].targets.len(), 1);
        assert!(
            config.idle_timeout > Duration::from_secs(300),
            "a silent command keeps its session for five minutes"
        );
    }

    #[test]
    fn unsafe_or_ambiguous_configs_are_refused() {
        let refused = |text: &str| {
            config(text)
                .err()
                .unwrap_or_else(|| panic!("accepted {text}"))
        };
        let unknown = refused("surprise = \"fixture-only-value\"");
        assert_eq!(unknown, "invalid relay configuration at line 3");
        assert!(!unknown.contains("fixture-only-value"));
        assert!(refused("tls_cert = \"c.pem\"").contains("go together"));
        assert!(
            refused(&format!(
                "[[client]]\npubkey = \"{}\"\ndestinations = []",
                &KEY_A[..62]
            ))
            .contains("64")
        );
        assert!(
            refused(&format!(
                "[[client]]\npubkey = \"{}\"\ndestinations = []",
                KEY_A.to_uppercase()
            ))
            .contains("lowercase")
        );
        assert!(refused(&format!(
            "[[client]]\npubkey = \"{KEY_A}\"\ndestinations = []\n[[agent]]\npubkey = \"{KEY_A}\"\ntargets = []"
        ))
        .contains("twice"));
        assert!(refused(&format!(
            "[[direct]]\ntarget = \"home-lab:22\"\n[[agent]]\npubkey = \"{KEY_B}\"\ntargets = [\"home-lab:22\"]"
        ))
        .contains("route home-lab:22 is listed twice"));
        assert!(refused("auth_skew_secs = 0").contains("auth_skew_secs"));
        for idle in ["0", "29", "3601"] {
            assert!(
                refused(&format!("idle_timeout_secs = {idle}")).contains("idle_timeout_secs"),
                "{idle}"
            );
        }
        let open = Config::parse("url = \"wss://r.example/\"\nlisten = \"0.0.0.0:443\"")
            .err()
            .unwrap();
        assert!(open.contains("loopback only"), "{open}");
        for url in [
            "ws://r.example/",
            "wss://r.example",
            "wss://r.example/?a",
            "wss://u@r.example/",
            "wss://r.example/../",
        ] {
            assert!(relay_url(url).is_err(), "{url}");
        }
    }
}
