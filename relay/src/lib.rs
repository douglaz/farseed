//! A fixture-tested /v1 TCP relay. TLS belongs to the front proxy.
pub mod auth;
pub mod dns;
mod framing;
pub mod policy;

use base64::Engine;
use futures_util::{SinkExt, Stream, StreamExt};
use policy::{Destination, Policy};
use serde::Deserialize;
use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    io,
    net::{IpAddr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::Semaphore,
};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Bytes, Message,
        protocol::{CloseFrame, WebSocketConfig, frame::coding::CloseCode},
    },
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}
pub type Tcp = Box<dyn Transport>;
pub trait Resolver: Send + Sync {
    fn resolve<'a>(&'a self, host: &'a str) -> BoxFuture<'a, io::Result<Vec<IpAddr>>>;
}
pub trait Dialer: Send + Sync {
    fn dial(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<Tcp>>;
}
pub trait Clock: Send + Sync {
    fn wall(&self) -> u64;
    fn tick(&self) -> Duration;
}
pub struct SystemClock(Instant);
impl Default for SystemClock {
    fn default() -> Self {
        Self(Instant::now())
    }
}
impl Clock for SystemClock {
    fn wall(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }
    fn tick(&self) -> Duration {
        self.0.elapsed()
    }
}
pub struct NetworkDialer;
impl Dialer for NetworkDialer {
    fn dial(&self, address: SocketAddr) -> BoxFuture<'_, io::Result<Tcp>> {
        Box::pin(async move { Ok(Box::new(TcpStream::connect(address).await?) as Tcp) })
    }
}

/// Local PoC choices, not upstream timing decisions. See README for rationale.
pub struct PocLimits;
impl PocLimits {
    pub const HANDSHAKE: Duration = Duration::from_secs(20);
    pub const DNS: Duration = Duration::from_secs(5);
    pub const CONNECT: Duration = Duration::from_secs(10);
    pub const STALL: Duration = Duration::from_secs(30);
    pub const IDLE: Duration = Duration::from_secs(300);
    pub const SWEEP: Duration = Duration::from_secs(1);
    pub const CLOSE: Duration = Duration::from_secs(1);
    pub const QUEUE: usize = 4;
    pub const RELOAD_QUEUE: usize = 4;
    pub const DNS_PACKET: usize = 4096;
    pub const DNS_ANSWERS: u16 = 64;
    pub const DNS_POINTER_STEPS: usize = 128;
    pub const UPGRADE: usize = 64 * 1024;
    pub const MESSAGE: usize = 64 * 1024;
    pub const CONNECTIONS: usize = 64;
    pub const PASSES: usize = 128;
    pub const HOSTS: usize = 16;
    pub const FILE: u64 = 256 * 1024;
}

/// Limits of an any-address pass (`any_host = true`): its fixed port and lifetime, and the
/// default and permitted range of each value a record may set. Local PoC choices; see README.
pub struct AnyHostLimits;
impl AnyHostLimits {
    pub const PORT: u16 = 22;
    /// Latest expiry, counted from the load or reload that validates the record.
    pub const LIFETIME: u64 = 31 * 24 * 3600;
    pub const NEW_DESTINATIONS: u64 = 30;
    pub const NEW_DESTINATIONS_RANGE: std::ops::RangeInclusive<u64> = 1..=60;
    /// Seconds.
    pub const WINDOW: u64 = 900;
    pub const WINDOW_RANGE: std::ops::RangeInclusive<u64> = 900..=86_400;
    pub const CONNECTIONS: u64 = 16;
    pub const CONNECTIONS_RANGE: std::ops::RangeInclusive<u64> = 1..=32;
    /// Whole-relay bound on remembered destinations of all any-address passes.
    pub const TABLE: usize = PocLimits::PASSES * 60;
    /// At most one limit line per limit per interval.
    pub const LOG_INTERVAL: Duration = Duration::from_secs(60);
}

#[derive(Clone)]
pub struct Timing {
    pub skew: u64,
    pub spacing: Duration,
    pub window: Duration,
    pub cap: usize,
}
impl Default for Timing {
    fn default() -> Self {
        let value: toml::Value = toml::from_str(include_str!(
            "../../tests/vectors/paid-tcp-relay-844e834-timing.toml"
        ))
        .expect("pinned timing");
        let r = &value["relay"];
        let duration = |name: &str| {
            let s = r[name].as_str().expect("duration string");
            let (num, unit) = s.split_at(s.len() - 1);
            Duration::from_secs(
                num.parse::<u64>().expect("duration number")
                    * match unit {
                        "s" => 1,
                        "m" => 60,
                        _ => panic!("duration unit"),
                    },
            )
        };
        Self {
            skew: duration("auth_skew").as_secs(),
            spacing: duration("min_spacing"),
            window: duration("window"),
            cap: r["window_cap"].as_integer().expect("cap") as usize,
        }
    }
}

/// The refusal for a malformed any-address record. The deploy scripts look for these bytes in
/// the running executable before publishing such a record, so keep the text stable.
pub const ANY_HOST_REFUSED: &str = "invalid any-address pass";

/// The enforced limits of an any-address pass.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnyHost {
    pub new_destinations: usize,
    pub window: Duration,
    pub connections: usize,
}
#[derive(Clone)]
pub struct Pass {
    pub key: String,
    pub hosts: Vec<String>,
    pub expiry: u64,
    pub revoked: bool,
    /// Present only for a record stating `any_host = true` with `hosts = []`.
    pub any_host: Option<AnyHost>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PassRecord {
    key: String,
    hosts: Vec<String>,
    expiry: u64,
    #[serde(default)]
    revoked: bool,
    any_host: Option<bool>,
    new_destinations: Option<u64>,
    new_destination_window: Option<u64>,
    connections: Option<u64>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PassFile {
    passes: Vec<PassRecord>,
}
/// Validate the any-address fields of one record against `now` (Unix seconds).
fn any_host_limits(record: &PassRecord, now: u64) -> Result<Option<AnyHost>, &'static str> {
    let limits = [
        record.new_destinations,
        record.new_destination_window,
        record.connections,
    ];
    match record.any_host {
        None if limits.iter().all(Option::is_none) => Ok(None),
        Some(true) => {
            let new_destinations = record
                .new_destinations
                .unwrap_or(AnyHostLimits::NEW_DESTINATIONS);
            let window = record
                .new_destination_window
                .unwrap_or(AnyHostLimits::WINDOW);
            let connections = record.connections.unwrap_or(AnyHostLimits::CONNECTIONS);
            if !record.hosts.is_empty()
                || record.expiry > now.saturating_add(AnyHostLimits::LIFETIME)
                || !AnyHostLimits::NEW_DESTINATIONS_RANGE.contains(&new_destinations)
                || !AnyHostLimits::WINDOW_RANGE.contains(&window)
                || !AnyHostLimits::CONNECTIONS_RANGE.contains(&connections)
            {
                return Err(ANY_HOST_REFUSED);
            }
            Ok(Some(AnyHost {
                new_destinations: new_destinations as usize,
                window: Duration::from_secs(window),
                connections: connections as usize,
            }))
        }
        _ => Err(ANY_HOST_REFUSED),
    }
}
pub async fn load_passes(
    text: &str,
    policy: &Policy,
    resolver: &dyn Resolver,
) -> Result<HashMap<String, Pass>, &'static str> {
    load_passes_at(text, policy, resolver, SystemClock::default().wall()).await
}
/// Load a pass file, bounding any-address expiry from `now` (Unix seconds).
pub async fn load_passes_at(
    text: &str,
    policy: &Policy,
    resolver: &dyn Resolver,
    now: u64,
) -> Result<HashMap<String, Pass>, &'static str> {
    let file: PassFile = toml::from_str(text).map_err(|_| "invalid pass file")?;
    if file.passes.len() > PocLimits::PASSES {
        return Err("too many passes");
    }
    let mut passes = HashMap::new();
    let mut seen = std::collections::HashSet::new();
    for record in file.passes {
        let any_host = any_host_limits(&record, now)?;
        let pass = Pass {
            key: record.key,
            hosts: record.hosts,
            expiry: record.expiry,
            revoked: record.revoked,
            any_host,
        };
        if pass.key.len() != 64
            || !pass
                .key
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || hex::decode(&pass.key)
                .ok()
                .and_then(|k| k256::schnorr::VerifyingKey::from_bytes(&k).ok())
                .is_none()
            || (pass.any_host.is_none() && pass.hosts.is_empty())
            || pass.hosts.len() > PocLimits::HOSTS
            || pass.expiry == 0
        {
            return Err("invalid pass record");
        }
        for host in &pass.hosts {
            if !policy::host_valid(host) || !seen.insert(host.clone()) {
                return Err("invalid recorded host");
            }
            checked_address(host, 1, policy, resolver)
                .await
                .map_err(|_| "recorded address refused")?;
        }
        if passes.insert(pass.key.clone(), pass).is_some() {
            return Err("duplicate pass");
        }
    }
    Ok(passes)
}

pub fn read_bounded(path: &std::path::Path) -> Result<String, &'static str> {
    use std::io::Read;
    let mut text = String::new();
    std::fs::File::open(path)
        .map_err(|_| "cannot read configuration")?
        .take(PocLimits::FILE + 1)
        .read_to_string(&mut text)
        .map_err(|_| "cannot read configuration")?;
    if text.len() as u64 > PocLimits::FILE {
        return Err("configuration too large");
    }
    Ok(text)
}

pub const RELOAD_REFUSED: &str = "pass reload refused";
/// Precedes the SHA-256 (lowercase hex) of the applied pass file in the reload success line.
/// The deploy scripts look for this text in the running executable before relying on it.
pub const RELOAD_APPLIED_SHA256: &str = " in force, sha256 ";

/// Wait for queue space before reading a revision; pending signals may coalesce.
pub async fn capture_pass_files(
    mut hangup: tokio::signal::unix::Signal,
    path: std::path::PathBuf,
    files: tokio::sync::mpsc::Sender<Result<String, &'static str>>,
) {
    while hangup.recv().await.is_some() {
        let Ok(slot) = files.reserve().await else {
            return;
        };
        slot.send(read_bounded(&path));
    }
}

/// Validate queued file snapshots completely and in receipt order.
pub async fn reload_pass_files(
    relay: Arc<Relay>,
    mut files: tokio::sync::mpsc::Receiver<Result<String, &'static str>>,
) {
    use sha2::{Digest, Sha256};
    while let Some(file) = files.recv().await {
        let result = match file {
            // The digest names the exact snapshot applied, so a caller can tell its own
            // file's outcome from an earlier queued snapshot with the same counts.
            Ok(text) => relay
                .reload_passes(&text)
                .await
                .map(|()| hex::encode(Sha256::digest(text.as_bytes()))),
            Err(error) => Err(error),
        };
        match result {
            Ok(digest) => {
                let passes = relay.passes.read().expect("passes lock");
                let now = relay.clock.wall();
                let in_force = passes
                    .values()
                    .filter(|pass| !pass.revoked && now < pass.expiry)
                    .count();
                eprintln!(
                    "pass reload applied: {} passes, {in_force}{RELOAD_APPLIED_SHA256}{digest}",
                    passes.len()
                );
            }
            Err(_) => eprintln!("{RELOAD_REFUSED}"),
        }
    }
}
async fn checked_address(
    host: &str,
    port: u16,
    policy: &Policy,
    resolver: &dyn Resolver,
) -> Result<SocketAddr, &'static str> {
    let ips = if let Ok(ip) = host.parse() {
        vec![ip]
    } else {
        resolver.resolve(host).await.map_err(|_| "address")?
    };
    policy.select(&ips, port).ok_or("address")
}

/// A limit that refused an admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// The any-address pass's new-destination window is full: reason `destination`.
    NewDestinations,
    /// The any-address pass's concurrent-connection cap is reached: reason `pace`.
    Connections,
    /// Per-destination spacing or window cap (DST-3): reason `pace`.
    Pace,
}
impl Limit {
    pub fn reason(self) -> &'static str {
        match self {
            Limit::NewDestinations => "destination",
            Limit::Connections | Limit::Pace => "pace",
        }
    }
    /// The rate-limited stderr line: which limit only, never a key, address or count.
    pub fn line(self) -> Option<&'static str> {
        match self {
            Limit::NewDestinations => Some("limit reached: new destinations"),
            Limit::Connections => Some("limit reached: connections"),
            Limit::Pace => None,
        }
    }
}

/// Destinations an any-address key reached within its window, by last admission.
struct Sweep {
    window: Duration,
    seen: HashMap<IpAddr, Duration>,
}
impl Sweep {
    fn prune(&mut self, now: Duration) {
        let window = self.window;
        self.seen.retain(|_, t| now.saturating_sub(*t) < window);
    }
}

pub type LimitLog = Arc<dyn Fn(&'static str) + Send + Sync>;

/// In-memory admission accounting: per-destination pacing, the any-address new-destination
/// windows, live sessions per key and the limit-line rate state. Nothing here is persisted.
#[derive(Default)]
pub struct Pace {
    windows: HashMap<(String, String), VecDeque<Duration>>,
    sweeps: HashMap<String, Sweep>,
    sessions: HashMap<String, usize>,
    logged: [Option<Duration>; 2],
    log: Option<LimitLog>,
}
impl Pace {
    pub fn prune(&mut self, now: Duration, timing: &Timing) {
        self.windows.retain(|_, w| {
            while w
                .front()
                .is_some_and(|t| now.saturating_sub(*t) >= timing.window)
            {
                w.pop_front();
            }
            !w.is_empty()
        });
        self.sweeps.retain(|_, sweep| {
            sweep.prune(now);
            !sweep.seen.is_empty()
        });
    }
    /// Destinations currently remembered for all any-address passes.
    pub fn tracked_destinations(&self) -> usize {
        self.sweeps.values().map(|s| s.seen.len()).sum()
    }
    /// Destinations in `key`'s current new-destination window.
    pub fn new_destinations(&self, key: &str) -> usize {
        self.sweeps.get(key).map_or(0, |s| s.seen.len())
    }
    /// Admitted sessions of `key` that have not ended.
    pub fn sessions(&self, key: &str) -> usize {
        self.sessions.get(key).copied().unwrap_or(0)
    }
    /// Apply a reloaded pass's window to the destinations already remembered for its key.
    pub fn set_window(&mut self, key: &str, window: Duration) {
        if let Some(sweep) = self.sweeps.get_mut(key) {
            sweep.window = window;
        }
    }
    /// Replace the limit-line sink (standard error by default).
    pub fn set_limit_log(&mut self, log: LimitLog) {
        self.log = Some(log);
    }
    /// Whether `ip` fits `key`'s window now. Reads and prunes only: never adds an entry.
    pub fn new_destination_room(
        &mut self,
        key: &str,
        ip: IpAddr,
        limits: &AnyHost,
        now: Duration,
    ) -> bool {
        let tracked = if let Some(sweep) = self.sweeps.get_mut(key) {
            sweep.window = limits.window;
            sweep.prune(now);
            if sweep.seen.contains_key(&ip) {
                return true;
            }
            sweep.seen.len()
        } else {
            0
        };
        tracked < limits.new_destinations && self.tracked_destinations() < AnyHostLimits::TABLE
    }
    /// Check every limit and, only if all allow it, count the admission atomically: the
    /// pacing slot, the window entry (any-address passes) and one live session.
    pub fn admit_session(
        &mut self,
        pass: &Pass,
        host: &str,
        ip: IpAddr,
        now: Duration,
        timing: &Timing,
    ) -> Result<(), Limit> {
        if let Some(limits) = &pass.any_host {
            if !self.new_destination_room(&pass.key, ip, limits, now) {
                return Err(Limit::NewDestinations);
            }
            if self.sessions(&pass.key) >= limits.connections {
                return Err(Limit::Connections);
            }
        }
        if !self.admit(&pass.key, host, now, timing) {
            return Err(Limit::Pace);
        }
        if let Some(limits) = &pass.any_host {
            self.sweeps
                .entry(pass.key.clone())
                .or_insert_with(|| Sweep {
                    window: limits.window,
                    seen: HashMap::new(),
                })
                .seen
                .insert(ip, now);
        }
        *self.sessions.entry(pass.key.clone()).or_default() += 1;
        Ok(())
    }
    pub fn release(&mut self, key: &str) {
        if let Some(count) = self.sessions.get_mut(key) {
            *count -= 1;
            if *count == 0 {
                self.sessions.remove(key);
            }
        }
    }
    /// The line to write for a tripped limit, at most once per limit per LOG_INTERVAL.
    pub fn limit_line(&mut self, limit: Limit, now: Duration) -> Option<(&'static str, LimitLog)> {
        let line = limit.line()?;
        let last = &mut self.logged[usize::from(limit == Limit::Connections)];
        if last.is_some_and(|t| {
            now.checked_sub(t)
                .is_some_and(|d| d < AnyHostLimits::LOG_INTERVAL)
        }) {
            return None;
        }
        *last = Some(now);
        let log = self
            .log
            .clone()
            .unwrap_or_else(|| Arc::new(|line| eprintln!("{line}")));
        Some((line, log))
    }
    pub fn admit(&mut self, key: &str, host: &str, now: Duration, timing: &Timing) -> bool {
        self.prune(now, timing);
        let w = self
            .windows
            .entry((key.to_owned(), host.to_owned()))
            .or_default();
        if w.len() >= timing.cap
            || w.back()
                .is_some_and(|last| now < *last || now - *last < timing.spacing)
        {
            return false;
        }
        w.push_back(now);
        true
    }
}
pub struct Relay {
    pub url: String,
    pub policy: Policy,
    pub passes: RwLock<Arc<HashMap<String, Pass>>>,
    pub resolver: Arc<dyn Resolver>,
    pub dialer: Arc<dyn Dialer>,
    pub clock: Arc<dyn Clock>,
    pub timing: Timing,
    pub pace: Mutex<Pace>,
}
impl Relay {
    pub async fn reload_passes(&self, text: &str) -> Result<(), &'static str> {
        let passes = load_passes_at(
            text,
            &self.policy,
            self.resolver.as_ref(),
            self.clock.wall(),
        )
        .await?;
        {
            // The sweep prunes each key by its current pass's window from now on.
            let mut pace = self.pace.lock().expect("pace mutex");
            for pass in passes.values() {
                if let Some(limits) = &pass.any_host {
                    pace.set_window(&pass.key, limits.window);
                }
            }
        }
        *self.passes.write().expect("passes lock") = Arc::new(passes);
        Ok(())
    }

    /// Admission without holding a session: the counted session ends on return.
    pub async fn admit(
        &self,
        auth: &auth::Auth,
        challenge: &str,
        dest: &Destination,
    ) -> Result<SocketAddr, &'static str> {
        self.admit_session(auth, challenge, dest)
            .await
            .map(|(address, _session)| address)
    }

    /// WIR-6 checks in order. The returned session holds the key's connection slot until it
    /// is dropped, which `connection` does when the connection ends for any reason.
    pub async fn admit_session(
        &self,
        auth: &auth::Auth,
        challenge: &str,
        dest: &Destination,
    ) -> Result<(SocketAddr, Session<'_>), &'static str> {
        if !auth.shape(&self.url, dest, self.clock.wall(), self.timing.skew)
            || !auth.signature()
            || !auth.challenge(challenge)
        {
            return Err("auth");
        }
        let passes = self.passes.read().expect("passes lock").clone();
        let pass = passes
            .get(&auth.pubkey)
            .filter(|p| !p.revoked && self.clock.wall() < p.expiry)
            .ok_or("pass")?;
        match &pass.any_host {
            None if !pass.hosts.contains(&dest.host) => return Err("destination"),
            None => {}
            Some(limits) => {
                // Port 22 and an address literal only: no name is ever resolved for it.
                let ip = dest
                    .host
                    .parse::<IpAddr>()
                    .ok()
                    .filter(|_| dest.port == AnyHostLimits::PORT)
                    .ok_or("destination")?;
                let now = self.clock.tick();
                let room = self
                    .pace
                    .lock()
                    .expect("pace mutex")
                    .new_destination_room(&pass.key, ip, limits, now);
                if !room {
                    return Err(self.refuse(Limit::NewDestinations, now));
                }
            }
        }
        let address =
            checked_address(&dest.host, dest.port, &self.policy, self.resolver.as_ref()).await?;
        let now = self.clock.tick();
        let counted = self.pace.lock().expect("pace mutex").admit_session(
            pass,
            &dest.host,
            address.ip(),
            now,
            &self.timing,
        );
        match counted {
            Ok(()) => Ok((
                address,
                Session {
                    relay: self,
                    key: pass.key.clone(),
                },
            )),
            Err(limit) => Err(self.refuse(limit, now)),
        }
    }

    fn refuse(&self, limit: Limit, now: Duration) -> &'static str {
        let line = self.pace.lock().expect("pace mutex").limit_line(limit, now);
        if let Some((line, log)) = line {
            log(line);
        }
        limit.reason()
    }
}

/// One admitted session's hold on its key's connection count.
pub struct Session<'a> {
    relay: &'a Relay,
    key: String,
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.relay
            .pace
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .release(&self.key);
    }
}

type Frames<S> = futures_util::stream::SplitStream<WebSocketStream<framing::Guard<S>>>;
type Writer<S> = futures_util::stream::SplitSink<WebSocketStream<framing::Guard<S>>, Message>;
async fn close<S: AsyncRead + AsyncWrite + Unpin>(sink: &mut Writer<S>, code: u16) {
    let _ = tokio::time::timeout(
        PocLimits::CLOSE,
        sink.send(Message::Close(Some(CloseFrame {
            code: CloseCode::from(code),
            reason: "".into(),
        }))),
    )
    .await;
}
async fn refuse<S: AsyncRead + AsyncWrite + Unpin>(sink: &mut Writer<S>, reason: &str) {
    let _ = tokio::time::timeout(
        PocLimits::CLOSE,
        sink.send(Message::text(
            serde_json::json!({"ok":false,"reason":reason}).to_string(),
        )),
    )
    .await;
    close(sink, if reason == "dial" { 1011 } else { 1008 }).await;
}

/// Socket-biased arbitration applies to DNS admission, dial and OK flushing.
/// Data queued before OK is rejected, including simultaneous readiness.
pub async fn before_ok<S, F, T, E>(frames: &mut S, future: F) -> Result<T, u16>
where
    S: Stream<Item = Result<Message, E>> + Unpin,
    F: Future<Output = T>,
{
    tokio::pin!(future);
    loop {
        tokio::select! {
            biased;
            frame = frames.next() => match frame {
                Some(Ok(Message::Ping(_) | Message::Pong(_))) => {},
                Some(Ok(Message::Text(_) | Message::Binary(_)) | Err(_)) => return Err(1002),
                _ => return Err(1000),
            },
            output = &mut future => return Ok(output),
        }
    }
}

// The upgrade callback signature is fixed by the WebSocket library.
#[allow(clippy::result_large_err)]
async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    relay: &Relay,
) -> Option<(
    Writer<S>,
    Frames<S>,
    SocketAddr,
    Arc<std::sync::atomic::AtomicU8>,
    Session<'_>,
)> {
    let stream = framing::Guard::new(stream);
    let phase = stream.phase.clone();
    let mut path = String::new();
    let ws = tokio_tungstenite::accept_hdr_async_with_config(
        stream,
        |request: &tokio_tungstenite::tungstenite::handshake::server::Request, response| {
            path = request
                .uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("")
                .to_owned();
            Ok(response)
        },
        Some(
            WebSocketConfig::default()
                .max_message_size(Some(PocLimits::MESSAGE))
                .max_frame_size(Some(PocLimits::MESSAGE)),
        ),
    )
    .await
    .ok()?;
    let (mut sink, mut frames) = ws.split();
    let Some(dest) = policy::destination(&path) else {
        close(&mut sink, 1008).await;
        return None;
    };
    let mut random = [0; 32];
    if getrandom::fill(&mut random).is_err() {
        close(&mut sink, 1011).await;
        return None;
    }
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(random);
    sink.send(Message::text(
        serde_json::json!({"challenge":challenge,"relay":relay.url}).to_string(),
    ))
    .await
    .ok()?;
    let auth = loop {
        match frames.next().await {
            Some(Ok(Message::Text(text))) => break serde_json::from_str::<auth::Auth>(&text).ok(),
            Some(Ok(Message::Binary(_)) | Err(_)) => {
                close(&mut sink, 1002).await;
                return None;
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
            _ => return None,
        }
    };
    phase.store(framing::WAIT_OK, std::sync::atomic::Ordering::SeqCst);
    let Some(auth) = auth else {
        refuse(&mut sink, "auth").await;
        return None;
    };
    let admission =
        match before_ok(&mut frames, relay.admit_session(&auth, &challenge, &dest)).await {
            Ok(result) => result,
            Err(code) => {
                close(&mut sink, code).await;
                return None;
            }
        };
    let (address, session) = match admission {
        Ok(a) => a,
        Err(reason) => {
            refuse(&mut sink, reason).await;
            return None;
        }
    };
    Some((sink, frames, address, phase, session))
}

pub async fn connection<S: AsyncRead + AsyncWrite + Unpin>(stream: S, relay: &Relay) {
    // The session releases the key's connection slot when this function returns: after a
    // close, an error, a refused dial or any timeout.
    let Ok(Some((mut sink, mut frames, address, phase, _session))) =
        tokio::time::timeout(PocLimits::HANDSHAKE, handshake(stream, relay)).await
    else {
        return;
    };
    // Admission has its own deadline. Once accepted, a late AUTH must still
    // receive the dial verdict, even if the connect consumes its whole timeout.
    let tcp = match before_ok(
        &mut frames,
        tokio::time::timeout(PocLimits::CONNECT, relay.dialer.dial(address)),
    )
    .await
    {
        Ok(Ok(Ok(tcp))) => tcp,
        Ok(_) => {
            refuse(&mut sink, "dial").await;
            return;
        }
        Err(code) => {
            close(&mut sink, code).await;
            return;
        }
    };
    let send_ok = tokio::time::timeout(
        PocLimits::HANDSHAKE,
        sink.send(Message::text("{\"ok\":true}")),
    );
    match before_ok(&mut frames, send_ok).await {
        Ok(Ok(Ok(()))) => phase.store(framing::OPEN, std::sync::atomic::Ordering::SeqCst),
        Err(code) => {
            close(&mut sink, code).await;
            return;
        }
        _ => return,
    }
    let (mut tcp_read, mut tcp_write) = tokio::io::split(tcp);
    let (sender, mut receiver) = tokio::sync::mpsc::channel::<Bytes>(PocLimits::QUEUE);
    let progress = tokio::sync::Notify::new();
    let code = {
        // Observe closure/text while queue space remains, even with a blocked writer.
        // A bounded queue avoids turning backpressure into unbounded memory use.
        let incoming = async {
            loop {
                match frames.next().await {
                    Some(Ok(Message::Binary(bytes))) => {
                        // Queue pressure pauses reads. The writer's per-write
                        // deadline bounds failure by lack of TCP progress,
                        // even while this enqueue waits for a slot.
                        if sender.send(bytes).await.is_err() {
                            return Some(1000);
                        }
                    }
                    Some(Ok(Message::Text(_)) | Err(_)) => return Some(1002),
                    Some(Ok(Message::Ping(_) | Message::Pong(_))) => {}
                    _ => return None,
                }
                progress.notify_one();
                tokio::task::yield_now().await;
            }
        };
        let writing = async {
            while let Some(bytes) = receiver.recv().await {
                let mut remaining = bytes.as_ref();
                while !remaining.is_empty() {
                    match tokio::time::timeout(PocLimits::STALL, tcp_write.write(remaining)).await {
                        Ok(Ok(n)) if n > 0 => {
                            remaining = &remaining[n..];
                            progress.notify_one();
                        }
                        Err(_) => return 1013,
                        _ => return 1000,
                    }
                }
                progress.notify_one();
            }
            1000
        };
        let outgoing = async {
            let mut buffer = vec![0; 16 * 1024];
            loop {
                match tcp_read.read(&mut buffer).await {
                    Ok(n) if n > 0 => {
                        if sink
                            .send(Message::binary(buffer[..n].to_vec()))
                            .await
                            .is_err()
                        {
                            return;
                        }
                        progress.notify_one();
                    }
                    _ => return,
                }
            }
        };
        tokio::pin!(incoming, writing, outgoing);
        let idle = tokio::time::sleep(PocLimits::IDLE);
        tokio::pin!(idle);
        loop {
            tokio::select! {
                biased;
                code = &mut incoming => break code,
                code = &mut writing => break Some(code),
                _ = &mut outgoing => break Some(1000),
                _ = &mut idle => break None,
                _ = progress.notified() => idle.as_mut().reset(tokio::time::Instant::now()+PocLimits::IDLE),
            }
        }
    };
    // Closing the client drops both TCP halves, including stalled operations.
    drop(tcp_read);
    drop(tcp_write);
    if let Some(code) = code {
        close(&mut sink, code).await;
    }
}

pub async fn serve(listener: TcpListener, relay: Arc<Relay>) -> io::Result<()> {
    let permits = Arc::new(Semaphore::new(PocLimits::CONNECTIONS));
    let mut sweep = tokio::time::interval(PocLimits::SWEEP);
    loop {
        tokio::select! {
            _ = sweep.tick() => relay.pace.lock().expect("pace mutex").prune(relay.clock.tick(),&relay.timing),
            accepted = listener.accept() => {
                let (stream,_) = accepted?;
                let Ok(permit) = permits.clone().try_acquire_owned() else { continue; };
                let relay = relay.clone();
                tokio::spawn(async move { let _permit = permit; connection(stream,&relay).await; });
            }
        }
    }
}
