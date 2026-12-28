//! `farseed-relay serve`: the WebSocket-to-TCP bridge.
//!
//! Paths below the configured URL's path:
//! - `v1/tcp/<host>/<port>`: a browser session (paid-tcp-relay `WIR-1`–`WIR-10`). A fresh
//!   challenge; one AUTH naming the destination, checked in order (shape and clock, signature
//!   and challenge, key, destination, route, pace); `{"ok": false, "reason"}` and close 1008
//!   before any dial on a refusal; a binary frame before OK closes with 1002; OK only once the
//!   upstream is connected; then binary frames both ways.
//! - `v1/agent`: a reverse connector registering one logical target with its own key.
//! - `v1/agent/session/<id>`: the connector's data connection for one browser session, signed by
//!   the key the session was offered to.
//! - `healthz`, also at the root: a plain `GET` answers `ok`, and nothing about this relay's setup.
//!
//! Only allowlisted direct destinations and targets of registered, allowlisted connectors are
//! ever reached (`CHN-8`).

use crate::auth::{self, Refusal};
use crate::config::{Config, LOCAL_BOUND_URL, Target};
use crate::net::{self, Io, Next, PING_INTERVAL, SILENCE_LIMIT, STEP_TIMEOUT, Ws};
use crate::paid::{Guest, Places};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

const MAX_UNAUTHENTICATED: usize = 64;
/// Of those places, how many one address may hold, and how many go only to addresses that hold
/// none. Behind a reverse proxy every connection has the proxy's address.
const MAX_PER_ADDRESS: usize = 32;
const RESERVED: usize = 16;
const DIAL_SPACING: Duration = Duration::from_secs(1);
const DIAL_WINDOW: Duration = Duration::from_secs(10);
const DIAL_LIMIT: usize = 8;
/// How long a session waits for a listed connector that isn't connected. After a relay restart the
/// browser can be back before the connector's first retry.
const CONNECTOR_GRACE: Duration = Duration::from_secs(5);
/// The largest request head read while telling a health check from a WebSocket upgrade.
const HEAD_LIMIT: usize = 16 * 1024;
/// The health answer. Its `Date` header is the relay's clock, which a server's check compares
/// with its own: a connector whose clock is off is refused.
fn healthy(now: std::time::SystemTime) -> Vec<u8> {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 3\r\n\
Cache-Control: no-store\r\nDate: {}\r\nConnection: close\r\n\r\nok\n",
        http_date(now)
    )
    .into_bytes()
}

/// An HTTP date (RFC 9110 IMF-fixdate), such as `Sun, 06 Nov 1994 08:49:37 GMT`.
fn http_date(now: std::time::SystemTime) -> String {
    let secs = now
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let (days, rest) = ((secs / 86_400) as i64, secs % 86_400);
    // The civil date of a day count (Howard Hinnant's days-to-date algorithm).
    let shifted = days + 719_468;
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        WEEKDAYS[days.rem_euclid(7) as usize],
        MONTHS[(month - 1) as usize],
        rest / 3600,
        rest % 3600 / 60,
        rest % 60
    )
}

#[derive(Default)]
struct DialPace(VecDeque<Instant>);

impl DialPace {
    fn record(&mut self, now: Instant) -> Result<(), Refusal> {
        while self
            .0
            .front()
            .is_some_and(|at| now.duration_since(*at) >= DIAL_WINDOW)
        {
            self.0.pop_front();
        }
        if self.0.len() >= DIAL_LIMIT
            || self
                .0
                .back()
                .is_some_and(|at| now.duration_since(*at) < DIAL_SPACING)
        {
            return Err(Refusal::Pace);
        }
        self.0.push_back(now);
        Ok(())
    }
}

struct Registered {
    generation: u64,
    pubkey: String,
    open: mpsc::Sender<String>,
}

struct Pending {
    agent: String,
    reply: oneshot::Sender<Ws>,
}

#[derive(Default)]
struct State {
    agents: HashMap<Target, Registered>,
    pending: HashMap<String, Pending>,
    sessions: HashMap<String, usize>,
    dials: HashMap<Target, DialPace>,
    generation: u64,
}

/// A place among the connections that have not been admitted yet; released on drop.
type Place = (OwnedSemaphorePermit, Guest);

pub struct Relay {
    paid: Option<crate::paid::Paid>,
    config: Config,
    state: Mutex<State>,
    registration: Notify,
}

/// Counts one live session for a key; released on drop.
struct SessionSlot<'a> {
    relay: &'a Relay,
    pubkey: String,
}

impl Drop for SessionSlot<'_> {
    fn drop(&mut self) {
        let mut state = self.relay.lock();
        if let Some(count) = state.sessions.get_mut(&self.pubkey) {
            *count -= 1;
            if *count == 0 {
                state.sessions.remove(&self.pubkey);
            }
        }
    }
}

// The browser may disconnect while waiting for a reverse connector.
struct PendingSlot<'a> {
    relay: &'a Relay,
    id: String,
}

impl Drop for PendingSlot<'_> {
    fn drop(&mut self) {
        self.relay.lock().pending.remove(&self.id);
    }
}

/// Whether a request head is a plain `GET` of `healthz` below `prefix` or at the root. A WebSocket
/// upgrade of that path is not one: it goes through the protocol's own refusals.
fn is_health_check(head: &[u8], prefix: &str) -> bool {
    let Ok(head) = std::str::from_utf8(head) else {
        return false;
    };
    let mut lines = head.split("\r\n");
    let path = lines
        .next()
        .and_then(|line| line.strip_prefix("GET "))
        .and_then(|line| {
            line.strip_suffix(" HTTP/1.1")
                .or(line.strip_suffix(" HTTP/1.0"))
        });
    path.is_some_and(|path| {
        path == "/healthz"
            || path
                .strip_prefix(prefix)
                .is_some_and(|rest| rest == "healthz")
    }) && !lines.any(|line| {
        line.split_once(':')
            .is_some_and(|(name, _)| name.eq_ignore_ascii_case("upgrade"))
    })
}

/// Answers a health check and returns `None`, or returns the stream with its request unread.
async fn answer_health(
    mut stream: Box<dyn Io>,
    prefix: &str,
    relay: &Relay,
    visitor: Option<std::net::IpAddr>,
) -> Option<Box<dyn Io>> {
    let mut head = Vec::new();
    let mut read = 0;
    // The end can lie across two reads: the last three bytes of the one before are looked at again.
    while !head[read..].windows(4).any(|end| end == b"\r\n\r\n") {
        read = head.len().saturating_sub(3);
        if head.len() >= HEAD_LIMIT || stream.read_buf(&mut head).await.ok()? == 0 {
            return None;
        }
    }
    if let Some(paid) = &relay.paid
        && (head.starts_with(b"POST /pass HTTP/1.1\r\n")
            || head.starts_with(b"GET /pass HTTP/1.1\r\n"))
    {
        paid.http(&mut stream, &relay.config.url, &head, visitor?)
            .await;
        return None;
    }
    if is_health_check(&head, prefix) {
        if relay.paid.is_some() {
            crate::paid::operations::response(&mut stream, 200, json!({"alive":true})).await;
            return None;
        }
        let _ = stream
            .write_all(&healthy(std::time::SystemTime::now()))
            .await;
        let _ = stream.shutdown().await;
        return None;
    }
    let (read, write) = tokio::io::split(stream);
    Some(Box::new(tokio::io::join(
        std::io::Cursor::new(head).chain(read),
        write,
    )))
}

fn log(line: std::fmt::Arguments) {
    eprintln!("farseed-relay: {line}");
}

/// Seconds since the Unix epoch, for the audit lines' start and end.
fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The audit line for a browser session that opened: the full client key, the target and the
/// route, stamped with its start.
fn session_start_line(pubkey: &str, target: &Target, route: &str, start: u64) -> String {
    format!("session start client={pubkey} target={target} route={route} start={start}")
}

/// The audit line for a browser session that ended: as its start line, plus the end and the
/// bytes each way (`up`: from the browser to the target, `down`: from the target to the browser).
fn session_end_line(
    pubkey: &str,
    target: &Target,
    route: &str,
    start: u64,
    end: u64,
    bridged: net::Bridged,
) -> String {
    format!(
        "session end client={pubkey} target={target} route={route} start={start} end={end} \
         up={} down={}",
        bridged.from_socket, bridged.to_socket
    )
}

pub async fn serve(config: Config) -> Result<(), String> {
    let listener = TcpListener::bind(config.listen)
        .await
        .map_err(|e| format!("listen: cannot bind the configured address ({e}). Free the port or choose an available address and port."))?;
    let address = listener
        .local_addr()
        .map_err(|e| format!("bound address: {e}"))?;
    let (relay, task) = Relay::start(listener, config)?;
    if relay.paid.is_some() {
        log(format_args!("paid TLS listener started"));
    } else {
        log(format_args!(
            "listening on {address} for {}",
            relay.config.url
        ));
    }
    task.await.map_err(|e| e.to_string())?;
    if relay.paid.as_ref().is_some_and(|paid| paid.wrong_node()) {
        return Err("LND node identity differs from expected_node_pubkey".into());
    }
    Ok(())
}

pub async fn paid_admin(config: Config, action: &str) -> Result<(), String> {
    let paid = config.paid.ok_or("paid relay configuration required")?;
    crate::paid::admin_command(&paid.state_dir, action).await
}

pub async fn paid_health(config: Config, health: &str) -> Result<(), String> {
    let paid = config.paid.ok_or("paid relay configuration required")?;
    crate::paid::operations::probe(paid.readiness_listen, health).await
}

impl Relay {
    /// Serves on `listener` until the task is aborted.
    pub fn start(
        listener: TcpListener,
        mut config: Config,
    ) -> Result<(Arc<Relay>, tokio::task::JoinHandle<()>), String> {
        let (acceptor, rotating_tls) = match (&config.tls, config.paid.is_some()) {
            (Some(tls), true) => (
                None,
                Some(crate::paid::operations::RotatingTls::new(tls, &config.url)?),
            ),
            (Some(tls), false) => (Some(net::acceptor(&tls.cert, &tls.key)?), None),
            (None, false) => (None, None),
            (None, true) => return Err("paid TLS required".into()),
        };
        if config.url == LOCAL_BOUND_URL {
            let address = listener
                .local_addr()
                .map_err(|e| format!("bound address: {e}"))?;
            config.url = format!("wss://{address}/");
        }
        let relay = Arc::new(Relay {
            paid: config
                .paid
                .as_ref()
                .map(crate::paid::Paid::open)
                .transpose()?,
            config,
            state: Mutex::default(),
            registration: Notify::new(),
        });
        let local = relay
            .paid
            .as_ref()
            .map(|paid| paid.local_listeners())
            .transpose()?;
        let serving = relay.clone();
        let task = tokio::spawn(async move {
            let maintenance = async {
                if let (Some(paid), Some(tls), Some((ready, admin))) =
                    (&serving.paid, &rotating_tls, local)
                {
                    tokio::select! {
                        _ = paid.wait_for_wrong_node() => {},
                        _ = paid.reconcile() => {},
                        _ = paid.admin(admin) => {},
                        _ = paid.readiness(ready, tls) => {},
                        _ = paid.refresh(tls) => {},
                        _ = paid.limits.expire() => {},
                        _ = paid.backup() => {},
                    }
                    return;
                }
                std::future::pending::<()>().await
            };
            tokio::pin!(maintenance);
            let handshakes = Arc::new(Semaphore::new(MAX_UNAUTHENTICATED));
            let places = Places::default();
            loop {
                let incoming =
                    tokio::select! { result=listener.accept()=>result, _=&mut maintenance=>break };
                let Ok((mut tcp, peer)) = incoming else {
                    // Out of file descriptors, for one: wait for sessions to end instead of spinning.
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                let accepted = tokio::time::Instant::now();
                let (total, gate, guest) = if let Some(paid) = &serving.paid {
                    let Ok(slot) = paid.limits.total.clone().try_acquire_owned() else {
                        continue;
                    };
                    (Some(slot), &paid.limits.handshakes, None)
                } else {
                    // Before the place of the whole, so that a burst from one address cannot fill it.
                    let open = MAX_UNAUTHENTICATED - RESERVED;
                    let guest = Guest::share(&places, peer.ip(), open, MAX_PER_ADDRESS);
                    if guest.is_none() {
                        continue;
                    }
                    (None, &handshakes, guest)
                };
                let Ok(permit) = gate.clone().try_acquire_owned() else {
                    continue;
                };
                let tls = rotating_tls
                    .as_ref()
                    .map(|tls| tls.acceptor())
                    .or_else(|| acceptor.clone());
                let relay = serving.clone();
                tokio::spawn(async move {
                    let _total = total;
                    let (guest, visitor, timeout, tcp) = if let Some(paid) = &relay.paid {
                        let Some((visitor, guest)) = paid.visitor(&mut tcp, peer, accepted).await
                        else {
                            return;
                        };
                        let Ok(tcp) = crate::paid::transport(tcp) else {
                            return;
                        };
                        (
                            guest,
                            Some(visitor),
                            crate::paid::timing().handshake_timeout,
                            Box::new(tcp) as Box<dyn Io>,
                        )
                    } else {
                        let Some(guest) = guest else {
                            return;
                        };
                        (guest, None, STEP_TIMEOUT, Box::new(tcp) as Box<dyn Io>)
                    };
                    let stream: Box<dyn Io> = match tls {
                        Some(acceptor) => {
                            match tokio::time::timeout(timeout, acceptor.accept(tcp)).await {
                                Ok(Ok(tls)) => Box::new(tls),
                                _ => return,
                            }
                        }
                        None => tcp,
                    };
                    relay.connection(stream, (permit, guest), visitor).await;
                });
            }
        });
        Ok((relay, task))
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Whether a connector currently holds `target`.
    pub fn is_registered(&self, target: &Target) -> bool {
        self.lock().agents.contains_key(target)
    }

    async fn connection(
        self: Arc<Relay>,
        stream: Box<dyn Io>,
        place: Place,
        visitor: Option<std::net::IpAddr>,
    ) {
        let path = Arc::new(Mutex::new(String::new()));
        let seen_path = path.clone();
        let paid_authority = self
            .paid
            .as_ref()
            .map(|_| self.config.url[6..].trim_end_matches('/').to_string());
        #[allow(clippy::result_large_err)] // tungstenite's callback signature
        let callback = move |request: &Request, response: Response| {
            if paid_authority.as_ref().is_none_or(|a| {
                request
                    .headers()
                    .get("host")
                    .is_some_and(|h| h == a.as_str())
                    && request.uri().query().is_none()
            }) {
                *seen_path.lock().expect("path lock") = request.uri().path().to_string();
            }
            Ok(response)
        };
        let accepted = tokio::time::timeout(STEP_TIMEOUT, async {
            let stream = answer_health(stream, &self.config.prefix, &self, visitor).await?;
            tokio_tungstenite::accept_hdr_async_with_config(
                stream,
                callback,
                Some(if visitor.is_some() {
                    net::ws_config()
                        .read_buffer_size(16384)
                        .write_buffer_size(0)
                        .max_write_buffer_size(131072)
                } else {
                    net::ws_config()
                }),
            )
            .await
            .ok()
        })
        .await;
        let Ok(Some(mut ws)) = accepted else {
            return;
        };
        let path = path.lock().expect("path lock").clone();
        let Some(rest) = path.strip_prefix(self.config.prefix.as_str()) else {
            return net::close(&mut ws, 1008).await;
        };
        let parts: Vec<&str> = rest.split('/').collect();
        if let Some(paid) = &self.paid {
            return match parts.as_slice() {
                ["v2", "tcp", host, port] => {
                    paid.tunnel(ws, &self.config.url, host, port, place).await
                }
                _ => net::close(&mut ws, 1008).await,
            };
        }
        match parts.as_slice() {
            ["v1", "tcp", host, port] => match Target::new(host, port) {
                Some(target) if target.host == *host => self.client(ws, target, place).await,
                _ => net::close(&mut ws, 1008).await,
            },
            ["v1", "agent"] => self.agent(ws, place).await,
            ["v1", "agent", "session", id] => self.data(ws, id, place).await,
            _ => net::close(&mut ws, 1008).await,
        }
    }

    /// Sends the challenge and reads the AUTH. `None` after closing for a binary frame or an end.
    async fn challenge(&self, ws: &mut Ws) -> Option<(String, Value)> {
        // One AUTH is read for this random challenge. Replays fail on a fresh connection.
        let challenge = auth::challenge();
        if !net::send_json(
            ws,
            json!({"challenge": challenge, "relay": self.config.url}),
        )
        .await
        {
            return None;
        }
        match tokio::time::timeout(STEP_TIMEOUT, net::next_text(ws)).await {
            Ok(Next::Json(value)) => Some((challenge, value)),
            Ok(Next::Binary) => {
                net::close(ws, 1002).await;
                None
            }
            _ => None,
        }
    }

    async fn refuse(ws: &mut Ws, refusal: Refusal, code: u16) {
        let _ = net::send_json(ws, json!({"ok": false, "reason": refusal.reason()})).await;
        net::close(ws, code).await;
    }

    async fn client(&self, mut ws: Ws, target: Target, place: Place) {
        let Some((challenge, auth)) = self.challenge(&mut ws).await else {
            return;
        };
        let admitted = self.admit(&auth, &challenge, &target);
        let (pubkey, route) = match admitted {
            Ok(admitted) => admitted,
            Err(refusal) => {
                log(format_args!("refused {target}: {}", refusal.reason()));
                return Relay::refuse(&mut ws, refusal, 1008).await;
            }
        };
        drop(place);
        let _slot = SessionSlot {
            relay: self,
            pubkey: pubkey.clone(),
        };
        // A continuously readable socket must not keep its slot by starving the dial branch.
        let budget = match route {
            Route::Direct(_) => STEP_TIMEOUT,
            Route::Reverse => CONNECTOR_GRACE + STEP_TIMEOUT,
        };
        let deadline = tokio::time::sleep(budget);
        tokio::pin!(deadline);
        // Until OK the socket is still read: a binary frame closes it with 1002 and is never
        // forwarded, even one ready when the dial completes (the select is biased to the socket).
        let dial = self.dial(&route, &target);
        tokio::pin!(dial);
        let upstream = loop {
            tokio::select! {
                biased;
                _ = &mut deadline => break Err(match route {
                    Route::Reverse if !self.is_registered(&target) => Refusal::Destination,
                    _ => Refusal::Dial,
                }),
                frame = ws.next() => match frame {
                    Some(Ok(Message::Binary(_))) => return net::close(&mut ws, 1002).await,
                    Some(Ok(Message::Close(_)) | Err(_)) | None => return,
                    Some(Ok(_)) => {}
                },
                dialed = &mut dial => break dialed,
            }
        };
        let upstream = match upstream {
            Ok(upstream) => upstream,
            Err(refusal) => {
                log(format_args!("refused {target}: {}", refusal.reason()));
                let code = if refusal == Refusal::Dial { 1011 } else { 1008 };
                return Relay::refuse(&mut ws, refusal, code).await;
            }
        };
        if !net::send_json(&mut ws, json!({"ok": true})).await {
            return;
        }
        let route = if matches!(route, Route::Direct(_)) {
            "direct"
        } else {
            "reverse"
        };
        let start = unix_now();
        log(format_args!(
            "{}",
            session_start_line(&pubkey, &target, route, start)
        ));
        let bridged = net::bridge(ws, upstream, self.config.idle_timeout).await;
        log(format_args!(
            "{}",
            session_end_line(&pubkey, &target, route, start, unix_now(), bridged)
        ));
    }

    /// Checks 1–6 for a browser session: the AUTH, the key, its destination, a route and its
    /// share of sessions.
    fn admit(
        &self,
        auth: &Value,
        challenge: &str,
        target: &Target,
    ) -> Result<(String, Route), Refusal> {
        let pubkey = auth::verify(
            auth,
            &self.config.url,
            challenge,
            self.config.auth_skew_secs,
            "destination",
        )?;
        let named = auth::purpose_tag(auth, "destination").ok_or(Refusal::Auth)?;
        if named
            != [
                "destination".to_string(),
                target.host.clone(),
                target.port.to_string(),
            ]
        {
            return Err(Refusal::Auth);
        }
        let client = self
            .config
            .clients
            .iter()
            .find(|c| c.pubkey == pubkey)
            .ok_or(Refusal::Pass)?;
        if !client.destinations.contains(target) {
            return Err(Refusal::Destination);
        }
        let mut state = self.lock();
        let route = if let Some(direct) = self.config.direct.iter().find(|d| d.target == *target) {
            Route::Direct(direct.address.clone())
        } else if self
            .config
            .agents
            .iter()
            .any(|a| a.targets.contains(target))
        {
            Route::Reverse
        } else {
            return Err(Refusal::Destination);
        };
        if state.sessions.get(&pubkey).copied().unwrap_or_default()
            >= self.config.max_sessions_per_client
        {
            return Err(Refusal::Pace);
        }
        *state.sessions.entry(pubkey.clone()).or_default() += 1;
        Ok((pubkey, route))
    }

    async fn dial(&self, route: &Route, target: &Target) -> Result<Box<dyn Io>, Refusal> {
        if matches!(route, Route::Reverse) {
            let wait = async {
                loop {
                    let registration = self.registration.notified();
                    if self.is_registered(target) {
                        break;
                    }
                    registration.await;
                }
            };
            tokio::time::timeout(CONNECTOR_GRACE, wait)
                .await
                .map_err(|_| Refusal::Destination)?;
        }
        self.lock()
            .dials
            .entry(target.clone())
            .or_default()
            .record(Instant::now())?;
        match route {
            Route::Direct(address) => {
                match tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect(address.as_str())).await
                {
                    Ok(Ok(tcp)) => Ok(Box::new(tcp)),
                    _ => Err(Refusal::Dial),
                }
            }
            Route::Reverse => {
                let ws = self
                    .open_reverse(target)
                    .await
                    .map_err(|()| Refusal::Dial)?;
                let (near, far) = tokio::io::duplex(net::FRAME_LIMIT);
                let idle = self.config.idle_timeout;
                tokio::spawn(async move {
                    net::bridge(ws, far, idle).await;
                });
                Ok(Box::new(near))
            }
        }
    }

    /// Asks the connector holding `target` for a data connection; it arrives authenticated, with
    /// the connector already connected to its local service.
    async fn open_reverse(&self, target: &Target) -> Result<Ws, ()> {
        let id = auth::challenge();
        let (reply, receive) = oneshot::channel();
        {
            let mut state = self.lock();
            let agent = state.agents.get(target).ok_or(())?;
            let pubkey = agent.pubkey.clone();
            let message = json!({"open": id, "target": target.to_string()}).to_string();
            agent.open.try_send(message).map_err(|_| ())?;
            state.pending.insert(
                id.clone(),
                Pending {
                    agent: pubkey,
                    reply,
                },
            );
        }
        let _pending = PendingSlot { relay: self, id };
        match tokio::time::timeout(STEP_TIMEOUT, receive).await {
            Ok(Ok(ws)) => Ok(ws),
            _ => Err(()),
        }
    }

    async fn agent(&self, mut ws: Ws, place: Place) {
        let Some((challenge, auth)) = self.challenge(&mut ws).await else {
            return;
        };
        let registered = (|| {
            let pubkey = auth::verify(
                &auth,
                &self.config.url,
                &challenge,
                self.config.auth_skew_secs,
                "register",
            )?;
            let tag = auth::purpose_tag(&auth, "register").ok_or(Refusal::Auth)?;
            let [_, host, port] = tag.as_slice() else {
                return Err(Refusal::Auth);
            };
            let target = Target::new(host, port)
                .filter(|t| t.host == *host)
                .ok_or(Refusal::Auth)?;
            let agent = self
                .config
                .agents
                .iter()
                .find(|a| a.pubkey == pubkey)
                .ok_or(Refusal::Pass)?;
            if !agent.targets.contains(&target) {
                return Err(Refusal::Destination);
            }
            Ok((pubkey, target))
        })();
        let (pubkey, target) = match registered {
            Ok(registered) => registered,
            Err(refusal) => {
                log(format_args!("refused a connector: {}", refusal.reason()));
                return Relay::refuse(&mut ws, refusal, 1008).await;
            }
        };
        drop(place);
        let (open, mut opens) = mpsc::channel(DIAL_LIMIT);
        let generation = {
            let mut state = self.lock();
            state.generation += 1;
            let generation = state.generation;
            // A reconnecting connector replaces its earlier registration.
            state.agents.insert(
                target.clone(),
                Registered {
                    generation,
                    pubkey: pubkey.clone(),
                    open,
                },
            );
            generation
        };
        if net::send_json(&mut ws, json!({"ok": true})).await {
            self.registration.notify_waiters();
            log(format_args!("connector {pubkey} holds {target}"));
            let mut ping = tokio::time::interval(PING_INTERVAL);
            let silence = tokio::time::sleep(SILENCE_LIMIT);
            tokio::pin!(silence);
            loop {
                let message = tokio::select! {
                    _ = &mut silence => break,
                    frame = ws.next() => {
                        silence.as_mut().reset(tokio::time::Instant::now() + SILENCE_LIMIT);
                        match frame {
                            Some(Ok(Message::Text(text))) => {
                                let value: Value = serde_json::from_str(text.as_str()).unwrap_or_default();
                                if let Some(id) = value["failed"].as_str() {
                                    let mut state = self.lock();
                                    if state.pending.get(id).is_some_and(|p| p.agent == pubkey) {
                                        state.pending.remove(id);
                                    }
                                }
                            }
                            Some(Ok(Message::Binary(_))) => { net::close(&mut ws, 1002).await; break }
                            Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                            Some(Ok(_)) => {}
                        }
                        continue;
                    },
                    message = opens.recv() => match message {
                        Some(text) => Message::text(text),
                        None => { net::close(&mut ws, 1000).await; break }
                    },
                    _ = ping.tick() => Message::Ping(Vec::new().into()),
                };
                if !matches!(
                    tokio::time::timeout_at(silence.deadline(), ws.send(message)).await,
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
        }
        let mut state = self.lock();
        if state
            .agents
            .get(&target)
            .is_some_and(|a| a.generation == generation)
        {
            state.agents.remove(&target);
            log(format_args!("connector {pubkey} released {target}"));
        }
    }

    async fn data(&self, mut ws: Ws, id: &str, place: Place) {
        let Some(agent) = self.lock().pending.get(id).map(|p| p.agent.clone()) else {
            return net::close(&mut ws, 1008).await;
        };
        let Some((challenge, auth)) = self.challenge(&mut ws).await else {
            return;
        };
        let checked = auth::verify(
            &auth,
            &self.config.url,
            &challenge,
            self.config.auth_skew_secs,
            "session",
        )
        .and_then(|pubkey| {
            let tag = auth::purpose_tag(&auth, "session").ok_or(Refusal::Auth)?;
            if tag != ["session".to_string(), id.to_string()] {
                return Err(Refusal::Auth);
            }
            if pubkey != agent {
                return Err(Refusal::Pass);
            }
            Ok(())
        });
        if let Err(refusal) = checked {
            return Relay::refuse(&mut ws, refusal, 1008).await;
        }
        // Single use: the session is handed over once.
        let Some(pending) = self.lock().pending.remove(id) else {
            return net::close(&mut ws, 1008).await;
        };
        drop(place);
        if net::send_json(&mut ws, json!({"ok": true})).await {
            let _ = pending.reply.send(ws);
        }
    }
}

enum Route {
    Direct(String),
    Reverse,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_dates_are_http_dates() {
        let at = |secs| http_date(std::time::UNIX_EPOCH + Duration::from_secs(secs));
        assert_eq!(at(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(at(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT");
        assert_eq!(at(951_782_400), "Tue, 29 Feb 2000 00:00:00 GMT");
        assert_eq!(at(1_798_761_599), "Thu, 31 Dec 2026 23:59:59 GMT");
        let answer = String::from_utf8(healthy(std::time::UNIX_EPOCH)).unwrap();
        assert!(answer.contains("\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n"));
        assert!(answer.ends_with("\r\n\r\nok\n"));
    }

    #[test]
    fn audit_lines_carry_the_full_key_route_times_and_bytes() {
        let key = "ab".repeat(32);
        let target = Target::parse("lab.example:22").unwrap();
        assert_eq!(
            session_start_line(&key, &target, "direct", 1_700_000_000),
            format!(
                "session start client={key} target=lab.example:22 route=direct start=1700000000"
            )
        );
        let bridged = net::Bridged {
            from_socket: 1234,
            to_socket: 56789,
        };
        assert_eq!(
            session_end_line(
                &key,
                &target,
                "reverse",
                1_700_000_000,
                1_700_000_042,
                bridged
            ),
            format!(
                "session end client={key} target=lab.example:22 route=reverse start=1700000000 \
                 end=1700000042 up=1234 down=56789"
            )
        );
    }

    #[test]
    fn dial_window_expires_each_attempt_independently() {
        let start = Instant::now();
        let mut pace = DialPace::default();
        for index in 0..DIAL_LIMIT {
            assert_eq!(pace.record(start + index as u32 * DIAL_SPACING), Ok(()));
        }
        assert_eq!(
            pace.record(start + DIAL_WINDOW - Duration::from_millis(1)),
            Err(Refusal::Pace)
        );
        assert_eq!(pace.record(start + DIAL_WINDOW), Ok(()));
        assert_eq!(pace.record(start + DIAL_WINDOW + DIAL_SPACING), Ok(()));
    }
}
