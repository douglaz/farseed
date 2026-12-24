//! Separate HTTPS control plane and /v2/ listener profile for paid relays.
mod dns;
pub(crate) mod ingress;
mod ledger;
mod limits;
mod lnd;
pub(crate) mod operations;
mod policy;
mod tunnel;
use crate::{
    auth::{self, Refusal},
    net::Io,
};
pub(crate) use ledger::command as admin_command;
use lnd::{InvoiceError, Invoices, Lnd};
use policy::{Pace, timing};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap},
    fs::File,
    net::{IpAddr, SocketAddr},
    path::{Path, PathBuf},
    sync::Mutex,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

pub(crate) fn handshake_timeout() -> std::time::Duration {
    timing().handshake_timeout
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub operator: String,
    pub price_sat: u64,
    pub sales_enabled: bool,
    pub allowed_ports: BTreeSet<u16>,
    #[serde(default)]
    pub proxy_front_networks: Vec<policy::Cidr>,
    pub length_secs: u64,
    pub state_dir: PathBuf,
    pub inventory_file: PathBuf,
    pub backup_dir: PathBuf,
    pub readiness_listen: SocketAddr,
    pub lnd_host: std::net::Ipv4Addr,
    pub lnd_service_range: policy::Cidr,
    pub lnd_port: u16,
    pub lnd_tls_server_name: String,
    pub expected_node_pubkey: String,
    pub certificate_file: PathBuf,
    pub macaroon_file: PathBuf,
}
impl Settings {
    pub fn check(&self) -> Result<(), String> {
        self.invoice_client().map(drop)
    }

    fn invoice_client(&self) -> Result<Lnd, String> {
        if self.operator.trim().is_empty()
            || self.operator.len() > 120
            || self.operator.chars().any(char::is_control)
            || self.price_sat == 0
            || self.price_sat > 2_100_000_000_000_000
            || self.length_secs == 0
            || self.length_secs > u32::MAX as u64
        {
            return Err("invalid price or pass length".into());
        }
        if self.allowed_ports.is_empty() || self.allowed_ports.contains(&0) {
            return Err("allowed_ports must list nonzero TCP ports".into());
        }
        if !self.lnd_service_range.contains(self.lnd_host.into()) {
            return Err("lnd_service_range must contain lnd_host".into());
        }
        if !self.readiness_listen.ip().is_loopback() {
            return Err("readiness_listen must use a loopback address".into());
        }
        ledger::private_dir(&self.state_dir).map_err(|_| "state directory must be owner-only")?;
        if let (Ok(state), Ok(backup)) = (
            self.state_dir.canonicalize(),
            self.backup_dir.canonicalize(),
        ) && (backup.starts_with(&state) || state.starts_with(&backup))
        {
            return Err("ledger copy directory must be separate from the state directory".into());
        }
        policy::Inventory::load(&self.inventory_file)
            .map_err(|_| "invalid or incomplete destination inventory")?;
        Lnd::open(self)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invoice {
    operator: String,
    hash: String,
    invoice: String,
    sats: u64,
    length: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pass {
    expires: u64,
    revoked: bool,
    hosts: BTreeSet<String>,
    pending: Option<Invoice>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound_invoice: Option<String>,
}
impl Pass {
    fn invoice_hash(&self) -> Option<&str> {
        self.pending
            .as_ref()
            .map(|invoice| invoice.hash.as_str())
            .or(self.bound_invoice.as_deref())
    }
}
type Book = HashMap<String, Pass>;
struct State {
    book: Book,
    durable: bool,
    blocked: BTreeSet<String>,
    pace: Pace,
    changes: watch::Sender<()>,
}
impl State {
    fn allowed(&self, key: &str, host: &str, now: u64) -> Result<u64, Refusal> {
        if !self.durable {
            return Err(Refusal::Pass);
        }
        let p = self
            .book
            .get(key)
            .filter(|p| p.pending.is_none() && !p.revoked && now < p.expires)
            .ok_or(Refusal::Pass)?;
        if self.blocked.contains(host) {
            return Err(Refusal::Address);
        }
        if !p.hosts.contains(host) {
            return Err(Refusal::Destination);
        }
        Ok(p.expires)
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NodeState {
    Checking,
    Unavailable,
    Ready,
    WrongNode,
}

pub struct Paid<B = Lnd> {
    config: Settings,
    invoices: B,
    state: Mutex<State>,
    purchases: tokio::sync::Mutex<()>,
    node: watch::Sender<NodeState>,
    limits: limits::Limits,
    operations: operations::Operations,
    directory: File,
}
impl Paid {
    pub fn open(config: &Settings) -> Result<Self, String> {
        Self::load(config, config.invoice_client()?)
            .map_err(|_| "pass storage unavailable, invalid or already in use".into())
    }
}
impl<B: Invoices> Paid<B> {
    pub(crate) async fn expire_visitor_limits(&self) {
        self.limits.expire().await;
    }
    fn load(config: &Settings, invoices: B) -> Result<Self, ()> {
        let dir = &config.state_dir;
        let lock = File::open(dir).map_err(|_| ())?;
        lock.try_lock().map_err(|_| ())?;
        let path = dir.join("passes.json");
        let restart = path.try_exists().map_err(|_| ())?;
        let book: Book = if restart {
            serde_json::from_reader(crate::config::owner_only(&path).map_err(|_| ())?)
                .map_err(|_| ())?
        } else {
            HashMap::new()
        };
        let block_file = dir.join("blocked.json");
        let blocked: BTreeSet<String> = if block_file.try_exists().map_err(|_| ())? {
            serde_json::from_reader(crate::config::owner_only(&block_file).map_err(|_| ())?)
                .map_err(|_| ())?
        } else {
            BTreeSet::new()
        };
        if blocked.iter().any(|host| !policy::canonical(host)) {
            return Err(());
        }
        let mut invoices_seen = BTreeSet::new();
        for (key, p) in &book {
            if crate::config::public_key(key).is_err()
                || p.hosts.len() > timing().max_destinations
                || p.hosts.iter().any(|h| !policy::canonical(h))
                || p.invoice_hash()
                    .is_some_and(|hash| !invoices_seen.insert(hash))
            {
                return Err(());
            }
        }
        let paid = Self {
            config: config.clone(),
            invoices,
            state: Mutex::new(State {
                book,
                durable: true,
                blocked,
                pace: Pace::new(restart),
                changes: watch::channel(()).0,
            }),
            purchases: tokio::sync::Mutex::new(()),
            node: watch::channel(NodeState::Checking).0,
            limits: limits::Limits::new(),
            operations: operations::Operations::default(),
            directory: lock,
        };
        if !restart {
            ledger::replace(dir, "passes.json", &Book::new())?;
            paid.directory.sync_all().map_err(|_| ())?;
        }
        Ok(paid)
    }
    fn update(
        &self,
        key: &str,
        edit: impl FnOnce(Option<Pass>, &BTreeSet<String>) -> Result<Pass, ()>,
    ) -> Result<Pass, ()> {
        let mut state = self.state.lock().unwrap();
        if !state.durable {
            return Err(());
        }
        let mut next = state.book.clone();
        let pass = edit(next.remove(key), &state.blocked)?;
        if let Some(hash) = pass.invoice_hash()
            && next
                .values()
                .any(|other| other.invoice_hash() == Some(hash))
        {
            return Err(());
        }
        next.insert(key.into(), pass.clone());
        ledger::replace(&self.config.state_dir, "passes.json", &next)?;
        state.book = next;
        let durable = self.directory.sync_all().map_err(|_| ());
        state.durable = durable.is_ok();
        state.changes.send_replace(());
        durable?;
        Ok(pass)
    }
    fn invoice_result<T>(&self, result: Result<T, InvoiceError>) -> Result<T, ()> {
        result.map_err(|err| {
            let changed = self.node.send_if_modified(|node| {
                let next = match err {
                    InvoiceError::WrongNode => NodeState::WrongNode,
                    InvoiceError::Unavailable => NodeState::Unavailable,
                };
                if *node == NodeState::WrongNode || *node == next {
                    return false;
                }
                *node = next;
                true
            });
            if changed && err == InvoiceError::WrongNode {
                self.state.lock().unwrap().changes.send_replace(());
            }
        })
    }

    pub fn wrong_node(&self) -> bool {
        *self.node.borrow() == NodeState::WrongNode
    }

    pub async fn wait_for_wrong_node(&self) {
        let _ = self
            .node
            .subscribe()
            .wait_for(|node| *node == NodeState::WrongNode)
            .await;
    }

    async fn reconcile_once(&self) -> Result<(), ()> {
        let _guard = self.purchases.lock().await;
        if self.wrong_node() {
            return Err(());
        }
        self.invoice_result(self.invoices.verify().await)?;
        let pending: Vec<_> = {
            let state = self.state.lock().unwrap();
            state
                .book
                .iter()
                .filter_map(|(key, pass)| Some((key.clone(), pass.pending.as_ref()?.clone())))
                .collect()
        };
        let mut complete = true;
        for (key, invoice) in pending {
            complete &= self.settle(&key, &invoice).await.is_ok();
            if self.wrong_node() {
                return Err(());
            }
        }
        if !complete {
            self.node.send_if_modified(|node| {
                if *node == NodeState::Ready {
                    *node = NodeState::Checking;
                    true
                } else {
                    false
                }
            });
            return Err(());
        }
        self.node.send_replace(NodeState::Ready);
        Ok(())
    }

    pub async fn reconcile(&self) {
        let mut tick = tokio::time::interval(timing().settlement_poll);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            if self.reconcile_once().await.is_err() && self.wrong_node() {
                return;
            }
        }
    }

    fn sales_open(&self) -> bool {
        self.config.sales_enabled
            && *self.node.borrow() == NodeState::Ready
            && self.state.lock().unwrap().durable
    }

    fn offer(&self) -> (u16, Value) {
        if self.sales_open() {
            (200, json!({"status":"none","terms":self.terms()}))
        } else {
            let reason = if self.config.sales_enabled {
                "sales-paused"
            } else {
                "sales-off"
            };
            (200, json!({"status":"unavailable","reason":reason}))
        }
    }

    async fn settle(&self, key: &str, invoice: &Invoice) -> Result<Option<Pass>, ()> {
        let settlement =
            self.invoice_result(self.invoices.settlement(&invoice.hash, invoice.sats).await)?;
        settlement
            .map(|at| {
                self.update(key, |p, _| {
                    let mut p = p
                        .filter(|p| p.pending.as_ref().is_some_and(|i| i.hash == invoice.hash))
                        .ok_or(())?;
                    p.pending = None;
                    p.bound_invoice = Some(invoice.hash.clone());
                    p.expires = if at == 0 {
                        0
                    } else {
                        at.checked_add(invoice.length).ok_or(())?
                    };
                    Ok(p)
                })
            })
            .transpose()
    }

    pub(crate) async fn admin(&self, listener: tokio::net::UnixListener) {
        self.admin_loop(listener).await
    }

    pub(crate) async fn visitor(
        &self,
        tcp: &mut tokio::net::TcpStream,
        peer: std::net::SocketAddr,
    ) -> Option<IpAddr> {
        let visitor = ingress::visitor(tcp, peer, &self.config.proxy_front_networks).await?;
        self.limits.visitor(visitor).then_some(visitor)
    }

    pub(crate) fn slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.limits.total.clone().try_acquire_owned().ok()
    }

    pub(crate) fn handshake_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        self.limits.handshakes.clone().try_acquire_owned().ok()
    }

    pub(crate) fn terms(&self) -> Value {
        json!({"operator":self.config.operator,"price_sat":self.config.price_sat,"length_secs":self.config.length_secs,"max_destinations":timing().max_destinations})
    }
    async fn purchase(&self, key: &str, buy: bool, visitor: IpAddr) -> Result<(u16, Value), ()> {
        if buy && !self.config.sales_enabled {
            return Ok(self.offer());
        }
        let read = || {
            let state = self.state.lock().unwrap();
            state
                .durable
                .then(|| state.book.get(key).cloned())
                .ok_or(())
        };
        let p = if let Some(p) = read()?.filter(|p| p.pending.is_none()) {
            p
        } else {
            if (!buy && read()?.is_none()) || (buy && !self.sales_open()) {
                return Ok(self.offer());
            }
            let Ok(_guard) = self.purchases.try_lock() else {
                return Ok((
                    200,
                    json!({"status":"unavailable","reason":"payment-check-in-progress"}),
                ));
            };
            if self.wrong_node() {
                return Ok(self.offer());
            }
            let p = match read()? {
                Some(p) => p,
                None if !buy || !self.sales_open() => return Ok(self.offer()),
                None => {
                    if self
                        .state
                        .lock()
                        .unwrap()
                        .book
                        .values()
                        .filter(|p| p.pending.is_some())
                        .count()
                        >= timing().max_pending
                    {
                        return Err(());
                    }
                    if !self.limits.purchase(visitor) {
                        return Ok((
                            200,
                            json!({"status":"unavailable","reason":"purchase-limit"}),
                        ));
                    }
                    let sats = self.config.price_sat;
                    let (hash, invoice) = self.invoice_result(self.invoices.issue(sats).await)?;
                    self.update(key, |_, _| {
                        Ok(Pass {
                            hosts: BTreeSet::new(),
                            expires: 0,
                            revoked: false,
                            bound_invoice: None,
                            pending: Some(Invoice {
                                operator: self.config.operator.clone(),
                                hash,
                                invoice,
                                sats,
                                length: self.config.length_secs,
                            }),
                        })
                    })?
                }
            };
            if let Some(i) = &p.pending {
                match self.settle(key, i).await? {
                    Some(settled) => settled,
                    None => {
                        return Ok((
                            402,
                            json!({"status":"pending","id":i.hash,"invoice":i.invoice,"terms":{"operator":i.operator,"price_sat":i.sats,"length_secs":i.length,"max_destinations":timing().max_destinations}}),
                        ));
                    }
                }
            } else {
                p
            }
        };
        let status = if p.revoked {
            "revoked"
        } else if p.expires <= auth::now() {
            "expired"
        } else {
            "active"
        };
        Ok((
            200,
            json!({"status":status,"expires":p.expires,"remaining":timing().max_destinations-p.hosts.len()}),
        ))
    }
    fn revoke(&self, key: &str) -> Result<(), ()> {
        self.update(key, |p, _| {
            let mut p = p.filter(|p| p.pending.is_none()).ok_or(())?;
            p.revoked = true;
            Ok(p)
        })
        .map(drop)
    }

    async fn action(&self, url: &str, event: Value, visitor: IpAddr) -> Result<(u16, Value), ()> {
        let key = auth::verify(
            &event,
            url,
            "pass-control-v1",
            timing().auth_skew.as_secs(),
            "pass",
        )
        .map_err(|_| ())?;
        crate::config::public_key(&key).map_err(|_| ())?;
        let tag = auth::purpose_tag(&event, "pass").ok_or(())?;
        match tag.as_slice() {
            [_, op] if op == "status" => self.purchase(&key, false, visitor).await,
            [_, op, terms] if op == "buy" && terms == &self.terms().to_string() => {
                self.purchase(&key, true, visitor).await
            }
            [_, op] if op == "revoke" => {
                self.revoke(&key)?;
                Ok((200, json!({"status":"revoked"})))
            }
            [_, op, host] if op == "record" => {
                let active =
                    |p: &Pass| !p.revoked && p.pending.is_none() && auth::now() < p.expires;
                {
                    let state = self.state.lock().unwrap();
                    let p = state.book.get(&key).filter(|p| active(p)).ok_or(())?;
                    if p.hosts.len() >= timing().max_destinations && !p.hosts.contains(host) {
                        return Err(());
                    }
                }
                let addresses = async {
                    let answers = dns::resolve(host, 1).await?;
                    self.config.admit(&answers)?;
                    Ok::<_, Refusal>(answers)
                }
                .await;
                let answers = match addresses {
                    Ok(answers) => answers,
                    Err(refusal) => {
                        return Ok((403, json!({"status":"refused","reason":refusal.reason()})));
                    }
                };
                self.update(&key, |p, blocked| {
                    if blocked.contains(host)
                        || answers
                            .iter()
                            .any(|a| blocked.contains(&a.ip().to_string()))
                    {
                        return Err(());
                    }
                    let mut p = p.filter(active).ok_or(())?;
                    p.hosts.insert(host.clone());
                    if p.hosts.len() > timing().max_destinations {
                        return Err(());
                    }
                    Ok(p)
                })?;
                Ok((200, json!({"status":"recorded"})))
            }
            _ => Err(()),
        }
    }
    pub async fn http(&self, stream: &mut Box<dyn Io>, url: &str, head: &[u8], visitor: IpAddr) {
        let result = async {
            if head.starts_with(b"GET /pass HTTP/1.1\r\n") {
                return Ok(self.offer());
            }
            let offset = head.windows(4).position(|w| w == b"\r\n\r\n").ok_or(())? + 4;
            let headers = std::str::from_utf8(&head[..offset]).map_err(|_| ())?;
            let mut lengths = headers
                .lines()
                .filter_map(|l| l.split_once(':'))
                .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"));
            let len = lengths
                .next()
                .ok_or(())?
                .1
                .trim()
                .parse::<usize>()
                .map_err(|_| ())?;
            if lengths.next().is_some() || len > 8192 || head.len() > offset + len {
                return Err(());
            }
            let mut body = head[offset..].to_vec();
            let have = body.len();
            body.resize(len, 0);
            stream.read_exact(&mut body[have..]).await.map_err(|_| ())?;
            self.action(url, serde_json::from_slice(&body).map_err(|_| ())?, visitor)
                .await
        }
        .await;
        let (status, value) = result.unwrap_or((403, json!({"status":"refused"})));
        let body = value.to_string();
        let reply = format!(
            "HTTP/1.1 {status} Response\r\nAccess-Control-Allow-Origin: *\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = stream.write_all(reply.as_bytes()).await;
        let _ = stream.shutdown().await;
    }
}

#[cfg(test)]
mod tests;
