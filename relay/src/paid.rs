//! Separate HTTPS control plane and /v2/ listener profile for paid relays.
mod lnd;
mod policy;
mod tunnel;
use crate::{
    auth::{self, Refusal},
    net::Io,
};
use lnd::{Invoices, Lnd};
use policy::{Pace, timing};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeSet, HashMap},
    fs::File,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::Mutex,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub operator: String,
    pub price_sat: u64,
    pub length_secs: u64,
    pub state_dir: PathBuf,
    pub inventory_file: PathBuf,
    pub lnd_host: String,
    pub lnd_port: u16,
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
        if !p.hosts.contains(host) {
            return Err(Refusal::Destination);
        }
        Ok(p.expires)
    }
}
pub struct Paid<B = Lnd> {
    config: Settings,
    invoices: B,
    state: Mutex<State>,
    purchases: tokio::sync::Mutex<()>,
    directory: File,
}
impl Paid {
    pub fn open(config: &Settings) -> Result<Self, String> {
        Self::load(config, config.invoice_client()?)
            .map_err(|_| "pass storage unavailable, invalid or already in use".into())
    }
}
impl<B: Invoices> Paid<B> {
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
                pace: Pace::new(restart),
                changes: watch::channel(()).0,
            }),
            purchases: tokio::sync::Mutex::new(()),
            directory: lock,
        };
        if !restart {
            paid.save(&Book::new())?;
            paid.directory.sync_all().map_err(|_| ())?;
        }
        Ok(paid)
    }
    fn save(&self, book: &Book) -> Result<(), ()> {
        let dir = &self.config.state_dir;
        let tmp = dir.join("passes.new");
        let mut f = File::options()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(|_| ())?;
        f.write_all(&serde_json::to_vec(book).map_err(|_| ())?)
            .map_err(|_| ())?;
        f.sync_all().map_err(|_| ())?;
        std::fs::rename(tmp, dir.join("passes.json")).map_err(|_| ())?;
        Ok(())
    }
    fn update(
        &self,
        key: &str,
        edit: impl FnOnce(Option<Pass>) -> Result<Pass, ()>,
    ) -> Result<Pass, ()> {
        let mut state = self.state.lock().unwrap();
        if !state.durable {
            return Err(());
        }
        let mut next = state.book.clone();
        let pass = edit(next.remove(key))?;
        if let Some(hash) = pass.invoice_hash()
            && next
                .values()
                .any(|other| other.invoice_hash() == Some(hash))
        {
            return Err(());
        }
        next.insert(key.into(), pass.clone());
        self.save(&next)?;
        state.book = next;
        let durable = self.directory.sync_all().map_err(|_| ());
        state.durable = durable.is_ok();
        state.changes.send_replace(());
        durable?;
        Ok(pass)
    }
    pub async fn reconcile(&self) {
        let mut tick = tokio::time::interval(timing().settlement_poll);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let keys: Vec<_> = {
                let mut state = self.state.lock().unwrap();
                state.pace.prune(tokio::time::Instant::now());
                state
                    .book
                    .iter()
                    .filter(|(_, p)| p.pending.is_some())
                    .map(|(k, _)| k.clone())
                    .collect()
            };
            for key in keys {
                let _ = tokio::time::timeout(crate::net::STEP_TIMEOUT, self.purchase(&key, false))
                    .await;
            }
        }
    }
    pub(crate) fn terms(&self) -> Value {
        json!({"operator":self.config.operator,"price_sat":self.config.price_sat,"length_secs":self.config.length_secs,"max_destinations":timing().max_destinations})
    }
    async fn purchase(&self, key: &str, buy: bool) -> Result<(u16, Value), ()> {
        let _guard = self.purchases.lock().await;
        let existing = {
            let state = self.state.lock().unwrap();
            if !state.durable {
                return Err(());
            }
            state.book.get(key).cloned()
        };
        let mut p = if let Some(p) = existing {
            p
        } else {
            if !buy {
                return Ok((200, json!({"status":"none","terms":self.terms()})));
            }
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
            let sats = self.config.price_sat;
            let (hash, invoice) = self.invoices.issue(sats).await?;
            self.update(key, |_| {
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
        };
        if let Some(i) = &p.pending {
            let Some(at) = self.invoices.settlement(&i.hash, i.sats).await? else {
                if p.revoked {
                    return Ok((200, json!({"status":"revoked"})));
                }
                return Ok((
                    402,
                    json!({"status":"pending","id":i.hash,"invoice":i.invoice,"terms":{"operator":i.operator,"price_sat":i.sats,"length_secs":i.length,"max_destinations":timing().max_destinations}}),
                ));
            };
            p = self.update(key, |p| {
                let mut p = p.ok_or(())?;
                p.pending = None;
                p.bound_invoice = Some(i.hash.clone());
                p.expires = if at == 0 {
                    0
                } else {
                    at.checked_add(i.length).ok_or(())?
                };
                Ok(p)
            })?;
        }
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
    async fn action(&self, url: &str, event: Value) -> Result<(u16, Value), ()> {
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
            [_, op] if op == "status" => self.purchase(&key, false).await,
            [_, op, terms] if op == "buy" && terms == &self.terms().to_string() => {
                self.purchase(&key, true).await
            }
            [_, op] if op == "revoke" => {
                self.update(&key, |p| {
                    let mut p = p.filter(|p| p.pending.is_none()).ok_or(())?;
                    p.revoked = true;
                    Ok(p)
                })?;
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
                let answers = policy::resolve(host, 1).await.map_err(|_| ())?;
                policy::admit(&self.config.inventory_file, &answers).map_err(|_| ())?;
                self.update(&key, |p| {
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
    pub async fn http(&self, stream: &mut Box<dyn Io>, url: &str, head: &[u8]) {
        let result = async {
            if head.starts_with(b"GET /pass HTTP/1.1\r\n") {
                return Ok((200, json!({"status":"none","terms":self.terms()})));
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
            self.action(url, serde_json::from_slice(&body).map_err(|_| ())?)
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
