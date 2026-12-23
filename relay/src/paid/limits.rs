use super::{auth::Refusal, policy::timing};
use std::{
    collections::HashMap,
    hash::Hash,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{sync::Semaphore, time::Instant};

pub(super) struct Limits {
    pub total: Arc<Semaphore>,
    pub handshakes: Arc<Semaphore>,
    visitors: Mutex<Windows<IpAddr>>,
    purchases: Mutex<Windows<IpAddr>>,
    sessions: Mutex<HashMap<String, usize>>,
    bandwidth: Mutex<Bucket>,
}

impl Limits {
    pub fn new() -> Self {
        let timing = timing();
        Self {
            total: Arc::new(Semaphore::new(timing.total_connections)),
            handshakes: Arc::new(Semaphore::new(timing.unauthenticated_connections)),
            visitors: Mutex::new(Windows::new(
                timing.visitor_window,
                timing.visitor_connections,
            )),
            purchases: Mutex::new(Windows::new(
                timing.purchase_window,
                timing.visitor_purchases,
            )),
            sessions: Mutex::new(HashMap::new()),
            bandwidth: Mutex::new(Bucket::new(timing.total_bytes_per_second)),
        }
    }

    pub fn visitor(&self, addr: IpAddr) -> bool {
        self.visitors
            .lock()
            .unwrap()
            .take(addr.to_canonical(), Instant::now())
    }

    pub fn purchase(&self, addr: IpAddr) -> bool {
        self.purchases
            .lock()
            .unwrap()
            .take(addr.to_canonical(), Instant::now())
    }

    pub fn prune(&self) {
        let now = Instant::now();
        self.visitors.lock().unwrap().prune(now);
        self.purchases.lock().unwrap().prune(now);
    }

    pub fn session<'a>(&'a self, key: &'a str) -> Result<Session<'a>, Refusal> {
        let mut sessions = self.sessions.lock().unwrap();
        let count = sessions.entry(key.into()).or_default();
        if *count >= timing().sessions_per_pass {
            return Err(Refusal::Pace);
        }
        *count += 1;
        Ok(Session {
            limits: self,
            key,
            bandwidth: Bucket::new(timing().session_bytes_per_second),
        })
    }
}

struct Windows<K> {
    length: Duration,
    cap: usize,
    entries: HashMap<K, (Instant, usize)>,
}
impl<K: Eq + Hash> Windows<K> {
    fn new(length: Duration, cap: usize) -> Self {
        Self {
            length,
            cap,
            entries: HashMap::new(),
        }
    }

    fn prune(&mut self, now: Instant) {
        self.entries.retain(|_, (expires, _)| now < *expires);
    }

    fn take(&mut self, key: K, now: Instant) -> bool {
        if self.entries.len() >= timing().visitor_entries {
            self.prune(now);
            if self.entries.len() >= timing().visitor_entries && !self.entries.contains_key(&key) {
                return false;
            }
        }
        let entry = self.entries.entry(key).or_insert((now + self.length, 0));
        if now >= entry.0 {
            *entry = (now + self.length, 0);
        }
        if entry.1 >= self.cap {
            return false;
        }
        entry.1 += 1;
        true
    }
}

pub(super) struct Session<'a> {
    limits: &'a Limits,
    key: &'a str,
    bandwidth: Bucket,
}
impl Session<'_> {
    pub async fn transfer(&mut self, bytes: usize) {
        loop {
            let wait = {
                let now = Instant::now();
                let mut total = self.limits.bandwidth.lock().unwrap();
                let wait = self.bandwidth.wait(bytes, now).max(total.wait(bytes, now));
                if wait.is_zero() {
                    self.bandwidth.available -= bytes as f64;
                    total.available -= bytes as f64;
                    return;
                }
                wait
            };
            tokio::time::sleep(wait).await;
        }
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        let mut sessions = self.limits.sessions.lock().unwrap();
        let count = sessions.get_mut(self.key).unwrap();
        *count -= 1;
        if *count == 0 {
            sessions.remove(self.key);
        }
    }
}

struct Bucket {
    updated: Instant,
    rate: f64,
    available: f64,
}
impl Bucket {
    fn new(rate: usize) -> Self {
        Self {
            updated: Instant::now(),
            rate: rate as f64,
            available: rate as f64,
        }
    }

    fn wait(&mut self, bytes: usize, now: Instant) -> Duration {
        self.available = (self.available
            + now.duration_since(self.updated).as_secs_f64() * self.rate)
            .min(self.rate);
        self.updated = now;
        Duration::from_secs_f64((bytes as f64 - self.available).max(0.0) / self.rate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn visitor_windows_and_key_slots_are_bounded() {
        let limits = Limits::new();
        assert_eq!(limits.total.available_permits(), 128);
        assert!(limits.handshakes.available_permits() < 128);
        let mut slots = Vec::new();
        for _ in 0..timing().sessions_per_pass {
            slots.push(limits.session("first").unwrap());
        }
        assert!(limits.session("first").is_err());
        assert!(limits.session("second").is_ok());
        slots.pop();
        assert!(limits.session("first").is_ok());
        let address = [192, 0, 2, 1].into();
        for _ in 0..timing().visitor_connections {
            assert!(limits.visitor(address));
        }
        assert!(!limits.visitor(address));
        for _ in 0..timing().visitor_purchases {
            assert!(limits.purchase(address));
        }
        assert!(!limits.purchase(address));
        let mut windows = Windows::new(Duration::from_secs(1), 1);
        let now = Instant::now();
        for address in 0..timing().visitor_entries {
            assert!(windows.take(address, now));
        }
        assert!(!windows.take(timing().visitor_entries, now));
        assert!(windows.take(timing().visitor_entries, now + Duration::from_secs(1)));
    }

    #[tokio::test(start_paused = true)]
    async fn both_bandwidth_buckets_charge_data() {
        let limits = Limits::new();
        let mut session = limits.session("first").unwrap();
        let start = Instant::now();
        let frame = 16384;
        for _ in 0..timing().session_bytes_per_second * 2 / frame {
            session.transfer(frame).await;
        }
        assert!(Instant::now() - start >= Duration::from_secs(1));
        let keys = (0..timing().total_connections)
            .map(|i| i.to_string())
            .collect::<Vec<_>>();
        let mut sessions: Vec<_> = keys
            .iter()
            .map(|key| limits.session(key).unwrap())
            .collect();
        let start = Instant::now();
        for i in 0..timing().total_bytes_per_second * 2 / frame {
            let index = i % sessions.len();
            sessions[index].transfer(frame).await;
        }
        assert!(Instant::now() - start >= Duration::from_secs(1));
    }
}
