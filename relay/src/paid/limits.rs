use super::{auth::Refusal, policy::timing};
use std::{
    collections::{HashMap, VecDeque, hash_map::Entry},
    hash::Hash,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::{Notify, Semaphore},
    time::Instant,
};

pub(crate) struct Limits {
    pub total: Arc<Semaphore>,
    pub handshakes: Arc<Semaphore>,
    visitors: Mutex<Windows<IpAddr>>,
    purchases: Mutex<Windows<IpAddr>>,
    window_opened: Notify,
    guests: Arc<Mutex<HashMap<IpAddr, usize>>>,
    sessions: Mutex<HashMap<String, usize>>,
    bandwidth: tokio::sync::Mutex<Bucket>,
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
            window_opened: Notify::new(),
            guests: Arc::default(),
            sessions: Mutex::new(HashMap::new()),
            bandwidth: tokio::sync::Mutex::new(Bucket::new(timing.total_bytes_per_second)),
        }
    }

    pub fn visitor(&self, addr: IpAddr) -> bool {
        self.charge(&self.visitors, addr)
    }

    pub fn guest(&self, address: IpAddr) -> Option<Guest> {
        let mut guests = self.guests.lock().unwrap();
        let count = guests.entry(address).or_default();
        if *count >= timing().unauthenticated_per_visitor {
            return None;
        }
        *count += 1;
        Some(Guest {
            guests: self.guests.clone(),
            address,
        })
    }

    pub fn purchase(&self, addr: IpAddr) -> bool {
        self.charge(&self.purchases, addr)
    }

    fn charge(&self, windows: &Mutex<Windows<IpAddr>>, addr: IpAddr) -> bool {
        let mut windows = windows.lock().unwrap();
        let before = windows.deadline();
        let allowed = windows.take(addr.to_canonical(), Instant::now());
        if before != windows.deadline() {
            self.window_opened.notify_one();
        }
        allowed
    }

    pub async fn expire(&self) {
        loop {
            let now = Instant::now();
            let next = [&self.visitors, &self.purchases]
                .into_iter()
                .filter_map(|windows| {
                    let mut windows = windows.lock().unwrap();
                    windows.prune(now);
                    windows.deadline()
                })
                .min();
            if let Some(deadline) = next {
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => {},
                    _ = self.window_opened.notified() => {},
                }
            } else {
                self.window_opened.notified().await;
            }
        }
    }

    pub(super) fn session<'a>(&'a self, key: &'a str) -> Result<Session<'a>, Refusal> {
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

pub(crate) struct Guest {
    guests: Arc<Mutex<HashMap<IpAddr, usize>>>,
    address: IpAddr,
}
impl Drop for Guest {
    fn drop(&mut self) {
        let mut guests = self.guests.lock().unwrap();
        let count = guests.get_mut(&self.address).unwrap();
        *count -= 1;
        if *count == 0 {
            guests.remove(&self.address);
        }
    }
}

struct Windows<K> {
    length: Duration,
    cap: usize,
    counts: HashMap<K, usize>,
    expires: VecDeque<(Instant, K)>,
}
impl<K: Copy + Eq + Hash> Windows<K> {
    fn new(length: Duration, cap: usize) -> Self {
        Self {
            length,
            cap,
            counts: HashMap::new(),
            expires: VecDeque::new(),
        }
    }

    fn prune(&mut self, now: Instant) {
        while self.deadline().is_some_and(|deadline| deadline <= now) {
            let (_, key) = self.expires.pop_front().unwrap();
            self.counts.remove(&key);
        }
    }

    fn deadline(&self) -> Option<Instant> {
        self.expires.front().map(|(deadline, _)| *deadline)
    }

    fn take(&mut self, key: K, now: Instant) -> bool {
        self.prune(now);
        let full = self.counts.len() >= timing().visitor_entries;
        let count = match self.counts.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(_) if full => return false,
            Entry::Vacant(entry) => {
                self.expires.push_back((now + self.length, key));
                entry.insert(0)
            }
        };
        if *count >= self.cap {
            return false;
        }
        *count += 1;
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
        // Wait for local capacity first, then join the FIFO for the shared bucket.
        // Only the head waits for shared capacity, including for a large frame.
        self.bandwidth.take(bytes).await;
        self.limits.bandwidth.lock().await.take(bytes).await;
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

    async fn take(&mut self, mut bytes: usize) {
        while bytes > 0 {
            let chunk = bytes.min(self.rate as usize);
            let wait = self.wait(chunk, Instant::now());
            if wait.is_zero() {
                self.available -= chunk as f64;
                bytes -= chunk;
            } else {
                tokio::time::sleep(wait).await;
            }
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
    async fn both_visitor_records_disappear_at_their_own_deadline_without_traffic() {
        let limits = Arc::new(Limits::new());
        let cleanup = tokio::spawn({
            let limits = limits.clone();
            async move { limits.expire().await }
        });
        let address = [192, 0, 2, 1].into();
        assert!(limits.visitor(address));
        assert!(limits.purchase(address));
        tokio::task::yield_now().await;
        tokio::time::sleep(timing().visitor_window - Duration::from_millis(1)).await;
        assert_eq!(limits.visitors.lock().unwrap().counts.len(), 1);
        tokio::time::sleep(Duration::from_millis(1)).await;
        tokio::task::yield_now().await;
        assert!(limits.visitors.lock().unwrap().counts.is_empty());
        assert_eq!(limits.purchases.lock().unwrap().counts.len(), 1);
        tokio::time::sleep(timing().purchase_window - timing().visitor_window).await;
        tokio::task::yield_now().await;
        assert!(limits.purchases.lock().unwrap().counts.is_empty());
        cleanup.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn a_small_waiter_cannot_overtake_a_large_frame() {
        let limits = Limits::new();
        limits.bandwidth.lock().await.available = 0.0;
        let mut first = limits.session("large").unwrap();
        let mut second = limits.session("small").unwrap();
        let large = first.transfer(65536);
        tokio::pin!(large);
        tokio::select! { biased;
            _ = &mut large => panic!("empty aggregate bucket"),
            _ = std::future::ready(()) => {}
        }
        let small = second.transfer(1024);
        tokio::pin!(small);
        tokio::select! { biased;
            _ = &mut small => panic!("small waiter passed the large frame"),
            _ = &mut large => {}
        }
        small.await;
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
