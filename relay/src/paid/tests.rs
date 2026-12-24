use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
const URL: &str = "wss://relay.example/";
const VISITOR: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
const HOST: &str = "8.8.8.8";
#[derive(Default)]
pub(super) struct Lab(AtomicBool, AtomicUsize);

impl Lab {
    fn with_settlement(settled: bool) -> Self {
        Self(AtomicBool::new(settled), AtomicUsize::new(0))
    }
}
impl Invoices for Lab {
    async fn verify(&self) -> Result<(), InvoiceError> {
        Ok(())
    }
    async fn issue(&self, sats: u64) -> Result<(String, String), InvoiceError> {
        assert_eq!(sats, 100);
        self.1.fetch_add(1, Ordering::Relaxed);
        Ok(("hash".into(), "invoice".into()))
    }
    async fn settlement(&self, hash: &str, sats: u64) -> Result<Option<u64>, InvoiceError> {
        assert_eq!((hash, sats), ("hash", 100));
        Ok(self.0.load(Ordering::Relaxed).then(auth::now))
    }
}
pub(super) fn fixture() -> Settings {
    let dir = std::env::temp_dir().join(auth::challenge());
    std::fs::create_dir(&dir).unwrap();
    let cfg = Settings {
        operator: "Example operator".into(),
        price_sat: 100,
        sales_enabled: true,
        allowed_ports: BTreeSet::from([22]),
        proxy_front_networks: Vec::new(),
        length_secs: 3600,
        state_dir: dir.clone(),
        inventory_file: dir.join("inventory"),
        backup_dir: dir.with_extension("copies"),
        readiness_listen: (std::net::Ipv4Addr::LOCALHOST, 0).into(),
        lnd_host: "192.0.2.15".parse().unwrap(),
        lnd_service_range: policy::Cidr::parse("192.0.2.0/24").unwrap(),
        lnd_port: 0,
        lnd_tls_server_name: String::new(),
        expected_node_pubkey: String::new(),
        certificate_file: PathBuf::new(),
        macaroon_file: PathBuf::new(),
    };
    std::fs::write(
        &cfg.inventory_file,
        json!({"valid_until":auth::now()+7200,"own":["8.8.4.4"],"environment":["9.9.9.0/24"]})
            .to_string(),
    )
    .unwrap();
    cfg
}

#[tokio::test]
async fn purchase_refusals_and_revocation() {
    let cfg = fixture();
    let relay = Paid::load(&cfg, Lab::with_settlement(false)).unwrap();
    relay.reconcile_once().await.unwrap();
    let key = auth::Secret::generate();
    let pk = key.public_hex();
    let sign = |args| key.auth(URL, "pass-control-v1", args);
    let allowed = |host| relay.state.lock().unwrap().allowed(&pk, host, auth::now());
    assert_eq!(allowed(HOST), Err(Refusal::Pass));
    let terms = relay.terms().to_string();
    let buy = sign(vec!["pass", "buy", &terms]);
    let (status, quote) = relay.action(URL, buy.clone(), VISITOR).await.unwrap();
    assert_eq!(status, 402);
    assert_eq!(quote["terms"]["operator"], "Example operator");
    assert_eq!(quote["terms"], relay.terms());
    assert_eq!(allowed(HOST), Err(Refusal::Pass));
    assert!(
        relay
            .action(URL, sign(vec!["pass", "revoke"]), VISITOR)
            .await
            .is_err()
    );
    assert_eq!(
        relay.action(URL, buy.clone(), VISITOR).await.unwrap().1,
        quote
    );
    let record = sign(vec!["pass", "record", HOST]);
    assert!(relay.action(URL, record.clone(), VISITOR).await.is_err());
    relay.invoices.0.store(true, Ordering::Relaxed);
    assert_eq!(
        relay.action(URL, buy, VISITOR).await.unwrap().1["status"],
        "active"
    );
    assert_eq!(allowed(HOST), Err(Refusal::Destination));
    let second = auth::Secret::generate();
    assert!(
        relay
            .action(
                URL,
                second.auth(URL, "pass-control-v1", vec!["pass", "buy", &terms]),
                VISITOR
            )
            .await
            .is_err()
    );
    let mut invalid = record.clone();
    invalid["sig"] = Value::Null;
    assert!(relay.action(URL, invalid.clone(), VISITOR).await.is_err());
    let other = auth::Secret::generate();
    invalid["sig"] =
        other.auth(URL, "pass-control-v1", vec!["pass", "record", HOST])["sig"].clone();
    assert!(relay.action(URL, invalid, VISITOR).await.is_err());
    let private = std::net::Ipv4Addr::from([10, 1, 2, 3]).to_string();
    for host in [private.as_str(), "8.8.4.4", "169.254.169.254"] {
        let (code, reply) = relay
            .action(URL, sign(vec!["pass", "record", host]), VISITOR)
            .await
            .unwrap();
        assert_eq!(code, 403);
        assert_eq!(reply["reason"], "address");
    }
    relay.action(URL, record.clone(), VISITOR).await.unwrap();
    let expires = allowed(HOST).unwrap();
    assert_eq!(
        relay.state.lock().unwrap().allowed(&pk, HOST, expires),
        Err(Refusal::Pass)
    );
    {
        let stop = relay.terminated(&pk, HOST, None);
        tokio::pin!(stop);
        tokio::select! {_=&mut stop=>panic!("live pass stopped"),_=tokio::task::yield_now()=>{}}
        relay
            .action(URL, sign(vec!["pass", "revoke"]), VISITOR)
            .await
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), stop)
            .await
            .unwrap();
    }
    assert_eq!(allowed(HOST), Err(Refusal::Pass));
    assert!(relay.action(URL, record.clone(), VISITOR).await.is_err());
    drop(relay);
    // An interrupted replacement is not authoritative. Reopen the last commit.
    std::fs::write(cfg.state_dir.join("passes.json.new"), "{").unwrap();
    let relay = Paid::load(&cfg, Lab::with_settlement(true)).unwrap();
    assert_eq!(
        relay
            .action(URL, sign(vec!["pass", "status"]), VISITOR)
            .await
            .unwrap()
            .1["status"],
        "revoked"
    );
    assert!(relay.action(URL, record, VISITOR).await.is_err());
    assert_eq!(
        relay
            .state
            .lock()
            .unwrap()
            .pace
            .start(HOST, tokio::time::Instant::now()),
        Err(Refusal::Pace)
    );
    drop(relay);
    std::fs::remove_dir_all(cfg.state_dir).unwrap();
}

#[tokio::test]
async fn a_full_pass_reports_no_slots_and_refuses_another_address() {
    let cfg = fixture();
    let relay = Paid::load(&cfg, Lab::with_settlement(true)).unwrap();
    relay.reconcile_once().await.unwrap();
    let key = auth::Secret::generate();
    let sign = |args| key.auth(URL, "pass-control-v1", args);
    let terms = relay.terms().to_string();
    let bought = relay
        .action(URL, sign(vec!["pass", "buy", &terms]), VISITOR)
        .await;
    assert_eq!(bought.unwrap().1["status"], "active");
    let fill = |first: String| {
        let mut state = relay.state.lock().unwrap();
        let hosts = &mut state.book.get_mut(&key.public_hex()).unwrap().hosts;
        *hosts = (1..timing().max_destinations)
            .map(|n| format!("1.1.1.{n}"))
            .collect();
        hosts.insert(first);
    };
    let record = sign(vec!["pass", "record", HOST]);
    fill("1.1.1.100".into());
    let (_, status) = relay
        .action(URL, sign(vec!["pass", "status"]), VISITOR)
        .await
        .unwrap();
    assert_eq!(
        (&status["status"], &status["remaining"]),
        (&json!("active"), &json!(0))
    );
    assert!(relay.action(URL, record.clone(), VISITOR).await.is_err());
    // An address the full pass already holds is still acknowledged.
    fill(HOST.into());
    assert_eq!(
        relay.action(URL, record, VISITOR).await.unwrap().1["status"],
        "recorded"
    );
    drop(relay);
    std::fs::remove_dir_all(cfg.state_dir).unwrap();
}

#[tokio::test]
async fn uncertain_commit_withholds_invoice_on_retry() {
    let cfg = fixture();
    let mut relay = Paid::load(&cfg, Lab::with_settlement(false)).unwrap();
    // The replacement can be written and renamed, but syncing this descriptor fails.
    relay.directory = File::open("/dev/null").unwrap();
    relay.reconcile_once().await.unwrap();
    let key = auth::Secret::generate();
    let terms = relay.terms().to_string();
    let buy = key.auth(URL, "pass-control-v1", vec!["pass", "buy", &terms]);
    assert!(relay.action(URL, buy.clone(), VISITOR).await.is_err());
    assert!(relay.action(URL, buy, VISITOR).await.is_err());
    drop(relay);
    std::fs::remove_dir_all(cfg.state_dir).unwrap();
}

#[tokio::test]
async fn startup_reconciles_before_reopening_sales_and_sales_off_keeps_paid_access() {
    let mut cfg = fixture();
    let pk = auth::Secret::generate().public_hex();
    let other = auth::Secret::generate().public_hex();
    let paid = Paid::load(&cfg, Lab::with_settlement(false)).unwrap();
    assert_eq!(
        paid.purchase(&pk, true, VISITOR).await.unwrap().1["reason"],
        "sales-paused"
    );
    paid.reconcile_once().await.unwrap();
    assert_eq!(paid.purchase(&pk, true, VISITOR).await.unwrap().0, 402);
    drop(paid);

    cfg.sales_enabled = false;
    let paid = Paid::load(&cfg, Lab::with_settlement(true)).unwrap();
    assert_eq!(paid.offer().1["reason"], "sales-off");
    assert_eq!(
        paid.purchase(&other, true, VISITOR).await.unwrap().1["reason"],
        "sales-off"
    );
    assert!(!paid.state.lock().unwrap().book.contains_key(&other));
    assert_eq!(paid.invoices.1.load(Ordering::Relaxed), 0);
    paid.reconcile_once().await.unwrap();
    let p = paid.state.lock().unwrap().book[&pk].clone();
    assert!(p.pending.is_none());
    assert_eq!(p.bound_invoice.as_deref(), Some("hash"));
    paid.update(&pk, |p, _| {
        let mut p = p.unwrap();
        p.hosts.insert(HOST.into());
        Ok(p)
    })
    .unwrap();
    paid.invoice_result::<()>(Err(InvoiceError::Unavailable))
        .unwrap_err();
    assert_eq!(
        paid.state.lock().unwrap().allowed(&pk, HOST, auth::now()),
        Ok(p.expires)
    );
    paid.reconcile_once().await.unwrap();
    assert_eq!(paid.state.lock().unwrap().book[&pk].expires, p.expires);
    paid.invoice_result::<()>(Err(InvoiceError::WrongNode))
        .unwrap_err();
    assert!(paid.reconcile_once().await.is_err());
    assert!(paid.wrong_node());
    drop(paid);
    std::fs::remove_dir_all(cfg.state_dir).unwrap();
}
