use super::*;
use farseed_relay::net::Next;
use std::{
    io::Write,
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::Instant,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

const COUNT: usize = 128;
const CHUNK: usize = 16384;
const AGGREGATE_RATE: u64 = 8 * 1024 * 1024;
const SESSION_RATE: u64 = 512 * 1024;

struct Process(Child);
impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn write_private(path: &std::path::Path, bytes: &[u8]) {
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

fn proc_stats(child: &Process) -> (u64, u64) {
    let pid = child.0.id();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let peak = status
        .lines()
        .find_map(|line| {
            line.strip_prefix("VmHWM:")?
                .split_whitespace()
                .next()?
                .parse()
                .ok()
        })
        .unwrap();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    let (_, fields) = stat.rsplit_once(") ").unwrap();
    let fields: Vec<_> = fields.split_whitespace().collect();
    let ticks = fields[11].parse::<u64>().unwrap() + fields[12].parse::<u64>().unwrap();
    (peak, ticks)
}

async fn request(addr: std::net::SocketAddr, path: &str) -> String {
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    socket
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut reply = String::new();
    socket.read_to_string(&mut reply).await.unwrap();
    reply
}

async fn open(
    url: &str,
    roots: &Option<Arc<RootCertStore>>,
    key: &Secret,
    host: &str,
    port: u16,
) -> (net::Ws, Value) {
    let port = port.to_string();
    let ws = net::connect(&format!("{url}v2/tcp/{host}/{port}"), roots)
        .await
        .unwrap();
    authorize(ws, url, key, host, &port).await
}

async fn authorize(
    mut ws: net::Ws,
    url: &str,
    key: &Secret,
    host: &str,
    port: &str,
) -> (net::Ws, Value) {
    let Next::Json(challenge) = net::next_text(&mut ws).await else {
        panic!("no challenge")
    };
    let event = key.auth(
        url,
        challenge["challenge"].as_str().unwrap(),
        vec!["destination", host, port],
    );
    assert!(net::send_json(&mut ws, event).await);
    let Next::Json(reply) = net::next_text(&mut ws).await else {
        panic!("no admission reply")
    };
    (ws, reply)
}

#[tokio::test(start_paused = true)]
#[ignore = "child process of the isolated namespace proof"]
async fn server_fixture() {
    let path = std::env::var_os("FARSEED_TEST_RELAY_CONFIG").expect("load test child only");
    let config = Config::load(std::path::Path::new(&path)).unwrap();
    let listener = TcpListener::bind(config.listen).await.unwrap();
    let (_, task) = Relay::start(listener, config).unwrap();
    // The fixture ledger simulates a cold restart with paid holders. Advance through its
    // conservative pacing barrier before measuring transport against the normal clock.
    tokio::time::advance(Duration::from_secs(15 * 60)).await;
    tokio::time::resume();
    tokio::select! {
        _ = async {
            while !std::path::Path::new(&path).with_extension("snapshot").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::pause();
            tokio::time::advance(Duration::from_secs(300)).await;
            tokio::time::resume();
            std::future::pending::<()>().await;
        } => unreachable!(),
        result = task => result.unwrap(),
    }
}

struct Fixture {
    process: Process,
    dir: Directory,
    addr: std::net::SocketAddr,
    ready: std::net::SocketAddr,
    roots: Option<Arc<RootCertStore>>,
    book: serde_json::Map<String, Value>,
    clients: Vec<Secret>,
}

impl Fixture {
    fn url(&self) -> String {
        format!("wss://{}/", self.addr)
    }

    async fn health(&self) -> String {
        request(self.ready, "/readyz").await
    }

    fn logs(&self) -> [Vec<u8>; 2] {
        ["stdout", "stderr"].map(|name| std::fs::read(self.dir.0.join(name)).unwrap())
    }
}

async fn fixture(target_list: &[String], target_port: u16, proxy: bool) -> Fixture {
    let (dir, cert, key) =
        certificate_in(std::env::temp_dir().join(&farseed_relay::auth::challenge()[..12]));
    let state = dir.0.join("state");
    let copies = dir.0.join("copies");
    for folder in [&state, &copies] {
        std::fs::create_dir(folder).unwrap();
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let clients: Vec<_> = (0..target_list.len()).map(|_| Secret::generate()).collect();
    let expires = farseed_relay::auth::now() + 1728000;
    let book: serde_json::Map<String, Value> = clients
        .iter()
        .zip(target_list)
        .map(|(key, target)| {
            (
                key.public_hex(),
                json!({"expires":expires,"revoked":false,"hosts":[target],"pending":null}),
            )
        })
        .collect();
    write_private(
        &state.join("passes.json"),
        &serde_json::to_vec(&book).unwrap(),
    );
    let profile = |address: std::net::SocketAddr, ready: std::net::SocketAddr| {
        format!(
            r#"
url = "wss://{address}/"
listen = "{address}"
tls_cert = "{}"
tls_key = "{}"
[paid]
operator = "Example"
price_sat = 5000
sales_enabled = false
proxy_front_networks = {fronts}
allowed_ports = [{target_port}]
length_secs = 2592000
state_dir = "{}"
backup_dir = "{}"
readiness_listen = "{ready}"
inventory_file = "{}"
lnd_host = "{}"
lnd_service_range = "127.0.0.0/8"
lnd_port = {}
lnd_tls_server_name = "invoices.example"
expected_node_pubkey = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
certificate_file = "{}"
macaroon_file = "{}"
"#,
            cert.display(),
            key.display(),
            state.display(),
            copies.display(),
            dir.0.join("inventory").display(),
            Ipv4Addr::LOCALHOST,
            reserve_port().port(),
            cert.display(),
            dir.0.join("authorization").display(),
            fronts = if proxy { r#"["127.0.0.1/32"]"# } else { "[]" },
        )
    };
    write_private(&dir.0.join("authorization"), &[0]);
    std::fs::write(
        dir.0.join("inventory"),
        json!({
            "valid_until":expires,"own":["192.0.2.4"],"environment":["192.0.2.0/24"]
        })
        .to_string(),
    )
    .unwrap();
    let addr = reserve_port();
    let ready = reserve_port();
    let config = dir.0.join("paid.toml");
    std::fs::write(&config, profile(addr, ready)).unwrap();
    let stdout = dir.0.join("stdout");
    let stderr = dir.0.join("stderr");
    let process = Process(
        Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "paid_cluster::server_fixture",
                "--ignored",
                "--nocapture",
            ])
            .env("FARSEED_TEST_RELAY_CONFIG", config)
            .env("SSL_CERT_FILE", &cert)
            .stdin(Stdio::null())
            .stdout(std::fs::File::create(&stdout).unwrap())
            .stderr(std::fs::File::create(&stderr).unwrap())
            .spawn()
            .unwrap(),
    );
    timeout(Duration::from_secs(5), async {
        loop {
            if tokio::net::TcpStream::connect(ready).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| {
        panic!(
            "fixture failed to start: {} {}",
            std::fs::read_to_string(&stdout).unwrap(),
            std::fs::read_to_string(&stderr).unwrap(),
        )
    });
    let roots = Some(Arc::new(net::roots(Some(&cert)).unwrap()));
    let fixture = Fixture {
        process,
        dir,
        addr,
        ready,
        roots,
        book,
        clients,
    };
    timeout(Duration::from_secs(3), async {
        loop {
            let health = fixture.health().await;
            if health.contains("\"copies\":\"ok\"") && health.contains("\"lnd\":\"unavailable\"") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    fixture
}

fn targets() -> (Vec<String>, String) {
    let start = std::env::var("FARSEED_TEST_TARGET_FIRST").expect("isolated route required");
    let mut octets = start.parse::<Ipv4Addr>().unwrap().octets();
    let target_list = (0..COUNT)
        .map(|offset| {
            let mut ip = octets;
            ip[3] += offset as u8;
            Ipv4Addr::from(ip).to_string()
        })
        .collect();
    octets[3] += COUNT as u8;
    (target_list, Ipv4Addr::from(octets).to_string())
}

async fn echo() -> (u16, tokio::task::JoinHandle<()>) {
    let echo = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let port = echo.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut input, mut output) = socket.split();
                let _ = tokio::io::copy(&mut input, &mut output).await;
            });
        }
    });
    (port, task)
}

async fn echoed(ws: &mut net::Ws, data: &[u8]) {
    ws.send(Message::binary(data.to_vec())).await.unwrap();
    let mut remaining = data;
    while !remaining.is_empty() {
        match ws.next().await.unwrap().unwrap() {
            Message::Binary(frame) => {
                assert!(!frame.is_empty() && remaining.starts_with(&frame));
                remaining = &remaining[frame.len()..];
            }
            Message::Ping(_) => ws.flush().await.unwrap(),
            frame => panic!("unexpected frame {frame:?}"),
        }
    }
}

async fn prompt_refusal(addr: std::net::SocketAddr) {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut response = [0; 1];
    match timeout(Duration::from_millis(500), stream.read(&mut response)).await {
        Ok(Ok(0)) => {}
        Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
        result => panic!("connection limit did not close promptly: {result:?}"),
    }
}

#[tokio::test]
#[ignore = "requires a private network namespace with an isolated public-class route"]
async fn paid_cluster_load() {
    let (target_list, _) = targets();
    let (target_port, echo_task) = echo().await;
    let fixture = fixture(&target_list, target_port, false).await;
    let url = fixture.url();
    let roots = &fixture.roots;
    let clients = &fixture.clients;
    let mut clients_ws = Vec::new();
    for (key, target) in clients.iter().zip(&target_list) {
        let (ws, admitted) = open(&url, roots, key, target, target_port).await;
        assert_eq!(admitted, json!({"ok":true}));
        clients_ws.push(ws);
    }
    prompt_refusal(fixture.addr).await;
    assert!(
        request(fixture.ready, "/healthz")
            .await
            .contains("\"alive\":true")
    );
    let mut released = clients_ws.pop().unwrap();
    released.close(None).await.unwrap();
    assert_eq!(
        released.next().await.unwrap().unwrap(),
        Message::Close(None)
    );
    drop(released);
    let last = COUNT - 1;
    let retry = format!("{url}v2/tcp/{}/{target_port}", target_list[last]);
    let mut replacement = timeout(Duration::from_secs(1), net::connect(&retry, roots))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(
        net::next_text(&mut replacement).await,
        Next::Json(_)
    ));
    drop(replacement);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (quiet, admission) =
        open(&url, roots, &clients[last], &target_list[last], target_port).await;
    assert_eq!(admission, json!({"ok":true}));
    clients_ws.push(quiet);
    let (_, cpu_start) = proc_stats(&fixture.process);
    let start = Instant::now();
    let run = Duration::from_secs(6);
    let deadline = start + run;
    let jobs: Vec<_> = clients_ws
        .into_iter()
        .enumerate()
        .map(|(index, mut ws)| {
            tokio::spawn(async move {
                let mut bytes = 0u64;
                let mut data = vec![0; if index % 3 == 0 { 1024 } else { CHUNK }];
                while Instant::now() < deadline {
                    // High byte identifies the tunnel, low bits the absolute word offset.
                    for (word, chunk) in data.as_chunks_mut::<8>().0.iter_mut().enumerate() {
                        let seq = ((index as u64) << 56) | (bytes / 16 + word as u64);
                        *chunk = seq.to_be_bytes();
                    }
                    timeout(Duration::from_secs(2), echoed(&mut ws, &data))
                        .await
                        .expect("stalled echo");
                    bytes += (2 * data.len()) as u64;
                }
                assert!(bytes > 2 * data.len() as u64, "one transfer size starved");
                (bytes, ws)
            })
        })
        .collect();
    let mut bytes = Vec::new();
    let mut quiet = None;
    for job in jobs {
        let (count, ws) = job.await.unwrap();
        bytes.push(count);
        quiet = Some(ws);
    }
    bytes.sort_unstable();
    let elapsed = start.elapsed().as_secs_f64();
    let (peak, cpu_end) = proc_stats(&fixture.process);
    let total = bytes.iter().sum::<u64>();
    assert!(bytes[0] > 0);
    assert!(peak < 512 * 1024);
    assert!(total <= (AGGREGATE_RATE as f64 * (elapsed + 1.0)) as u64);
    assert!(bytes[bytes.len() - 1] <= (SESSION_RATE as f64 * (elapsed + 1.0)) as u64);
    let hz = std::process::Command::new("getconf")
        .arg("CLK_TCK")
        .output()
        .unwrap();
    let hz: f64 = String::from_utf8(hz.stdout)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    println!(
        "{COUNT} active; extra refused; {elapsed:.3}s; peak {peak} KiB; CPU {:.3}s; total {:.3} MiB/s; per active socket {:.3}/{:.3}/{:.3} KiB/s min/median/max",
        (cpu_end - cpu_start) as f64 / hz,
        total as f64 / elapsed / 1048576.0,
        bytes[0] as f64 / elapsed / 1024.0,
        bytes[bytes.len() / 2] as f64 / elapsed / 1024.0,
        bytes[bytes.len() - 1] as f64 / elapsed / 1024.0,
    );
    let mut quiet = quiet.unwrap();
    assert!(
        timeout(Duration::from_secs(190), quiet.next())
            .await
            .is_err()
    );
    timeout(Duration::from_secs(5), echoed(&mut quiet, b"after quiet"))
        .await
        .unwrap();
    println!("Quiet tunnel echoed after 190 seconds without any WebSocket frames");
    echo_task.abort();
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    names.sort();
    names
}

type Tree = std::collections::BTreeMap<PathBuf, Vec<u8>>;

fn snapshot_tree(root: &Path) -> Tree {
    use std::os::unix::fs::FileTypeExt;
    let mut tree = Tree::new();
    for path in files(root) {
        let kind = path.symlink_metadata().unwrap().file_type();
        if kind.is_dir() {
            tree.extend(snapshot_tree(&path));
        } else if kind.is_file() {
            tree.insert(path.clone(), std::fs::read(path).unwrap());
        } else {
            assert!(kind.is_socket() && path.ends_with("state/admin.sock"));
        }
    }
    tree
}

fn ledger_matches(path: &Path, expected: &Value) -> bool {
    let content = std::fs::read(path).unwrap();
    if serde_json::from_slice::<Value>(&content).as_ref().ok() != Some(expected) {
        return false;
    }
    // Count every field and string, including duplicates that a Value parser collapses.
    let canonical = serde_json::to_vec(expected).unwrap();
    content.iter().filter(|&&byte| byte == b'"').count()
        == canonical.iter().filter(|&&byte| byte == b'"').count()
}

fn observations_match(baseline: &[Vec<u8>; 2], current: &[Vec<u8>; 2], markers: &[String]) -> bool {
    baseline == current
        && current.iter().all(|bytes| {
            let data = String::from_utf8_lossy(bytes).to_ascii_lowercase();
            markers
                .iter()
                .all(|marker| !data.contains(&marker.to_ascii_lowercase()))
        })
}

const VISITOR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 7);

async fn proxy_client(addr: std::net::SocketAddr) -> TcpStream {
    let mut tcp = TcpStream::connect(addr).await.unwrap();
    let mut header = b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c".to_vec();
    header.extend_from_slice(&VISITOR.octets());
    header.extend_from_slice(&Ipv4Addr::LOCALHOST.octets());
    header.extend_from_slice(&[0, 80, 1, 187]);
    tcp.write_all(&header).await.unwrap();
    tcp
}

async fn front_tls(fixture: &Fixture) -> Box<dyn net::Io> {
    use tokio_rustls::rustls::{ClientConfig, crypto::ring, pki_types::ServerName};
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(fixture.roots.clone().unwrap())
        .with_no_client_auth();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("127.0.0.1").unwrap(),
            proxy_client(fixture.addr).await,
        )
        .await
        .unwrap();
    Box::new(tls)
}

async fn health_replies(fixture: &Fixture) -> [Vec<u8>; 2] {
    let mut tls = front_tls(fixture).await;
    tls.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let mut public = Vec::new();
    tls.read_to_end(&mut public).await.unwrap();
    assert!(public.starts_with(b"HTTP/1.1 200 ") && public.ends_with(br#"{"alive":true}"#));
    [fixture.health().await.into_bytes(), public]
}

async fn forwarded_tunnel(fixture: &Fixture, host: &str, port: u16) -> (net::Ws, Value) {
    let url = fixture.url();
    let endpoint = format!("{url}v2/tcp/{host}/{port}");
    let stream = front_tls(fixture).await;
    let (ws, _) =
        tokio_tungstenite::client_async_with_config(&endpoint, stream, Some(net::ws_config()))
            .await
            .unwrap();
    authorize(ws, &url, &fixture.clients[0], host, &port.to_string()).await
}

#[tokio::test]
#[ignore = "requires a private network namespace with an isolated public-class route"]
async fn paid_cluster_retention() {
    let (targets, refused) = targets();
    let (port, echo_task) = echo().await;
    for case in ["success", "refusal", "sparse"] {
        let fixture = fixture(&targets[..1], port, true).await;
        let key = &fixture.clients[0];
        let state = fixture.dir.0.join("state");
        let copies = fixture.dir.0.join("copies");
        let ledger = state.join("passes.json");
        let pass = json!(fixture.book);
        let snapshot = json!({"passes":pass,"blocked":[]});
        let baseline = fixture.logs();
        let health = health_replies(&fixture).await;
        let root = &fixture.dir.0;
        let mut expected = snapshot_tree(root);
        expected.insert(root.join("paid.snapshot"), vec![]);
        let before = farseed_relay::auth::now();
        match case {
            "success" => {
                let (mut ws, admission) = forwarded_tunnel(&fixture, &targets[0], port).await;
                assert_eq!(admission, json!({"ok":true}));
                echoed(&mut ws, b"successful retention probe").await;
                ws.close(None).await.unwrap();
                assert_eq!(ws.next().await.unwrap().unwrap(), Message::Close(None));
            }
            "refusal" => {
                let (mut ws, response) = forwarded_tunnel(&fixture, &refused, port).await;
                assert_eq!(response["reason"], "destination");
                assert!(matches!(
                    ws.next().await,
                    Some(Ok(Message::Close(_))) | Some(Err(WsError::ConnectionClosed))
                ));
            }
            "sparse" => drop(proxy_client(fixture.addr).await),
            _ => unreachable!(),
        }
        let after = farseed_relay::auth::now();
        std::fs::write(fixture.dir.0.join("paid.snapshot"), "").unwrap();
        timeout(Duration::from_secs(3), async {
            while !copies.join("ledger-00000000000000000002.json").exists() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();

        let mut markers = vec![
            targets[0].clone(),
            refused.clone(),
            fixture.addr.ip().to_string(),
            VISITOR.to_string(),
            fixture.addr.to_string(),
            "localhost".into(),
            "relay.example".into(),
            key.public_hex(),
            key.to_hex(),
            pass[key.public_hex()]["expires"].to_string(),
        ];
        for second in (before - 2)..=(after + 2) {
            markers.push(second.to_string()); // includes subsecond Unix values in decimal
        }
        // Fixed fields and byte-for-byte stability reject event times in any representation,
        // including ISO dates, base64 or a numeric time without a label.
        assert!(observations_match(&baseline, &fixture.logs(), &markers));
        assert!(observations_match(
            &health,
            &health_replies(&fixture).await,
            &markers
        ));
        assert_eq!(
            files(&state),
            vec![state.join("admin.sock"), ledger.clone()]
        );
        assert!(ledger_matches(&ledger, &pass));
        let second = copies.join("ledger-00000000000000000002.json");
        expected.insert(second.clone(), std::fs::read(second).unwrap());
        assert!(snapshot_tree(root) == expected, "fixture files changed");
        for (index, copy) in files(&copies).iter().enumerate() {
            assert_eq!(
                copy.file_name().unwrap(),
                format!("ledger-{:020}.json", index + 1).as_str()
            );
            assert!(ledger_matches(copy, &snapshot));
        }

        for planted in [&refused, &VISITOR.to_string(), &after.to_string()] {
            let mut output = baseline.clone();
            output[1].extend_from_slice(planted.as_bytes());
            assert!(!observations_match(&baseline, &output, &markers));
        }
        for slot in 0..2 {
            let mut planted = health.clone();
            planted[slot].extend_from_slice(VISITOR.to_string().as_bytes());
            assert!(!observations_match(&health, &planted, &markers));
        }
        let mut modified = std::fs::OpenOptions::new()
            .append(true)
            .open(root.join("paid.toml"))
            .unwrap();
        modified.write_all(b"# connection").unwrap();
        assert!(snapshot_tree(root) != expected);
        expected = snapshot_tree(root);
        std::fs::create_dir(root.join("nested")).unwrap();
        std::fs::write(root.join("nested/extra.log"), VISITOR.to_string()).unwrap();
        assert!(snapshot_tree(root) != expected);
        let mut extra_field = pass.clone();
        extra_field[key.public_hex()]["connected"] = json!(true);
        let planted = fixture.dir.0.join("planted.json");
        std::fs::write(&planted, serde_json::to_vec(&extra_field).unwrap()).unwrap();
        assert!(!ledger_matches(&planted, &pass));
        std::fs::write(
            &planted,
            serde_json::to_vec(&json!({"passes":extra_field,"blocked":[]})).unwrap(),
        )
        .unwrap();
        assert!(!ledger_matches(&planted, &snapshot));
        println!(
            "{case}: tree, ledger, copies, both health replies and logs matched; planted records rejected"
        );
    }
    echo_task.abort();
}

fn reserve_port() -> std::net::SocketAddr {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
}
