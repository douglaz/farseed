use super::*;
use farseed_relay::net::Next;
use std::{
    io::Write,
    net::Ipv4Addr,
    os::unix::fs::OpenOptionsExt,
    process::{Child, Command, Stdio},
    time::Instant,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;
use tokio_tungstenite::tungstenite::Message;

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
    let mut ws = net::connect(&format!("{url}v2/tcp/{host}/{port}"), roots)
        .await
        .unwrap();
    let Next::Json(challenge) = net::next_text(&mut ws).await else {
        panic!("no challenge")
    };
    let event = key.auth(
        url,
        challenge["challenge"].as_str().unwrap(),
        vec!["destination", host, &port],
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
    task.await.unwrap();
}

#[tokio::test]
#[ignore = "requires a private network namespace with an isolated public-class route"]
async fn paid_cluster_load_and_retention() {
    let start = std::env::var("FARSEED_TEST_TARGET_FIRST").expect("isolated route required");
    let mut octets = start.parse::<Ipv4Addr>().unwrap().octets();
    let target_list: Vec<_> = (0..COUNT)
        .map(|offset| {
            let mut ip = octets;
            ip[3] += offset as u8;
            Ipv4Addr::from(ip).to_string()
        })
        .collect();
    // A separate visitor address keeps the test independent of the synthetic dial targets.
    octets[3] += COUNT as u8;
    let unused = Ipv4Addr::from(octets).to_string();
    let echo = TcpListener::bind((Ipv4Addr::UNSPECIFIED, 0)).await.unwrap();
    let target_port = echo.local_addr().unwrap().port();
    let echo_task = tokio::spawn(async move {
        while let Ok((mut socket, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut input, mut output) = socket.split();
                let _ = tokio::io::copy(&mut input, &mut output).await;
            });
        }
    });
    let (dir, cert, key) =
        certificate_in(std::env::temp_dir().join(&farseed_relay::auth::challenge()[..12]));
    let state = dir.0.join("state");
    let copies = dir.0.join("copies");
    for folder in [&state, &copies] {
        std::fs::create_dir(folder).unwrap();
        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let clients: Vec<_> = (0..COUNT).map(|_| Secret::generate()).collect();
    let expires = farseed_relay::auth::now() + 1728000;
    let book: serde_json::Map<String, Value> = clients
        .iter()
        .zip(&target_list)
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
expected_node_pubkey = "02{}"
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
            "aa".repeat(32),
            cert.display(),
            dir.0.join("authorization").display()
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
    let url = format!("wss://{addr}/");
    let roots = Some(Arc::new(net::roots(Some(&cert)).unwrap()));
    let endpoint = format!("{url}v2/tcp/{unused}/{target_port}");
    let mut silent = Vec::new();
    for _ in 0..32 {
        silent.push(TcpStream::connect(addr).await.unwrap());
    }
    assert!(net::connect(&endpoint, &roots).await.is_err());
    timeout(Duration::from_secs(5), async {
        for mut stream in silent {
            let mut byte = [0];
            assert_eq!(stream.read(&mut byte).await.unwrap(), 0);
        }
    })
    .await
    .unwrap();

    let mut forged = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
    forged.extend_from_slice(&[
        0x21, 0x11, 0, 12, 192, 0, 2, 7, 192, 0, 2, 15, 0, 80, 1, 187,
    ]);
    for _ in 0..240 {
        let mut stream = TcpStream::connect(addr).await.unwrap();
        stream.write_all(&forged).await.unwrap();
        let mut response = Vec::new();
        match stream.read_to_end(&mut response).await {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            result => panic!("an untrusted header was not discarded: {result:?}"),
        }
    }
    let initial_health = request(ready, "/readyz").await;
    let check = |data: &str| {
        data.lines()
            .all(|line| !line.contains("session start") && !line.contains("session end"))
            && !target_list.iter().any(|target| data.contains(target))
            && !clients.iter().any(|key| data.contains(&key.public_hex()))
            && !data.contains(&Ipv4Addr::LOCALHOST.to_string())
            && !data.contains(&expires.to_string())
    };
    let (wrong_port, refusal) =
        open(&url, &roots, &clients[0], &target_list[0], target_port + 1).await;
    assert_eq!(refusal["reason"], "port-policy");
    drop(wrong_port);
    let (unknown, refusal) = open(&url, &roots, &clients[0], &unused, target_port).await;
    assert_eq!(refusal["reason"], "destination");
    drop(unknown);
    assert!(!check(&format!("session start target={unused}")));

    let mut clients_ws = Vec::new();
    for (key, target) in clients.iter().zip(&target_list) {
        let (ws, admitted) = open(&url, &roots, key, target, target_port).await;
        assert_eq!(admitted, json!({"ok":true}));
        clients_ws.push(ws);
    }
    assert!(
        net::connect(&format!("{url}v2/tcp/{unused}/{target_port}"), &roots)
            .await
            .is_err()
    );

    let (_, cpu_start) = proc_stats(&process);
    let start = Instant::now();
    let run = Duration::from_secs(6);
    let deadline = start + run;
    let jobs: Vec<_> = clients_ws
        .into_iter()
        .map(|mut ws| {
            tokio::spawn(async move {
                let mut bytes = 0;
                let data = vec![0xab; CHUNK];
                while Instant::now() < deadline {
                    ws.send(Message::binary(data.clone())).await.unwrap();
                    let mut received = 0;
                    while received < data.len() {
                        let Message::Binary(frame) = ws.next().await.unwrap().unwrap() else {
                            panic!("unexpected frame")
                        };
                        assert!(frame.iter().all(|byte| *byte == 0xab));
                        received += frame.len();
                    }
                    bytes += (2 * data.len()) as u64;
                }
                bytes
            })
        })
        .collect();
    let mut bytes = Vec::new();
    for job in jobs {
        bytes.push(
            timeout(Duration::from_secs(15), job)
                .await
                .unwrap()
                .unwrap(),
        );
    }
    bytes.sort_unstable();
    let elapsed = start.elapsed().as_secs_f64();
    let (peak, cpu_end) = proc_stats(&process);
    let total = bytes.iter().sum::<u64>();
    assert!(bytes[0] > 0);
    assert!(peak < 512 * 1024);
    assert!(total <= (AGGREGATE_RATE as f64 * (elapsed + 1.0)) as u64);
    assert!(bytes[COUNT - 1] <= (SESSION_RATE as f64 * (elapsed + 1.0)) as u64);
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
        bytes[COUNT / 2] as f64 / elapsed / 1024.0,
        bytes[COUNT - 1] as f64 / elapsed / 1024.0,
    );
    let health = request(ready, "/readyz").await;
    assert!(health.contains("\"sales\":\"off\""));
    assert!(health.contains("\"lnd\":\"unavailable\""));
    assert!(check(&health));
    assert_eq!(health, initial_health, "health changed with traffic");
    assert!(check(&std::fs::read_to_string(stdout).unwrap()));
    assert!(check(&std::fs::read_to_string(stderr).unwrap()));
    let mut snapshots = std::fs::read_dir(copies).unwrap();
    let saved: Value = serde_json::from_reader(
        std::fs::File::open(snapshots.next().unwrap().unwrap().path()).unwrap(),
    )
    .unwrap();
    assert_eq!(saved, json!({"passes":book,"blocked":[]}));
    assert!(snapshots.next().is_none());
    for file in std::fs::read_dir(state).unwrap().map(Result::unwrap) {
        assert!(matches!(
            file.file_name().to_str(),
            Some("passes.json" | "admin.sock")
        ));
    }
    echo_task.abort();
}

fn reserve_port() -> std::net::SocketAddr {
    std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
}
