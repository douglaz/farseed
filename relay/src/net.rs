//! Transport plumbing shared by the relay and the reverse connector: TLS, the WebSocket limits
//! and the binary bridge.

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use tokio_rustls::rustls::{self, ClientConfig, RootCertStore, ServerConfig};
use tokio_tungstenite::WebSocketStream;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::protocol::frame::coding::CloseCode;

/// The largest frame and message either side may send: 64 KiB.
pub const FRAME_LIMIT: usize = 64 * 1024;
/// How long a peer has to send its AUTH, and a dial to complete.
pub const STEP_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the relay pings a connector, and how long either side of that control connection
/// waits without hearing the other before it gives the connection up.
pub const PING_INTERVAL: Duration = Duration::from_secs(20);
pub const SILENCE_LIMIT: Duration = Duration::from_secs(65);

pub trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub type Ws = WebSocketStream<Box<dyn Io>>;

pub fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_message_size(Some(FRAME_LIMIT))
        .max_frame_size(Some(FRAME_LIMIT))
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

pub fn acceptor(cert: &Path, key: &Path) -> Result<tokio_rustls::TlsAcceptor, String> {
    let certs = std::fs::read(cert).map_err(|e| format!("reading {}: {e}", cert.display()))?;
    let certs = CertificateDer::pem_slice_iter(&certs)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", cert.display()))?;
    if certs.is_empty() {
        return Err(format!("{} holds no certificate", cert.display()));
    }
    let key_pem = std::fs::read(key).map_err(|e| format!("reading {}: {e}", key.display()))?;
    let key =
        PrivateKeyDer::from_pem_slice(&key_pem).map_err(|e| format!("{}: {e}", key.display()))?;
    server_acceptor(certs, key)
}

pub(crate) fn server_acceptor(
    certs: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<tokio_rustls::TlsAcceptor, String> {
    let config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate: {e}"))?;
    Ok(tokio_rustls::TlsAcceptor::from(Arc::new(config)))
}

/// Where the platform keeps its PEM bundle of trusted roots, in the order they are tried.
/// macOS keeps the system roots in its keychain and a PEM copy at `/etc/ssl/cert.pem`.
#[cfg(target_os = "macos")]
pub const SYSTEM_BUNDLES: &[&str] = &["/etc/ssl/cert.pem", "/private/etc/ssl/cert.pem"];
#[cfg(not(target_os = "macos"))]
pub const SYSTEM_BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt", // Debian, Ubuntu, Arch, Alpine
    "/etc/pki/tls/certs/ca-bundle.crt",   // Fedora and its family
    "/etc/ssl/cert.pem",
];

/// The first of `candidates` that exists, or the plain hint to give one.
pub fn system_bundle(candidates: &[&str]) -> Result<std::path::PathBuf, String> {
    candidates
        .iter()
        .map(std::path::PathBuf::from)
        .find(|path| path.is_file())
        .ok_or_else(|| {
            format!(
                "no system certificate bundle found (looked for {}): give --ca-file <pem> or set \
                 SSL_CERT_FILE",
                candidates.join(", ")
            )
        })
}

/// Trust anchors from a PEM bundle: `--ca-file`, else `SSL_CERT_FILE`, else the platform's
/// bundle.
pub fn roots(ca_file: Option<&Path>) -> Result<RootCertStore, String> {
    let env = std::env::var_os("SSL_CERT_FILE");
    let path = match ca_file
        .map(Path::to_path_buf)
        .or_else(|| env.map(Into::into))
    {
        Some(path) => path,
        None => system_bundle(SYSTEM_BUNDLES)?,
    };
    let pem = std::fs::read(&path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let mut store = RootCertStore::empty();
    let certs = CertificateDer::pem_slice_iter(&pem).filter_map(Result::ok);
    let (added, _) = store.add_parsable_certificates(certs);
    if added == 0 {
        return Err(format!("{} holds no usable certificate", path.display()));
    }
    Ok(store)
}

/// Opens the `wss://` URL `url`, trusting `roots`.
pub async fn connect(url: &str, roots: &Option<Arc<RootCertStore>>) -> Result<Ws, String> {
    let rest = url
        .strip_prefix("wss://")
        .ok_or("the relay URL must be wss://")?;
    let authority = rest.split('/').next().unwrap_or_default();
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port.parse::<u16>().map_err(|_| "bad relay port")?),
        None => (authority, 443),
    };
    let tcp = tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect((host, port)))
        .await
        .map_err(|_| "connecting to the relay timed out".to_string())?
        .map_err(|e| format!("connecting to the relay: {e}"))?;
    let roots = roots.clone().ok_or("no trust anchors for wss://")?;
    let config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_string()).map_err(|e| format!("relay host: {e}"))?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS to the relay: {e}"))?;
    let stream: Box<dyn Io> = Box::new(tls);
    let (ws, _) = tokio_tungstenite::client_async_with_config(url, stream, Some(ws_config()))
        .await
        .map_err(|e| format!("relay WebSocket: {e}"))?;
    Ok(ws)
}

/// The next text frame as JSON. A binary frame here is `WIR-8`'s binary-before-OK.
pub enum Next {
    Json(Value),
    Binary,
    Ended,
}

pub async fn next_text(ws: &mut Ws) -> Next {
    loop {
        match ws.next().await {
            Some(Ok(Message::Text(text))) => {
                return serde_json::from_str(text.as_str())
                    .map_or(Next::Json(Value::Null), Next::Json);
            }
            Some(Ok(Message::Binary(_))) => return Next::Binary,
            Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
            _ => return Next::Ended,
        }
    }
}

pub async fn send_json(ws: &mut Ws, value: Value) -> bool {
    matches!(
        tokio::time::timeout(STEP_TIMEOUT, ws.send(Message::text(value.to_string()))).await,
        Ok(Ok(()))
    )
}

/// Sends close `code` and waits briefly for the peer's close, even when the peer stopped reading.
pub async fn close(ws: &mut Ws, code: u16) {
    let frame = CloseFrame {
        code: CloseCode::from(code),
        reason: "".into(),
    };
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        if ws.send(Message::Close(Some(frame))).await.is_ok() {
            while let Some(Ok(_)) = ws.next().await {}
        }
    })
    .await;
}

/// What crossed a bridge, for the relay's audit line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bridged {
    /// Bytes the WebSocket side sent, written to the TCP side.
    pub from_socket: u64,
    /// Bytes read from the TCP side, sent to the WebSocket side.
    pub to_socket: u64,
}

/// After OK: binary frames carry the stream both ways (`WIR-8`). A text frame closes with 1002
/// and is never forwarded; either end closing ends both. So does `idle` without any data crossing,
/// whether both ends went quiet or one stopped reading. Each direction is copied on its own: on a
/// reverse route two bridges share a pipe, and one that waited to write without reading could
/// leave both waiting. When one direction ends, the other finishes the frame it is writing.
pub async fn bridge(
    ws: Ws,
    upstream: impl AsyncRead + AsyncWrite + Unpin,
    idle: Duration,
) -> Bridged {
    let mut bridged = Bridged::default();
    let Bridged {
        from_socket,
        to_socket,
    } = &mut bridged;
    let (mut sink, mut frames) = ws.split();
    let (mut read, mut write) = tokio::io::split(upstream);
    let started = Instant::now();
    let active = AtomicU64::new(0);
    let crossed = || active.store(started.elapsed().as_millis() as u64, Ordering::Relaxed);
    let (over, _) = watch::channel(false);
    let ended = || {
        let mut over = over.subscribe();
        async move {
            let _ = over.wait_for(|over| *over).await;
        }
    };
    // `None` from a direction: the other one ended first and has the close code.
    let inward = async {
        let ended = ended();
        tokio::pin!(ended);
        let code = loop {
            let frame = tokio::select! {
                biased;
                () = &mut ended => return None,
                frame = frames.next() => frame,
            };
            match frame {
                Some(Ok(Message::Binary(bytes))) => {
                    if write.write_all(&bytes).await.is_err() {
                        break Some(1000);
                    }
                    *from_socket += bytes.len() as u64;
                    crossed();
                }
                Some(Ok(Message::Text(_))) => break Some(1002),
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => {}
                Some(Ok(Message::Close(_))) | None => break None,
                Some(Err(_)) => break Some(1009),
            }
        };
        (!over.send_replace(true)).then_some(code)
    };
    let outward = async {
        let ended = ended();
        tokio::pin!(ended);
        let mut buffer = vec![0u8; 16 * 1024];
        let code = loop {
            let read = tokio::select! {
                biased;
                () = &mut ended => return None,
                read = read.read(&mut buffer) => read,
            };
            match read {
                Ok(n) if n > 0 => {
                    let frame = Message::binary(buffer[..n].to_vec());
                    if sink.send(frame).await.is_err() {
                        break None;
                    }
                    *to_socket += n as u64;
                    crossed();
                }
                _ => break Some(1000),
            }
        };
        (!over.send_replace(true)).then_some(code)
    };
    let quiet = async {
        loop {
            let last = Duration::from_millis(active.load(Ordering::Relaxed));
            let end = started + last + idle;
            if Instant::now() >= end {
                break;
            }
            tokio::time::sleep_until(end).await;
        }
    };
    let code = tokio::select! {
        (inward, outward) = async { tokio::join!(inward, outward) } => {
            inward.or(outward).flatten()
        }
        () = quiet => Some(1000),
    };
    drop((read, write));
    if let Some(code) = code
        && let Ok(mut ws) = sink.reunite(frames)
    {
        close(&mut ws, code).await;
    }
    bridged
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_missing_system_bundle_names_the_ca_file_option() {
        let error = system_bundle(&["/nonexistent/a.pem", "/nonexistent/b.pem"]).unwrap_err();
        assert!(error.contains("--ca-file"), "{error}");
        assert!(
            error.contains("/nonexistent/a.pem, /nonexistent/b.pem"),
            "{error}"
        );
    }

    #[test]
    fn the_first_existing_bundle_is_taken() {
        let dir = std::env::temp_dir().join(format!("farseed-bundle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let second = dir.join("second.pem");
        std::fs::write(&second, "").unwrap();
        let found = system_bundle(&["/nonexistent/a.pem", second.to_str().unwrap()]).unwrap();
        assert_eq!(found, second);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// The peer ends its own direction while a frame waits for it to read on.
    #[tokio::test(start_paused = true)]
    async fn a_frame_is_finished_after_the_other_direction_ended() {
        use tokio_tungstenite::tungstenite::protocol::Role;
        let (a, b) = tokio::io::duplex(256 * 1024);
        let (a, b): (Box<dyn Io>, Box<dyn Io>) = (Box::new(a), Box::new(b));
        let relay = WebSocketStream::from_raw_socket(a, Role::Server, Some(ws_config())).await;
        let mut browser =
            WebSocketStream::from_raw_socket(b, Role::Client, Some(ws_config())).await;
        let (near, mut peer) = tokio::io::duplex(1024);
        // What the peer sends ends after a second; what it reads stays open.
        let (end, ending) = tokio::io::duplex(1);
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(end);
        });
        let upstream = tokio::io::join(ending, near);
        let bridged = tokio::spawn(bridge(relay, upstream, Duration::from_secs(600)));
        browser
            .send(Message::binary(vec![7u8; 16 * 1024]))
            .await
            .unwrap();
        // Neither of these is taken up any more, and the close code stays that of the first end.
        browser.send(Message::binary(vec![8u8])).await.unwrap();
        browser.send(Message::text("late")).await.unwrap();
        tokio::time::sleep(Duration::from_secs(60)).await;
        let mut got = vec![0u8; 16 * 1024];
        peer.read_exact(&mut got).await.unwrap();
        let Some(Ok(Message::Close(Some(frame)))) = browser.next().await else {
            panic!("the relay closes");
        };
        assert_eq!(frame.code, CloseCode::Normal);
        drop(browser);
        assert_eq!(bridged.await.unwrap().from_socket, 16 * 1024);
    }

    /// A reverse route joins two bridges through a pipe, as `server.rs` does. Both peers read all
    /// the time and send at once.
    #[tokio::test(start_paused = true)]
    async fn both_directions_of_a_reverse_route_move_at_once() {
        use tokio_tungstenite::tungstenite::protocol::Role;
        const EACH_WAY: usize = 1024 * 1024;
        async fn pair() -> (Ws, Ws) {
            let (a, b) = tokio::io::duplex(256 * 1024);
            let (a, b): (Box<dyn Io>, Box<dyn Io>) = (Box::new(a), Box::new(b));
            (
                WebSocketStream::from_raw_socket(a, Role::Server, Some(ws_config())).await,
                WebSocketStream::from_raw_socket(b, Role::Client, Some(ws_config())).await,
            )
        }
        async fn peer(ws: Ws) -> usize {
            let (mut sink, mut frames) = ws.split();
            let send = async {
                for _ in 0..EACH_WAY / (16 * 1024) {
                    sink.send(Message::binary(vec![7u8; 16 * 1024]))
                        .await
                        .unwrap();
                }
            };
            let receive = async {
                let mut got = 0;
                while got < EACH_WAY
                    && let Some(Ok(Message::Binary(bytes))) = frames.next().await
                {
                    got += bytes.len();
                }
                got
            };
            tokio::join!(send, receive).1
        }
        let (browser_side, browser) = pair().await;
        let (agent_side, agent) = pair().await;
        let (near, far) = tokio::io::duplex(FRAME_LIMIT);
        let idle = Duration::from_secs(600);
        tokio::spawn(bridge(browser_side, near, idle));
        tokio::spawn(bridge(agent_side, far, idle));
        let both = async { tokio::join!(peer(browser), peer(agent)) };
        let moved = tokio::time::timeout(Duration::from_secs(300), both).await;
        assert_eq!(moved, Ok((EACH_WAY, EACH_WAY)));
    }

    #[test]
    fn every_platform_names_a_bundle() {
        assert!(!SYSTEM_BUNDLES.is_empty());
    }
}
