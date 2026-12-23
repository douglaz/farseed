//! Transport plumbing shared by the relay and the reverse connector: TLS, the WebSocket limits
//! and the binary bridge.

use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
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

enum Step {
    Data,
    Quiet,
    End(Option<u16>),
}

/// After OK: binary frames carry the stream both ways (`WIR-8`). A text frame closes with 1002
/// and is never forwarded; either end closing ends both. So does `idle` without any data crossing,
/// whether both ends went quiet or one stopped reading.
/// What crossed a bridge, for the relay's audit line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bridged {
    /// Bytes the WebSocket side sent, written to the TCP side.
    pub from_socket: u64,
    /// Bytes read from the TCP side, sent to the WebSocket side.
    pub to_socket: u64,
}

pub async fn bridge(
    mut ws: Ws,
    mut upstream: impl AsyncRead + AsyncWrite + Unpin,
    idle: Duration,
) -> Bridged {
    let mut buffer = vec![0u8; 16 * 1024];
    let mut active = Instant::now();
    let mut bridged = Bridged::default();
    let code = loop {
        let step = async {
            tokio::select! {
                frame = ws.next() => match frame {
                    Some(Ok(Message::Binary(bytes))) => match upstream.write_all(&bytes).await {
                        Ok(()) => {
                            bridged.from_socket += bytes.len() as u64;
                            Step::Data
                        }
                        Err(_) => Step::End(Some(1000)),
                    },
                    Some(Ok(Message::Text(_))) => Step::End(Some(1002)),
                    Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => Step::Quiet,
                    Some(Ok(Message::Close(_))) | None => Step::End(None),
                    Some(Err(_)) => Step::End(Some(1009)),
                },
                read = upstream.read(&mut buffer) => match read {
                    Ok(n) if n > 0 => match ws.send(Message::binary(buffer[..n].to_vec())).await {
                        Ok(()) => {
                            bridged.to_socket += n as u64;
                            Step::Data
                        }
                        Err(_) => Step::End(None),
                    },
                    _ => Step::End(Some(1000)),
                },
            }
        };
        match tokio::time::timeout_at(active + idle, step).await {
            Ok(Step::Data) => active = Instant::now(),
            Ok(Step::Quiet) => {}
            Ok(Step::End(code)) => break code,
            Err(_) => break Some(1000),
        }
    };
    drop(upstream);
    if let Some(code) = code {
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

    #[test]
    fn every_platform_names_a_bundle() {
        assert!(!SYSTEM_BUNDLES.is_empty());
    }
}
