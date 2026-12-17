//! `farseed-relay agent`: the outbound reverse connector for a machine behind NAT. It keeps one
//! authenticated control connection to the relay holding its logical target, and for each
//! session the relay offers it connects to its local service first, then opens a data
//! connection signed for that session. SSH runs end to end between the browser and the local
//! sshd, whose host key the browser pins; the connector sees only ciphertext.

use crate::auth::Secret;
use crate::config::Target;
use crate::net::{self, Next, STEP_TIMEOUT, Ws};
use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::rustls::RootCertStore;
use tokio_tungstenite::tungstenite::Message;

pub struct Options {
    /// The relay's public URL, `wss://…/`; also the AUTH's `relay` tag.
    pub relay: String,
    pub secret: Secret,
    pub target: Target,
    pub local: String,
    pub roots: Option<Arc<RootCertStore>>,
}

fn log(line: std::fmt::Arguments) {
    eprintln!("farseed-relay agent: {line}");
}

/// Opens `path` below the relay URL and answers its challenge with an AUTH carrying `purpose`.
async fn authenticate(options: &Options, path: &str, purpose: Vec<&str>) -> Result<Ws, String> {
    let url = format!("{}{path}", options.relay);
    let mut ws = tokio::time::timeout(STEP_TIMEOUT, net::connect(&url, &options.roots))
        .await
        .map_err(|_| "the relay handshake timed out")??;
    let challenge = match tokio::time::timeout(STEP_TIMEOUT, net::next_text(&mut ws)).await {
        Ok(Next::Json(value)) => value["challenge"].as_str().map(str::to_string),
        _ => None,
    }
    .ok_or("the relay sent no challenge")?;
    let auth = options.secret.auth(&options.relay, &challenge, purpose);
    if !net::send_json(&mut ws, auth).await {
        return Err("the relay closed before the AUTH".into());
    }
    match tokio::time::timeout(STEP_TIMEOUT, net::next_text(&mut ws)).await {
        Ok(Next::Json(verdict)) if verdict["ok"] == json!(true) => Ok(ws),
        Ok(Next::Json(_)) => Err("the relay refused authentication".into()),
        _ => Err("the relay sent no verdict".into()),
    }
}

/// Connects locally first, then hands the stream to the relay for session `id`.
async fn session(options: Arc<Options>, id: String) -> Result<(), String> {
    let tcp = tokio::time::timeout(STEP_TIMEOUT, TcpStream::connect(options.local.as_str()))
        .await
        .map_err(|_| "the local service timed out".to_string())?
        .map_err(|e| format!("the local service: {e}"))?;
    let ws = authenticate(
        &options,
        &format!("v1/agent/session/{id}"),
        vec!["session", &id],
    )
    .await?;
    net::bridge(ws, tcp).await;
    Ok(())
}

/// One registration: returns when the control connection ends.
async fn control(options: &Arc<Options>) -> Result<(), String> {
    let port = options.target.port.to_string();
    let mut ws = authenticate(
        options,
        "v1/agent",
        vec!["register", &options.target.host, &port],
    )
    .await?;
    log(format_args!(
        "holding {} for {}",
        options.target, options.local
    ));
    let (failed, mut failures) = mpsc::unbounded_channel::<String>();
    loop {
        tokio::select! {
            frame = ws.next() => match frame {
                Some(Ok(Message::Text(text))) => {
                    let value: Value = serde_json::from_str(text.as_str()).unwrap_or_default();
                    let (Some(id), Some(target)) = (value["open"].as_str(), value["target"].as_str()) else {
                        continue;
                    };
                    if target != options.target.to_string() {
                        let _ = failed.send(id.to_string());
                        continue;
                    }
                    let (options, id, failed) = (options.clone(), id.to_string(), failed.clone());
                    tokio::spawn(async move {
                        if let Err(error) = session(options, id.clone()).await {
                            log(format_args!("session failed: {error}"));
                            let _ = failed.send(id);
                        }
                    });
                }
                Some(Ok(Message::Binary(_))) => return Err("unexpected binary frame".into()),
                Some(Ok(Message::Close(_))) | None => return Ok(()),
                Some(Err(error)) => return Err(error.to_string()),
                Some(Ok(_)) => {}
            },
            Some(id) = failures.recv() => {
                if ws.send(Message::text(json!({"failed": id}).to_string())).await.is_err() {
                    return Err("the control connection closed".into());
                }
            }
        }
    }
}

/// Holds the registration forever, reconnecting with a capped back-off.
pub async fn run(options: Options) {
    let options = Arc::new(options);
    let mut delay = Duration::from_secs(1);
    loop {
        let started = Instant::now();
        match control(&options).await {
            Ok(()) => log(format_args!("the relay closed the control connection")),
            Err(error) => log(format_args!("{error}")),
        }
        if started.elapsed() > Duration::from_secs(60) {
            delay = Duration::from_secs(1);
        }
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(Duration::from_secs(30));
    }
}
