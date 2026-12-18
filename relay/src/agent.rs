//! `farseed-relay agent`: the outbound reverse connector for a machine behind NAT. It keeps one
//! authenticated control connection to the relay holding its logical target, and for each
//! session the relay offers it connects to its local service first, then opens a data
//! connection signed for that session. SSH runs end to end between the browser and the local
//! sshd, whose host key the browser pins; the connector sees only ciphertext.

use crate::auth::Secret;
use crate::config::{MAX_IDLE, Target};
use crate::net::{self, Next, SILENCE_LIMIT, STEP_TIMEOUT, Ws};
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
        Ok(Next::Json(verdict)) => Err(refused(verdict["reason"].as_str(), options)),
        _ => Err("the relay sent no verdict".into()),
    }
}

/// What the operator can do about the relay's refusal. Only known reasons are repeated.
fn refused(reason: Option<&str>, options: &Options) -> String {
    let target = &options.target;
    match reason {
        Some("auth") => format!(
            "the relay refused the signature: check this machine's clock, and that --relay equals the relay's url {}",
            options.relay
        ),
        Some("pass") => format!(
            "the relay does not know this key: add {} with target {target} under [[agent]] in relay.toml and restart the relay",
            options.secret.public_hex()
        ),
        Some("destination") => format!(
            "the relay does not let this key hold {target}: add it to the key's [[agent]] targets in relay.toml and restart the relay"
        ),
        _ => "the relay refused authentication".into(),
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
    // The relay closes idle sessions on its own schedule; this bound covers a relay that vanished.
    net::bridge(ws, tcp, MAX_IDLE).await;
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
    hold_registration(options, &mut ws).await
}

async fn hold_registration(options: &Arc<Options>, ws: &mut Ws) -> Result<(), String> {
    let (failed, mut failures) = mpsc::unbounded_channel::<String>();
    let silence = tokio::time::sleep(SILENCE_LIMIT);
    tokio::pin!(silence);
    loop {
        tokio::select! {
            _ = &mut silence => return Err("the relay went silent".into()),
            frame = ws.next() => {
                silence.as_mut().reset(tokio::time::Instant::now() + SILENCE_LIMIT);
                match frame {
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
                    Some(Err(_)) => return Err("lost the connection to the relay; reconnecting".into()),
                    Some(Ok(_)) => {}
                }
            },
            Some(id) = failures.recv() => {
                match tokio::time::timeout_at(
                    silence.deadline(),
                    ws.send(Message::text(json!({"failed": id}).to_string())),
                ).await {
                    Ok(Ok(())) => {},
                    Ok(Err(_)) => return Err("the control connection closed".into()),
                    Err(_) => return Err("the relay went silent".into()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::FutureExt;
    use tokio_tungstenite::tungstenite::protocol::Role;

    #[tokio::test(start_paused = true)]
    async fn frozen_relay_times_out_even_while_a_control_write_is_blocked() {
        let options = Arc::new(Options {
            relay: "wss://relay.example.org/".into(),
            secret: Secret::generate(),
            target: Target::parse("home-lab:22").unwrap(),
            local: "127.0.0.1:22".into(),
            roots: None,
        });
        let (near, far) = tokio::io::duplex(8);
        let mut ws = Ws::from_raw_socket(Box::new(near), Role::Client, None).await;
        let mut relay = Ws::from_raw_socket(Box::new(far), Role::Server, None).await;
        let held = hold_registration(&options, &mut ws);
        tokio::pin!(held);
        assert!(held.as_mut().now_or_never().is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        // An open for another target queues a failure report. Stop reading at the relay.
        tokio::select! {
            sent = relay.send(Message::text(r#"{"open":"fixture","target":"other:22"}"#)) => sent.unwrap(),
            result = &mut held => panic!("control ended before the deadline: {result:?}"),
        }
        assert!(held.as_mut().now_or_never().is_none());
        tokio::time::advance(Duration::from_secs(64)).await;
        assert!(held.as_mut().now_or_never().is_none());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(
            held.now_or_never(),
            Some(Err("the relay went silent".into()))
        );
    }
}
