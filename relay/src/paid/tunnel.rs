use super::*;
use crate::net::{self, Ws};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    net::TcpStream,
    time::{Instant, MissedTickBehavior, interval_at, sleep, timeout, timeout_at},
};
use tokio_tungstenite::tungstenite::{Message, protocol::CloseFrame};

async fn end(ws: &mut Ws, code: u16, reason: &'static str) {
    let frame = CloseFrame {
        code: code.into(),
        reason: reason.into(),
    };
    let _ = timeout(net::STEP_TIMEOUT, ws.send(Message::Close(Some(frame)))).await;
}
async fn refuse(ws: &mut Ws, r: Refusal) {
    net::send_json(ws, json!({"ok":false,"reason":r.reason()})).await;
    end(
        ws,
        if r == Refusal::Dial { 1011 } else { 1008 },
        match r {
            Refusal::Pass => "pass",
            Refusal::Destination => "destination",
            _ => "",
        },
    )
    .await;
}
enum Ending {
    ReplyToClose,
    Close(u16, &'static str),
    Disconnect,
}

async fn finish(ws: &mut Ws, ending: Ending, payload_pending: bool) {
    // A canceled WebSocket send can leave payload in tungstenite or TLS.
    // Any further write, even a policy Close, could flush that payload.
    if payload_pending {
        return;
    }
    match ending {
        Ending::ReplyToClose => {
            let _ = timeout(net::STEP_TIMEOUT, ws.flush()).await;
        }
        Ending::Close(code, reason) => end(ws, code, reason).await,
        Ending::Disconnect => {}
    }
}

async fn bridge(
    ws: &mut Ws,
    mut tcp: impl Io,
    session: &mut limits::Session<'_>,
    payload_pending: &mut bool,
) -> Ending {
    let mut buf = [0; 16384];
    let mut deadline = Instant::now() + timing().peer_timeout;
    let mut ping = interval_at(Instant::now() + timing().peer_ping, timing().peer_ping);
    ping.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        let until = deadline;
        let step = async {
            tokio::select! {
                read = tcp.read(&mut buf) => {
                    let n = read.map_err(|_| Ending::Close(1011, ""))?;
                    if n == 0 { return Err(Ending::Close(1000, "")); }
                    session.transfer(n).await;
                    *payload_pending = true;
                    ws.send(Message::binary(buf[..n].to_vec())).await.map_err(|_| Ending::Disconnect)?;
                    *payload_pending = false;
                },
                frame = ws.next() => {
                    if matches!(frame, Some(Ok(_))) {
                        deadline = Instant::now() + timing().peer_timeout;
                    }
                    match frame {
                        Some(Ok(Message::Binary(data))) if !data.is_empty() => {
                            session.transfer(data.len()).await;
                            tcp.write_all(&data).await.map_err(|_| Ending::Close(1011, ""))?;
                        }
                        Some(Ok(Message::Text(_))) => return Err(Ending::Close(1002, "")),
                        Some(Ok(Message::Close(_))) => return Err(Ending::ReplyToClose),
                        Some(Ok(_)) => {}
                        _ => return Err(Ending::Disconnect),
                    }
                },
                _ = ping.tick() => {
                    ws.send(Message::Ping(Default::default())).await.map_err(|_| Ending::Disconnect)?;
                }
            }
            Ok(())
        };
        match timeout_at(until, step).await {
            Ok(Ok(())) => {}
            Ok(Err(ending)) => return ending,
            Err(_) => return Ending::Close(1001, ""),
        }
    }
}
impl<B: Invoices> Paid<B> {
    pub(super) async fn dial(
        &self,
        key: &str,
        host: &str,
        port: u16,
    ) -> Result<(TcpStream, IpAddr), Refusal> {
        if port == 53 || !self.config.allowed_ports.contains(&port) {
            return Err(Refusal::Port);
        }
        let answers = dns::resolve(host, port).await?;
        let mut dial = None;
        std::future::poll_fn(|cx| {
            let mut state = self.state.lock().unwrap();
            self.allowed(&state, key, host, None, auth::now())?;
            if dial.is_none() {
                let addr = self.config.admit(&answers)?;
                if answers
                    .iter()
                    .any(|a| state.blocked.contains(&a.ip().to_string()))
                {
                    return std::task::Poll::Ready(Err(Refusal::Address));
                }
                state.pace.start(host, Instant::now())?;
                dial = Some((Box::pin(TcpStream::connect(addr)), addr.ip()));
            } else if let Some((_, address)) = &dial
                && state.blocked.contains(&address.to_string())
            {
                return std::task::Poll::Ready(Err(Refusal::Address));
            }
            let (connect, address) = dial.as_mut().unwrap();
            connect
                .as_mut()
                .poll(cx)
                .map_ok(|tcp| (tcp, *address))
                .map_err(|_| Refusal::Dial)
        })
        .await
    }
    fn allowed(
        &self,
        state: &State,
        key: &str,
        host: &str,
        address: Option<IpAddr>,
        now: u64,
    ) -> Result<u64, Refusal> {
        if self.wrong_node() {
            return Err(Refusal::Pass);
        }
        let expires = state.allowed(key, host, now).map_err(|reason| {
            if reason == Refusal::Address {
                Refusal::Destination
            } else {
                reason
            }
        })?;
        if address.is_some_and(|ip| state.blocked.contains(&ip.to_string())) {
            return Err(Refusal::Destination);
        }
        Ok(expires)
    }

    pub(super) async fn terminated(
        &self,
        key: &str,
        host: &str,
        address: Option<IpAddr>,
    ) -> Refusal {
        let mut changes = self.state.lock().unwrap().changes.subscribe();
        loop {
            let now = auth::now();
            let until = {
                let state = self.state.lock().unwrap();
                match self.allowed(&state, key, host, address, now) {
                    Ok(until) => until,
                    Err(reason) => return reason,
                }
            };
            tokio::select! {
                _ = sleep(std::time::Duration::from_secs(until - now)) => return Refusal::Pass,
                _ = changes.changed() => {}
            }
        }
    }
    pub async fn tunnel(
        &self,
        mut ws: Ws,
        url: &str,
        host: &str,
        port: &str,
        permit: (tokio::sync::OwnedSemaphorePermit, Guest),
    ) {
        let Ok(number) = port.parse::<u16>() else {
            return end(&mut ws, 1008, "").await;
        };
        if !policy::canonical(host) || number == 0 || number.to_string() != port {
            return end(&mut ws, 1008, "").await;
        }
        let challenge = auth::challenge();
        if !net::send_json(&mut ws, json!({"challenge":challenge,"relay":url})).await {
            return;
        }
        let event = match timeout(timing().auth_timeout, async {
            loop {
                match ws.next().await {
                    Some(Ok(Message::Text(text))) => {
                        break Ok(serde_json::from_str(text.as_str()).unwrap_or(Value::Null));
                    }
                    Some(Ok(Message::Binary(_))) => break Err(Ending::Close(1002, "")),
                    Some(Ok(Message::Close(_))) => break Err(Ending::ReplyToClose),
                    Some(Ok(_)) => {}
                    _ => break Err(Ending::Disconnect),
                }
            }
        })
        .await
        {
            Ok(Ok(event)) => event,
            Ok(Err(ending)) => return finish(&mut ws, ending, false).await,
            Err(_) => return refuse(&mut ws, Refusal::Auth).await,
        };
        let Ok(key) = auth::verify(
            &event,
            url,
            &challenge,
            timing().auth_skew.as_secs(),
            "destination",
        ) else {
            return refuse(&mut ws, Refusal::Auth).await;
        };
        if event["tags"]
            .as_array()
            .is_none_or(|tags| !tags.contains(&json!(["destination", host, port])))
        {
            return refuse(&mut ws, Refusal::Auth).await;
        }
        let admitted = self.state.lock().unwrap().allowed(&key, host, auth::now());
        if let Err(r) = admitted {
            return refuse(&mut ws, r).await;
        }
        let Ok(mut session) = self.limits.session(&key) else {
            return refuse(&mut ws, Refusal::Pace).await;
        };
        let stop = self.terminated(&key, host, None);
        let deadline = sleep(timing().dial_timeout);
        let dial = self.dial(&key, host, number);
        tokio::pin!(stop, deadline, dial);
        let (tcp, address) = loop {
            tokio::select! { biased;
                reason=&mut stop=>return refuse(&mut ws,reason).await,
                _=&mut deadline=>return refuse(&mut ws,Refusal::Dial).await,
                frame=ws.next()=>match frame{
                    Some(Ok(Message::Ping(_)|Message::Pong(_)))=>continue,
                    Some(Ok(Message::Close(_)))=>return finish(&mut ws, Ending::ReplyToClose, false).await,
                    Some(Ok(_))=>return end(&mut ws,1002,"").await,
                    _=>return,
                },
                result=&mut dial=>match result{Ok(tcp)=>break tcp,Err(r)=>return refuse(&mut ws,r).await}
            }
        };
        let checked = || {
            let state = self.state.lock().unwrap();
            self.allowed(&state, &key, host, Some(address), auth::now())
                .map(|_| state)
        };
        let mut ok_started = false;
        let admission = {
            let ok = net::send_json(&mut ws, json!({"ok":true}));
            tokio::pin!(ok);
            let send = std::future::poll_fn(|cx| {
                let _state = match checked() {
                    Ok(state) => state,
                    Err(reason) => return std::task::Poll::Ready(Err(reason)),
                };
                ok_started = true;
                ok.as_mut().poll(cx).map(Ok)
            });
            let stop = self.terminated(&key, host, Some(address));
            tokio::select! { biased;
                reason = stop => Err(reason),
                _ = &mut deadline => Err(Refusal::Dial),
                result = send => result,
            }
        };
        match admission {
            Ok(true) => {}
            Err(reason) if !ok_started => {
                drop(tcp);
                return refuse(&mut ws, reason).await;
            }
            _ => return,
        }
        drop(permit);
        self.forward(ws, tcp, &mut session, (&key, host, address))
            .await;
    }

    async fn forward(
        &self,
        mut ws: Ws,
        tcp: impl Io,
        session: &mut limits::Session<'_>,
        (key, host, address): (&str, &str, IpAddr),
    ) {
        let mut payload_pending = false;
        let ending = {
            let bridge = bridge(&mut ws, tcp, session, &mut payload_pending);
            tokio::pin!(bridge);
            let forward = std::future::poll_fn(|cx| {
                let state = self.state.lock().unwrap();
                if let Err(reason) = self.allowed(&state, key, host, Some(address), auth::now()) {
                    return std::task::Poll::Ready(policy_close(reason));
                }
                bridge.as_mut().poll(cx)
            });
            tokio::select! { biased;
                reason = self.terminated(key, host, Some(address)) => policy_close(reason),
                ending = forward => ending,
            }
        };
        finish(&mut ws, ending, payload_pending).await
    }
}

fn policy_close(reason: Refusal) -> Ending {
    Ending::Close(
        1008,
        if reason == Refusal::Destination {
            "destination"
        } else {
            "pass"
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paid::tests::{Lab, fixture};
    use std::time::Duration;
    use tokio::io::{DuplexStream, duplex};
    use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};

    const HOST: &str = "192.0.2.1";

    async fn ws(io: DuplexStream, role: Role) -> Ws {
        WebSocketStream::from_raw_socket(Box::new(io) as Box<dyn Io>, role, Some(net::ws_config()))
            .await
    }

    #[tokio::test(start_paused = true)]
    async fn close_replies_and_quiet_transport_liveness() {
        for frame in [
            None,
            Some(CloseFrame {
                code: 1000.into(),
                reason: "done".into(),
            }),
        ] {
            let (relay, client) = duplex(1024);
            let (tcp, mut destination) = duplex(1024);
            let mut server = ws(relay, Role::Server).await;
            let mut client = ws(client, Role::Client).await;
            let task = tokio::spawn(async move {
                let limits = limits::Limits::new();
                let mut session = limits.session("key").unwrap();
                let mut pending = false;
                let ending = bridge(&mut server, tcp, &mut session, &mut pending).await;
                finish(&mut server, ending, pending).await;
            });
            for _ in 0..5 {
                let message = client.next().await.unwrap().unwrap();
                assert!(matches!(message, Message::Ping(_)));
                client.flush().await.unwrap();
            }
            client
                .send(Message::binary(b"after 150 quiet seconds".to_vec()))
                .await
                .unwrap();
            let mut bytes = [0; 23];
            destination.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"after 150 quiet seconds");
            client.send(Message::Close(frame.clone())).await.unwrap();
            assert_eq!(client.next().await.unwrap().unwrap(), Message::Close(frame));
            task.await.unwrap();
        }

        let (relay, mut dead_peer) = duplex(1024);
        let (tcp, _destination) = duplex(1024);
        let mut server = ws(relay, Role::Server).await;
        let limits = limits::Limits::new();
        let mut session = limits.session("key").unwrap();
        let mut pending = false;
        let start = Instant::now();
        let ending = bridge(&mut server, tcp, &mut session, &mut pending).await;
        assert!(matches!(ending, Ending::Close(1001, "")));
        assert_eq!(start.elapsed(), timing().peer_timeout);
        finish(&mut server, ending, pending).await;
        drop(server);
        let mut bytes = Vec::new();
        dead_peer.read_to_end(&mut bytes).await.unwrap();
        assert!(bytes.starts_with(&[0x89, 0]));
        assert!(bytes.ends_with(&[0x88, 2, 3, 233]));
    }

    #[tokio::test]
    async fn policy_termination_drops_payload_waiting_in_the_websocket() {
        for block in [false, true] {
            let cfg = fixture();
            let paid = std::sync::Arc::new(Paid::load(&cfg, Lab::default()).unwrap());
            let key = auth::Secret::generate().public_hex();
            paid.update(&key, |_, _| {
                Ok(Pass {
                    expires: auth::now() + 60,
                    revoked: false,
                    hosts: BTreeSet::from([HOST.into()]),
                    pending: None,
                    bound_invoice: None,
                    purchase_started: false,
                })
            })
            .unwrap();
            // One byte can enter the transport. The rest is still in tungstenite.
            let (relay, mut client) = duplex(1);
            let (tcp, mut destination) = duplex(1024);
            let task = tokio::spawn({
                let paid = paid.clone();
                let key = key.clone();
                async move {
                    let mut session = paid.limits.session(&key).unwrap();
                    paid.forward(
                        ws(relay, Role::Server).await,
                        tcp,
                        &mut session,
                        (&key, HOST, HOST.parse().unwrap()),
                    )
                    .await;
                }
            });
            destination.write_all(b"queued payload").await.unwrap();
            let first = timeout(Duration::from_secs(1), client.read_u8())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(first, 0x82);
            // The first read only wakes the relay. Change policy before it polls the write again.
            if block {
                paid.administer(ledger::Admin::Block(HOST.into())).unwrap();
            } else {
                paid.revoke(&key).unwrap();
            }
            let mut remaining = Vec::new();
            timeout(Duration::from_secs(1), client.read_to_end(&mut remaining))
                .await
                .unwrap()
                .unwrap();
            assert!(remaining.is_empty());
            task.await.unwrap();
        }
    }
}
