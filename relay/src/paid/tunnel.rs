use super::*;
use crate::net::{self, Next, Ws};
use futures_util::{SinkExt, StreamExt};
use std::{task::Poll, time::Duration};
use tokio::{
    net::TcpStream,
    time::{Instant, sleep, timeout},
};
use tokio_tungstenite::tungstenite::{Message, protocol::CloseFrame};

pub(crate) fn transport(tcp: TcpStream) -> std::io::Result<impl Io> {
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(90))
        .with_interval(Duration::from_secs(15))
        .with_retries(6);
    socket2::SockRef::from(&tcp).set_tcp_keepalive(&keepalive)?;
    Ok(limit_writes(tcp))
}

// Below TLS so each short socket write resets the stall bound.
fn limit_writes(io: impl Io) -> impl Io {
    let mut writer = tokio_io_timeout::TimeoutWriter::new(io);
    writer.set_timeout(Some(timing().write_stall));
    Box::pin(writer)
}

async fn end(ws: &mut Ws, code: u16, reason: &'static str) {
    let frame = CloseFrame {
        code: code.into(),
        reason: reason.into(),
    };
    let _ = timeout(net::STEP_TIMEOUT, ws.send(Message::Close(Some(frame)))).await;
}
pub(super) async fn refuse(ws: &mut Ws, r: Refusal) {
    net::send_json(ws, json!({"ok":false,"reason":r.tunnel_reason()})).await;
    let code = if r == Refusal::Dial { 1011 } else { 1008 };
    let reason = match r {
        Refusal::Pass | Refusal::Destination => r.reason(),
        _ => "",
    };
    end(ws, code, reason).await;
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
    loop {
        tokio::select! {
            read = tcp.read(&mut buf) => match read {
                Ok(0) => return Ending::Close(1000, ""),
                Err(_) => return Ending::Close(1011, ""),
                Ok(n) => {
                    session.transfer(n).await;
                    *payload_pending = true;
                    if ws.send(Message::binary(buf[..n].to_vec())).await.is_err() {
                        return Ending::Disconnect;
                    }
                    *payload_pending = false;
                }
            },
            frame = ws.next() => match frame {
                Some(Ok(Message::Binary(data))) if !data.is_empty() => {
                    session.transfer(data.len()).await;
                    if tcp.write_all(&data).await.is_err() { return Ending::Close(1011, ""); }
                }
                Some(Ok(Message::Text(_))) => return Ending::Close(1002, ""),
                Some(Ok(Message::Close(_))) => return Ending::ReplyToClose,
                Some(Ok(_)) => {}
                _ => return Ending::Disconnect,
            }
        }
    }
}

// Poll input before each attempt to flush OK. Once output has started,
// dropping the stream is the only way to avoid flushing a partial OK.
fn poll_ok(
    ws: &mut Ws,
    started: &mut bool,
    cx: &mut std::task::Context<'_>,
) -> Poll<Result<(), Ending>> {
    while let Poll::Ready(frame) = ws.poll_next_unpin(cx) {
        match frame {
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(Message::Close(_))) => return Poll::Ready(Err(Ending::ReplyToClose)),
            Some(Ok(_)) => return Poll::Ready(Err(Ending::Close(1002, ""))),
            _ => return Poll::Ready(Err(Ending::Disconnect)),
        }
    }
    if !*started {
        std::task::ready!(ws.poll_ready_unpin(cx)).map_err(|_| Ending::Disconnect)?;
        *started = true;
        ws.start_send_unpin(Message::text(r#"{"ok":true}"#))
            .map_err(|_| Ending::Disconnect)?;
    }
    ws.poll_flush_unpin(cx).map_err(|_| Ending::Disconnect)
}

impl<B: Invoices> Paid<B> {
    fn covers(&self, port: u16) -> bool {
        port != 53 && self.config.allowed_ports.contains(&port)
    }

    pub(super) async fn dial(
        &self,
        key: &str,
        host: &str,
        port: u16,
    ) -> Result<(TcpStream, IpAddr), Refusal> {
        if !self.covers(port) {
            return Err(Refusal::Port);
        }
        let answers = dns::resolve(host, port).await?;
        let addr = self.config.admit(&answers)?;
        let connect = TcpStream::connect(addr);
        tokio::pin!(connect);
        let mut started = false;
        std::future::poll_fn(|cx| {
            let mut state = self.state.lock().unwrap();
            self.allowed(&state, key, host, None, auth::now())?;
            if answers
                .iter()
                .any(|a| state.blocked.contains(&a.ip().to_string()))
            {
                return Poll::Ready(Err(Refusal::Address));
            }
            if !started {
                state.pace.start(key, host, addr.ip(), Instant::now())?;
                started = true;
            }
            connect
                .as_mut()
                .poll(cx)
                .map_ok(|tcp| (tcp, addr.ip()))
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
        if address.is_some_and(|ip| state.blocked.contains(&ip.to_string())) {
            return Err(Refusal::Destination);
        }
        match state.allowed(key, host, now) {
            Err(Refusal::Address) => Err(Refusal::Destination),
            result => result,
        }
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
        let event = match timeout(timing().auth_timeout, net::next_text(&mut ws)).await {
            Ok(Next::Json(event)) => event,
            Ok(Next::Binary) => return end(&mut ws, 1002, "").await,
            Ok(Next::Ended) => return finish(&mut ws, Ending::ReplyToClose, false).await,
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
        if auth::purpose_tag(&event, "destination")
            .is_none_or(|tag| tag != ["destination", host, port])
        {
            return refuse(&mut ws, Refusal::Auth).await;
        }
        let admitted = self.state.lock().unwrap().allowed(&key, host, auth::now());
        if let Err(r) = admitted {
            return refuse(&mut ws, r).await;
        }
        // Before the session limit, so a busy pass is not told to try an uncovered port again.
        if !self.covers(number) {
            return refuse(&mut ws, Refusal::Port).await;
        }
        let Ok(mut session) = self.limits.session(&key) else {
            return refuse(&mut ws, Refusal::Pace).await;
        };
        let deadline = sleep(timing().dial_timeout);
        tokio::pin!(deadline);
        let (tcp, address) = tokio::select! { biased;
            reason = self.terminated(&key,host,None) => return refuse(&mut ws,reason).await,
            _ = &mut deadline => return refuse(&mut ws,Refusal::Dial).await,
            frame = net::next_text(&mut ws) => match frame {
                Next::Ended => return finish(&mut ws, Ending::ReplyToClose, false).await,
                _ => return end(&mut ws,1002,"").await,
            },
            result = self.dial(&key,host,number) => match result {
                Ok(pair) => pair,
                Err(r) => return refuse(&mut ws,r).await,
            }
        };
        let Ok(tcp) = transport(tcp) else {
            return refuse(&mut ws, Refusal::Dial).await;
        };
        let mut started = false;
        let send = std::future::poll_fn(|cx| {
            let state = self.state.lock().unwrap();
            self.allowed(&state, &key, host, Some(address), auth::now())?;
            poll_ok(&mut ws, &mut started, cx).map(Ok)
        });
        let admission = tokio::select! { biased;
            reason = self.terminated(&key, host, Some(address)) => Err(reason),
            _ = &mut deadline => Err(Refusal::Dial),
            result = send => result,
        };
        match admission {
            Ok(Ok(())) => {}
            _ if started => return,
            Ok(Err(end)) => return finish(&mut ws, end, false).await,
            Err(reason) => return refuse(&mut ws, reason).await,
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
    Ending::Close(1008, reason.reason())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paid::tests::{Lab, fixture};
    use tokio::io::{DuplexStream, duplex};
    use tokio_tungstenite::{WebSocketStream, tungstenite::protocol::Role};

    const HOST: &str = "192.0.2.1";

    async fn ws(io: DuplexStream, role: Role) -> Ws {
        WebSocketStream::from_raw_socket(
            Box::new(limit_writes(io)) as Box<dyn Io>,
            role,
            Some(net::ws_config()),
        )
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
                let ending =
                    bridge(&mut server, limit_writes(tcp), &mut session, &mut pending).await;
                finish(&mut server, ending, pending).await;
            });
            sleep(Duration::from_secs(600)).await;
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
    }

    #[tokio::test(start_paused = true)]
    async fn writes_require_progress_even_if_the_client_disappears() {
        for stalled_client in [true, false] {
            let (relay, client) = duplex(32);
            let (tcp, mut destination) = duplex(1);
            let mut server = ws(relay, Role::Server).await;
            let mut client = ws(client, Role::Client).await;
            let limits = limits::Limits::new();
            let mut session = limits.session("key").unwrap();
            let mut pending = false;
            let task = async {
                let ending =
                    bridge(&mut server, limit_writes(tcp), &mut session, &mut pending).await;
                assert!(matches!(
                    ending,
                    Ending::Disconnect | Ending::Close(1011, "")
                ));
            };
            let peer = async {
                if stalled_client {
                    let _ = destination.write_all(&[1; 256]).await;
                } else {
                    client.send(Message::binary(vec![2; 8])).await.unwrap();
                    assert_eq!(destination.read_u8().await.unwrap(), 2);
                    drop(client);
                }
            };
            timeout(Duration::from_secs(75), async {
                tokio::join!(task, peer);
            })
            .await
            .unwrap();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_progress_survives_and_eof_drains() {
        let (relay, client) = duplex(2);
        let (tcp, mut destination) = duplex(1);
        let mut server = ws(relay, Role::Server).await;
        let mut client = ws(client, Role::Client).await;
        let limits = limits::Limits::new();
        let mut session = limits.session("key").unwrap();
        let mut pending = false;
        let task = async {
            let ending = bridge(&mut server, limit_writes(tcp), &mut session, &mut pending).await;
            finish(&mut server, ending, pending).await;
        };
        let peers = async {
            client
                .send(Message::binary(b"slow".to_vec()))
                .await
                .unwrap();
            for b in b"slow" {
                sleep(timing().write_stall / 2).await;
                assert_eq!(destination.read_u8().await.unwrap(), *b);
            }
            destination.write_all(b"x").await.unwrap();
            destination.shutdown().await.unwrap();
            assert_eq!(
                client.next().await.unwrap().unwrap(),
                Message::binary(vec![b'x'])
            );
            let Message::Close(Some(close)) = client.next().await.unwrap().unwrap() else {
                panic!()
            };
            assert_eq!(u16::from(close.code), 1000);
        };
        tokio::join!(task, peers);
    }

    #[tokio::test]
    async fn early_data_or_close_interrupts_a_partial_ok() {
        for frame in [Message::binary(vec![1]), Message::Close(None)] {
            let (socket, peer) = duplex(8);
            let mut server = ws(socket, Role::Server).await;
            let mut client = ws(peer, Role::Client).await;
            let mut started = false;
            let send = std::future::poll_fn(|cx| poll_ok(&mut server, &mut started, cx));
            tokio::pin!(send);
            assert!(futures_util::FutureExt::now_or_never(send.as_mut()).is_none());
            client.send(frame.clone()).await.unwrap();
            match frame {
                Message::Close(_) => assert!(matches!(send.await, Err(Ending::ReplyToClose))),
                _ => assert!(matches!(send.await, Err(Ending::Close(1002, "")))),
            }
            assert!(started);
        }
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
