use super::*;
use crate::net::{self, Next, Ws};
use futures_util::{SinkExt, StreamExt};
use tokio::{
    net::TcpStream,
    time::{Instant, sleep, timeout},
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
        if r == Refusal::Pass { "pass" } else { "" },
    )
    .await;
}
async fn bridge(ws: &mut Ws, mut tcp: TcpStream, session: &mut limits::Session<'_>) -> u16 {
    let mut buf = [0; 16384];
    let mut deadline = Instant::now() + timing().session_idle;
    loop {
        let transfer = async {
            tokio::select! {
                read = tcp.read(&mut buf) => {
                    let n = read.map_err(|_| 1011u16)?;
                    if n == 0 { return Err(1000); }
                    session.transfer(n).await;
                    ws.send(Message::binary(buf[..n].to_vec())).await.map_err(|_| 1011u16)?;
                    Ok(true)
                },
                frame = ws.next() => match frame {
                    Some(Ok(Message::Binary(data))) if !data.is_empty() => {
                        session.transfer(data.len()).await;
                        tcp.write_all(&data).await.map_err(|_| 1011u16)?;
                        Ok(true)
                    },
                    Some(Ok(Message::Text(_))) => Err(1002),
                    Some(Ok(Message::Close(_))) => Err(1000),
                    Some(Ok(_)) => Ok(false),
                    _ => Err(1011),
                }
            }
        };
        match tokio::time::timeout_at(deadline, transfer).await {
            Ok(Ok(true)) => deadline = Instant::now() + timing().session_idle,
            Ok(Ok(false)) => {}
            Ok(Err(code)) => return code,
            Err(_) => return 1000,
        }
    }
}
impl<B: Invoices> Paid<B> {
    async fn dial(&self, key: &str, host: &str, port: u16) -> Result<TcpStream, Refusal> {
        if !self.config.allowed_ports.contains(&port) {
            return Err(Refusal::Port);
        }
        let answers = policy::resolve(host, port).await?;
        let mut dial = None;
        std::future::poll_fn(|cx| {
            let mut state = self.state.lock().unwrap();
            state.allowed(key, host, auth::now())?;
            if dial.is_none() {
                let addr = policy::admit(&self.config.inventory_file, &answers)?;
                state.pace.start(host, Instant::now())?;
                dial = Some(Box::pin(TcpStream::connect(addr)));
            }
            dial.as_mut()
                .unwrap()
                .as_mut()
                .poll(cx)
                .map_err(|_| Refusal::Dial)
        })
        .await
    }
    pub(super) async fn terminated(&self, key: &str, host: &str) {
        let mut changes = self.state.lock().unwrap().changes.subscribe();
        loop {
            let now = auth::now();
            let Ok(until) = self.state.lock().unwrap().allowed(key, host, now) else {
                return;
            };
            tokio::select! {
                _=sleep(std::time::Duration::from_secs(until-now))=>return,
                _=changes.changed()=>{}
            }
        }
    }
    pub async fn tunnel(
        &self,
        mut ws: Ws,
        url: &str,
        host: &str,
        port: &str,
        permit: tokio::sync::OwnedSemaphorePermit,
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
            Ok(Next::Json(v)) => v,
            Ok(Next::Binary) => return end(&mut ws, 1002, "").await,
            _ => return refuse(&mut ws, Refusal::Auth).await,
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
        let stop = self.terminated(&key, host);
        let deadline = sleep(timing().dial_timeout);
        let dial = self.dial(&key, host, number);
        tokio::pin!(stop, deadline, dial);
        let tcp = loop {
            tokio::select! { biased;
                _=&mut stop=>return refuse(&mut ws,Refusal::Pass).await,
                _=&mut deadline=>return refuse(&mut ws,Refusal::Dial).await,
                frame=ws.next()=>match frame{
                    Some(Ok(Message::Ping(_)|Message::Pong(_)))=>continue,
                    Some(Ok(Message::Close(_)))=>{let _=ws.flush().await;return},
                    Some(Ok(_))=>return end(&mut ws,1002,"").await,
                    _=>return,
                },
                result=&mut dial=>match result{Ok(tcp)=>break tcp,Err(r)=>return refuse(&mut ws,r).await}
            }
        };
        tokio::select! {biased;
            _=&mut stop=>return refuse(&mut ws,Refusal::Pass).await,
            _=&mut deadline=>return refuse(&mut ws,Refusal::Dial).await,
            sent=net::send_json(&mut ws,json!({"ok":true}))=>if !sent{return}
        }
        drop(permit);
        let (code, reason) = tokio::select! {biased;
            _=&mut stop=>(1008,"pass"),
            code=bridge(&mut ws,tcp,&mut session)=>(code,"")
        };
        end(&mut ws, code, reason).await
    }
}
