//! Paid relay lookups go only to the pod's validating resolver.
use super::{Refusal, policy};
use hickory_proto::{
    op::{Edns, Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, RecordType,
        rdata::opt::{EdnsCode, EdnsOption},
    },
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

pub(super) async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, Refusal> {
    resolve_at((Ipv4Addr::LOCALHOST, 1053).into(), host, port).await
}

async fn resolve_at(
    resolver: SocketAddr,
    host: &str,
    port: u16,
) -> Result<Vec<SocketAddr>, Refusal> {
    if !policy::canonical(host) {
        return Err(Refusal::Address);
    }
    if let Ok(ip) = host.parse() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let name = Name::from_ascii(format!("{host}.")).map_err(|_| Refusal::Address)?;
    let (v4, v6) = timeout(Duration::from_secs(3), async {
        tokio::try_join!(
            query(resolver, name.clone(), RecordType::A),
            query(resolver, name, RecordType::AAAA)
        )
    })
    .await
    .map_err(|_| Refusal::ResolverTimeout)??;
    Ok(v4
        .into_iter()
        .chain(v6)
        .map(|ip| (ip, port).into())
        .collect())
}

async fn query(resolver: SocketAddr, name: Name, kind: RecordType) -> Result<Vec<IpAddr>, Refusal> {
    // One query per TCP connection. EDNS carries DNSSEC failures as numeric EDE codes.
    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(name, kind));
    let mut edns = Edns::new();
    edns.set_dnssec_ok(true);
    request.set_edns(edns);
    let bytes = request.to_vec().map_err(|_| Refusal::Lookup)?;
    let unavailable = |_| Refusal::ResolverUnavailable;
    let mut socket = TcpStream::connect(resolver).await.map_err(unavailable)?;
    socket
        .write_u16(bytes.len() as u16)
        .await
        .map_err(unavailable)?;
    socket.write_all(&bytes).await.map_err(unavailable)?;
    let len = socket.read_u16().await.map_err(unavailable)?;
    let mut bytes = vec![0; usize::from(len)];
    socket.read_exact(&mut bytes).await.map_err(unavailable)?;
    let reply = Message::from_vec(&bytes).map_err(|_| Refusal::Lookup)?;
    if reply.metadata.message_type != MessageType::Response
        || reply.metadata.op_code != OpCode::Query
        || reply.metadata.id != request.metadata.id
        || reply.metadata.truncation
        || reply.queries != request.queries
    {
        return Err(Refusal::Lookup);
    }
    if reply.edns.as_ref().is_some_and(|edns| {
        edns.options()
            .get_all(EdnsCode::Unknown(15))
            .iter()
            .any(|option| {
                matches!(option, EdnsOption::Unknown(15, bytes)
                if matches!(bytes.as_slice(), [0, 1 | 2 | 5..=12 | 25 | 27, ..]))
            })
    }) {
        return Err(Refusal::Dnssec);
    }
    if reply.metadata.response_code != ResponseCode::NoError {
        return Err(Refusal::Lookup);
    }
    Ok(reply
        .answers
        .iter()
        .filter_map(|record| match &record.data {
            RData::A(ip) => Some(ip.0.into()),
            RData::AAAA(ip) => Some(ip.0.into()),
            _ => None,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paid::{Paid, auth, policy::Cidr, tests::Lab};
    use hickory_proto::rr::Record;
    use serde_json::json;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn resolver_refusals_and_payment_routes_fail_closed() {
        use crate::paid::Pass;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 1053))
            .await
            .unwrap();
        let upstream = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut wire = vec![0; usize::from(stream.read_u16().await.unwrap())];
                    stream.read_exact(&mut wire).await.unwrap();
                    let query = Message::from_vec(&wire).unwrap();
                    let question = &query.queries[0];
                    let mut reply = Message::response(query.metadata.id, OpCode::Query);
                    reply.add_query(question.clone());
                    match question.name.to_ascii().as_str() {
                        "slow.example." => return tokio::time::sleep(Duration::from_secs(4)).await,
                        "missing.example." => reply.metadata.response_code = ResponseCode::NXDomain,
                        "bogus.example." => {
                            reply.metadata.response_code = ResponseCode::ServFail;
                            let mut edns = Edns::new();
                            edns.options_mut()
                                .insert(EdnsOption::Unknown(15, vec![0, 6]));
                            reply.set_edns(edns);
                        }
                        name if question.query_type() == RecordType::A => {
                            let address = match name {
                                "private.example." => Ipv4Addr::new(10, 0, 0, 1),
                                "payment.example." => Ipv4Addr::new(11, 93, 73, 12),
                                "registered.example." => Ipv4Addr::new(11, 93, 73, 13),
                                _ => panic!("unexpected fixture query"),
                            };
                            reply.add_answer(Record::from_rdata(
                                question.name.clone(),
                                1,
                                RData::A(address.into()),
                            ));
                        }
                        _ => {}
                    }
                    let wire = reply.to_vec().unwrap();
                    stream.write_u16(wire.len() as u16).await.unwrap();
                    stream.write_all(&wire).await.unwrap();
                });
            }
        });
        let mut settings = crate::paid::tests::fixture();
        settings.lnd_host = Ipv4Addr::new(11, 93, 73, 12);
        settings.lnd_service_range = Cidr::parse("11.93.73.0/24").unwrap();
        settings.allowed_ports.extend([53, 10009]);
        let key = auth::Secret::generate();
        let public = key.public_hex();
        let literal = settings.lnd_host.to_string();
        let relay = Paid::load(&settings, Lab::default()).unwrap();
        relay
            .update(&public, |_, _| {
                Ok(Pass {
                    expires: auth::now() + 60,
                    revoked: false,
                    hosts: Default::default(),
                    pending: None,
                    bound_invoice: None,
                })
            })
            .unwrap();
        for (host, reason) in [
            ("missing.example", Refusal::Lookup),
            ("slow.example", Refusal::ResolverTimeout),
            ("bogus.example", Refusal::Dnssec),
            ("private.example", Refusal::Address),
            ("payment.example", Refusal::Address),
            ("registered.example", Refusal::Address),
        ] {
            let event = key.auth(
                "wss://relay.example/",
                "pass-control-v1",
                vec!["pass", "record", host],
            );
            let response = relay
                .action("wss://relay.example/", event, Ipv4Addr::LOCALHOST.into())
                .await
                .unwrap();
            assert_eq!(
                response,
                (403, json!({"status":"refused", "reason":reason.reason()}))
            );
        }
        // Earlier registrations can survive an operator's change to the payment route.
        relay
            .update(&public, |pass, _| {
                let mut pass = pass.unwrap();
                pass.hosts.extend(
                    [literal.as_str(), "payment.example", "registered.example"].map(str::to_owned),
                );
                Ok(pass)
            })
            .unwrap();
        assert_eq!(
            relay.dial(&public, "slow.example", 53).await.unwrap_err(),
            Refusal::Port
        );
        for host in [literal.as_str(), "payment.example", "registered.example"] {
            assert_eq!(
                relay.dial(&public, host, 10009).await.unwrap_err(),
                Refusal::Address
            );
        }
        upstream.abort();
        assert!(upstream.await.unwrap_err().is_cancelled());
        assert_eq!(
            resolve("missing.example", 22).await,
            Err(Refusal::ResolverUnavailable)
        );
        drop(relay);
        std::fs::remove_dir_all(settings.state_dir).unwrap();
    }
}
