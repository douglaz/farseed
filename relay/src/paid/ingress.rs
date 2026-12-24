use super::policy::Cidr;
use std::net::{IpAddr, Ipv6Addr};
use tokio::{io::AsyncReadExt, net::TcpStream};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const SHARED_VISITOR: IpAddr = IpAddr::V6(Ipv6Addr::UNSPECIFIED);

pub(super) fn from_front(address: IpAddr, fronts: &[Cidr]) -> bool {
    fronts.iter().any(|network| network.contains(address))
}

pub(super) async fn forwarded(tcp: &mut TcpStream, fronts: &[Cidr]) -> Option<IpAddr> {
    let mut header = [0; 16];
    tcp.read_exact(&mut header).await.ok()?;
    if &header[..12] != SIGNATURE {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([header[14], header[15]]));
    let mut data = [0; 512];
    let body = data.get_mut(..len)?;
    let address_len = match (header[12], header[13]) {
        (0x20, 0x00) => 0, // LOCAL/UNSPEC, for the front's own TLS health probe
        (0x21, 0x11) => 12,
        (0x21, 0x21) => 36,
        _ => return None,
    };
    if len < address_len {
        return None;
    }
    tcp.read_exact(body).await.ok()?;
    let address = match address_len {
        12 => IpAddr::from(<[u8; 4]>::try_from(&body[..4]).ok()?),
        36 => IpAddr::from(<[u8; 16]>::try_from(&body[..16]).ok()?),
        _ => SHARED_VISITOR,
    }
    .to_canonical();
    let mut tlvs = &body[address_len..];
    while !tlvs.is_empty() {
        let [_, high, low, value @ ..] = tlvs else {
            return None;
        };
        tlvs = value.get(usize::from(u16::from_be_bytes([*high, *low]))..)?;
    }
    // An absent or front-local source shares one quota even across front pods.
    Some(if address.is_unspecified() || from_front(address, fronts) {
        SHARED_VISITOR
    } else {
        address
    })
}

pub(super) async fn tls_starts(tcp: &TcpStream) -> bool {
    let mut byte = [0];
    matches!(tcp.peek(&mut byte).await, Ok(1)) && byte[0] == 22
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::paid::policy::timing;
    use std::net::Ipv4Addr;
    use tokio::{
        io::AsyncWriteExt,
        net::TcpListener,
        time::{sleep, timeout},
    };

    fn header(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
        let mut bytes = SIGNATURE.to_vec();
        bytes.extend_from_slice(&[command, family]);
        bytes.extend_from_slice(&(body.len() as u16).to_be_bytes());
        bytes.extend_from_slice(body);
        bytes
    }

    async fn sockets() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let sender = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (sender, listener.accept().await.unwrap().0)
    }

    async fn address(bytes: &[u8]) -> Option<IpAddr> {
        let (mut sender, mut receiver) = sockets().await;
        sender.write_all(bytes).await.unwrap();
        sender.shutdown().await.unwrap();
        forwarded(&mut receiver, &[Cidr::parse("192.0.2.0/24").unwrap()]).await
    }

    #[tokio::test]
    async fn validates_addresses_commands_and_tlv_lengths() {
        let v4 = [198, 51, 100, 7, 192, 0, 2, 15, 0, 80, 1, 187];
        assert_eq!(
            address(&header(0x21, 0x11, &v4)).await,
            Some([198, 51, 100, 7].into())
        );
        let v6: Ipv6Addr = "2001:db8::7".parse().unwrap();
        let mut body = [0; 36];
        body[..16].copy_from_slice(&v6.octets());
        assert_eq!(address(&header(0x21, 0x21, &body)).await, Some(v6.into()));
        body[..16].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 99).to_ipv6_mapped().octets());
        assert_eq!(
            address(&header(0x21, 0x21, &body)).await,
            Some(SHARED_VISITOR)
        );
        assert_eq!(address(&header(0x20, 0, &[])).await, Some(SHARED_VISITOR));
        assert_eq!(address(&header(0x21, 0x31, &[0; 216])).await, None);
        let mut body = v4.to_vec();
        body.extend_from_slice(&[0xe0, 0, 2, 0xab, 0xcd]);
        assert_eq!(
            address(&header(0x21, 0x11, &body)).await,
            Some([198, 51, 100, 7].into())
        );
        let valid = header(0x21, 0x11, &body);
        assert_eq!(address(&valid[..valid.len() - 1]).await, None);
        assert_eq!(address(&valid[..15]).await, None);
        body.pop();
        assert_eq!(address(&header(0x21, 0x11, &body)).await, None);
        assert_eq!(address(&header(0x20, 0, &[1])).await, None);
        assert_eq!(address(&header(0x20, 0, &[0; 513])).await, None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_front_cannot_extend_the_header_deadline_by_sending_it_slowly() {
        let (mut sender, mut receiver) = sockets().await;
        let partial = tokio::spawn(async move {
            sender.write_all(SIGNATURE).await.unwrap();
            sleep(timing().proxy_timeout * 2).await;
            sender
        });
        assert!(
            timeout(timing().proxy_timeout, forwarded(&mut receiver, &[]))
                .await
                .is_err()
        );
        partial.abort();
    }
}
