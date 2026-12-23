use super::policy::{Cidr, timing};
use std::net::{IpAddr, SocketAddr};
use tokio::{io::AsyncReadExt, net::TcpStream, time::timeout};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";

pub(crate) async fn visitor(
    tcp: &mut TcpStream,
    peer: SocketAddr,
    fronts: &[Cidr],
) -> Option<IpAddr> {
    timeout(timing().proxy_timeout, async {
        let address = peer.ip().to_canonical();
        if !fronts.iter().any(|net| net.contains(address)) {
            // A direct TLS client starts with a handshake record. Reject plaintext and
            // forwarded headers before they can charge an address's allowance.
            let mut byte = [0];
            return (tcp.peek(&mut byte).await.ok()? == 1 && byte[0] == 22).then_some(address);
        }
        let mut header = [0; 16];
        tcp.read_exact(&mut header).await.ok()?;
        if &header[..12] != SIGNATURE || header[12] != 0x21 {
            return None;
        }
        let len = u16::from_be_bytes([header[14], header[15]]) as usize;
        let mut data = [0; 512];
        if len > data.len() {
            return None;
        }
        let family = header[13];
        if !(family == 0x11 && len >= 12 || family == 0x21 && len >= 36) {
            return None;
        }
        tcp.read_exact(&mut data[..len]).await.ok()?;
        let address = if family == 0x11 {
            IpAddr::from(<[u8; 4]>::try_from(&data[..4]).ok()?)
        } else {
            IpAddr::from(<[u8; 16]>::try_from(&data[..16]).ok()?)
        };
        Some(address.to_canonical())
    })
    .await
    .ok()
    .flatten()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{io::AsyncWriteExt, net::TcpListener};

    async fn address(bytes: &[u8], trusted: bool) -> Option<IpAddr> {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let mut sender = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let (mut tcp, peer) = listener.accept().await.unwrap();
        sender.write_all(bytes).await.unwrap();
        sender.shutdown().await.unwrap();
        let fronts = trusted
            .then(|| peer.ip().to_string() + "/32")
            .map(|range| Cidr::parse(&range).unwrap())
            .into_iter()
            .collect::<Vec<_>>();
        visitor(&mut tcp, peer, &fronts).await
    }

    #[tokio::test]
    async fn only_a_trusted_peer_can_forward_an_address() {
        let mut header = SIGNATURE.to_vec();
        header.extend_from_slice(&[
            0x21, 0x11, 0, 12, 192, 0, 2, 7, 192, 0, 2, 15, 0, 80, 1, 187,
        ]);
        assert_eq!(address(&header, true).await, Some([192, 0, 2, 7].into()));
        assert_eq!(address(&header, false).await, None);
        assert_eq!(address(&[22], true).await, None);
        assert_eq!(
            address(&[22], false).await,
            Some(std::net::Ipv4Addr::LOCALHOST.into())
        );
        header[14] = 255;
        assert_eq!(address(&header, true).await, None);
    }
}
