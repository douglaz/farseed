//! Unary LND gRPC with a pinned peer and one verified node per connection.
use super::{Settings, auth, timing};
use prost::{Message, bytes::Bytes};
use std::{io::Read, sync::Arc};
use tokio::time::timeout;
use tokio_rustls::{
    TlsConnector,
    rustls::{
        CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme,
        client::{
            Resumption,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            verify_server_name,
        },
        crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature},
        pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject},
        server::ParsedCertificate,
    },
};

pub trait Invoices: Send + Sync {
    async fn verify(&self) -> Result<(), InvoiceError>;
    async fn issue(&self, sats: u64) -> Result<(String, String), InvoiceError>;
    async fn settlement(&self, hash: &str, sats: u64) -> Result<Option<u64>, InvoiceError>;
}
// LND's default self-signed server certificate has CA:TRUE. Trust the
// configured certificate as a peer pin, with name, time and handshake checks.
#[derive(Debug)]
struct PinnedLnd {
    certificate: CertificateDer<'static>,
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for PinnedLnd {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if certificate != &self.certificate {
            return Err(CertificateError::UnknownIssuer.into());
        }
        let (_, parsed) = x509_parser::parse_x509_certificate(certificate.as_ref())
            .map_err(|_| CertificateError::BadEncoding)?;
        let now = i64::try_from(now.as_secs())
            .ok()
            .and_then(|t| x509_parser::time::ASN1Time::from_timestamp(t).ok())
            .ok_or(CertificateError::BadEncoding)?;
        if !parsed.validity().is_valid_at(now) {
            return Err(CertificateError::Expired.into());
        }
        verify_server_name(&ParsedCertificate::try_from(certificate)?, name)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, certificate, signature, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, certificate, signature, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

const MAX_MESSAGE: usize = 65536;
const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(4);

#[derive(Debug, PartialEq, Eq)]
pub enum InvoiceError {
    Unavailable,
    WrongNode,
}
use InvoiceError::{Unavailable, WrongNode};

// The field numbers are from LND's lnrpc/lightning.proto. Only used fields are decoded.
#[derive(Clone, Message)]
struct Empty {}

#[derive(Clone, Message)]
struct Node {
    #[prost(string, tag = "1")]
    identity_pubkey: String,
}

#[derive(Clone, Message)]
struct NewInvoice {
    #[prost(string, tag = "1")]
    memo: String,
    #[prost(int64, tag = "5")]
    value: i64,
    #[prost(int64, tag = "11")]
    expiry: i64,
}

#[derive(Clone, Message)]
struct Issued {
    #[prost(bytes, tag = "1")]
    r_hash: Vec<u8>,
    #[prost(string, tag = "2")]
    payment_request: String,
}

#[derive(Clone, Message)]
struct PaymentHash {
    #[prost(bytes, tag = "2")]
    r_hash: Vec<u8>,
}

#[derive(Clone, Message)]
struct InvoiceStatus {
    #[prost(bytes, tag = "4")]
    r_hash: Vec<u8>,
    #[prost(int64, tag = "5")]
    value: i64,
    #[prost(int64, tag = "8")]
    settle_date: i64,
    #[prost(int64, tag = "19")]
    amt_paid_sat: i64,
    #[prost(int32, tag = "21")]
    state: i32,
}

pub struct Lnd {
    connector: TlsConnector,
    host: String,
    port: u16,
    name: ServerName<'static>,
    authority: String,
    expected_node_pubkey: String,
    macaroon: http::HeaderValue,
}

impl Lnd {
    pub fn open(c: &Settings) -> Result<Self, String> {
        let bad_config = "invalid invoice configuration";
        let name = ServerName::try_from(c.lnd_tls_server_name.clone()).map_err(|_| bad_config)?;
        if c.lnd_host.is_empty() || c.lnd_port == 0 {
            return Err(bad_config.into());
        }
        let authority = match &name {
            ServerName::IpAddress(ip) if std::net::IpAddr::from(*ip).is_ipv6() => {
                format!("[{}]:{}", c.lnd_tls_server_name, c.lnd_port)
            }
            _ => format!("{}:{}", c.lnd_tls_server_name, c.lnd_port),
        };
        let node =
            hex::decode(&c.expected_node_pubkey).map_err(|_| "invalid expected_node_pubkey")?;
        if !matches!(node.as_slice(), [2 | 3, rest @ ..] if rest.len() == 32)
            || c.expected_node_pubkey != hex::encode(node)
        {
            return Err("invalid expected_node_pubkey".into());
        }
        let mut bytes = Vec::new();
        crate::config::owner_only(&c.macaroon_file)
            .map_err(|_| "invoice authorization unavailable")?
            .take(4097)
            .read_to_end(&mut bytes)
            .map_err(|_| "invoice authorization unreadable")?;
        if bytes.is_empty() || bytes.len() > 4096 {
            return Err(bad_config.into());
        }
        let mut macaroon =
            http::HeaderValue::from_str(&hex::encode(bytes)).map_err(|_| bad_config)?;
        macaroon.set_sensitive(true);
        let certificate = CertificateDer::from_pem_file(&c.certificate_file)
            .map_err(|_| "invoice certificate unavailable")?;
        ParsedCertificate::try_from(&certificate).map_err(|_| "invalid invoice certificate")?;
        Ok(Self {
            connector: Self::pinned(certificate)?,
            host: c.lnd_host.clone(),
            port: c.lnd_port,
            name,
            authority,
            expected_node_pubkey: c.expected_node_pubkey.clone(),
            macaroon,
        })
    }

    fn pinned(certificate: CertificateDer<'static>) -> Result<TlsConnector, String> {
        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let peer = Arc::new(PinnedLnd {
            certificate,
            algorithms: provider.signature_verification_algorithms,
        });
        let mut tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|_| "invoice TLS unavailable")?
            .dangerous()
            .with_custom_certificate_verifier(peer)
            .with_no_client_auth();
        tls.resumption = Resumption::disabled();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        Ok(TlsConnector::from(Arc::new(tls)))
    }

    async fn checked<R>(
        &self,
        call: impl AsyncFnOnce(h2::client::SendRequest<Bytes>) -> Result<R, InvoiceError>,
    ) -> Result<R, InvoiceError> {
        timeout(RPC_TIMEOUT, async {
            let tcp = tokio::net::TcpStream::connect((self.host.as_str(), self.port))
                .await
                .map_err(|_| Unavailable)?;
            let tls = self
                .connector
                .connect(self.name.clone(), tcp)
                .await
                .map_err(|_| Unavailable)?;
            if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
                return Err(Unavailable);
            }
            let (sender, connection) = h2::client::Builder::new()
                .max_header_list_size(MAX_MESSAGE as u32)
                .handshake(tls)
                .await
                .map_err(|_| Unavailable)?;
            let operation = async {
                let node: Node = self.unary(sender.clone(), "GetInfo", Empty {}).await?;
                if node.identity_pubkey != self.expected_node_pubkey {
                    return Err(WrongNode);
                }
                call(sender).await
            };
            tokio::select! {
                biased;
                result = operation => result,
                _ = connection => Err(Unavailable),
            }
        })
        .await
        .map_err(|_| Unavailable)?
    }

    async fn unary<R: Message + Default>(
        &self,
        sender: h2::client::SendRequest<Bytes>,
        method: &str,
        message: impl Message,
    ) -> Result<R, InvoiceError> {
        let request = http::Request::post(format!(
            "https://{}/lnrpc.Lightning/{method}",
            self.authority
        ))
        .version(http::Version::HTTP_2)
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("grpc-timeout", format!("{}S", RPC_TIMEOUT.as_secs()))
        .header("macaroon", self.macaroon.clone())
        .body(())
        .map_err(|_| Unavailable)?;
        let mut sender = sender.ready().await.map_err(|_| Unavailable)?;
        let (response, mut body) = sender
            .send_request(request, false)
            .map_err(|_| Unavailable)?;
        let mut frame = vec![0];
        frame.extend_from_slice(&(message.encoded_len() as u32).to_be_bytes());
        message.encode(&mut frame).map_err(|_| Unavailable)?;
        body.send_data(frame.into(), true)
            .map_err(|_| Unavailable)?;
        let response = response.await.map_err(|_| Unavailable)?;
        if response.status() != http::StatusCode::OK
            || !response
                .headers()
                .get("content-type")
                .is_some_and(|v| v == "application/grpc" || v == "application/grpc+proto")
            || response.headers().contains_key("grpc-status")
        {
            return Err(Unavailable);
        }
        let mut body = response.into_body();
        let mut bytes = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_err(|_| Unavailable)?;
            if bytes.len() + chunk.len() > MAX_MESSAGE {
                return Err(Unavailable);
            }
            bytes.extend_from_slice(&chunk);
            body.flow_control()
                .release_capacity(chunk.len())
                .map_err(|_| Unavailable)?;
        }
        let trailers = body
            .trailers()
            .await
            .map_err(|_| Unavailable)?
            .ok_or(Unavailable)?;
        if trailers.get("grpc-status").is_none_or(|v| v != "0") {
            return Err(Unavailable);
        }
        let [0, a, b, c, d, message @ ..] = bytes.as_slice() else {
            return Err(Unavailable);
        };
        if u32::from_be_bytes([*a, *b, *c, *d]) as usize != message.len() {
            return Err(Unavailable);
        }
        R::decode(message).map_err(|_| Unavailable)
    }
}

impl Invoices for Lnd {
    async fn verify(&self) -> Result<(), InvoiceError> {
        self.checked(async |_| Ok(())).await
    }

    async fn issue(&self, sats: u64) -> Result<(String, String), InvoiceError> {
        let invoice = NewInvoice {
            value: i64::try_from(sats).map_err(|_| Unavailable)?,
            expiry: timing().invoice_lifetime.as_secs() as i64,
            memo: "Farseed relay pass".into(),
        };
        let issued: Issued = self
            .checked(async |sender| self.unary(sender, "AddInvoice", invoice).await)
            .await?;
        let payment = issued.payment_request;
        if issued.r_hash.len() != 32
            || !payment.starts_with("lnbc")
            || !(101..4096).contains(&payment.len())
            || !payment.bytes().all(|b| b.is_ascii_alphanumeric())
        {
            return Err(Unavailable);
        }
        Ok((hex::encode(issued.r_hash), payment))
    }

    async fn settlement(&self, hash: &str, sats: u64) -> Result<Option<u64>, InvoiceError> {
        let r_hash = hex::decode(hash).map_err(|_| Unavailable)?;
        if r_hash.len() != 32 {
            return Err(Unavailable);
        }
        let v: InvoiceStatus = self
            .checked(async |sender| {
                self.unary(
                    sender,
                    "LookupInvoice",
                    PaymentHash {
                        r_hash: r_hash.clone(),
                    },
                )
                .await
            })
            .await?;
        if v.r_hash != r_hash || u64::try_from(v.value) != Ok(sats) {
            return Err(Unavailable);
        }
        match v.state {
            0 | 3 => Ok(None),
            2 => Ok(Some(0)),
            1 if u64::try_from(v.amt_paid_sat).is_ok_and(|paid| paid >= sats) => {
                u64::try_from(v.settle_date)
                    .ok()
                    .filter(|t| *t > 0 && *t <= auth::now())
                    .map(Some)
                    .ok_or(Unavailable)
            }
            _ => Err(Unavailable),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use tokio::net::TcpListener;
    use tokio_rustls::{TlsAcceptor, rustls::ServerConfig};

    fn frame(message: impl Message) -> Bytes {
        let mut frame = vec![0];
        frame.extend_from_slice(&(message.encoded_len() as u32).to_be_bytes());
        message.encode(&mut frame).unwrap();
        frame.into()
    }

    #[tokio::test]
    async fn pinned_tls_grpc_checks_identity_and_only_uses_the_three_methods() {
        let dns = "invoices.example";
        let server = rcgen::generate_simple_self_signed(vec![dns.into()]).unwrap();
        let other = rcgen::generate_simple_self_signed(vec![dns.into()]).unwrap();
        let mut tls = ServerConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![server.cert.der().clone()],
            tokio_rustls::rustls::pki_types::PrivatePkcs8KeyDer::from(
                server.signing_key.serialize_der(),
            )
            .into(),
        )
        .unwrap();
        tls.alpn_protocols = vec![b"h2".to_vec()];
        let tls = TlsAcceptor::from(Arc::new(tls));
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let expected_node_pubkey = "02".to_owned() + &"ab".repeat(32);
        let actual = expected_node_pubkey.clone();
        let trace = calls.clone();
        let service = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let tls = tls.clone();
                let trace = trace.clone();
                let identity = actual.clone();
                tokio::spawn(async move {
                    let Ok(stream) = tls.accept(tcp).await else {
                        return;
                    };
                    let mut conn = h2::server::handshake(stream).await.unwrap();
                    while let Some(Ok((req, mut reply))) = conn.accept().await {
                        assert_eq!(req.headers()["macaroon"], "0000");
                        assert_eq!(req.uri().host(), Some(dns));
                        let method = req.uri().path().to_string();
                        trace.lock().unwrap().push(method.clone());
                        let identity = identity.clone();
                        tokio::spawn(async move {
                            let mut body = req.into_body();
                            let mut data = Vec::new();
                            while let Some(chunk) = body.data().await {
                                data.extend_from_slice(&chunk.unwrap());
                            }
                            let bytes = match method.as_str() {
                                "/lnrpc.Lightning/GetInfo" => {
                                    assert_eq!(&data, &[0; 5]);
                                    frame(Node {
                                        identity_pubkey: identity,
                                    })
                                }
                                "/lnrpc.Lightning/AddInvoice" => {
                                    let request = NewInvoice::decode(&data[5..]).unwrap();
                                    assert_eq!(request.value, 5000);
                                    assert_eq!(
                                        request.expiry,
                                        timing().invoice_lifetime.as_secs() as i64
                                    );
                                    frame(Issued {
                                        r_hash: vec![0xcd; 32],
                                        payment_request: "lnbcrt".to_owned() + &"t".repeat(106),
                                    })
                                }
                                "/lnrpc.Lightning/LookupInvoice" => {
                                    let request = PaymentHash::decode(&data[5..]).unwrap();
                                    assert_eq!(request.r_hash, vec![0xcd; 32]);
                                    frame(InvoiceStatus {
                                        r_hash: request.r_hash,
                                        value: 5000,
                                        settle_date: auth::now() as i64,
                                        amt_paid_sat: 5000,
                                        state: 1,
                                    })
                                }
                                _ => panic!("unexpected RPC"),
                            };
                            let headers = http::Response::builder()
                                .header("content-type", "application/grpc")
                                .body(())
                                .unwrap();
                            let Ok(mut out) = reply.send_response(headers, false) else {
                                return;
                            };
                            out.send_data(bytes, false).unwrap();
                            let mut trailers = http::HeaderMap::new();
                            trailers.insert("grpc-status", "0".parse().unwrap());
                            let _ = out.send_trailers(trailers);
                        });
                    }
                });
            }
        });
        let mut client = Lnd {
            connector: Lnd::pinned(server.cert.der().clone()).unwrap(),
            host: addr.ip().to_string(),
            port: addr.port(),
            name: ServerName::try_from(dns).unwrap(),
            authority: dns.into(),
            expected_node_pubkey,
            macaroon: "0000".parse().unwrap(),
        };
        let (hash, _) = client.issue(5000).await.unwrap();
        assert!(client.settlement(&hash, 5000).await.unwrap().is_some());
        client.expected_node_pubkey = "different".into();
        assert_eq!(client.issue(5000).await, Err(WrongNode));
        assert_eq!(client.settlement(&hash, 5000).await, Err(WrongNode));
        client.name = ServerName::try_from("incorrect.example").unwrap();
        assert_eq!(client.verify().await, Err(Unavailable));
        client.name = ServerName::try_from(dns).unwrap();
        client.connector = Lnd::pinned(other.cert.der().clone()).unwrap();
        assert_eq!(client.verify().await, Err(Unavailable));
        assert_eq!(
            calls.lock().unwrap().as_slice(),
            [
                "/lnrpc.Lightning/GetInfo",
                "/lnrpc.Lightning/AddInvoice",
                "/lnrpc.Lightning/GetInfo",
                "/lnrpc.Lightning/LookupInvoice",
                "/lnrpc.Lightning/GetInfo",
                "/lnrpc.Lightning/GetInfo",
            ]
        );
        service.abort();
    }
}
