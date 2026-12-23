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
        Ok(Self {
            connector: TlsConnector::from(Arc::new(tls)),
            host: c.lnd_host.clone(),
            port: c.lnd_port,
            name,
            authority,
            expected_node_pubkey: c.expected_node_pubkey.clone(),
            macaroon,
        })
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
        .header("grpc-timeout", "4S")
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
