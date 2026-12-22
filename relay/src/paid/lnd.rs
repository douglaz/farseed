//! Invoice-only LND REST client. No redirects, system roots, proxies or remote errors.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{io::Read, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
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
    async fn issue(&self, sats: u64) -> Result<(String, String), ()>;
    async fn settlement(&self, hash: &str, sats: u64) -> Result<Option<u64>, ()>;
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

pub struct Lnd {
    connector: TlsConnector,
    host: String,
    port: u16,
    macaroon: String,
}
impl Lnd {
    pub fn open(c: &Settings) -> Result<Self, String> {
        let mut bytes = Vec::new();
        crate::config::owner_only(&c.macaroon_file)
            .map_err(|_| "invoice credentials unavailable")?
            .read_to_end(&mut bytes)
            .map_err(|_| "invoice credentials unreadable")?;
        if bytes.is_empty() || ServerName::try_from(c.lnd_host.clone()).is_err() || c.lnd_port == 0
        {
            return Err("invalid invoice configuration".into());
        }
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
        Ok(Self {
            connector: TlsConnector::from(Arc::new(tls)),
            host: c.lnd_host.clone(),
            port: c.lnd_port,
            macaroon: hex::encode(bytes),
        })
    }
    async fn request(&self, method: &str, path: &str, body: String) -> Result<Value, ()> {
        let tcp = tokio::net::TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|_| ())?;
        let name = ServerName::try_from(self.host.clone()).map_err(|_| ())?;
        let mut tls = self.connector.connect(name, tcp).await.map_err(|_| ())?;
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}:{}\r\nGrpc-Metadata-macaroon: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            self.host,
            self.port,
            self.macaroon,
            body.len()
        );
        tls.write_all(request.as_bytes()).await.map_err(|_| ())?;
        let mut reply = String::new();
        tls.take(65537)
            .read_to_string(&mut reply)
            .await
            .map_err(|_| ())?;
        if reply.len() > 65536 {
            return Err(());
        }
        let (headers, body) = reply.split_once("\r\n\r\n").ok_or(())?;
        if !headers.starts_with("HTTP/1.1 200 ") {
            return Err(());
        }
        let mut decoded = Vec::new();
        if headers
            .lines()
            .any(|l| l.eq_ignore_ascii_case("transfer-encoding: chunked"))
        {
            let mut data = body.as_bytes();
            loop {
                let i = data.windows(2).position(|w| w == b"\r\n").ok_or(())?;
                let n = usize::from_str_radix(std::str::from_utf8(&data[..i]).map_err(|_| ())?, 16)
                    .map_err(|_| ())?;
                data = &data[i + 2..];
                if n == 0 {
                    break;
                }
                decoded.extend_from_slice(data.get(..n).ok_or(())?);
                data = data[n..].strip_prefix(b"\r\n").ok_or(())?;
            }
        } else {
            decoded.extend_from_slice(body.as_bytes())
        }
        serde_json::from_slice(&decoded).map_err(|_| ())
    }
}
fn hash_of(v: &Value) -> Result<String, ()> {
    let bytes = STANDARD
        .decode(v["r_hash"].as_str().ok_or(())?)
        .map_err(|_| ())?;
    if bytes.len() != 32 {
        return Err(());
    }
    Ok(hex::encode(bytes))
}
impl Invoices for Lnd {
    async fn issue(&self, sats: u64) -> Result<(String, String), ()> {
        let body = json!({
            "value": sats.to_string(),
            "expiry": timing().invoice_lifetime.as_secs().to_string(),
            "memo": "Farseed relay pass",
        });
        let v = self
            .request("POST", "/v1/invoices", body.to_string())
            .await?;
        let invoice = v["payment_request"]
            .as_str()
            .filter(|s| {
                s.starts_with("lnbc")
                    && s.len() > 100
                    && s.len() < 4096
                    && s.bytes().all(|b| b.is_ascii_alphanumeric())
            })
            .ok_or(())?;
        Ok((hash_of(&v)?, invoice.to_string()))
    }
    async fn settlement(&self, hash: &str, sats: u64) -> Result<Option<u64>, ()> {
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(());
        }
        let v = self
            .request("GET", &format!("/v1/invoice/{hash}"), String::new())
            .await?;
        if hash_of(&v)? != hash
            || v["value"].as_str().and_then(|v| v.parse::<u64>().ok()) != Some(sats)
        {
            return Err(());
        }
        match v["state"].as_str() {
            Some("SETTLED")
                if v["amt_paid_sat"]
                    .as_str()
                    .and_then(|x| x.parse::<u64>().ok())
                    .is_some_and(|paid| paid >= sats) =>
            {
                v["settle_date"]
                    .as_str()
                    .and_then(|x| x.parse().ok())
                    .filter(|t| *t > 0 && *t <= auth::now())
                    .map(Some)
                    .ok_or(())
            }
            Some("OPEN" | "ACCEPTED") => Ok(None),
            Some("CANCELED") => Ok(Some(0)),
            _ => Err(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};

    #[tokio::test]
    #[ignore = "requires a disposable regtest LND and a funded regtest wallet"]
    async fn regtest_rest_invoice_lifecycle() {
        let dir = PathBuf::from(std::env::var_os("FARSEED_REGTEST_LND_DIR").unwrap());
        let mut settings = Settings {
            operator: "Lab operator".into(),
            price_sat: 100,
            length_secs: 3600,
            state_dir: dir.clone(),
            inventory_file: dir.join("inventory"),
            lnd_host: "127.0.0.1".into(),
            lnd_port: std::env::var("FARSEED_REGTEST_LND_PORT")
                .unwrap()
                .parse()
                .unwrap(),
            certificate_file: dir.join("certificate.pem"),
            macaroon_file: dir.join("receipt.pem"),
        };
        let lnd = Lnd::open(&settings).expect("load certificate and invoice macaroon");
        let (hash, invoice) = lnd
            .issue(100)
            .await
            .expect("create invoice through LND REST");
        assert!(invoice.starts_with("lnbcrt"), "regtest only");
        assert_eq!(lnd.settlement(&hash, 100).await, Ok(None));
        assert!(lnd.settlement(&hash, 101).await.is_err());
        assert!(lnd.settlement(&"00".repeat(32), 100).await.is_err());

        let mut wallet = Command::new(dir.join("pay"))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("start the regtest wallet");
        wallet
            .stdin
            .take()
            .unwrap()
            .write_all(invoice.as_bytes())
            .unwrap();
        assert!(
            wallet.wait().unwrap().success(),
            "pay the original regtest invoice"
        );
        assert!(matches!(lnd.settlement(&hash, 100).await, Ok(Some(at)) if at > 0));

        let short = lnd
            .request(
                "POST",
                "/v1/invoices",
                json!({"value":"100","expiry":"1","memo":"Expiry check"}).to_string(),
            )
            .await
            .expect("issue a short-lived invoice");
        assert!(
            short["payment_request"]
                .as_str()
                .unwrap()
                .starts_with("lnbcrt")
        );
        let short_hash = hash_of(&short).unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        assert_eq!(lnd.settlement(&short_hash, 100).await, Ok(Some(0)));

        settings.macaroon_file = dir.join("refused.pem");
        let refused = Lnd::open(&settings).expect("load restricted macaroon");
        assert!(refused.issue(100).await.is_err());
        assert!(refused.settlement(&hash, 100).await.is_err());
    }
}
