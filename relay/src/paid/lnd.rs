//! Invoice-only LND REST client. No redirects, system roots, proxies or remote errors.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use std::{io::Read, sync::Arc};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{
    TlsConnector,
    rustls::{ClientConfig, pki_types::ServerName},
};

pub trait Invoices: Send + Sync {
    async fn issue(&self, sats: u64) -> Result<(String, String), ()>;
    async fn settlement(&self, hash: &str, sats: u64) -> Result<Option<u64>, ()>;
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
        let roots = crate::net::roots(Some(&c.certificate_file))
            .map_err(|_| "invoice trust anchor unavailable")?;
        let tls = ClientConfig::builder_with_provider(Arc::new(
            tokio_rustls::rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| "invoice TLS unavailable")?
        .with_root_certificates(roots)
        .with_no_client_auth();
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
        let v=self.request("POST","/v1/invoices",json!({"value":sats.to_string(),"expiry":timing().invoice_lifetime.as_secs().to_string(),"memo":"Farseed relay pass"}).to_string()).await?;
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
