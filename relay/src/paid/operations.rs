use super::*;
use crate::config::{Tls, paid_secret};
use sha2::{Digest, Sha256};
use std::{io::Read, sync::Arc};
use tokio::net::TcpListener;
use tokio_rustls::{
    TlsAcceptor,
    rustls::{
        RootCertStore,
        client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        crypto::ring,
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
    },
};

struct Certificate {
    acceptor: TlsAcceptor,
    fingerprint: [u8; 32],
    until: u64,
}

pub(crate) struct RotatingTls {
    files: Tls,
    name: ServerName<'static>,
    verifier: Arc<WebPkiServerVerifier>,
    certificate: Mutex<Certificate>,
}

fn bounded(mut input: impl Read) -> Result<Vec<u8>, ()> {
    let mut nonempty = Vec::new();
    input
        .by_ref()
        .take(65537)
        .read_to_end(&mut nonempty)
        .map_err(|_| ())?;
    (1..=65536)
        .contains(&nonempty.len())
        .then_some(nonempty)
        .ok_or(())
}

fn pair_paths(files: &Tls) -> std::io::Result<Tls> {
    let Some(parent) = files
        .cert
        .parent()
        .filter(|p| Some(*p) == files.key.parent())
    else {
        return Ok(files.clone());
    };
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let dir = parent.canonicalize()?;
    let (cert, key) = (files.cert.file_name(), files.key.file_name());
    let (Some(cert), Some(key)) = (cert, key) else {
        return Ok(files.clone());
    };
    let (cert_link, key_link) = (dir.join(cert), dir.join(key));
    let projected = |file: &Path, name: &std::ffi::OsStr| {
        std::fs::read_link(file).is_ok_and(|target| target == Path::new("..data").join(name))
    };
    let dir = match (projected(&cert_link, cert), projected(&key_link, key)) {
        // Kubernetes flips this symlink once, then can unlink the previous directory.
        // If either open loses that race, the candidate is discarded on this poll.
        (true, true) => dir.join(std::fs::read_link(dir.join("..data"))?),
        (false, false) => dir,
        _ => return Err(std::io::ErrorKind::InvalidData.into()),
    };
    Ok(Tls {
        cert: dir.join(cert),
        key: dir.join(key),
    })
}

impl Certificate {
    fn read(
        files: &Tls,
        name: &ServerName<'_>,
        verifier: &WebPkiServerVerifier,
        previous: Option<&Self>,
    ) -> Result<Option<Self>, ()> {
        let files = pair_paths(files).map_err(|_| ())?;
        let pem = bounded(File::open(&files.cert).map_err(|_| ())?)?;
        let key = bounded(paid_secret(&files.key).map_err(|_| ())?)?;
        let mut digest = Sha256::new();
        digest.update(Sha256::digest(&pem));
        digest.update(Sha256::digest(&key));
        let fingerprint = digest.finalize().into();
        if previous.is_some_and(|old| old.fingerprint == fingerprint) {
            return Ok(None);
        }
        let chain = CertificateDer::pem_slice_iter(&pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| ())?;
        let (leaf, intermediates) = chain.split_first().ok_or(())?;
        let now = UnixTime::now();
        let parsed_now = i64::try_from(now.as_secs()).map_err(|_| ())?;
        let mut until = u64::MAX;
        for cert in &chain {
            let (remainder, parsed) = x509_parser::parse_x509_certificate(cert).map_err(|_| ())?;
            let validity = parsed.validity();
            if !remainder.is_empty()
                || !validity.is_valid_at(
                    x509_parser::time::ASN1Time::from_timestamp(parsed_now).map_err(|_| ())?,
                )
            {
                return Err(());
            }
            until = until.min(u64::try_from(validity.not_after.timestamp()).map_err(|_| ())?);
        }
        verifier
            .verify_server_cert(leaf, intermediates, name, &[], now)
            .map_err(|_| ())?;
        let key = PrivateKeyDer::from_pem_slice(&key).map_err(|_| ())?;
        let acceptor = crate::net::server_acceptor(chain, key).map_err(|_| ())?;
        Ok(Some(Self {
            acceptor,
            fingerprint,
            until,
        }))
    }
}

impl RotatingTls {
    pub(crate) fn new(files: &Tls, url: &str) -> Result<Self, String> {
        let roots =
            crate::net::roots(None).map_err(|_| "paid relay TLS trust bundle unavailable")?;
        Self::with_roots(files, url, roots)
    }

    fn with_roots(files: &Tls, url: &str, roots: RootCertStore) -> Result<Self, String> {
        let bad_pair = "paid relay TLS certificate chain or key is invalid";
        let uri = url.parse::<http::Uri>().map_err(|_| bad_pair)?;
        let host = uri.host().ok_or(bad_pair)?.trim_matches(['[', ']']);
        let name = ServerName::try_from(host.to_string()).map_err(|_| bad_pair)?;
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(ring::default_provider()),
        )
        .build()
        .map_err(|_| bad_pair)?;
        let certificate = Certificate::read(files, &name, &verifier, None)
            .map_err(|_| bad_pair)?
            .ok_or(bad_pair)?;
        Ok(Self {
            files: files.clone(),
            name,
            verifier,
            certificate: Mutex::new(certificate),
        })
    }

    fn reload(&self) -> bool {
        let mut certificate = self.certificate.lock().unwrap();
        match Certificate::read(&self.files, &self.name, &self.verifier, Some(&certificate)) {
            Ok(Some(new)) => {
                *certificate = new;
                true
            }
            Ok(None) => true,
            Err(()) => false,
        }
    }

    pub(crate) fn acceptor(&self) -> TlsAcceptor {
        self.certificate.lock().unwrap().acceptor.clone()
    }

    fn valid(&self) -> bool {
        self.certificate.lock().unwrap().until > auth::now()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum InventoryStatus {
    Current,
    Expiring,
    Expired,
    Invalid,
}
impl InventoryStatus {
    fn read(path: &Path, now: u64) -> Self {
        let Ok(inventory) = policy::Inventory::load(path) else {
            return Self::Invalid;
        };
        if inventory.valid_until <= now {
            Self::Expired
        } else if inventory.valid_until - now <= timing().inventory_warning.as_secs() {
            Self::Expiring
        } else {
            Self::Current
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Expiring => "expires within 14 days",
            Self::Expired => "expired",
            Self::Invalid => "invalid",
        }
    }
}

#[derive(Default)]
pub(crate) struct Operations {
    tls_reload_failed: std::sync::atomic::AtomicBool,
    backup_status: Mutex<Option<bool>>,
}

const READINESS_HEAD_LIMIT: usize = 1024;

pub(crate) async fn response(stream: &mut (impl AsyncWriteExt + Unpin), status: u16, body: Value) {
    let body = body.to_string();
    let reply = format!(
        "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nCache-Control: no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(reply.as_bytes()).await;
    let _ = stream.shutdown().await;
}

pub(crate) async fn probe(listen: SocketAddr, check: &str) -> Result<(), String> {
    use tokio::net::TcpStream;
    if !listen.ip().is_loopback() {
        return Err("paid health probe requires a loopback address".into());
    }
    let route = match check {
        "live" => "healthz",
        "ready" => "readyz",
        _ => return Err("paid health probe must be live or ready".into()),
    };
    let failed = "paid relay health probe unavailable";
    let reply = tokio::time::timeout(timing().handshake_timeout, async {
        let mut stream = TcpStream::connect(listen).await.map_err(|_| failed)?;
        stream
            .write_all(format!("GET /{route} HTTP/1.1\r\nHost: localhost\r\n\r\n").as_bytes())
            .await
            .map_err(|_| failed)?;
        let mut reply = String::new();
        stream
            .take(2049)
            .read_to_string(&mut reply)
            .await
            .map_err(|_| failed)?;
        (reply.len() <= 2048).then_some(reply).ok_or(failed)
    })
    .await
    .map_err(|_| failed)??;
    let (head, body) = reply.split_once("\r\n\r\n").ok_or(failed)?;
    let status: Value = serde_json::from_str(body).map_err(|_| failed)?;
    println!("{status}");
    head.starts_with("HTTP/1.1 200 ")
        .then_some(())
        .ok_or("paid relay probe failed".into())
}

impl<B: Invoices> Paid<B> {
    pub(crate) fn local_listeners(
        &self,
    ) -> Result<(TcpListener, tokio::net::UnixListener), String> {
        let tcp = std::net::TcpListener::bind(self.config.readiness_listen)
            .and_then(|listener| {
                listener.set_nonblocking(true)?;
                TcpListener::from_std(listener)
            })
            .map_err(|_| "local paid readiness listener unavailable")?;
        Ok((tcp, ledger::admin_listener(&self.config.state_dir)?))
    }

    fn health_details(&self, tls: &RotatingTls) -> (u16, Value) {
        use std::sync::atomic::Ordering::Relaxed;
        let inventory = InventoryStatus::read(&self.config.inventory_file, auth::now());
        let (durable, missing) = {
            let state = self.state.lock().unwrap();
            (state.durable, state.missing.len())
        };
        let node = match *self.node.borrow() {
            NodeState::Checking => "checking",
            NodeState::Unavailable => "unavailable",
            NodeState::Ready => "verified",
            NodeState::WrongNode => "wrong node",
        };
        let tls_valid = tls.valid();
        let ready = durable
            && tls_valid
            && matches!(
                inventory,
                InventoryStatus::Current | InventoryStatus::Expiring
            )
            && !self.wrong_node();
        let backup = match *self.operations.backup_status.lock().unwrap() {
            None => "pending",
            Some(true) => "ok",
            Some(false) => "failed",
        };
        (
            if ready { 200 } else { 503 },
            json!({
                "ready": ready,
                "ledger": if durable { "ok" } else { "unavailable" },
                "copies": backup,
                "inventory": inventory.message(),
                "lnd": node,
                "missing_invoices": missing,
                "sales": if self.sales_open() { "open" } else if self.config.sales_enabled { "paused" } else { "off" },
                "tls": if !tls_valid { "expired" } else if self.operations.tls_reload_failed.load(Relaxed) { "retained previous pair" } else { "ok" }
            }),
        )
    }

    pub(crate) async fn readiness(&self, listener: TcpListener, tls: &RotatingTls) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                continue;
            };
            let _ = tokio::time::timeout(timing().handshake_timeout, async {
                let mut request = [0; READINESS_HEAD_LIMIT];
                let mut len = 0;
                while !request[..len].windows(4).any(|w| w == b"\r\n\r\n") {
                    match stream.read(&mut request[len..]).await {
                        Ok(n) if n > 0 => len += n,
                        _ => return,
                    }
                }
                if request[..len].starts_with(b"GET /readyz HTTP/1.1\r\n") {
                    let (code, body) = self.health_details(tls);
                    response(&mut stream, code, body).await;
                } else if request[..len].starts_with(b"GET /healthz HTTP/1.1\r\n") {
                    response(&mut stream, 200, json!({"alive":true})).await;
                } else {
                    response(&mut stream, 404, json!({})).await;
                }
            })
            .await;
        }
    }

    pub(crate) async fn refresh(&self, tls: &RotatingTls) {
        use std::sync::atomic::Ordering::Relaxed;
        let mut tick = tokio::time::interval(timing().maintenance_poll);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut last = InventoryStatus::Current;
        loop {
            tick.tick().await;
            self.state
                .lock()
                .unwrap()
                .pace
                .prune(tokio::time::Instant::now());
            let status = InventoryStatus::read(&self.config.inventory_file, auth::now());
            if status != last && status != InventoryStatus::Current {
                eprintln!("farseed-relay: destination inventory {}", status.message());
            }
            last = status;
            self.operations
                .tls_reload_failed
                .store(!tls.reload(), Relaxed);
        }
    }

    pub(crate) async fn backup(&self) {
        let mut tick = tokio::time::interval(timing().backup_interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let snapshot = {
                let state = self.state.lock().unwrap();
                state.durable.then(|| ledger::Snapshot {
                    passes: state.book.clone(),
                    blocked: state.blocked.clone(),
                })
            };
            let dir = self.config.backup_dir.clone();
            let ok = tokio::task::spawn_blocking(move || {
                ledger::private_dir(&dir)?;
                ledger::copy(&dir, &snapshot.ok_or(())?)
            })
            .await
            .is_ok_and(|result| result.is_ok());
            *self.operations.backup_status.lock().unwrap() = Some(ok);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn new_pair_replaces_only_a_usable_certificate_and_health_is_independent() {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::fs::symlink;
        let settings = super::super::tests::fixture();
        let tls = Tls {
            cert: settings.state_dir.join("certificate"),
            key: settings.state_dir.join("key"),
        };
        let issuer_parameters = |name| {
            let mut p = rcgen::CertificateParams::default();
            p.distinguished_name.push(rcgen::DnType::CommonName, name);
            p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            p
        };
        let root = rcgen::CertifiedIssuer::self_signed(
            issuer_parameters("Example lab root"),
            rcgen::KeyPair::generate().unwrap(),
        )
        .unwrap();
        let issuer = rcgen::CertifiedIssuer::signed_by(
            issuer_parameters("Example lab intermediate"),
            rcgen::KeyPair::generate().unwrap(),
            &root,
        )
        .unwrap();
        let fresh = || {
            let signing_key = rcgen::KeyPair::generate().unwrap();
            let cert = rcgen::CertificateParams::new(vec!["relay.example".into()])
                .unwrap()
                .signed_by(&signing_key, &issuer)
                .unwrap();
            rcgen::CertifiedKey { cert, signing_key }
        };
        let first = fresh();
        let second = fresh();
        let pem = |kind: &str, bytes: &[u8]| {
            use base64::{Engine, engine::general_purpose::STANDARD};
            let body = STANDARD.encode(bytes);
            let lines = body
                .as_bytes()
                .chunks(64)
                .map(|line| std::str::from_utf8(line).unwrap())
                .collect::<Vec<_>>()
                .join("\n");
            format!("-----BEGIN {kind}-----\n{lines}\n-----END {kind}-----\n")
        };
        symlink("..data/certificate", &tls.cert).unwrap();
        symlink("..data/key", &tls.key).unwrap();
        let publish = |version: &str| {
            let next = settings.state_dir.join("..next");
            symlink(version, &next).unwrap();
            std::fs::rename(next, settings.state_dir.join("..data")).unwrap();
        };
        let write = |version: &str, cert: &rcgen::CertifiedKey<rcgen::KeyPair>, write_key: bool| {
            let dir = settings.state_dir.join(version);
            std::fs::create_dir_all(&dir).unwrap();
            if write_key {
                use std::io::Write;
                File::options()
                    .create(true)
                    .truncate(true)
                    .write(true)
                    .mode(0o600)
                    .open(dir.join("key"))
                    .unwrap()
                    .write_all(pem("PRIVATE KEY", &cert.signing_key.serialize_der()).as_bytes())
                    .unwrap();
            } else {
                let chain = pem("CERTIFICATE", cert.cert.der()) + &pem("CERTIFICATE", issuer.der());
                std::fs::write(dir.join("certificate"), chain).unwrap();
            }
        };
        write("..first", &first, false);
        write("..first", &first, true);
        publish("..first");
        let mut roots = RootCertStore::empty();
        roots.add(root.der().clone()).unwrap();
        let rotating = RotatingTls::with_roots(&tls, "wss://relay.example/", roots).unwrap();
        let original = rotating.certificate.lock().unwrap().fingerprint;
        let snapshot = pair_paths(&tls).unwrap();
        write("..second", &second, false);
        write("..second", &first, true);
        publish("..second");
        assert_eq!(snapshot.key.parent(), snapshot.cert.parent());
        assert_ne!(snapshot.key, pair_paths(&tls).unwrap().key);
        assert!(!rotating.reload());
        assert_eq!(rotating.certificate.lock().unwrap().fingerprint, original);
        write("..incomplete-chain", &second, true);
        std::fs::write(
            settings.state_dir.join("..incomplete-chain/certificate"),
            pem("CERTIFICATE", second.cert.der()),
        )
        .unwrap();
        publish("..incomplete-chain");
        assert!(!rotating.reload());
        assert_eq!(rotating.certificate.lock().unwrap().fingerprint, original);
        write("..valid", &second, false);
        write("..valid", &second, true);
        publish("..valid");
        assert!(rotating.reload());
        assert_ne!(rotating.certificate.lock().unwrap().fingerprint, original);

        let paid = Arc::new(Paid::load(&settings, super::super::tests::Lab::default()).unwrap());
        let (code, health) = paid.health_details(&rotating);
        assert_eq!(code, 200);
        assert_eq!(health["inventory"], "expires within 14 days");
        assert_eq!(health["missing_invoices"], 0);
        let hash = "cd".repeat(32);
        paid.state.lock().unwrap().missing.insert(hash.clone());
        let (_, health) = paid.health_details(&rotating);
        assert_eq!(health["missing_invoices"], 1);
        assert!(!health.to_string().contains(&hash));
        paid.invoice_result::<()>(Err(InvoiceError::Unavailable))
            .unwrap_err();
        let backup = tokio::spawn({
            let paid = paid.clone();
            async move { paid.backup().await }
        });
        tokio::time::timeout(std::time::Duration::from_secs(1), async {
            while paid.operations.backup_status.lock().unwrap().is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        backup.abort();
        assert!(backup.await.unwrap_err().is_cancelled());
        let (code, health) = paid.health_details(&rotating);
        assert_eq!(code, 200);
        assert_eq!(health["lnd"], "unavailable");
        assert_eq!(health["sales"], "paused");
        assert_eq!(health["copies"], "failed");
        std::fs::write(
            &settings.inventory_file,
            json!({"valid_until":auth::now(),"own":["192.0.2.1"],"environment":["192.0.2.0/24"]})
                .to_string(),
        )
        .unwrap();
        assert_eq!(paid.health_details(&rotating).0, 503);
        std::fs::write(
            &settings.inventory_file,
            json!({"valid_until":u64::MAX,"own":["192.0.2.1"],"environment":["replace me"]})
                .to_string(),
        )
        .unwrap();
        assert!(policy::Inventory::load(&settings.inventory_file).is_err());
        drop(paid);
        std::fs::remove_dir_all(settings.state_dir).unwrap();
    }
}
