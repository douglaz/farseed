use super::*;
use crate::dispatch::typed_tests::{fresh, reopen};
use russh::client;
use ssh_key::private::{Ed25519Keypair, KeypairData};
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

const MACHINE: &str = "fixture";

fn client_key(store: &Store<MemoryStorage>) -> ssh_key::PrivateKey {
    let identity = store.certificate_binding(MACHINE).unwrap().identity;
    let key = store
        .seed()
        .unwrap()
        .ssh_client_key(identity.derivation_version, identity.index)
        .unwrap();
    ssh_key::PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&key.0)), "").unwrap()
}

fn expire(store: &mut Store<MemoryStorage>) -> Zeroizing<String> {
    let binding = store.certificate_binding(MACHINE).unwrap();
    let seed = store.seed().unwrap();
    let data = user_data(MACHINE, now().unwrap() + 300, seed, &binding.identity).unwrap();
    let authority = seed
        .attest_authority_key(binding.identity.derivation_version, binding.identity.index)
        .unwrap();
    block_on(store.write_host_certificate(Record::Open {
        binding,
        route: Route::AttestCertificate,
        deadline: now().unwrap() - 1,
        authority: hex::encode(authority.public_key()),
    }))
    .unwrap();
    data
}

#[test]
fn certificate_introduction_is_public_and_a_deadline_cannot_reopen() {
    let (storage, mut store, extra) = fresh();
    let data = expire(&mut store);
    let config: Value =
        serde_json::from_str(data.strip_prefix("#cloud-config\n").unwrap()).unwrap();
    let secret = config["write_files"][0]["content"].as_str().unwrap();
    assert!(store.check_output_bytes(secret.as_bytes()).is_err());
    assert!(block_on(store.prepare_host_certificate(MACHINE)).is_err());
    let mut store = reopen(&storage, extra);
    assert_eq!(
        block_on(store.host_certificate_open(MACHINE)),
        Err(pins::Refused::Introduction(Refusal::Expired))
    );
    let mut store = reopen(store.storage(), extra);
    assert_eq!(
        block_on(store.host_certificate_open(MACHINE)),
        Err(pins::Refused::Introduction(Refusal::Expired))
    );
    assert!(block_on(store.prepare_host_certificate(MACHINE)).is_err());
}

struct Sshd {
    id: String,
    address: String,
}

impl Sshd {
    fn boot(image: &str, data: &str, variant: &str) -> Self {
        let output = Command::new("docker")
            .args([
                "run",
                "--rm",
                "--detach",
                "--memory",
                "384m",
                "--memory-swap",
                "384m",
                "--cpus",
                "1",
                "-p",
                "127.0.0.1::22",
                "--entrypoint",
                "/bin/sh",
                image,
                "-c",
                "sleep infinity",
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let id = String::from_utf8(output.stdout).unwrap().trim().to_string();
        let mut server = Self {
            id,
            address: String::new(),
        };
        let mut child = Command::new("docker")
            .args([
                "exec",
                "-i",
                &server.id,
                "python3",
                "-c",
                include_str!("../../../tests/fixtures/host-certificate-sshd.py"),
                variant,
            ])
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(data.as_bytes())
            .unwrap();
        assert!(child.wait().unwrap().success(), "{variant}");
        let port = Command::new("docker")
            .args(["port", &server.id, "22/tcp"])
            .output()
            .unwrap();
        assert!(port.status.success());
        server.address = String::from_utf8(port.stdout).unwrap().trim().into();
        server
    }

    fn bare(&self) {
        let status = Command::new("docker")
            .args([
                "exec",
                &self.id,
                "test",
                "!",
                "-e",
                "/etc/ssh/sshd_config.d/90-farseed-host-certificate.conf",
            ])
            .status()
            .unwrap();
        assert!(status.success());
    }
}

impl Drop for Sshd {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["kill", &self.id])
            .stdout(Stdio::null())
            .status();
    }
}

type Verdict = Result<(), pins::Refused>;
type Request = (String, Option<Certificate>, oneshot::Sender<Verdict>);

struct HostCheck(mpsc::UnboundedSender<Request>);

impl client::Handler for HostCheck {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        presented: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        use russh::keys::PublicKeyOrCertificate::{Certificate, PublicKey};
        let (fingerprint, cert) = match presented {
            PublicKey { key, .. } => (key.fingerprint(HashAlg::Sha256), None),
            Certificate(cert) => (
                cert.public_key().fingerprint(HashAlg::Sha256),
                Some(cert.clone()),
            ),
        };
        let (send, receive) = oneshot::channel();
        self.0.send((fingerprint.to_string(), cert, send)).unwrap();
        Ok(receive.await.unwrap().is_ok())
    }
}

type Connection = Result<client::Handle<HostCheck>, russh::Error>;

async fn exchange(server: &Sshd, sender: &mpsc::UnboundedSender<Request>) -> Connection {
    let config = client::Config {
        preferred: russh::Preferred {
            host_key_certificates: std::borrow::Cow::Borrowed(&[
                ssh_key::Algorithm::Ed25519,
                ssh_key::Algorithm::Ecdsa {
                    curve: ssh_key::EcdsaCurve::NistP256,
                },
            ]),
            ..Default::default()
        },
        ..Default::default()
    };
    let stream = tokio::net::TcpStream::connect(&server.address).await?;
    client::connect_stream(Arc::new(config), stream, HostCheck(sender.clone())).await
}

async fn check(
    store: &mut Store<MemoryStorage>,
    receiver: &mut mpsc::UnboundedReceiver<Request>,
) -> Verdict {
    let (key, cert, reply) = receiver.recv().await.unwrap();
    let verdict = store
        .check_server_host_key(MACHINE, &key, cert.as_ref())
        .await;
    reply.send(verdict.clone()).unwrap();
    verdict
}

async fn handshake(store: &mut Store<MemoryStorage>, server: &Sshd) -> (Connection, Verdict) {
    let (send, mut receive) = mpsc::unbounded_channel();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(exchange(server, &send), check(store, &mut receive))
    })
    .await
    .expect("sshd must present its key and complete the exchange")
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
#[ignore = "needs Docker and FARSEED_CERT_SSHD_IMAGE with OpenSSH and Python"]
fn certificate_refusals_against_sshd() {
    let image = std::env::var("FARSEED_CERT_SSHD_IMAGE").unwrap();
    let bad = Err(pins::Refused::Introduction(Refusal::InvalidCertificate));
    for (variant, wanted) in [
        ("bare", bad.clone()),
        ("signer", bad.clone()),
        ("user", bad.clone()),
        ("principal", bad.clone()),
        ("critical", bad.clone()),
        ("ecdsa", bad),
        (
            "expired",
            Err(pins::Refused::Introduction(Refusal::Expired)),
        ),
    ] {
        let (_, mut store, _) = fresh();
        let data = if variant == "expired" {
            expire(&mut store)
        } else {
            block_on(store.prepare_host_certificate(MACHINE)).unwrap()
        };
        let sshd = Sshd::boot(&image, &data, variant);
        let (result, verdict) = runtime().block_on(handshake(&mut store, &sshd));
        assert_eq!(verdict, wanted, "{variant}");
        assert!(matches!(result, Err(russh::Error::UnknownKey)), "{variant}");
        assert!(store.host_pins().model_pin(MACHINE).is_none(), "{variant}");
    }
}

#[test]
#[ignore = "needs Docker and FARSEED_CERT_SSHD_IMAGE with OpenSSH and Python"]
fn certificate_race_restart_and_first_session_against_sshd() {
    let image = std::env::var("FARSEED_CERT_SSHD_IMAGE").unwrap();
    let (storage, mut store, extra) = fresh();
    let client = client_key(&store);
    let data = block_on(store.prepare_host_certificate(MACHINE)).unwrap();
    let first = Sshd::boot(&image, &data, "good");
    let other = Sshd::boot(&image, &data, "good");
    let runtime = runtime();
    let before = store.next;
    let winner = runtime.block_on(async {
        let (send, mut receive) = mpsc::unbounded_channel();
        let two = async {
            let first = check(&mut store, &mut receive).await;
            let second = check(&mut store, &mut receive).await;
            assert_eq!(
                (first, second),
                (Ok(()), Err(pins::Refused::Halted(Halt::Mismatch)))
            );
        };
        let (a, b, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(exchange(&first, &send), exchange(&other, &send), two)
        })
        .await
        .unwrap();
        assert_ne!(a.is_ok(), b.is_ok());
        a.is_ok()
    });
    assert_eq!(store.next, before + 1);
    let (winner, loser) = if winner {
        (&first, &other)
    } else {
        (&other, &first)
    };
    drop(store);
    let mut store = reopen(&storage, extra);
    let history = store.host_pins().history(MACHINE, None).unwrap();
    assert!(history.has_certificate());
    history.validate(&history.pins[0].keys[0]).unwrap();
    runtime.block_on(async {
        let (refused, verdict) = handshake(&mut store, loser).await;
        assert!(refused.is_err());
        assert_eq!(verdict, Err(pins::Refused::Halted(Halt::Mismatch)));
        let (accepted, verdict) = handshake(&mut store, winner).await;
        verdict.unwrap();
        let mut ssh = accepted.unwrap();
        let auth = ssh
            .authenticate_publickey(
                "root",
                russh::keys::PrivateKeyWithHashAlg::new(Arc::new(client), None),
            )
            .await
            .unwrap();
        if !auth.success() {
            let log = Command::new("docker")
                .args(["exec", &winner.id, "cat", "/run/sshd-fixture.log"])
                .output()
                .unwrap();
            panic!(
                "authentication refused: {auth:?}\n{}",
                String::from_utf8_lossy(&log.stdout)
            );
        }
        let installation = store.host_certificate_removal(MACHINE).unwrap();
        let mut channel = ssh.channel_open_session().await.unwrap();
        channel
            .exec(
                true,
                crate::jobs::fixed_read(REMOVE_CERTIFICATE, crate::jobs::Elevation::None),
            )
            .await
            .unwrap();
        loop {
            if let russh::ChannelMsg::ExitStatus { exit_status } = channel.wait().await.unwrap() {
                assert_eq!(exit_status, 0);
                break;
            }
        }
        store
            .host_certificate_removed(MACHINE, installation)
            .await
            .unwrap();
    });
    winner.bare();
    let mut store = reopen(store.storage(), extra);
    assert!(store.host_certificate_removal(MACHINE).is_none());
    assert!(runtime.block_on(handshake(&mut store, winner)).0.is_ok());

    block_on(store.observe_host_pin(crate::pins::Event::Reinstall {
        machine: MACHINE.into(),
    }))
    .unwrap();
    let mut store = reopen(store.storage(), extra);
    let retired = store.host_pins().history(MACHINE, None).unwrap();
    assert!(retired.has_certificate());
    assert!(retired.pins[0].installation < retired.installation);
    assert_eq!(block_on(store.host_certificate_open(MACHINE)), Ok(false));
    let (_, verdict) = runtime.block_on(handshake(&mut store, loser));
    assert_eq!(verdict, Err(pins::Refused::Halted(Halt::NoPin)));
}
