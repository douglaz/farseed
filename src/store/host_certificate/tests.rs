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

/// An introduction that was opened some time ago.
pub(in crate::store) fn open_until(store: &mut Store<MemoryStorage>, machine: &str, deadline: u64) {
    let binding = store.certificate_binding(machine).unwrap();
    let authority = store
        .seed()
        .unwrap()
        .attest_authority_key(binding.identity.derivation_version, binding.identity.index)
        .unwrap();
    block_on(store.write_host_certificate(Record::Open {
        binding,
        route: Route::AttestCertificate,
        deadline,
        authority: hex::encode(authority.public_key()),
    }))
    .unwrap();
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
fn certificate_user_data_is_redacted_as_opaque_text() {
    let (_, mut store, _) = fresh();
    let data = block_on(store.prepare_host_certificate(MACHINE, false)).unwrap();
    assert_eq!(
        store.check_output_bytes(data.as_bytes()),
        Err(crate::poc::wait::PROTECTED_UNAVAILABLE.into())
    );
}

#[test]
fn certificate_user_data_repeats_only_while_open() {
    let (storage, mut store, extra) = fresh();
    assert!(store.resume_host_certificate(MACHINE).is_err());
    let data = block_on(store.prepare_host_certificate(MACHINE, false)).unwrap();
    assert!(block_on(store.prepare_host_certificate(MACHINE, false)).is_err());
    let binding = store.certificate_binding(MACHINE).unwrap();
    block_on(store.create_intent(binding.identity.clone())).unwrap();
    let mut store = reopen(&storage, extra);
    let before = store.next;
    let resumed = store.resume_host_certificate(MACHINE).unwrap();
    assert!(data.as_bytes() == resumed.as_bytes(), "create body changed");
    assert_eq!(store.next, before);

    block_on(
        store.write_host_certificate(Record::Consumed {
            binding,
            route: Route::AttestCertificate,
            installation: 0,
            fingerprint: PublicKey::new(public::Ed25519PublicKey([1; 32]).into(), "")
                .fingerprint(HashAlg::Sha256)
                .to_string(),
        }),
    )
    .unwrap();
    let store = reopen(store.storage(), extra);
    assert!(store.resume_host_certificate(MACHINE).is_err());

    let (_, mut store, _) = fresh();
    expire(&mut store);
    let before = store.next;
    assert!(store.resume_host_certificate(MACHINE).is_err());
    assert_eq!(store.next, before);
}

#[cfg(unix)]
#[test]
#[ignore = "writes a disposable cloud guest's synthetic NoCloud fixture"]
fn write_certificate_cloud_guest_seed() {
    use std::os::unix::fs::OpenOptionsExt;

    let out = std::path::PathBuf::from(std::env::var_os("FARSEED_CERT_CLOUD_SEED").unwrap());
    let (storage, mut store, _) = fresh();
    let data = block_on(store.prepare_host_certificate(MACHINE, false)).unwrap();
    let vault = out.join("vault");
    std::fs::create_dir(&vault).unwrap();
    for (name, bytes) in storage.files() {
        std::fs::write(vault.join(name), bytes).unwrap();
    }
    let binding = store.certificate_binding(MACHINE).unwrap();
    let key = store
        .seed()
        .unwrap()
        .attest_authority_key(binding.identity.derivation_version, binding.identity.index)
        .unwrap();
    let public = PublicKey::new(public::Ed25519PublicKey(key.public_key()).into(), "");
    std::fs::write(out.join("authority.pub"), public.to_openssh().unwrap()).unwrap();
    let mut secret = std::fs::OpenOptions::new();
    secret.write(true).create_new(true).mode(0o600);
    secret
        .open(out.join("user-data"))
        .unwrap()
        .write_all(data.as_bytes())
        .unwrap();
    secret
        .open(out.join("client"))
        .unwrap()
        .write_all(
            client_key(&store)
                .to_openssh(ssh_key::LineEnding::LF)
                .unwrap()
                .as_bytes(),
        )
        .unwrap();
}

#[test]
fn certificate_introduction_is_public_and_a_deadline_cannot_reopen() {
    let (storage, mut store, extra) = fresh();
    let data = expire(&mut store);
    let config: Value =
        serde_json::from_str(data.strip_prefix("#cloud-config\n").unwrap()).unwrap();
    let secret = config["write_files"][0]["content"].as_str().unwrap();
    assert!(store.check_output_bytes(secret.as_bytes()).is_err());
    assert!(block_on(store.prepare_host_certificate(MACHINE, false)).is_err());
    let mut store = reopen(&storage, extra);
    assert_eq!(
        block_on(store.host_certificate_open(MACHINE)),
        Err(pins::Refused::Introduction(Refusal::Expired))
    );
    let mut store = reopen(store.storage(), extra);
    let binding = store.certificate_binding(MACHINE).unwrap();
    assert!(
        matches!(
            store.introduction(&binding).unwrap().state,
            State::Expired { .. }
        ),
        "unlock must replay expiration before another clock check"
    );
    assert!(
        store.certificate_deadline(MACHINE).unwrap() < now().unwrap(),
        "the time that is over stays known"
    );
    assert_eq!(
        block_on(store.host_certificate_open(MACHINE)),
        Err(pins::Refused::Introduction(Refusal::Expired))
    );
    assert!(block_on(store.prepare_host_certificate(MACHINE, false)).is_err());
}

#[test]
fn certificate_window_is_longer_for_a_dedicated_server() {
    for (dedicated, seconds) in [(false, 900), (true, 7200)] {
        let (_, mut store, _) = fresh();
        let before = now().unwrap();
        block_on(store.prepare_host_certificate(MACHINE, dedicated)).unwrap();
        let after = now().unwrap();
        let binding = store.certificate_binding(MACHINE).unwrap();
        let State::Open { deadline, .. } = store.introduction(&binding).unwrap().state else {
            panic!("the introduction is not open");
        };
        assert!((before + seconds..=after + seconds).contains(&deadline));
    }
}

#[test]
fn certificate_ready_time_that_is_over_leaves_no_time() {
    // The server would have to be ready 15 minutes before the deadline.
    for (left, enough) in [(960, true), (899, false)] {
        let (_, mut store, _) = fresh();
        open_until(&mut store, MACHINE, now().unwrap() + left);
        assert_eq!(store.certificate_time_left(MACHINE, Some(0)), Ok(enough));
    }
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

async fn exchange(address: &str, sender: &mpsc::UnboundedSender<Request>) -> Connection {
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
    let stream = tokio::net::TcpStream::connect(address).await?;
    client::connect_stream(Arc::new(config), stream, HostCheck(sender.clone())).await
}

async fn check(
    store: &mut Store<MemoryStorage>,
    receiver: &mut mpsc::UnboundedReceiver<Request>,
) -> (Verdict, String, bool) {
    let (key, cert, reply) = receiver.recv().await.unwrap();
    let verdict = store
        .check_server_host_key(MACHINE, &key, cert.as_ref())
        .await;
    reply.send(verdict.clone()).unwrap();
    (verdict, key, cert.is_some())
}

async fn handshake(
    store: &mut Store<MemoryStorage>,
    address: &str,
) -> (Connection, (Verdict, String, bool)) {
    let (send, mut receive) = mpsc::unbounded_channel();
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        tokio::join!(exchange(address, &send), check(store, &mut receive))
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
#[ignore = "checks and saves the host pin of a disposable NoCloud guest"]
fn accept_certificate_cloud_guest_pin() {
    let out = std::path::PathBuf::from(std::env::var_os("FARSEED_CERT_CLOUD_SEED").unwrap());
    let mut store = reopen(
        &MemoryStorage::with_files(
            std::fs::read_dir(out.join("vault"))
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    (
                        entry.file_name().into_string().unwrap(),
                        std::fs::read(entry.path()).unwrap(),
                    )
                })
                .collect(),
        ),
        0,
    );
    let address = std::env::var("FARSEED_CERT_CLOUD_ADDRESS").unwrap();
    let (connection, (verdict, fingerprint, certified)) =
        runtime().block_on(handshake(&mut store, &address));
    assert!(connection.is_ok() && certified);
    assert_eq!(verdict, Ok(()));
    for (name, bytes) in store.storage.files() {
        std::fs::write(out.join("vault").join(name), bytes).unwrap();
    }
    let mut reopened = reopen(store.storage(), 0);
    assert_eq!(
        block_on(reopened.check_host_key(MACHINE, System::Installed, &fingerprint)),
        Ok(())
    );
    std::fs::write(out.join("fingerprint"), fingerprint).unwrap();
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
            block_on(store.prepare_host_certificate(MACHINE, false)).unwrap()
        };
        let sshd = Sshd::boot(&image, &data, variant);
        let (result, (verdict, _, _)) = runtime().block_on(handshake(&mut store, &sshd.address));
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
    let data = block_on(store.prepare_host_certificate(MACHINE, false)).unwrap();
    let first = Sshd::boot(&image, &data, "good");
    let other = Sshd::boot(&image, &data, "good");
    let runtime = runtime();
    let before = store.next;
    let winner = runtime.block_on(async {
        let (send, mut receive) = mpsc::unbounded_channel();
        let two = async {
            let first = check(&mut store, &mut receive).await.0;
            let second = check(&mut store, &mut receive).await.0;
            assert_eq!(
                (first, second),
                (Ok(()), Err(pins::Refused::Halted(Halt::Mismatch)))
            );
        };
        let (a, b, ()) = tokio::time::timeout(std::time::Duration::from_secs(10), async {
            tokio::join!(
                exchange(&first.address, &send),
                exchange(&other.address, &send),
                two
            )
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
        let (refused, (verdict, _, _)) = handshake(&mut store, &loser.address).await;
        assert!(refused.is_err());
        assert_eq!(verdict, Err(pins::Refused::Halted(Halt::Mismatch)));
        let (accepted, (verdict, _, certified)) = handshake(&mut store, &winner.address).await;
        assert!(certified);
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
    let (reconnected, (verdict, fingerprint, certified)) =
        runtime.block_on(handshake(&mut store, &winner.address));
    assert!(reconnected.is_ok());
    assert_eq!(verdict, Ok(()));
    assert!(
        !certified,
        "reconnect still offered a host certificate after cleanup"
    );
    assert_eq!(fingerprint, history.pins[0].keys[0]);

    block_on(store.observe_host_pin(crate::pins::Event::Reinstall {
        machine: MACHINE.into(),
    }))
    .unwrap();
    let mut store = reopen(store.storage(), extra);
    let retired = store.host_pins().history(MACHINE, None).unwrap();
    assert!(retired.has_certificate());
    assert!(retired.pins[0].installation < retired.installation);
    assert_eq!(block_on(store.host_certificate_open(MACHINE)), Ok(false));
    let (_, (verdict, _, _)) = runtime.block_on(handshake(&mut store, &loser.address));
    assert_eq!(verdict, Err(pins::Refused::Halted(Halt::NoPin)));
}

#[test]
fn first_contact_endpoint_replays_without_admitting_ordinary_access() {
    let (storage, mut store, extra) = fresh();
    let mut endpoint = crate::poc::targets::TargetRecord {
        machine: MACHINE.into(),
        relay: "wss://relay.invalid/".into(),
        profile: "v1".into(),
        host: "192.0.2.1".into(),
        port: 22,
        user: "root".into(),
        elevation: crate::jobs::Elevation::None,
        pin: String::new(),
    };
    assert!(block_on(store.bind_first_contact(&endpoint)).is_err());
    block_on(store.prepare_host_certificate(MACHINE, false)).unwrap();
    let contact = block_on(store.bind_first_contact(&endpoint)).unwrap();
    let mut store = reopen(&storage, extra);
    assert!(block_on(store.prepare_host_certificate(MACHINE, false)).is_err());
    assert_eq!(
        block_on(store.bind_first_contact(&endpoint)).unwrap(),
        contact
    );
    assert!(crate::poc::targets::resolve(&store, MACHINE).is_err());
    assert!(
        block_on(store.probe_open(MACHINE, vec![crate::poc::completion::Read::Vitals])).is_err()
    );
    endpoint.host = "192.0.2.2".into();
    assert!(block_on(store.bind_first_contact(&endpoint)).is_err());
}
