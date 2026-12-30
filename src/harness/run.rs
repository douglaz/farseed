//! The attempt itself, on the browser's WebSocket: wasm32 only.

use super::wait;
use super::{AppendRefusal, BoundJournal, Done, Entry, PinSource, Target};
use crate::binding::{AdmissionRefusal, Session};
use crate::dispatch::{Approval, CommandHold, DestructiveDisposition, DispatchRefusal};
use crate::jobs::{self, Evidence, Record};
use crate::pins::{Book, Halt, System};
use crate::poc::timings::{self, Mark, Timer};
use crate::store::{host_certificate, pins::Refused};
use futures_util::{SinkExt, StreamExt};
use pharos::{Observable, ObserveConfig};
use russh::keys::ssh_key::Certificate;
use russh::keys::ssh_key::private::{Ed25519Keypair, KeypairData};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, client};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use ws_stream_wasm::{WsEvent, WsMessage, WsMeta, WsStream};

pub mod first_contact;

type RelayGate = Arc<tokio::sync::Mutex<Option<f64>>>;
thread_local! {
    // Destination host only: the relay shares its pace across ports. Worker memory only.
    static RELAY_GATES: RefCell<BTreeMap<String, RelayGate>> = RefCell::default();
}

fn relay_now() -> Result<f64, Refusal> {
    timings::now().ok_or_else(|| Refusal::Failed("relay pacing clock unavailable".into()))
}

async fn relay_wait(ms: i32, stop: &wait::Stop) -> Result<(), Refusal> {
    use wasm_bindgen::{JsCast, closure::Closure};
    struct Wake {
        worker: web_sys::WorkerGlobalScope,
        timer: i32,
        _callback: Closure<dyn FnMut()>,
    }
    impl Drop for Wake {
        fn drop(&mut self) {
            self.worker.clear_timeout_with_handle(self.timer);
        }
    }
    let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    let (send, receive) = tokio::sync::oneshot::channel();
    let mut send = Some(send);
    let callback = Closure::<dyn FnMut()>::new(move || {
        if let Some(send) = send.take() {
            let _ = send.send(());
        }
    });
    let timer = worker
        .set_timeout_with_callback_and_timeout_and_arguments_0(
            callback.as_ref().unchecked_ref(),
            ms,
        )
        .map_err(|_| Refusal::Failed("relay pacing timer unavailable".into()))?;
    let _wake = Wake {
        worker,
        timer,
        _callback: callback,
    };
    stop.until(receive)
        .await
        .ok_or_else(|| Refusal::Journal("stale relay continuation".into()))?
        .map_err(|_| Refusal::Failed("relay pacing timer ended".into()))
}

async fn relay_slot(
    host: &str,
    not_before: f64,
    stop: &wait::Stop,
) -> Result<tokio::sync::OwnedMutexGuard<Option<f64>>, Refusal> {
    let gate = RELAY_GATES.with_borrow_mut(|gates| {
        gates
            .entry(host.to_owned())
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(None)))
            .clone()
    });
    let mut last = stop
        .until(gate.lock_owned())
        .await
        .ok_or_else(|| Refusal::Journal("stale relay continuation".into()))?;
    loop {
        if stop.stopped() {
            return Err(Refusal::Journal("stale relay continuation".into()));
        }
        let now = relay_now()?;
        let remaining = last.map_or(not_before, |last| not_before.max(last + 1_250.0)) - now;
        if remaining <= 0.0 {
            // Keep the host locked through AUTH send, including any yielding sink flush.
            *last = Some(now);
            return Ok(last);
        }
        relay_wait(remaining.ceil() as i32, stop).await?;
    }
}

async fn access(
    target: &Target,
) -> Result<
    (
        Target,
        jobs::Elevation,
        Option<crate::credential::HostKeyPin>,
    ),
    Refusal,
> {
    if !target.stored {
        if target.profile != "v1" {
            return Err(Refusal::Failed(format!(
                "unsupported relay profile: {}",
                target.profile
            )));
        }
        return Ok((target.clone(), jobs::Elevation::None, None));
    }
    let local = crate::worker::local();
    let mut local = local.lock().await;
    let store = local
        .store()
        .ok_or_else(|| Refusal::Failed("locked before target resolution".into()))?;
    let (resolved, pins) =
        crate::poc::targets::resolve(store, &target.machine).map_err(Refusal::Failed)?;
    let pin = pins.pin(&target.machine).ok_or(Refusal::NoPin)?;
    let elevation = store
        .poc_target(&target.machine)
        .ok_or(Refusal::NoPin)?
        .elevation;
    Ok((resolved, elevation, Some(pin)))
}

/// Why an attempt ended without the command being sent, or without its result.
#[derive(Debug)]
pub enum Refusal {
    SignatureLowering(crate::modes::SignatureRefusal),
    /// No pin for the machine: refused before the relay is contacted (`CHN-R4`, `CNF-23`).
    NoPin,
    HostIntroduction(host_certificate::Refusal),
    CertificateRemovalPending,
    NoEntry(String),
    Unbound(String),
    Provenance,
    /// No SSH client key or relay key to use: refused before the relay is contacted.
    NoCredentials,
    /// The relay refused the AUTH (`WIR-7`, paid-tcp-relay `844e834`) with this reason and close
    /// code.
    Relay {
        reason: String,
        close_code: Option<u16>,
    },
    /// The presented host key is not the pin: halted in the key exchange (`SEC-11`).
    HostKey {
        pinned: String,
        presented: String,
    },
    /// The presented host key is the one the dispatched reset expected: the reset landed, which is
    /// recorded, and this connection to the system it left ends (`STA-20b`).
    ResetLanded,
    /// The journal refused the append, so no `exec` was sent (`STA-3`).
    Journal(String),
    Disposition(DestructiveDisposition),
    Barrier(Vec<crate::dispatch::OperationIntent>),
    Held(Value),
    LaunchTooLong {
        bytes: usize,
    },
    Unresolved {
        call: u64,
        why: String,
        evidence: Option<Box<jobs::Report>>,
    },
    Historical {
        why: String,
        evidence: Box<jobs::Report>,
    },
    /// Anything else: the transport, the protocol, authentication.
    Failed(String),
    /// The socket or channel ended before a usable record could be read.
    Transport(String),
}

impl Refusal {
    fn access_message(self) -> String {
        match self {
            Self::HostIntroduction(why) => why.message().into(),
            Self::Failed(why) | Self::Journal(why) => why,
            _ => "stored target pin missing".into(),
        }
    }

    pub fn to_json(&self) -> Value {
        match self {
            Refusal::SignatureLowering(record) => {
                json!({"refused":"signature-lowering","machine":record.machine,"form":record.form})
            }
            Refusal::Held(answer) => answer.clone(),
            Refusal::Barrier(calls) => json!({"refused":"barrier","calls":calls}),
            Refusal::LaunchTooLong { bytes } => json!({
                "refused": "launch-too-long",
                "why": "command is too long to launch; shorten the command",
                "bytes": bytes,
                "limit": jobs::MAX_LAUNCH_BYTES,
            }),
            Refusal::Unbound(machine) => json!({"refused":"unbound","machine":machine}),
            Refusal::NoEntry(machine) => json!({"refused":"no-entry","machine":machine}),
            Refusal::Provenance => json!({"refused":"provenance"}),
            Refusal::NoPin => json!({ "refused": "no-pin" }),
            Refusal::HostIntroduction(why) => json!({
                "refused": match why {
                    host_certificate::Refusal::Expired => "host-introduction-expired",
                    host_certificate::Refusal::InvalidCertificate | host_certificate::Refusal::PlainKey => "host-certificate-refused",
                },
                "why": why.message(),
            }),
            Refusal::CertificateRemovalPending => json!({
                "refused": "failed",
                "why": "The server could not remove its SSH host certificate setting. Removal is still pending.",
            }),
            Refusal::NoCredentials => json!({ "refused": "no-credentials" }),
            Refusal::Relay { reason, close_code } => {
                json!({ "refused": "relay", "reason": reason, "close_code": close_code })
            }
            Refusal::HostKey { pinned, presented } => {
                json!({ "refused": "host-key", "pinned": pinned, "presented": presented })
            }
            Refusal::ResetLanded => json!({
                "refused": "reset-landed",
                "why": "the server restarted into its new system; connect again",
            }),
            Refusal::Journal(why) => json!({ "refused": "journal", "why": why }),
            Refusal::Disposition(record) => {
                json!({ "refused": "disposition", "disposition": record.disposition, "continuation": record.continuation })
            }
            Refusal::Unresolved {
                call,
                why,
                evidence,
            } => jobs::unresolved(*call, why, evidence.as_deref()),
            Refusal::Historical { why, evidence } => json!({
                "historical":true,"actionable":false,"call":evidence.evidence.call,
                "terminal":evidence.number,"why":why,"job_record":evidence,
            }),
            Refusal::Failed(why) => json!({ "refused": "failed", "why": why }),
            Refusal::Transport(why) => {
                json!({ "refused": "failed", "why": why, "connection_lost": true })
            }
        }
    }
}

pub enum CommandOutcome {
    Finished(Box<Done>),
    Background(Box<jobs::Report>),
}

impl CommandOutcome {
    pub fn report(&self) -> Value {
        match self {
            Self::Finished(done) => done.report(),
            Self::Background(report) => super::background_report(report),
        }
    }
}

/// An attempt's outcome as the worker reports it to the page: output and the reconciled record,
/// or the refusal. Never key material.
pub fn report(outcome: &Result<CommandOutcome, Refusal>) -> Value {
    match outcome {
        Ok(done) => done.report(),
        Err(refusal) => refusal.to_json(),
    }
}

fn append_refusal(refusal: AppendRefusal) -> Refusal {
    match refusal {
        AppendRefusal::SignatureLowering(record) => Refusal::SignatureLowering(record),
        AppendRefusal::Policy(DispatchRefusal::NoEntry { machine }) => Refusal::NoEntry(machine),
        AppendRefusal::Policy(DispatchRefusal::Provenance) => Refusal::Provenance,
        AppendRefusal::Storage(why) => Refusal::Journal(why),
        AppendRefusal::Policy(DispatchRefusal::Disposition(record)) => Refusal::Disposition(record),
        AppendRefusal::Policy(DispatchRefusal::TypedBarrier { calls }) => Refusal::Barrier(calls),
        AppendRefusal::Policy(DispatchRefusal::Contact(why)) => Refusal::Journal(match why {
            crate::dispatch::RequestRefusal::Deleted => "the provider deleted this machine".into(),
            _ => "no exact machine mapping for this target".into(),
        }),
        AppendRefusal::Policy(DispatchRefusal::Held(_)) => {
            unreachable!("hold collects before reporting")
        }
    }
}

fn failed(context: &str) -> impl Fn(String) -> Refusal + '_ {
    move |e| {
        if e == "the relay closed the connection" {
            Refusal::Transport(format!("{context}: {e}"))
        } else {
            Refusal::Failed(format!("{context}: {e}"))
        }
    }
}

/// Why the host-key check stopped a connection.
enum Stopped {
    /// The session or the worker's authority ended meanwhile.
    Stale,
    Refused(Refused),
}

/// The host-key check, inside the SSH key exchange and before authentication. `false` makes
/// russh abort with `Error::UnknownKey`; the presented fingerprint and the reason are kept so the
/// halt can name both keys.
struct PinCheck {
    machine: String,
    /// The pins of a target outside the store, held to its one given pin.
    given: Option<Book>,
    first_contact: Option<first_contact::Attempt>,
    presented: Arc<Mutex<Option<String>>>,
    stopped: Arc<Mutex<Option<Stopped>>>,
    generation: u64,
    session: String,
    cycle: Option<u64>,
    handshake_started: Option<f64>,
}

/// A transport can drop its reply, but a store operation that began under the writer settles whole.
async fn with_connection_writer<T: 'static>(
    edit: impl AsyncFnOnce(&mut crate::store::Store<crate::store::opfs::Opfs>) -> T + 'static,
) -> Option<T> {
    let (reply, answer) = tokio::sync::oneshot::channel();
    wasm_bindgen_futures::spawn_local(async move {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let Some(store) = local.store().filter(|_| !reply.is_closed()) else {
            return;
        };
        let result = edit(store).await;
        let _ = reply.send(result);
    });
    answer.await.ok()
}

impl PinCheck {
    /// Whether the session still holds and, with a presented key, whether the machine's pins
    /// admit it. The store decides and records in one hold of its lock.
    async fn admit(&self, presented: Option<(String, Option<Certificate>)>) -> Result<(), Stopped> {
        // russh requires a Send callback future even on this single worker. The local
        // Store acquisition stays on the worker; only its one-shot answer crosses this
        // callback boundary. No transport or second state owner is created.
        let session = self.session.clone();
        let machine = self.machine.clone();
        let given = self.given.clone();
        let first_contact = self.first_contact.clone();
        let generation = self.generation;
        with_connection_writer(async move |store| {
            let owner = crate::lifecycle::owner();
            let current = owner.generation() == generation && owner.ordinary().is_ok();
            if let Some(attempt) = first_contact {
                if !current || !attempt.live() {
                    return Err(Stopped::Stale);
                }
                return attempt
                    .admit(store, presented)
                    .await
                    .map_err(Stopped::Refused);
            }
            let checked = presented.as_ref().map_or(Ok(()), |(key, _)| {
                given.as_ref().unwrap_or_else(|| store.host_pins()).check(
                    &machine,
                    System::Installed,
                    key,
                )
            });
            // A health session is checked against the same pin as a goal session.
            let live = store.live_goal_session(&session).is_ok()
                || store.live_probe_session(&session).is_ok();
            if !current || !live {
                // A key that is not the pin is named even when nothing may follow it.
                return Err(
                    crate::pins::while_stale(checked).map_or(Stopped::Stale, |halt| {
                        Stopped::Refused(Refused::Halted(halt))
                    }),
                );
            }
            match presented {
                Some((key, _)) if given.is_none() => store
                    .check_host_key(&machine, System::Installed, &key)
                    .await
                    .map_err(Stopped::Refused),
                _ => checked.map_err(|halt| Stopped::Refused(Refused::Halted(halt))),
            }
        })
        .await
        .ok_or(Stopped::Stale)??;
        let owner = crate::lifecycle::owner();
        if owner.generation() == generation && owner.ordinary().is_ok() {
            Ok(())
        } else {
            Err(Stopped::Stale)
        }
    }
}

impl client::Handler for PinCheck {
    type Error = russh::Error;

    async fn auth_banner(
        &mut self,
        _banner: &str,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        #[cfg(feature = "tracer")]
        if let Some(released) = crate::testonly::session_point_receiver("session_authentication") {
            released.await.expect("fixture authentication release");
        }
        if self.admit(None).await.is_err() {
            return Err(russh::Error::UnknownKey);
        }
        #[cfg(feature = "tracer")]
        if crate::testonly::rekey_session("session_authentication") {
            _session.initiate_rekey()?;
        }
        Ok(())
    }

    async fn check_server_key(
        &mut self,
        key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let presented = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.fingerprint(HashAlg::Sha256),
            PublicKeyOrCertificate::Certificate(cert) => {
                cert.public_key().fingerprint(HashAlg::Sha256)
            }
        }
        .to_string();
        *self.presented.lock().expect("pin check lock") = Some(presented.clone());
        let certificate = match key {
            PublicKeyOrCertificate::Certificate(cert) => Some(cert.clone()),
            _ => None,
        };
        let verdict = self.admit(Some((presented, certificate))).await;
        let accepted = verdict.is_ok();
        *self.stopped.lock().expect("pin check lock") = verdict.err();
        if accepted {
            drop(Timer::since(
                self.cycle,
                Mark::SshHandshake,
                self.handshake_started.take(),
            ));
        }
        Ok(accepted)
    }
}

/// Runs `command` on `target`, recording it in `journal` first. `tamper_auth` is the tracer's
/// way to send a wrongly signed AUTH; it exists only in the tracer build.
pub async fn run_command(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    target: &Target,
    command: &[u8],
    origin: Option<&std::rc::Rc<Session>>,
    #[cfg(feature = "tracer")] tamper_auth: bool,
) -> Result<CommandOutcome, Refusal> {
    run_command_input(
        pins,
        journal,
        target,
        command,
        None,
        origin,
        #[cfg(feature = "tracer")]
        tamper_auth,
    )
    .await
}

pub(crate) async fn run_command_input(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    target: &Target,
    command: &[u8],
    input: Option<&[u8]>,
    origin: Option<&std::rc::Rc<Session>>,
    #[cfg(feature = "tracer")] tamper_auth: bool,
) -> Result<CommandOutcome, Refusal> {
    let (target, elevation, _) = access(target).await?;
    let target = &target;
    let session = resolve(journal, &target.machine, origin).await?;
    journal
        .check_signature(&target.machine, command)
        .await
        .map_err(append_refusal)?;
    if let Err(refusal) = journal.check(&target.machine).await {
        return Err(admission_refusal(
            pins,
            journal,
            &session,
            target,
            refusal,
            #[cfg(feature = "tracer")]
            tamper_auth,
        )
        .await);
    }
    let bytes = if input.is_some() {
        jobs::launch_with_input(&"0".repeat(48), &target.machine, command, elevation, true).len()
    } else {
        jobs::launch_size_with_elevation(&target.machine, command, elevation)
    };
    if !jobs::launch_fits(bytes) {
        return Err(Refusal::LaunchTooLong { bytes });
    }
    let stop = wait::Stop::collection();
    let (ssh, pinned, host_key, _socket) = stop
        .until(connect(
            pins,
            journal,
            &session,
            target,
            &stop,
            #[cfg(feature = "tracer")]
            tamper_auth,
        ))
        .await
        .ok_or_else(|| Refusal::Journal("sessions ended".into()))??;
    journal
        .traffic(&session, &target.machine)
        .await
        .map_err(Refusal::Journal)?;
    let launch_timing = timings::Launch::new(journal.command_cycle());
    let mut channel = stop
        .until(ssh.channel_open_session())
        .await
        .ok_or_else(|| Refusal::Journal("sessions ended".into()))?
        .map_err(|e| {
            if ssh.is_closed() {
                Refusal::Transport(format!("session channel: {e}"))
            } else {
                Refusal::Failed(format!("session channel: {e}"))
            }
        })?;

    // ARC-8, STA-4: the record is appended immediately before the bytes leave, and a failed
    // append means they do not (STA-3).
    let entry = Entry {
        provenance: Some(crate::dispatch::CommandProvenance {
            target: crate::dispatch::Target::Entry(target.machine.clone()),
            session: Some(session.identity.clone()),
            requester: crate::dispatch::Requester::Session,
        }),
        machine: target.machine.clone(),
        command: command.to_vec(),
    };
    let approval = Approval::HarnessPin {
        machine: target.machine.clone(),
        fingerprint: pinned,
    };
    journal
        .traffic(&session, &target.machine)
        .await
        .map_err(Refusal::Journal)?;
    let seq = match journal.append_bound(&session, &entry, &approval).await {
        Ok(seq) => seq,
        Err(refusal) => {
            // No exec for this request, even when it already opened a channel.
            drop(channel);
            drop(ssh);
            return Err(admission_refusal(
                pins,
                journal,
                &session,
                target,
                refusal,
                #[cfg(feature = "tracer")]
                tamper_auth,
            )
            .await);
        }
    };
    #[cfg(feature = "tracer")]
    ssh_point(&ssh, "pending_launch_committed").await;
    if stop.stopped() || journal.traffic(&session, &target.machine).await.is_err() {
        return Err(Refusal::Unresolved {
            call: seq,
            why: "sessions ended after intent committed".into(),
            evidence: None,
        });
    }
    // No await separates committed intent from registration in this single-threaded worker.
    let own = wait::DispatchResult::new(seq);
    let outcome = async {
        let intent = journal
            .intent(seq)
            .await
            .ok_or_else(|| Refusal::Unresolved {
                call: seq,
                why: "intent read-back missing".into(),
                evidence: None,
            })?;
        let job = intent.job.as_deref().expect("new intent has job identity");
        if stop.stopped()
            || ssh.is_closed()
            || journal.traffic(&session, &target.machine).await.is_err()
        {
            return Err(Refusal::Unresolved {
                call: seq,
                why: "sessions ended before command transmission".into(),
                evidence: None,
            });
        }
        let (_, elevation, _) = access(target).await.map_err(|why| Refusal::Unresolved {
            call: seq,
            why: why.access_message(),
            evidence: None,
        })?;
        if stop.stopped()
            || ssh.is_closed()
            || journal.traffic(&session, &target.machine).await.is_err()
        {
            return Err(Refusal::Unresolved {
                call: seq,
                why: "sessions ended before command transmission".into(),
                evidence: None,
            });
        }
        let sent = jobs::launch_with_input(
            job,
            &entry.machine,
            &entry.command,
            elevation,
            input.is_some(),
        )
        .into_bytes();
        journal
            .launch_transmission(seq, &sent)
            .await
            .map_err(|why| Refusal::Unresolved {
                call: seq,
                why,
                evidence: None,
            })?;
        if stop.stopped()
            || ssh.is_closed()
            || journal.traffic(&session, &target.machine).await.is_err()
        {
            return Err(Refusal::Unresolved {
                call: seq,
                why: "sessions ended before command transmission".into(),
                evidence: None,
            });
        }
        let progress = super::job_read::Read::default();
        let placement = input
            .map(|bytes| PlacementInput::new(journal, seq, job, bytes))
            .transpose()
            .map_err(Refusal::Journal)?;
        let result = stop
            .until(exec_record(
                &mut channel,
                &sent,
                Some(&progress),
                placement,
                Some(&launch_timing),
            ))
            .await
            .unwrap_or_else(|| {
                Err(if progress.sent() {
                    "sessions ended while awaiting job record"
                } else {
                    "sessions ended before command transmission"
                }
                .into())
            });
        #[cfg(feature = "tracer")]
        ssh_point(&ssh, "session_evidence").await;
        if !stop.stopped() {
            let _ = stop
                .until(ssh.disconnect(russh::Disconnect::ByApplication, "", "en"))
                .await;
        }
        // CNF-30: the journal determines the wrapper's exact transmitted bytes.
        let recorded = journal.read(seq).await;
        let replayed = journal.intent(seq).await;
        let authority = access(target).await;
        let recorded = match (recorded, replayed) {
            (Some(recorded), Some(replayed))
                if replayed.job.as_deref().is_some_and(|id| {
                    authority.as_ref().is_ok_and(|(_, elevation, _)| {
                        jobs::launch_reconciles(id, &recorded, *elevation, input.is_some(), &sent)
                    })
                }) && recorded.machine == target.machine =>
            {
                recorded
            }
            _ => {
                let evidence = if let Ok(record) = &result {
                    journal
                        .uncommitted(
                            &Evidence {
                                call: seq,
                                job: job.into(),
                                record: record.clone(),
                            },
                            &entry.machine,
                            &hex::encode(&entry.command),
                        )
                        .await
                        .ok()
                        .map(Box::new)
                } else {
                    None
                };
                return Err(Refusal::Unresolved {
                    call: seq,
                    why: "transcript does not reconcile with command bytes".into(),
                    evidence,
                });
            }
        };
        let record = result.map_err(|why| Refusal::Unresolved {
            call: seq,
            why,
            evidence: None,
        })?;
        let received = Evidence {
            call: seq,
            job: job.into(),
            record,
        };
        let evidence = match journal
            .job_evidence_unless_stopped(&received, &stop)
            .await
            .unwrap_or_else(|| Err("sessions ended before journaling job evidence".into()))
        {
            Ok(evidence) => evidence,
            Err(why) => {
                return Err(Refusal::Unresolved {
                    call: seq,
                    why: format!("job evidence append: {why}"),
                    evidence: journal
                        .uncommitted(&received, &entry.machine, &hex::encode(&entry.command))
                        .await
                        .ok()
                        .map(Box::new),
                });
            }
        };
        if !evidence.settles_call() {
            return Err(Refusal::Unresolved {
                call: seq,
                why: format!("job record: {:?}", evidence.state),
                evidence: Some(Box::new(evidence)),
            });
        }
        let current = journal.current(&session).await;
        if stop.stopped() || current.is_err() {
            return Err(Refusal::Historical {
                why: current
                    .err()
                    .unwrap_or_else(|| "stale result after suspension".into()),
                evidence: Box::new(evidence),
            });
        }
        if evidence.state == jobs::State::Background {
            return Ok(CommandOutcome::Background(Box::new(evidence)));
        }
        Ok(CommandOutcome::Finished(Box::new(Done {
            seq,
            sent,
            recorded,
            stdout: evidence.stdout.as_bytes().to_vec(),
            stderr: evidence.stderr.as_bytes().to_vec(),
            exit_status: evidence.exit_status.expect("finished record"),
            terminal: evidence.number.expect("committed evidence"),
            host_key,
            evidence,
        })))
    }
    .await;
    own.finish(report(&outcome));
    outcome
}

/// Admission's hold collects only its snapshot of holding calls; it never resumes dispatch.
pub(crate) async fn admission_refusal(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    session: &Session,
    target: &Target,
    refusal: AppendRefusal,
    #[cfg(feature = "tracer")] tamper_auth: bool,
) -> Refusal {
    let AppendRefusal::Policy(DispatchRefusal::Held(hold)) = refusal else {
        return append_refusal(refusal);
    };
    Refusal::Held(
        held(
            pins,
            journal,
            session,
            target,
            hold,
            #[cfg(feature = "tracer")]
            tamper_auth,
        )
        .await,
    )
}

async fn held(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    session: &Session,
    target: &Target,
    hold: CommandHold,
    #[cfg(feature = "tracer")] tamper_auth: bool,
) -> Value {
    let stop = wait::Stop::new(&target.machine);
    let mut reports = Vec::new();
    let mut connection = None;
    let mut unreachable: Option<Value> = None;
    let calls: Vec<_> = hold
        .calls
        .iter()
        .map(|intent| (intent, wait::result(intent.call)))
        .collect();
    let stopped_why = |why: &str| {
        json!(if super::inference::ending() {
            "sessions ended before record was read"
        } else {
            why
        })
    };
    for (intent, own) in calls {
        let not_read = |why: Value| json!({"call":intent.call,"not_read":true,"why":why});
        if super::inference::ending() {
            reports.push(not_read(stopped_why("stopped before record was read")));
            continue;
        }
        let Some(job) = intent.job.as_deref() else {
            reports.push(not_read(json!(
                "no job identity; only a disposition can release this call"
            )));
            continue;
        };
        if stop.stopped() {
            reports.push(not_read(stopped_why("stopped before record was read")));
            continue;
        }
        if let Some(own) = own {
            let result = stop.until(own.get()).await;
            reports.push(match result {
                Some(result) => super::dispatch_result(intent.call, result),
                None => not_read(stopped_why("stopped while awaiting own dispatch's result")),
            });
            continue;
        }
        if let Some(why) = &unreachable {
            reports.push(not_read(why.clone()));
            continue;
        }
        if connection.is_none() {
            match stop
                .until(connect(
                    pins,
                    journal,
                    session,
                    target,
                    &stop,
                    #[cfg(feature = "tracer")]
                    tamper_auth,
                ))
                .await
            {
                Some(Ok((ssh, _, _, socket))) => connection = Some((ssh, socket)),
                Some(Err(why)) => {
                    let reason = match why {
                        Refusal::Failed(why) | Refusal::Transport(why) => {
                            json!({"connection":"unavailable","why":why})
                        }
                        other => other.to_json(),
                    };
                    let why = json!({"unreachable":reason});
                    reports.push(not_read(why.clone()));
                    unreachable = Some(why);
                    continue;
                }
                None => {
                    reports.push(not_read(stopped_why("stopped before record was read")));
                    continue;
                }
            }
        }
        let (ssh, _socket) = connection.as_ref().expect("connected for collection");
        let progress = super::job_read::Read::default();
        let read = async {
            journal.traffic(session, &target.machine).await?;
            let mut channel = ssh
                .channel_open_session()
                .await
                .map_err(|e| format!("session channel: {e}"))?;
            read_job_record(&mut channel, job, &progress, target, journal, session).await
        };
        let record = match stop.until(read).await {
            Some(Ok(record)) => record,
            Some(Err(why)) => {
                reports.push(progress.failure(intent.call, None, super::inference::ending(), &why));
                if ssh.is_closed() {
                    unreachable = Some(json!("connection lost"));
                }
                continue;
            }
            None => {
                reports.push(progress.failure(
                    intent.call,
                    None,
                    super::inference::ending(),
                    "stopped while reading record",
                ));
                continue;
            }
        };
        let received = Evidence {
            call: intent.call,
            job: job.into(),
            record,
        };
        #[cfg(feature = "tracer")]
        crate::testonly::completed_read();
        #[cfg(feature = "tracer")]
        ssh_point(ssh, "session_evidence").await;
        match journal.job_evidence_unless_stopped(&received, &stop).await {
            Some(Ok(report)) => {
                reports.push(evidence_result(journal, session, &stop, report).await)
            }
            result => {
                let why = match result {
                    Some(Err(why)) => format!("job evidence append: {why}"),
                    None => "wait stopped before journaling job evidence".into(),
                    Some(Ok(_)) => unreachable!(),
                };
                reports.push(json!({"call":intent.call,"not_journaled":true,"why":why,
                    "job_record":journal.uncommitted(&received, &intent.machine, &intent.command).await.ok()}));
            }
        }
    }
    super::held_report(&target.machine, reports, hold.disposition.as_ref())
}

/// Collection execs are reads. The page adapter may reserve one recovery transmission
/// after a committed missing read; ordinary adapters do not opt in.
/// Calls whose own dispatch awaits its record are reported as not read here.
pub async fn collect_jobs(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    target: &Target,
    #[cfg(feature = "tracer")] tamper_auth: bool,
) -> Result<Vec<Value>, Refusal> {
    let (target, _, _) = access(target).await?;
    let target = &target;
    let stop = wait::Stop::collection();
    let session = resolve(journal, &target.machine, None).await?;
    let calls = journal
        .collectable(&target.machine)
        .await
        .map_err(Refusal::Journal)?;
    let mut reports = Vec::new();
    let had_calls = !calls.is_empty();
    let calls: Vec<_> = calls
        .into_iter()
        .filter(|intent| {
            if wait::result(intent.call).is_some() {
                reports.push(json!({"call":intent.call,"not_read":true,
                "why":"own dispatch awaits its record"}));
                false
            } else {
                true
            }
        })
        .collect();
    if had_calls && calls.is_empty() {
        return Ok(reports);
    }
    let connection = stop
        .until(connect(
            pins,
            journal,
            &session,
            target,
            &stop,
            #[cfg(feature = "tracer")]
            tamper_auth,
        ))
        .await;
    let (ssh, pinned, _, _socket) = match connection {
        Some(result) => result?,
        None => {
            reports.extend(calls.into_iter().map(|intent| {
                json!({"call":intent.call,"job":intent.job,"not_read":true,
                    "why":"sessions ended before record was read"})
            }));
            return Ok(reports);
        }
    };
    for intent in calls {
        let job = intent.job.expect("collectable has job identity");
        if super::inference::ending() {
            reports.push(json!({"call":intent.call,"job":job,"not_read":true,
                "why":"sessions ended before record was read"}));
            continue;
        }
        if ssh.is_closed() {
            reports.push(
                json!({"call":intent.call,"job":job,"not_read":true,"why":"connection lost","connection_lost":true}),
            );
            continue;
        }
        let progress = super::job_read::Read::default();
        let read = async {
            journal.traffic(&session, &target.machine).await?;
            let mut channel = ssh
                .channel_open_session()
                .await
                .map_err(|e| format!("session channel: {e}"))?;
            read_job_record(&mut channel, &job, &progress, target, journal, &session).await
        };
        let record = match stop.until(read).await {
            Some(Ok(record)) => record,
            Some(Err(why)) => {
                if ssh.is_closed() {
                    progress.mark_interrupted();
                }
                reports.push(progress.failure(
                    intent.call,
                    Some(&job),
                    super::inference::ending(),
                    &why,
                ));
                continue;
            }
            None => {
                reports.push(progress.failure(
                    intent.call,
                    Some(&job),
                    super::inference::ending(),
                    "stopped while reading record",
                ));
                continue;
            }
        };
        let received = Evidence {
            call: intent.call,
            job,
            record,
        };
        #[cfg(feature = "tracer")]
        ssh_point(&ssh, "session_evidence").await;
        match journal.job_evidence_unless_stopped(&received, &stop).await {
            Some(Ok(report)) => {
                if report.state == jobs::State::Missing && journal.recovers_missing() {
                    match resend_missing(journal, &session, target, &ssh, &stop, &pinned, &report).await {
                        Ok(Some(value)) => { reports.push(value); continue; }
                        Ok(None) => {}
                        Err(why) if ssh.is_closed() && !stop.stopped() => {
                            reports.push(json!({"call":intent.call,"job":received.job,
                                "failed":true,"connection_lost":true,"why":why.to_json()}));
                            continue;
                        }
                        Err(why) => return Err(why),
                    }
                }
                reports.push(evidence_result(journal, &session, &stop, report).await)
            }
            result => reports.push(json!({
                "call":intent.call,"job":received.job,"failed":true,
                "why":match result {
                    Some(Err(why)) => format!("job evidence append: {why}"),
                    None => "wait stopped before journaling job evidence".into(),
                    Some(Ok(_)) => unreachable!(),
                },
                "job_record":journal.uncommitted(&received, &intent.machine, &intent.command).await.ok()
            })),
        }
    }
    if !stop.stopped() {
        let _ = stop
            .until(ssh.disconnect(russh::Disconnect::ByApplication, "", "en"))
            .await;
    }
    Ok(reports)
}

async fn resend_missing(
    journal: &mut impl BoundJournal,
    session: &Session,
    target: &Target,
    ssh: &client::Handle<PinCheck>,
    stop: &std::rc::Rc<wait::Stop>,
    pinned: &str,
    report: &jobs::Report,
) -> Result<Option<Value>, Refusal> {
    if stop.stopped() || super::inference::ending() {
        return Err(Refusal::Journal(
            "sessions ended before command transmission".into(),
        ));
    }
    if ssh.is_closed() {
        return Err(Refusal::Transport(
            "connection lost before command transmission".into(),
        ));
    }
    journal
        .traffic(session, &target.machine)
        .await
        .map_err(Refusal::Journal)?;
    // Open the channel before admitting a placement, so no async work can change
    // its authority between the writer's admission and the first exec poll.
    let call = report.evidence.call;
    let job = &report.evidence.job;
    let open_channel = async || {
        stop.until(ssh.channel_open_session())
            .await
            .ok_or_else(|| Refusal::Journal("sessions ended".into()))?
            .map_err(|e| Refusal::Failed(format!("session channel: {e}")))
    };
    let placement_channel = if journal
        .placement_task()
        .is_some_and(|task| crate::poc::run::unsent_placement(task, call, job).is_some())
    {
        journal
            .traffic(session, &target.machine)
            .await
            .map_err(Refusal::Journal)?;
        Some(open_channel().await?)
    } else {
        None
    };
    let (_, elevation, _) = access(target).await?;
    let Some(launch) = journal
        .prepare_recovery_launch(session, call, job, elevation, pinned)
        .await
        .map_err(|refusal| match refusal {
            AppendRefusal::Policy(DispatchRefusal::Held(hold)) => {
                Refusal::Held(super::held_report(
                    &target.machine,
                    hold.calls
                        .iter()
                        .map(|intent| {
                            serde_json::json!({"call":intent.call,"not_read":true,
                    "why":"another unresolved command holds this machine"})
                        })
                        .collect(),
                    hold.disposition.as_ref(),
                ))
            }
            other => append_refusal(other),
        })?
    else {
        return Ok(None);
    };
    let mut channel = match placement_channel {
        Some(channel) => channel,
        None => {
            if launch.stdin.is_some() {
                return Err(Refusal::Journal(
                    "placement channel was not prepared".into(),
                ));
            }
            // A command resend has already reserved its attempt durably.
            if stop.stopped() || super::inference::ending() {
                return Err(Refusal::Journal(
                    "sessions ended before command transmission".into(),
                ));
            }
            if ssh.is_closed() {
                return Err(Refusal::Transport(
                    "connection lost before command transmission".into(),
                ));
            }
            journal
                .traffic(session, &target.machine)
                .await
                .map_err(Refusal::Journal)?;
            open_channel().await?
        }
    };
    if stop.stopped() || super::inference::ending() {
        return Err(Refusal::Journal(
            "sessions ended before command transmission".into(),
        ));
    }
    if ssh.is_closed() {
        return Err(Refusal::Transport(
            "connection lost before command transmission".into(),
        ));
    }
    if launch.stdin.is_none() {
        journal
            .traffic(session, &target.machine)
            .await
            .map_err(Refusal::Journal)?;
    }
    let input = launch
        .stdin
        .as_deref()
        .map(|bytes| PlacementInput::new(journal, call, job, bytes))
        .transpose()
        .map_err(Refusal::Journal)?;
    let progress = super::job_read::Read::default();
    let record = match stop
        .until(exec_record(
            &mut channel,
            &launch.wrapper,
            Some(&progress),
            input,
            None,
        ))
        .await
    {
        // exec_record accepts only a complete, validated record on a normally
        // closed channel. Commit that evidence exactly as for the first launch.
        Some(Ok(record)) => record,
        _ => {
            // A wrapper refusal or SSH status is never a command outcome. Only
            // when no usable record arrived do we need a separate read.
            if stop.stopped() || ssh.is_closed() || super::inference::ending() {
                if ssh.is_closed() && !stop.stopped() && !super::inference::ending() {
                    progress.mark_interrupted();
                    return Ok(Some(progress.failure(
                        report.evidence.call,
                        Some(&report.evidence.job),
                        false,
                        "connection lost while awaiting job record",
                    )));
                }
                return Ok(None);
            }
            journal
                .traffic(session, &target.machine)
                .await
                .map_err(Refusal::Journal)?;
            let mut channel = stop
                .until(ssh.channel_open_session())
                .await
                .ok_or_else(|| Refusal::Journal("sessions ended".into()))?
                .map_err(|e| Refusal::Failed(format!("session channel: {e}")))?;
            let progress = super::job_read::Read::default();
            let read = async {
                read_job_record(
                    &mut channel,
                    &report.evidence.job,
                    &progress,
                    target,
                    journal,
                    session,
                )
                .await
            };
            match stop.until(read).await {
                Some(Ok(record)) => record,
                result => {
                    if ssh.is_closed() {
                        progress.mark_interrupted();
                    }
                    return Ok(Some(progress.failure(
                        report.evidence.call,
                        Some(&report.evidence.job),
                        super::inference::ending(),
                        &match result {
                            Some(Err(why)) => why,
                            _ => "stopped while reading record".into(),
                        },
                    )));
                }
            }
        }
    };
    let received = Evidence {
        call: report.evidence.call,
        job: report.evidence.job.clone(),
        record,
    };
    match journal.job_evidence_unless_stopped(&received, stop).await {
        Some(Ok(report)) => Ok(Some(evidence_result(journal, session, stop, report).await)),
        result => Ok(Some(
            json!({"call":received.call,"job":received.job,"failed":true,
            "why":match result { Some(Err(why)) => format!("job evidence append: {why}"), _ => "wait stopped before journaling job evidence".into() },
            "job_record":journal.uncommitted(&received, &target.machine,
                &journal.intent(received.call).await.map_or(String::new(), |i| i.command)).await.ok()}),
        )),
    }
}

/// Fires a stop when a synchronous read has taken too long; dropping it cancels the timer.
struct Deadline {
    worker: web_sys::WorkerGlobalScope,
    timer: i32,
    _callback: wasm_bindgen::closure::Closure<dyn FnMut()>,
}
impl Deadline {
    fn arm(stop: &std::rc::Rc<wait::Stop>, milliseconds: i32) -> Option<Deadline> {
        use wasm_bindgen::{JsCast, closure::Closure};
        let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let weak = std::rc::Rc::downgrade(stop);
        let callback = Closure::<dyn FnMut()>::new(move || {
            if let Some(stop) = weak.upgrade() {
                stop.fire();
            }
        });
        let timer = worker
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                callback.as_ref().unchecked_ref(),
                milliseconds,
            )
            .ok()?;
        Some(Deadline {
            worker,
            timer,
            _callback: callback,
        })
    }
}
impl Drop for Deadline {
    fn drop(&mut self) {
        self.worker.clear_timeout_with_handle(self.timer);
    }
}

/// One read's output and exit status, as the machine returned them.
pub(crate) type ProbeOutput = (Vec<u8>, Option<u32>, bool);

/// A health session's reads, each on its own channel of one pinned connection. No command
/// text is passed in: every exec sends the store's rendering of the session's recorded plan.
/// Nothing is reported or retried here; an unfinished read is no reading.
pub(crate) async fn probe_read(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    target: &Target,
    session: &std::rc::Rc<Session>,
    output_limit: usize,
    keep_tail: bool,
    deadline_ms: i32,
) -> Result<ProbeOutput, Refusal> {
    let (target, _, _) = access(target).await?;
    let stop = wait::Stop::collection();
    let _deadline = Deadline::arm(&stop, deadline_ms)
        .ok_or_else(|| Refusal::Failed("no deadline timer".into()))?;
    let work = async {
        let (ssh, _, _, _socket) = connect(
            pins,
            journal,
            session,
            &target,
            &stop,
            #[cfg(feature = "tracer")]
            false,
        )
        .await?;
        journal
            .traffic(session, &target.machine)
            .await
            .map_err(Refusal::Journal)?;
        let mut channel = ssh
            .channel_open_session()
            .await
            .map_err(|e| Refusal::Transport(format!("session channel: {e}")))?;
        {
            // The writer is held from the plan's rendering through the enqueue, so the
            // session cannot end or change between the check and the send.
            let local = crate::worker::local();
            let mut local = local.lock().await;
            let store = local
                .store()
                .ok_or_else(|| Refusal::Journal("the store is locked".into()))?;
            store
                .check_bound_contact(session, &target.machine)
                .map_err(Refusal::Journal)?;
            let command = store.probe_command(session, 0).map_err(Refusal::Journal)?;
            channel
                .exec(true, command.as_bytes())
                .await
                .map_err(|e| Refusal::Transport(format!("exec: {e}")))?;
        }
        let mut output = std::collections::VecDeque::new();
        let mut truncated = false;
        let mut status = None;
        let mut closed = false;
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } => {
                    truncated |= output.len() + data.len() > output_limit;
                    if keep_tail {
                        let incoming = &data[data.len().saturating_sub(output_limit)..];
                        let excess = (output.len() + incoming.len()).saturating_sub(output_limit);
                        output.drain(..excess);
                        output.extend(incoming);
                    } else {
                        let room = output_limit - output.len();
                        output.extend(&data[..data.len().min(room)]);
                    }
                }
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Close => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
        if !closed {
            return Err(Refusal::Transport("the read did not finish".into()));
        }
        let _ = ssh
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        journal.current(session).await.map_err(Refusal::Journal)?;
        Ok((Vec::from(output), status, truncated))
    };
    stop.until(work)
        .await
        .ok_or_else(|| Refusal::Transport("the read was interrupted".into()))?
}

/// Click-only synchronous harness reads share connection admission, elevation, pinned SSH,
/// deadline and private buffers. No intent, command evidence, task or report is created.
async fn private_file_read(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    target: &Target,
    script: impl FnOnce(jobs::Elevation) -> String,
    path: Option<&str>,
    output_limit: usize,
) -> Result<(zeroize::Zeroizing<Vec<u8>>, Option<u32>), String> {
    use zeroize::Zeroizing;
    const UNAVAILABLE: &str =
        "The file could not be downloaded. Check the machine connection and try again.";
    let (target, elevation, _) = access(target).await.map_err(|_| UNAVAILABLE)?;
    let session = resolve(journal, &target.machine, None)
        .await
        .map_err(|_| UNAVAILABLE)?;
    let stop = wait::Stop::collection();
    // A read with no established outcome returns to its row; it never holds the task.
    let _deadline = Deadline::arm(&stop, 60_000).ok_or(UNAVAILABLE)?;
    let work = async {
        let (ssh, _, _, _socket) = connect(
            pins,
            journal,
            &session,
            &target,
            &stop,
            #[cfg(feature = "tracer")]
            false,
        )
        .await
        .map_err(|_| UNAVAILABLE)?;
        journal
            .traffic(&session, &target.machine)
            .await
            .map_err(|_| UNAVAILABLE)?;
        let mut channel = ssh.channel_open_session().await.map_err(|_| UNAVAILABLE)?;
        journal
            .traffic(&session, &target.machine)
            .await
            .map_err(|_| UNAVAILABLE)?;
        {
            let local = crate::worker::local();
            let mut local = local.lock().await;
            let store = local.store().ok_or(UNAVAILABLE)?;
            store
                .check_bound_contact(&session, &target.machine)
                .map_err(|_| UNAVAILABLE)?;
            if let Some(path) = path {
                store
                    .check_transmitted_path(path)
                    .map_err(|_| "This file path cannot be downloaded.")?;
            }
            // Recheck the original bytes after connection waits. Keep the writer
            // through enqueue, so configuring inference cannot change custody even
            // if the channel's send queue yields. No wait separates check and exec.
            channel
                .exec(true, script(elevation).as_bytes())
                .await
                .map_err(|_| UNAVAILABLE)?;
        }
        let mut output = Zeroizing::new(Vec::new());
        let mut status = None;
        let mut closed = false;
        while let Some(message) = channel.wait().await {
            match message {
                ChannelMsg::Data { data } => {
                    if output.len().saturating_add(data.len()) > output_limit {
                        return Err(
                            "The file changed or its transfer could not be verified. Try again.",
                        );
                    }
                    output.extend_from_slice(&data);
                }
                // Remote diagnostics are private too; never retain or display them.
                ChannelMsg::ExtendedData { .. } => {}
                ChannelMsg::ExitStatus { exit_status } => status = Some(exit_status),
                ChannelMsg::Close => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
        let _ = ssh
            .disconnect(russh::Disconnect::ByApplication, "", "en")
            .await;
        journal.current(&session).await.map_err(|_| UNAVAILABLE)?;
        if !closed {
            return Err("The download outcome is unknown. Try again.");
        }
        Ok((output, status))
    };
    stop.until(work)
        .await
        .ok_or("The download was interrupted. Try again.")?
        .map_err(str::to_owned)
}

/// Offers retain their existing unrestricted (except internal state) file-read behavior.
pub(crate) async fn download_file(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    target: &Target,
    path: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    download_file_with_confinement(pins, journal, target, path, false).await
}

pub(crate) async fn download_file_with_confinement(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    target: &Target,
    path: &str,
    confined: bool,
) -> Result<zeroize::Zeroizing<Vec<u8>>, String> {
    use base64::Engine;
    use zeroize::Zeroizing;
    let (output, status) = private_file_read(
        pins,
        journal,
        target,
        |elevation| {
            if confined {
                jobs::file_read_with_confinement(path, elevation, true)
            } else {
                jobs::file_read(path, elevation)
            }
        },
        Some(path),
        1_420_000,
    )
    .await?;
    let decode = || -> Result<Zeroizing<Vec<u8>>, &str> {
        match status {
            Some(44) => return Err("too-large"),
            Some(45) => {
                return Err(
                    "The file is missing, unreadable, or is not a regular file. Try again.",
                );
            }
            Some(46) => return Err("Files under /var/lib/tau-web/ cannot be downloaded."),
            Some(0) => {}
            _ => {
                return Err(
                    "The file could not be downloaded. Check the machine connection and try again.",
                );
            }
        }
        let invalid = "The file changed or its transfer could not be verified. Try again.";
        let split = output.iter().position(|b| *b == b'\n').ok_or(invalid)?;
        let size = std::str::from_utf8(&output[..split])
            .ok()
            .and_then(|s| s.strip_prefix("TAUFILE "))
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|size| *size <= crate::poc::files::LIMIT)
            .ok_or(invalid)?;
        let encoded = Zeroizing::new(
            output[split + 1..]
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect::<Vec<_>>(),
        );
        let bytes = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(&encoded)
                .map_err(|_| invalid)?,
        );
        if bytes.len() != size {
            return Err(invalid);
        }
        Ok(bytes)
    };
    decode().map_err(str::to_owned)
}

pub(crate) async fn list_files(
    pins: &impl PinSource,
    journal: &mut impl BoundJournal,
    target: &Target,
) -> Result<crate::poc::files::Listing, String> {
    let (output, status) =
        private_file_read(pins, journal, target, jobs::file_list, None, 8192).await?;
    if status != Some(0) {
        return Err(
            "The files could not be listed. Check the machine connection and try again.".into(),
        );
    }
    crate::poc::files::Listing::parse(&output)
}

async fn evidence_result(
    journal: &impl BoundJournal,
    session: &Session,
    stop: &wait::Stop,
    report: jobs::Report,
) -> Value {
    let current = journal.current(session).await;
    let mut value = serde_json::to_value(report).expect("report serialization");
    if stop.stopped() || current.is_err() {
        value["historical"] = true.into();
        value["actionable"] = false.into();
        value["why"] = current
            .err()
            .unwrap_or_else(|| "stale result after suspension".into())
            .into();
    }
    value
}

async fn read_job_record(
    channel: &mut russh::Channel<client::Msg>,
    job: &str,
    progress: &super::job_read::Read,
    target: &Target,
    journal: &impl BoundJournal,
    session: &Session,
) -> Result<Record, String> {
    #[cfg(feature = "tracer")]
    crate::testonly::hold_job_read().await?;
    if super::inference::ending() {
        return Err("sessions ended before record was read".into());
    }
    let (_, elevation, _) = access(target).await.map_err(Refusal::access_message)?;
    if super::inference::ending() {
        return Err("sessions ended before record was read".into());
    }
    journal.traffic(session, &target.machine).await?;
    exec_record(
        channel,
        jobs::collect_with_elevation(job, elevation).as_bytes(),
        Some(progress),
        None,
        None,
    )
    .await
}

struct PlacementInput<'a> {
    task: &'a str,
    call: u64,
    job: &'a str,
    bytes: &'a [u8],
}

impl<'a> PlacementInput<'a> {
    fn new(
        journal: &'a impl BoundJournal,
        call: u64,
        job: &'a str,
        bytes: &'a [u8],
    ) -> Result<Self, String> {
        let task = journal.placement_task().ok_or("placement task missing")?;
        Ok(Self {
            task,
            call,
            job,
            bytes,
        })
    }
}

/// The SSH exit status belongs to the wrapper, never to the command. Only a complete,
/// valid record delivered on a normally ended read can establish the command's outcome.
async fn exec_record(
    channel: &mut russh::Channel<client::Msg>,
    bytes: &[u8],
    progress: Option<&super::job_read::Read>,
    input: Option<PlacementInput<'_>>,
    launch_timing: Option<&timings::Launch>,
) -> Result<Record, String> {
    // Beginning the channel send can enqueue bytes before its future resolves. From here
    // cancellation must conservatively retain possible transmission.
    if let Some(input) = &input {
        crate::poc::run::start_placement(input.task, input.call, input.job)?;
    }
    if let Some(progress) = progress {
        progress.mark_sent();
    }
    if let Err(why) = channel.exec(true, bytes).await {
        if let Some(progress) = progress {
            progress.mark_interrupted();
        }
        return Err(format!("exec: {why}"));
    }
    if let Some(input) = input {
        channel
            .data(input.bytes)
            .await
            .map_err(|_| "AI key stdin transmission interrupted")?;
        channel
            .eof()
            .await
            .map_err(|_| "AI key stdin transmission interrupted")?;
    }
    let mut delivered = jobs::ReadDelivery::default();
    let mut refused = false;
    while let Some(message) = channel.wait().await {
        if matches!(&message, ChannelMsg::Success | ChannelMsg::Failure)
            && let Some(timing) = launch_timing
        {
            timing.observing();
        }
        match message {
            ChannelMsg::Failure => refused = true,
            ChannelMsg::Data { data } => delivered.data(&data)?,
            ChannelMsg::ExtendedData { data, .. } => delivered.extended_data(&data),
            ChannelMsg::ExitStatus { exit_status } => delivered.status = Some(exit_status),
            ChannelMsg::Close => {
                delivered.closed = true;
                break;
            }
            _ => {}
        }
    }
    if !delivered.stderr.is_empty() {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = local.store().ok_or("locked before output scan")?;
        let safe = crate::redaction::Redacted::for_store(store, &delivered.stderr, &[])?;
        delivered.stderr = safe.as_bytes().to_vec();
    }
    // A normal Close without ExitStatus (including ExitSignal) is a read failure.
    // The collector separately checks whether the SSH connection itself closed.
    if !refused
        && !delivered.closed
        && let Some(progress) = progress
    {
        progress.mark_interrupted();
    }
    delivered.record()
}

type Ssh = std::rc::Rc<client::Handle<PinCheck>>;

/// One connection's socket registration and its liveness check, dropped together.
struct Link {
    _socket: wait::SocketRegistration,
    _watch: Watch,
}

struct WatchState {
    heard: Arc<std::sync::atomic::AtomicBool>,
    liveness: RefCell<crate::poc::wait::Liveness>,
    ssh: RefCell<std::rc::Weak<client::Handle<PinCheck>>>,
    websocket: web_sys::WebSocket,
}

/// Checks the link every five seconds with the browser's own timer (ADR-0024): a silent link
/// is asked for a reply, and one that stays silent is closed, so whatever waits on it ends as a
/// lost connection (`Refusal::Transport`) instead of waiting for ever.
struct Watch {
    worker: web_sys::WorkerGlobalScope,
    timer: i32,
    state: std::rc::Rc<WatchState>,
    _callback: wasm_bindgen::closure::Closure<dyn FnMut()>,
}
impl Watch {
    fn start(websocket: web_sys::WebSocket) -> Result<Watch, Refusal> {
        use crate::poc::wait::{Beat, LIVENESS_TICK_MS};
        use wasm_bindgen::{JsCast, closure::Closure};
        let state = std::rc::Rc::new(WatchState {
            heard: Arc::default(),
            liveness: RefCell::default(),
            ssh: RefCell::default(),
            websocket,
        });
        let weak = std::rc::Rc::downgrade(&state);
        let callback = Closure::<dyn FnMut()>::new(move || {
            let Some(state) = weak.upgrade() else { return };
            let heard = state
                .heard
                .swap(false, std::sync::atomic::Ordering::Relaxed);
            match state.liveness.borrow_mut().tick(js_sys::Date::now(), heard) {
                Beat::Quiet => {}
                Beat::Keepalive => {
                    if let Some(ssh) = state.ssh.borrow().upgrade() {
                        wasm_bindgen_futures::spawn_local(async move {
                            let _ = ssh.send_keepalive(true).await;
                        });
                    }
                }
                Beat::Stalled => {
                    let _ = state.websocket.close();
                }
            }
        });
        let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let timer = worker
            .set_interval_with_callback_and_timeout_and_arguments_0(
                callback.as_ref().unchecked_ref(),
                LIVENESS_TICK_MS as i32,
            )
            .map_err(|_| Refusal::Failed("no liveness timer".into()))?;
        Ok(Watch {
            worker,
            timer,
            state,
            _callback: callback,
        })
    }
    fn stalled(&self) -> bool {
        self.state.liveness.borrow().stalled()
    }
    fn handshake_error(&self, context: &str, why: String) -> Refusal {
        if self.stalled() {
            Refusal::Transport(crate::poc::wait::STALLED.into())
        } else {
            failed(context)(why)
        }
    }
    /// A handshake frame arrived, outside the SSH byte stream.
    fn heard(&self) {
        self.state
            .heard
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        self.worker.clear_interval_with_handle(self.timer);
        let _ = self.state.websocket.close();
    }
}

type Local<'a, T> = std::pin::Pin<Box<dyn Future<Output = T> + 'a>>;

/// What opening a connection asks of a journal, as an object: the whole relay and SSH handshake
/// is then in the module once, and not once for each kind of journal.
trait Opens {
    fn has_keys(&self) -> bool;
    fn key(&self) -> Local<'_, Option<crate::credential::RelayKey>>;
    fn cycle(&self) -> Option<u64>;
    fn holds<'a>(
        &'a self,
        session: &'a Session,
        machine: &'a str,
    ) -> Local<'a, Result<(), Refusal>>;
}

impl<J: BoundJournal> Opens for J {
    fn has_keys(&self) -> bool {
        self.credentials_available()
    }
    fn key(&self) -> Local<'_, Option<crate::credential::RelayKey>> {
        Box::pin(self.relay_key())
    }
    fn cycle(&self) -> Option<u64> {
        self.command_cycle()
    }
    fn holds<'a>(
        &'a self,
        session: &'a Session,
        machine: &'a str,
    ) -> Local<'a, Result<(), Refusal>> {
        Box::pin(async move {
            self.traffic(session, machine)
                .await
                .map_err(Refusal::Journal)
        })
    }
}

async fn connect(
    pins: &dyn PinSource,
    journal: &dyn Opens,
    session: &Session,
    target: &Target,
    stop: &std::rc::Rc<wait::Stop>,
    #[cfg(feature = "tracer")] tamper_auth: bool,
) -> Result<(Ssh, String, String, Link), Refusal> {
    let (target, elevation, stored_pin) = access(target).await?;
    let pinned = if target.stored {
        stored_pin.ok_or(Refusal::NoPin)?
    } else {
        pins.pin(&target.machine).ok_or(Refusal::NoPin)?
    };
    connect_target(
        Connection {
            target,
            elevation,
            pin: Some(pinned.0),
            first_contact: None,
        },
        journal,
        session,
        stop,
        #[cfg(feature = "tracer")]
        tamper_auth,
    )
    .await
}

struct Connection {
    target: Target,
    elevation: jobs::Elevation,
    pin: Option<String>,
    first_contact: Option<first_contact::Attempt>,
}

async fn connect_target(
    connection: Connection,
    journal: &dyn Opens,
    session: &Session,
    stop: &std::rc::Rc<wait::Stop>,
    #[cfg(feature = "tracer")] tamper_auth: bool,
) -> Result<(Ssh, String, String, Link), Refusal> {
    let Connection {
        target,
        elevation,
        pin: pinned,
        first_contact,
    } = connection;
    let target = &target;
    stop.associate(&session.identity);
    if !journal.has_keys() {
        return Err(Refusal::NoCredentials);
    }
    let Some(relay_key) = journal.key().await else {
        return Err(Refusal::NoCredentials);
    };
    // Borrow the holding only while deriving the transport key, before any network wait.
    let ssh_key = {
        let ssh_key = session
            .client_key(&target.machine)
            .ok_or(Refusal::NoCredentials)?;
        PrivateKey::new(
            KeypairData::Ed25519(Ed25519Keypair::from_seed(&ssh_key.0)),
            "",
        )
        .map_err(|e| Refusal::Failed(format!("ssh client key: {e}")))?
    };

    let url = if first_contact.is_some() && pinned.is_none() {
        target.certificate_contact_url()
    } else {
        target.contact_url(pinned.as_deref())
    }
    .map_err(Refusal::Failed)?;
    #[cfg(feature = "tracer")]
    crate::local_network::check(&url).map_err(|why| Refusal::Failed(why.into()))?;
    let cycle = journal.cycle();
    let mut retries = 0;
    let mut not_before = 0.0;
    let (ws, socket, websocket, watch) = loop {
        if stop.stopped() {
            return Err(Refusal::Journal("stale relay continuation".into()));
        }
        // A retry's back-off is waited out before the new websocket opens, without the host gate.
        let back_off = (not_before - relay_now()?).ceil();
        if back_off > 0.0 {
            relay_wait(back_off as i32, stop).await?;
        }
        journal.holds(session, &target.machine).await?;
        let websocket_timing = Timer::new(cycle, Mark::WebsocketOpen);
        // A relay that accepts the connection and then says nothing ends as a lost connection.
        let opening = std::pin::pin!(WsMeta::connect(&url, None));
        let limit = std::pin::pin!(relay_wait(crate::poc::wait::STALL_AFTER_MS as i32, stop));
        let (mut meta, mut ws) = match futures_util::future::select(opening, limit).await {
            futures_util::future::Either::Left((opened, _)) => {
                opened.map_err(|e| Refusal::Transport(format!("relay websocket: {e}")))?
            }
            futures_util::future::Either::Right((waited, _)) => {
                waited?;
                return Err(Refusal::Transport(crate::poc::wait::STALLED.into()));
            }
        };
        drop(websocket_timing);
        // From the open socket on, the link's silence is watched: the handshake too.
        let watch = Watch::start(meta.wrapped().clone())?;
        let relay_timing = Timer::new(cycle, Mark::RelayVerdict);
        journal.holds(session, &target.machine).await?;
        let socket = stop.socket(meta.wrapped().clone());
        let mut events = meta
            .observe(ObserveConfig::default())
            .await
            .map_err(|e| Refusal::Transport(format!("relay events: {e}")))?;

        // WIR-4 (paid-tcp-relay 844e834): the challenge.
        let challenge = text_frame(&mut ws)
            .await
            .map_err(|why| watch.handshake_error("challenge", why))?;
        watch.heard();
        if target.profile == "paid-v2" && challenge["relay"] != target.relay {
            let _ = meta.wrapped().close_with_code(4002);
            return Err(Refusal::Failed(
                "The relay origin differs from the approved route.".into(),
            ));
        }
        let challenge = challenge["challenge"]
            .as_str()
            .ok_or_else(|| Refusal::Failed(format!("challenge: {challenge}")))?;

        // WIR-5 (paid-tcp-relay 844e834): the AUTH, signed by the relay key.
        let mut aux = [0u8; 32];
        getrandom::fill(&mut aux).map_err(|e| Refusal::Failed(format!("getrandom: {e}")))?;
        let created_at = (js_sys::Date::now() / 1000.0) as u64;
        #[cfg_attr(not(feature = "tracer"), allow(unused_mut))]
        let mut auth = crate::relay_auth::auth_event(
            &relay_key.0,
            &target.relay,
            challenge,
            &target.host,
            target.port,
            created_at,
            &aux,
        )
        .map_err(Refusal::Failed)?;
        #[cfg(feature = "tracer")]
        if tamper_auth {
            // The signature's first hex digit, so up to four of its bits: the event keeps its shape,
            // so only check 2 of paid-tcp-relay's `WIR-6` (844e834) fails.
            let sig = auth["sig"].as_str().expect("signed").to_string();
            let flipped = if sig.starts_with('0') { "1" } else { "0" };
            auth["sig"] = format!("{flipped}{}", &sig[1..]).into();
        }
        // The host gate covers only the spacing wait and the AUTH send: a connection that stalls
        // before its challenge never holds up other dials to the same host.
        let mut slot = relay_slot(&target.host, 0.0, stop).await?;
        journal.holds(session, &target.machine).await?;
        if stop.stopped() {
            return Err(Refusal::Journal("stale relay continuation".into()));
        }
        *slot = Some(relay_now()?);
        ws.send(WsMessage::Text(auth.to_string()))
            .await
            .map_err(|e| Refusal::Transport(format!("AUTH: {e}")))?;
        // Completion is conservative: even a delayed flush cannot bunch two AUTHs together.
        *slot = Some(relay_now()?);
        drop(slot);

        // WIR-7 (paid-tcp-relay 844e834): `{"ok": true}` once the relay has dialed; anything else
        // ends the attempt.
        let verdict = text_frame(&mut ws)
            .await
            .map_err(|why| watch.handshake_error("relay verdict", why))?;
        watch.heard();
        drop(relay_timing);
        if verdict["ok"] != json!(true) {
            let reason = verdict["reason"].as_str().unwrap_or_default().to_string();
            let mut close_code = None;
            while let Some(event) = events.next().await {
                if let WsEvent::Closed(close) = event {
                    close_code = Some(close.code);
                    break;
                }
            }
            if reason == "pace" && retries < 3 {
                // The refused socket is closed before another attempt. No TCP bytes, SSH or
                // command intent exist here. Back off 1.25, 2.5, then 5 seconds, without
                // replacing the caller's stop or extending its existing deadline.
                let _ = meta.wrapped().close();
                drop(ws);
                drop(meta);
                drop(socket);
                not_before = relay_now()? + f64::from(1_250 << retries);
                retries += 1;
                continue;
            }
            return Err(Refusal::Relay { reason, close_code });
        }
        break (ws, socket, meta.wrapped().clone(), watch);
    };

    // WIR-8 (paid-tcp-relay 844e834): from here on, binary frames carry the TCP bytes; SSH runs
    // over them.
    let presented = Arc::new(Mutex::new(None));
    let stopped = Arc::new(Mutex::new(None));
    let handler = PinCheck {
        machine: target.machine.clone(),
        given: (!target.stored)
            .then(|| Book::given(&target.machine, pinned.as_deref().expect("given pin"))),
        first_contact: first_contact.clone(),
        presented: presented.clone(),
        stopped: stopped.clone(),
        generation: crate::lifecycle::owner().generation(),
        session: session.identity.clone(),
        cycle,
        handshake_started: None,
    };
    // ADR-0024: russh's own keepalive and inactivity timeout need a tokio timer the browser does
    // not have; `Watch` does both on the browser's timer.
    let pending_removal = if target.stored {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        local
            .store()
            .ok_or(Refusal::NoPin)?
            .host_certificate_removal(&target.machine)
            .is_some()
    } else {
        false
    };
    let host_keys = crate::pins::HOST_KEY_ALGORITHMS.iter();
    let config = Arc::new(client::Config {
        preferred: russh::Preferred {
            host_key_certificates: if first_contact.is_some() || pending_removal {
                std::borrow::Cow::Borrowed(&[ssh_key::Algorithm::Ed25519])
            } else {
                Default::default()
            },
            key: host_keys
                .map(|name| name.parse().expect("a host-key algorithm"))
                .collect(),
            ..Default::default()
        },
        ..Default::default()
    });
    journal.holds(session, &target.machine).await?;
    let handler = PinCheck {
        handshake_started: cycle.and_then(|_| timings::now()),
        ..handler
    };
    let io = super::relay_io::RelayIo {
        stream: ws.into_io(),
        heard: watch.state.heard.clone(),
    };
    let mut ssh = match client::connect_stream(config, io, handler).await {
        Ok(ssh) => ssh,
        Err(e) => {
            let presented = presented.lock().expect("pin check lock").clone();
            let refused = match stopped.lock().expect("pin check lock").take() {
                Some(Stopped::Refused(refused)) => Some(refused),
                _ => None,
            };
            return Err(match refused {
                Some(Refused::Halted(Halt::Mismatch)) => Refusal::HostKey {
                    pinned: pinned.unwrap_or_else(|| "the installed host key".into()),
                    presented: presented.unwrap_or_default(),
                },
                Some(Refused::Halted(Halt::NoPin)) => Refusal::NoPin,
                Some(Refused::Halted(Halt::ConfirmsReset)) => Refusal::ResetLanded,
                Some(Refused::Journal(why)) => Refusal::Journal(why),
                Some(Refused::Introduction(why)) => Refusal::HostIntroduction(why),
                // The server may still be starting or reloading sshd: nothing was refused.
                None if first_contact.is_some() && pinned.is_none() && presented.is_none() => {
                    Refusal::HostIntroduction(host_certificate::Refusal::PlainKey)
                }
                _ if watch.stalled() => Refusal::Transport(crate::poc::wait::STALLED.into()),
                _ if websocket.ready_state() >= web_sys::WebSocket::CLOSING => {
                    Refusal::Transport(format!("ssh: {e}"))
                }
                _ => Refusal::Failed(format!("ssh: {e}")),
            });
        }
    };
    let host_key = presented
        .lock()
        .expect("pin check lock")
        .clone()
        .unwrap_or_default();

    #[cfg(feature = "tracer")]
    if first_contact.is_some() {
        crate::testonly::session_point("first_contact_before_login").await;
    }
    journal.holds(session, &target.machine).await?;
    let login_timing = Timer::new(cycle, Mark::Login);
    let auth = ssh
        .authenticate_publickey(
            target.user.clone(),
            PrivateKeyWithHashAlg::new(Arc::new(ssh_key), None),
        )
        .await
        .map_err(|e| {
            if ssh.is_closed() || websocket.ready_state() >= web_sys::WebSocket::CLOSING {
                Refusal::Transport(format!("authentication: {e}"))
            } else {
                Refusal::Failed(format!("authentication: {e}"))
            }
        })?;
    drop(login_timing);
    if !auth.success() {
        return Err(Refusal::Failed(format!("authentication refused: {auth:?}")));
    }
    #[cfg(feature = "tracer")]
    if first_contact.is_some() {
        crate::testonly::session_point("first_contact_before_removal").await;
    }
    if first_contact.is_some() || pending_removal {
        journal.holds(session, &target.machine).await?;
        match remove_host_certificate(&ssh, journal, session, target, elevation, stop).await {
            // An ordinary connection goes on with the removal still pending: the pin alone admits
            // the server, and the person may need this connection to repair it.
            Err(Refusal::CertificateRemovalPending) if first_contact.is_none() => (),
            removal => removal?,
        }
    }
    #[cfg(feature = "tracer")]
    {
        crate::testonly::session_point("session_connected").await;
        if crate::testonly::rekey_session("session_connected") {
            ssh.rekey_soon()
                .await
                .map_err(|e| Refusal::Failed(format!("rekey: {e}")))?;
        }
    }
    journal.holds(session, &target.machine).await?;
    let ssh = std::rc::Rc::new(ssh);
    *watch.state.ssh.borrow_mut() = std::rc::Rc::downgrade(&ssh);
    Ok((
        ssh,
        pinned.unwrap_or_else(|| host_key.clone()),
        host_key,
        Link {
            _socket: socket,
            _watch: watch,
        },
    ))
}

/// A fixed first-session command. Only an exit status of zero settles durable removal.
async fn remove_host_certificate(
    ssh: &client::Handle<PinCheck>,
    journal: &dyn Opens,
    session: &Session,
    target: &Target,
    elevation: jobs::Elevation,
    stop: &std::rc::Rc<wait::Stop>,
) -> Result<(), Refusal> {
    let local = crate::worker::local();
    let installation = {
        let mut local = local.lock().await;
        local
            .store()
            .ok_or(Refusal::NoPin)?
            .host_certificate_removal(&target.machine)
    };
    let Some(installation) = installation else {
        return Ok(());
    };
    journal.holds(session, &target.machine).await?;
    let mut channel = ssh
        .channel_open_session()
        .await
        .map_err(|e| Refusal::Transport(e.to_string()))?;
    journal.holds(session, &target.machine).await?;
    channel
        .exec(
            true,
            jobs::fixed_read(host_certificate::REMOVE_CERTIFICATE, elevation),
        )
        .await
        .map_err(|e| Refusal::Transport(e.to_string()))?;
    #[cfg(feature = "tracer")]
    crate::testonly::session_point("first_contact_removal_sent").await;
    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::ExitStatus { exit_status: 0 } => {
                journal.holds(session, &target.machine).await?;
                let machine = target.machine.clone();
                let stop = stop.clone();
                return with_connection_writer(async move |store| {
                    if stop.stopped() {
                        return Err(Refusal::NoPin);
                    }
                    store
                        .host_certificate_removed(&machine, installation)
                        .await
                        .map_err(Refusal::Journal)
                })
                .await
                .ok_or(Refusal::NoPin)?;
            }
            ChannelMsg::ExitStatus { .. } | ChannelMsg::ExitSignal { .. } | ChannelMsg::Failure => {
                return Err(Refusal::CertificateRemovalPending);
            }
            // Only the command's channel closed. A lost connection ends the loop instead.
            ChannelMsg::Close => return Err(Refusal::CertificateRemovalPending),
            _ => {}
        }
    }
    Err(Refusal::Transport(
        "The connection closed before the server confirmed SSH host certificate removal.".into(),
    ))
}

/// The next frame, which the handshake requires to be a JSON text frame.
async fn text_frame(ws: &mut WsStream) -> Result<Value, String> {
    match ws.next().await {
        Some(WsMessage::Text(text)) => {
            serde_json::from_str(&text).map_err(|e| format!("{e}: {text}"))
        }
        Some(WsMessage::Binary(_)) => Err("a binary frame during the handshake".into()),
        None => Err("the relay closed the connection".into()),
    }
}

async fn resolve(
    journal: &mut impl BoundJournal,
    machine: &str,
    origin: Option<&std::rc::Rc<Session>>,
) -> Result<std::rc::Rc<Session>, Refusal> {
    journal
        .connection_session(machine, origin)
        .await
        .map_err(|refusal| match refusal {
            AdmissionRefusal::NoEntry => Refusal::NoEntry(machine.into()),
            AdmissionRefusal::Unbound => Refusal::Unbound(machine.into()),
            AdmissionRefusal::Journal(why) => Refusal::Journal(why),
        })
}

#[cfg(feature = "tracer")]
async fn ssh_point(ssh: &client::Handle<PinCheck>, point: &str) {
    crate::testonly::session_point(point).await;
    if crate::testonly::rekey_session(point) {
        ssh.rekey_soon().await.expect("fixture rekey request");
    }
}
