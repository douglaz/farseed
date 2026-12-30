//! One box-plane command over a pinned SSH connection through the relay, run in the harness
//! worker (`STA-1`): the host-key pin is looked up before any contact (`CHN-R4`), the relay
//! handshake is paid-tcp-relay's at `844e834` (`WIR-4`–`WIR-8`, owned there per `CHN-15`), the
//! host key is checked inside the SSH key exchange (`SEC-11`), and the command is appended to
//! the journal immediately before it leaves as one `exec` (`ARC-7`, `ARC-8`, `STA-4`).
//!
//! A refusal ends the attempt: nothing here retries or reconnects (`ARC-41`).

#[cfg(target_arch = "wasm32")]
mod delivery;
#[cfg(target_arch = "wasm32")]
pub use delivery::*;
#[cfg(target_arch = "wasm32")]
pub(crate) mod goals;
#[cfg(target_arch = "wasm32")]
pub(crate) mod inference;
#[cfg(any(target_arch = "wasm32", test))]
mod job_read;
#[cfg(target_arch = "wasm32")]
mod relay_io;
#[cfg(target_arch = "wasm32")]
mod run;
#[cfg(target_arch = "wasm32")]
mod wait;
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) mod write;
#[cfg(target_arch = "wasm32")]
pub use run::*;
#[cfg(target_arch = "wasm32")]
pub use wait::Stop;
#[cfg(target_arch = "wasm32")]
pub use wait::stop_waits;

mod result;
pub use result::Done;
#[cfg(target_arch = "wasm32")]
pub(crate) use result::background_report;
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) use result::response;
pub(crate) use result::{background_release_forms, release_forms};
#[cfg(target_arch = "wasm32")]
pub(crate) use result::{collected, dispatch_result, held_report};

pub use crate::poc::targets::Target;

/// Where the session's durable record goes: the local store's journal (`crate::store`). Box-plane
/// work is recorded per command before transmission (`ARC-8`), and a failed append means the
/// command is not sent (`STA-3`).
#[allow(
    async_fn_in_trait,
    reason = "used generically and only on one thread: the browser's worker, or a host test"
)]
pub trait Journal {
    /// Refuse literal signature lowering before contact, then repeat under the append writer.
    async fn check_signature(&mut self, machine: &str, command: &[u8])
    -> Result<(), AppendRefusal>;
    /// Check the unresolved-command hold and disposition before contact; repeat atomically
    /// at append.
    async fn check(&self, machine: &str) -> Result<(), AppendRefusal>;
    /// Commit an intent and its scope admission, returning its call identity only afterwards.
    async fn append(
        &mut self,
        entry: &Entry,
        approval: &crate::dispatch::Approval,
    ) -> Result<u64, AppendRefusal>;
    /// Commit the exit status's terminal record before reporting completion.
    async fn terminal(&mut self, terminal: &crate::dispatch::Terminal) -> Result<u64, String>;
    /// The record appended under `seq`, as replayed or applied.
    async fn read(&self, seq: u64) -> Option<Entry>;
    async fn intent(&self, call: u64) -> Option<crate::dispatch::Intent>;
    /// A read bypasses dispositions and records no intent.
    async fn collectable(&self, machine: &str) -> Result<Vec<crate::dispatch::Intent>, String>;
    async fn job_evidence(
        &mut self,
        evidence: &crate::jobs::Evidence,
    ) -> Result<crate::jobs::Report, String>;
    /// Stop before beginning an evidence append; an append already begun completes whole.
    #[cfg(target_arch = "wasm32")]
    async fn job_evidence_unless_stopped(
        &mut self,
        evidence: &crate::jobs::Evidence,
        stop: &Stop,
    ) -> Option<Result<crate::jobs::Report, String>> {
        if stop.stopped() {
            None
        } else {
            Some(self.job_evidence(evidence).await)
        }
    }
}

/// Where host-key pins come from. Read-only here: no path in this module stores a key it was
/// shown, so a first contact through the relay can never pin one (`CHN-R4`).
pub trait PinSource {
    /// The pin of `machine`'s host key, its SHA-256 fingerprint (`SHA256:…`), if one is stored.
    fn pin(&self, machine: &str) -> Option<crate::credential::HostKeyPin>;
}

/// One command's record: what is sent, to which machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub machine: String,
    pub command: Vec<u8>,
    pub provenance: Option<crate::dispatch::CommandProvenance>,
}

/// A policy refusal does not trip the store's failed-append latch.
#[derive(Debug, PartialEq, Eq)]
pub enum AppendRefusal {
    SignatureLowering(crate::modes::SignatureRefusal),
    Storage(String),
    Policy(crate::dispatch::DispatchRefusal),
}

impl std::fmt::Display for AppendRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SignatureLowering(record) => write!(f, "signature-lowering: {record:?}"),
            Self::Storage(why) => f.write_str(why),
            Self::Policy(record) => write!(f, "dispatch: {record:?}"),
        }
    }
}

/// Exact dispatch boundaries: setup and class input never enters through a tool request.
pub fn valid_request(request: &serde_json::Value) -> bool {
    let Some(fields) = request.as_object() else {
        return false;
    };
    fields.iter().all(|(key, value)| match key.as_str() {
        "machine" | "relay" | "host" | "user" => value.is_string(),
        "command" => value.is_string(),
        "port" => value
            .as_u64()
            .is_some_and(|n| n > 0 && n <= u64::from(u16::MAX)),
        #[cfg(feature = "tracer")]
        "fail_append" | "tamper_auth" | "test_no_credentials" => value.is_boolean(),
        _ => false,
    })
}

#[cfg(any(target_arch = "wasm32", test))]
pub struct RecoveryLaunch {
    pub(crate) wrapper: Vec<u8>,
    pub(crate) stdin: Option<zeroize::Zeroizing<Vec<u8>>>,
}

/// Live connection admission is above the dispatch core used by the formal comparison.
#[allow(async_fn_in_trait, reason = "single worker")]
pub trait BoundJournal: Journal {
    fn recovers_missing(&self) -> bool {
        false
    }
    #[cfg(target_arch = "wasm32")]
    fn placement_task(&self) -> Option<&str> {
        None
    }
    /// Page recovery is opt-in; ordinary collection remains read-only.
    async fn resend_launch(
        &mut self,
        _session: &crate::binding::Session,
        _call: u64,
        _job: &str,
        _elevation: crate::jobs::Elevation,
        _pinned: &str,
    ) -> Result<Option<Vec<u8>>, AppendRefusal> {
        Ok(None)
    }
    #[cfg(target_arch = "wasm32")]
    async fn prepare_recovery_launch(
        &mut self,
        session: &crate::binding::Session,
        call: u64,
        job: &str,
        elevation: crate::jobs::Elevation,
        pinned: &str,
    ) -> Result<Option<RecoveryLaunch>, AppendRefusal> {
        self.resend_launch(session, call, job, elevation, pinned)
            .await
            .map(|launch| {
                launch.map(|wrapper| RecoveryLaunch {
                    wrapper,
                    stdin: None,
                })
            })
    }
    /// Reserve possible transmission before enqueuing any command bytes.
    async fn launch_transmission(&mut self, _call: u64, _sent: &[u8]) -> Result<(), String> {
        Ok(())
    }
    /// Opaque, memory-only worker measurement; ordinary harness calls have no task cycle.
    #[cfg(target_arch = "wasm32")]
    fn command_cycle(&self) -> Option<u64> {
        None
    }
    async fn append_bound(
        &mut self,
        session: &crate::binding::Session,
        entry: &Entry,
        approval: &crate::dispatch::Approval,
    ) -> Result<u64, AppendRefusal> {
        self.current(session)
            .await
            .map_err(AppendRefusal::Storage)?;
        self.append(entry, approval).await
    }
    async fn current(&self, session: &crate::binding::Session) -> Result<(), String>;
    async fn machine_contact(
        &self,
        session: &crate::binding::Session,
        machine: &str,
    ) -> Result<(), String>;
    #[cfg(target_arch = "wasm32")]
    async fn traffic(
        &self,
        session: &crate::binding::Session,
        machine: &str,
    ) -> Result<(), String> {
        self.current(session).await?;
        self.machine_contact(session, machine).await
    }
    async fn release(&self, value: serde_json::Value) -> Result<serde_json::Value, String>;
    async fn uncommitted(
        &self,
        evidence: &crate::jobs::Evidence,
        machine: &str,
        command: &str,
    ) -> Result<crate::jobs::Report, String>;
    async fn connection_session(
        &mut self,
        machine: &str,
        origin: Option<&std::rc::Rc<crate::binding::Session>>,
    ) -> Result<std::rc::Rc<crate::binding::Session>, crate::binding::AdmissionRefusal>;
    async fn relay_key(&self) -> Option<crate::credential::RelayKey>;
    fn credentials_available(&self) -> bool {
        true
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) use wait::inspection_active;
