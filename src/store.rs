//! The local store (`STA-23`): the harness worker's encrypted, append-only journal, written by
//! that worker alone (`STA-1`), in the browser's origin-private file system (`STA-2`, spec
//! ADR-0022). Credential format v1, "Local encryption envelope"
//! (`spec/docs/design/credential-format-v1.md`), is followed exactly:
//!
//! - **The envelope**, `envelope.json`: a fresh 32-byte data key, wrapped with AES-256-GCM under
//!   a wrapping key PBKDF2-HMAC-SHA-256 derives from the local passphrase (600,000 iterations, a
//!   fresh 16-byte salt), with the AAD `tau-web/local/v1/<id>`. It is parsed strictly, and every
//!   structural refusal comes before the KDF runs.
//! - **One file per record**, named by its record number in unsigned decimal, the first `0`. Each
//!   record is encrypted separately under the data key, with the AAD
//!   `tau-web/local/v1/<id>/<type>/<number>/<previous>`, `previous` being the predecessor's
//!   content address.
//! - **The commit boundary.** A file under a record name, or under the envelope's, is only ever
//!   made by moving a complete, closed staging file onto it: in OPFS, `getFileHandle(create)`
//!   makes an empty entry at once, so writing the final name directly could leave an empty
//!   record behind a killed worker. A record-named file therefore always holds a complete
//!   record, and one that fails to parse, decrypt or chain is corruption: replay stops and the
//!   store is refused. An append commits when the move resolves; only then is it applied
//!   (`STA-3`).
//! - **Never onto an existing name.** Chromium's `move()` overwrites silently, so after any
//!   failed append (whose move may still have landed) the store refuses further appends until
//!   the worker restarts and re-reads the directory.
//!
//! - **Allocation** (`STA-22b`). Every allocation event is a record of its own, appended before it
//!   is applied; setup approval carries its reservations atomically. Replay applies both
//!   through the same core (`crate::allocation`). A record
//!   the core cannot apply stops replay and refuses the store.
//!
//! What it does not detect, as the format says: the rollback of the whole store, a missing tail
//! of records included.
//!
//! The format and its validation are built on every target, so host tests run them on
//! `MemoryStorage`; the browser's storage and KDF are `opfs` (wasm32 only).

use crate::allocation::{self, Family, Identity, Metadata};
use crate::binding::{
    AdmissionRefusal, BoundMachine, ConnectionRefusal, Exposure, Reason, Session,
};
use crate::credential::{DataKey, LocalPassphrase, WrappingKey};
use crate::dispatch::{Approval, Dispatch, Disposition, DispositionReport, Intent, Terminal};
use crate::harness::{AppendRefusal, Entry, Journal};
use crate::modes::{Acceptance, Mode, SignatureRefusal};
use crate::seed::Seed;
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::rc::{Rc, Weak};
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
thread_local! {
    static PAGE_LATEST_ENDED_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const RECENT_TASK_SUMMARIES: usize = 3;
/// Above this many saved machines, a routine report carries the full setup of the machines in
/// use only; the others get a short row and their setup is read on demand.
const FULL_SETUP_ROWS: usize = 4;
#[cfg(any(target_arch = "wasm32", test))]
const TASK_HISTORY_PAGE_SIZE: usize = 20;
#[cfg(any(target_arch = "wasm32", test))]
const SESSION_HISTORY_PAGE_SIZE: usize = 20;

fn page_task_creation_rank(rank: usize) -> String {
    // Keep ranks sortable at a fixed width. An eight-byte inference key
    // prefix or suffix cannot match a group or span the spaces.
    let rank = rank as u64;
    format!(
        "{:04x} {:04x} {:04x} {:04x}",
        rank >> 48,
        (rank >> 32) as u16,
        (rank >> 16) as u16,
        rank as u16
    )
}

const DELIVERY_HISTORY_HINTS: [&str; 2] = ["earlier_task_summary", "task_urls_eligible"];

pub(crate) fn omit_report_delivery_hints(report: &mut Value) -> bool {
    let Some(deliveries) = report.get_mut("delivery").and_then(Value::as_array_mut) else {
        return false;
    };
    let mut removed = false;
    for delivery in deliveries.iter_mut().filter_map(Value::as_object_mut) {
        for field in DELIVERY_HISTORY_HINTS {
            removed |= delivery.remove(field).is_some();
        }
    }
    removed
}

fn check_report_with_delivery_hints<T>(
    report: &mut Value,
    check: impl Fn(&Value) -> Result<T, String>,
) -> Result<T, String> {
    match check(report) {
        Err(_) if omit_report_delivery_hints(report) => check(report),
        result => result,
    }
}

#[cfg(any(
    all(test, not(target_arch = "wasm32")),
    all(target_arch = "wasm32", feature = "tracer")
))]
fn fixture_history_task_id(rank: usize) -> String {
    format!("{}{:04x}", "a".repeat(44), rank)
}

#[cfg(any(target_arch = "wasm32", test))]
struct EarlierTaskIndex {
    generation: u64,
    position: u64,
    ranks: Vec<usize>,
}

#[cfg(target_arch = "wasm32")]
pub mod opfs;

#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(dead_code, reason = "task keys are driven by the browser worker")
)]
pub(crate) mod ai_keys;
pub(crate) mod authority;
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(dead_code, reason = "credit is driven by the browser worker")
)]
pub(crate) mod credit;
pub mod delivery;
mod goals;
mod journal;

pub(crate) fn check_unique_json(bytes: &[u8]) -> Option<()> {
    journal::check_unique_json(bytes)
}
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(
        dead_code,
        reason = "deployment and custody are driven by the browser worker"
    )
)]
mod provider;
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(dead_code, reason = "the provider uses the browser worker")
)]
pub(crate) mod provisiond;
pub use provisiond::{ProvisiondIntent, ProvisiondRefusal};
mod sessions;
#[cfg(all(test, not(target_arch = "wasm32")))]
use journal::journal;
pub mod devices;
pub mod held;
#[cfg(all(feature = "history-bench", not(target_arch = "wasm32")))]
pub mod history_bench;
pub mod host_certificate;
pub(crate) mod inference;
mod output;
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(
        dead_code,
        reason = "paid-pass renewal actions are driven by the dedicated browser worker"
    )
)]
pub(crate) mod paid_pass;
pub mod pins;
pub mod poc;
pub mod poc_targets;
#[cfg_attr(
    not(target_arch = "wasm32"),
    allow(
        dead_code,
        reason = "the provider adapter is driven by the dedicated browser worker"
    )
)]
pub mod provisioning;
pub mod reinstall;
pub mod restore;
pub(crate) mod unlock_marks;
pub mod utility;

/// The directory the store owns in the origin-private file system.
pub const DIRECTORY: &str = "tau-web-store";
/// `ARC-36a`: a machine bound under the harness default keeps it; the question path is closed.
pub const CLASS_BOUND: &str = "This server was set up as possibly serving people you do not know, \
and it has already been used that way, so its class cannot be relaxed now.";
/// `ARC-36a`, `ARC-37`: an explicit, tightened or restored multi-tenant class is not asked again.
pub const KEY_CLASS_REFUSED: &str = "This server is recorded as possibly serving people you do \
not know, so it cannot hold an AI key that spends your balance.";
/// `ARC-36a`: why work that needs a key conflicts with the harness default, before the question.
pub const KEY_CLASS_CONFLICT: &str = "This work needs an AI key that spends your balance. A \
server that may serve people you do not know cannot hold one, so answer the question below \
before you start.";
/// The envelope's file name.
pub const ENVELOPE: &str = "envelope.json";
/// The one staging name, which is never a record name or the envelope's.
pub const STAGING: &str = "staging";
/// The first record number: the seed record's.
pub const FIRST: u64 = 0;
/// PBKDF2-HMAC-SHA-256's work factor, the format's and nothing else.
pub const ITERATIONS: u32 = 600_000;
/// The recommended shortest local passphrase, in Unicode code points; not enforced.
pub const RECOMMENDED_PASSPHRASE: usize = 16;

/// What a failed unlock reports. A wrong passphrase and a modified envelope fail the same tag,
/// so it claims neither.
pub const WRONG: &str = "wrong passphrase, or the store was modified";

/// The store's 16-byte ID, persisted in the clear.
pub struct StoreId(pub [u8; 16]);

/// The PBKDF2 salt, persisted in the clear.
pub struct Salt(pub [u8; 16]);

/// A record's content address: SHA-256 over the exact bytes stored in its file.
pub struct Address(pub [u8; 32]);

/// Where the store's files live: the directory it owns. The browser's is OPFS (`opfs::Opfs`), the
/// host tests' `MemoryStorage`.
#[allow(
    async_fn_in_trait,
    reason = "used generically and only on one thread: the browser's worker, or a host test"
)]
pub trait Storage {
    /// The names in the store's directory; none if the directory does not exist.
    async fn list(&self) -> Result<Vec<String>, String>;
    /// The bytes of `name`.
    async fn read(&self, name: &str) -> Result<Vec<u8>, String>;
    /// A replay-scoped reader. The default keeps native storage and benchmarks sequential.
    /// Construction does no I/O; replay performs its gap check before the first read.
    fn reader(&self, _numbers: &[u64]) -> ReplayReader {
        ReplayReader::Sequential
    }
    /// Writes `bytes` as the whole of `name`, creating it if absent. In OPFS this is
    /// `getFileHandle(name, { create: true })`, which makes an empty entry at once, then
    /// `createWritable()`, `write()` and `close()`, which commits the contents.
    async fn write(&self, name: &str, bytes: &[u8]) -> Result<(), String>;
    /// Moves `from` onto `to`, which silently replaces an existing `to`.
    async fn rename(&self, from: &str, to: &str) -> Result<(), String>;
}

/// Owns read-ahead without borrowing the candidate Store or giving tasks access to it.
pub enum ReplayReader {
    Sequential,
    #[cfg(target_arch = "wasm32")]
    Opfs(opfs::Reader),
}

impl ReplayReader {
    async fn read<S: Storage>(&mut self, storage: &S, number: u64) -> Result<Vec<u8>, String> {
        match self {
            Self::Sequential => storage.read(&number.to_string()).await,
            #[cfg(target_arch = "wasm32")]
            Self::Opfs(reader) => reader.read(number).await,
        }
    }
}

/// PBKDF2-HMAC-SHA-256 at [`ITERATIONS`], 32 bytes out: WebCrypto's in the worker, the `pbkdf2`
/// crate's on the host. It takes the passphrase by value, so the passphrase is dropped, and
/// zeroized, as soon as the derivation has run.
#[allow(
    async_fn_in_trait,
    reason = "used generically and only on one thread: the browser's worker, or a host test"
)]
pub trait Kdf {
    async fn derive(&self, passphrase: LocalPassphrase, salt: &Salt)
    -> Result<WrappingKey, String>;
}

/// The host's KDF, the same derivation as WebCrypto's.
#[cfg(not(target_arch = "wasm32"))]
pub struct Pbkdf2;

#[cfg(not(target_arch = "wasm32"))]
impl Kdf for Pbkdf2 {
    async fn derive(
        &self,
        passphrase: LocalPassphrase,
        salt: &Salt,
    ) -> Result<WrappingKey, String> {
        let mut key = WrappingKey([0; 32]);
        pbkdf2_sha256(&passphrase.0, &salt.0, ITERATIONS, &mut key.0);
        Ok(key)
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn pbkdf2_sha256(passphrase: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    pbkdf2::pbkdf2_hmac::<Sha256>(passphrase, salt, iterations, out);
}

/// The envelope as stored: exactly these fields, each of exactly this JSON type.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EnvelopeJson {
    version: u64,
    purpose: String,
    id: String,
    kdf: String,
    iterations: u64,
    salt: String,
    nonce: String,
    wrapped_key: String,
}

/// A record as stored, its "journal envelope": the AAD's fields, the nonce, and the ciphertext
/// followed by its tag. The number is a JSON number, so leading zeros are not JSON at all. Stored
/// as exactly this serialization: a JSON object with these members in this order, no
/// whitespace, binary fields as unpadded base64url; any other bytes are refused.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordJson {
    id: String,
    #[serde(rename = "type")]
    kind: String,
    number: u64,
    previous: String,
    nonce: String,
    ciphertext: String,
}

/// What a record carries, encrypted: a seed, dispatch record or allocation event.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub(crate) enum Event {
    /// The operator seed's mnemonic, so a seed-backup ceremony can show the words.
    Seed {
        mnemonic: String,
    },
    /// Pre-intent-format commands remain uncertain: their record also preceded transmission.
    Command {
        machine: String,
        command: String,
    },
    Intent(Intent),
    LaunchPrepared(crate::dispatch::PreparedLaunch),
    LaunchTransmission(crate::dispatch::LaunchAttempt),
    Resend(crate::dispatch::LaunchAttempt),
    OperationIntent(crate::dispatch::OperationIntent),
    OperationObservation(crate::dispatch::Observation),
    OperationReceipt(crate::dispatch::StoredReceipt),
    Association(crate::dispatch::StoredAssociation),
    OperationResponse {
        call: u64,
        body: String,
    },
    Terminal(Terminal),
    JobTerminal(crate::jobs::Evidence),
    JobObservation(crate::jobs::Evidence),
    Disposition(Disposition),
    /// Continuing command choices can acknowledge existing rerun obligations.
    /// Legacy dispositions retain their original replay meaning.
    PocCommandDisposition(Disposition),
    /// One allocation event, recorded before it is applied: a reservation before any external
    /// effect (`STA-22b`), with its seed identifier and derivation version (`STA-22a`).
    Allocation(allocation::Event),
    Setup(crate::dispatch::SetupRecord),
    Delivery(delivery::Record),
    Exposure(Exposure),
    End(crate::binding::End),
    ModeAcceptance(Acceptance),
    Goal(crate::goals::Goal),
    Poc(poc::Record),
    SignatureRefusal(SignatureRefusal),
    ConnectionRefusal(ConnectionRefusal),
    InferenceAccount {
        credential: String,
    },
    /// An operator inference key, kept only as a held value (`twr-tbj`): output read after a
    /// reload is checked against it before the key is entered again. Never used for a request.
    OperatorKey {
        credential: String,
    },
    InferenceIntent(crate::inference::Intent),
    InferenceTerminal(crate::inference::Terminal),
    DedicatedReinstall(reinstall::Record),
    PocTarget(poc_targets::Record),
    /// A target a restore brought back on its recorded identity: nothing is reserved for it.
    PocRestoredTarget(poc_targets::Record),
    Procurement(provisioning::Record),
    Provisiond(provisiond::Record),
    ProvisiondAccount(provisiond::BalanceAccount),
    ProvisiondMint(provisiond::Mint),
    ProvisiondRecoverySaved(String),
    ProvisiondPurchase(provisiond::Journey),
    ProviderProtection(crate::poc::inference::EchoFingerprints),
    PocProviderAccount(crate::poc::provisioning::AccountRecord),
    PocCreditAccount(crate::poc::credit::AccountRecord),
    PocCredit(credit::Record),
    PocAiKey(ai_keys::Record),
    PocCreditExposure(Exposure),
    /// A session of fixed steps only: no goal and no inference approval.
    Utility(utility::Record),
    /// A tap made offline, held until the network returns.
    Held(held::Record),
    /// Re-pairing, key rotation and device revocation on saved servers.
    Devices(devices::Record),
    /// Staged renewal and domain rollover of a paid relay pass.
    PaidPass(paid_pass::Record),
    /// An already admitted alias-to-machine fact the deletion-contact check reads.
    ContactMapping(crate::dispatch::ContactMapping),
    /// An already admitted deletion of a vendor machine: machine traffic to it is refused.
    MachineDeleted {
        vendor: String,
    },
    /// An observation that changed what is durably known about a machine's host keys.
    HostPin(crate::pins::Event),
    HostCertificate(host_certificate::Record),
}

impl Drop for Event {
    fn drop(&mut self) {
        match self {
            Event::Seed { mnemonic } => mnemonic.zeroize(),
            Event::InferenceAccount { credential } | Event::OperatorKey { credential } => {
                credential.zeroize()
            }
            _ => {}
        }
    }
}

/// Only `event` records exist yet: snapshots are later work, and a record of type `snapshot` is
/// refused as unsupported.
const EVENT: &str = "event";

fn envelope_aad(id: &str) -> String {
    format!("tau-web/local/v1/{id}")
}

/// `<id>` is the envelope's encoded ID, unpadded base64url. The format's envelope AAD uses "the
/// encoded ID" and its record template the same `<id>`, so this is read as the same string.
fn record_aad(id: &str, kind: &str, number: u64, previous: &str) -> String {
    format!("tau-web/local/v1/{id}/{kind}/{number}/{previous}")
}

fn cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new_from_slice(key).expect("a 32-byte key")
}

/// Unpadded base64url of exactly `N` bytes: padding, the standard alphabet's `+` and `/`, and
/// non-canonical trailing bits are all refused.
fn decode<const N: usize>(field: &str, text: &str) -> Result<[u8; N], String> {
    let bytes = Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|e| crate::poc::wait::decode_error(field, &e.to_string()))?,
    );
    bytes
        .as_slice()
        .try_into()
        .map_err(|_| crate::poc::wait::decode_length(field, bytes.len() as u64, N as u64))
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    #[cfg(all(test, not(target_arch = "wasm32")))]
    if let Some(bytes) = poc::tests::fixed_identifier_bytes() {
        return Ok(bytes);
    }
    let mut bytes = [0; N];
    getrandom::fill(&mut bytes)
        .map_err(|e| crate::poc::wait::ENTROPY.render(0, "", &e.to_string()))?;
    Ok(bytes)
}

/// The envelope, parsed and checked: everything the KDF and the unwrap need.
struct Envelope {
    id: String,
    salt: Salt,
    nonce: [u8; 12],
    wrapped_key: [u8; 48],
}

impl Envelope {
    /// Refuses, before any KDF: input that is not JSON; a field missing, unknown or of the wrong
    /// type; another version, purpose, KDF or iteration count; a field of the wrong length or not
    /// unpadded base64url.
    fn parse(bytes: &[u8]) -> Result<Envelope, String> {
        let json: EnvelopeJson =
            serde_json::from_slice(bytes).map_err(|_| "invalid store envelope")?;
        if json.version > 1 {
            return Err(journal::NEWER.into());
        }
        if json.version != 1 {
            return Err(format!("version {}, not 1", json.version));
        }
        if json.purpose != "local" {
            return Err("purpose is not \"local\"".into());
        }
        if json.kdf != "PBKDF2-SHA256" {
            return Err("kdf is not \"PBKDF2-SHA256\"".into());
        }
        if json.iterations != u64::from(ITERATIONS) {
            return Err(format!("{} iterations, not {ITERATIONS}", json.iterations));
        }
        decode::<16>("id", &json.id)?;
        Ok(Envelope {
            salt: Salt(decode("salt", &json.salt)?),
            nonce: decode("nonce", &json.nonce)?,
            wrapped_key: decode("wrapped_key", &json.wrapped_key)?,
            id: json.id,
        })
    }
}

/// Whether `name` is a record name: unsigned decimal without leading zeros. Anything else that is
/// not the envelope's name (a staging file, a browser swap file) is not a record.
fn is_record_name(name: &str) -> bool {
    !name.is_empty()
        && name.bytes().all(|b| b.is_ascii_digit())
        && (name == "0" || !name.starts_with('0'))
}

/// What the store's directory holds, before any unlock.
#[derive(Debug, PartialEq, Eq)]
pub enum Found {
    /// No envelope and no record-named file: the only state in which a store is created.
    NoStore,
    /// An envelope, to unlock.
    Envelope,
}

/// Reads the directory. Records without an envelope are refused, never "no store".
pub async fn probe(storage: &impl Storage) -> Result<Found, String> {
    let names = storage.list().await?;
    let envelope = names.iter().any(|n| n == ENVELOPE);
    let records = names.iter().any(|n| is_record_name(n));
    match (envelope, records) {
        (true, _) => Ok(Found::Envelope),
        (false, false) => Ok(Found::NoStore),
        (false, true) => Err(MISSING_ENVELOPE.into()),
    }
}

const MISSING_ENVELOPE: &str = "records without an envelope";

/// Why a create or an unlock did not give a store.
#[derive(Debug, PartialEq, Eq)]
pub enum Failure {
    /// The input was refused and nothing was attempted: the state is unchanged.
    Input(String),
    /// The store is refused (fail closed).
    Refused(String),
}

/// An unlocked store: the data key, the chain's head, and the state replayed from the journal.
pub struct Store<S> {
    storage: S,
    key: DataKey,
    id: String,
    /// The number the next append takes.
    next: u64,
    /// The content address of the record before `next`; zeros before the first.
    previous: Address,
    seed: Option<Seed>,
    /// The allocation metadata, from the seed record on.
    allocation: Option<Metadata>,
    seed_keys: std::cell::RefCell<Option<crate::redaction::SeedKeyCache>>,
    #[cfg(any(test, target_arch = "wasm32"))]
    command_history_protection: std::cell::Cell<Option<(u64, crate::redaction::CustodyDigest)>>,
    /// The holdings stamp (`twr-uyd`): an ordinal and the inventory digest it was issued for.
    #[cfg(any(test, target_arch = "wasm32"))]
    holdings_protection: std::cell::Cell<Option<(u64, crate::redaction::CustodyDigest)>>,
    report_matchers: std::cell::RefCell<Vec<Weak<crate::redaction::ReportMatcher>>>,
    commands: Vec<(u64, Entry)>,
    dispatch: Dispatch,
    renewal_command_calls: poc::RenewalCommandCalls,
    delivery: delivery::State,
    sessions: Vec<Rc<Session>>,
    sessions_by_id: std::collections::BTreeMap<String, usize>,
    // Each machine's bindings are in admission order. Only its last binding may be live.
    sessions_by_machine: std::collections::BTreeMap<String, Vec<usize>>,
    inference: inference::State,
    credit: credit::State,
    ai_keys: Vec<ai_keys::Entry>,
    ai_key_retirements: std::collections::BTreeMap<String, ai_keys::Retirement>,
    reinstall: reinstall::State,
    pins: crate::pins::Book,
    certificate_introductions: Vec<host_certificate::Introduction>,
    poc_targets: std::collections::BTreeMap<String, poc_targets::Record>,
    utility: utility::State,
    held: held::State,
    devices: devices::State,
    paid_pass: paid_pass::State,
    /// The targets a restore brought back, by machine name.
    restored_targets: std::collections::BTreeSet<String>,
    procurement: Option<provisioning::Purchase>,
    balance_accounts: Vec<provisiond::BalanceAccount>,
    provisiond_balance_states:
        std::collections::BTreeMap<(String, String), provisiond::BalanceState>,
    provisiond_mints: std::collections::BTreeMap<String, provisiond::Mint>,
    provisiond_purchases: std::collections::BTreeMap<provisiond::BalanceKey, provisiond::Purchase>,
    provisiond_owned: std::collections::BTreeMap<(String, String), provisiond::Purchase>,
    provisiond_latest_deposits: std::collections::BTreeMap<provisiond::BalanceKey, String>,
    provisiond_extensions: std::collections::BTreeMap<String, provisiond::Extension>,
    provisiond_attempts: std::collections::BTreeMap<String, provisiond::Attempt>,
    procurement_recovery: provisioning::Recovery,
    procurement_email: provisioning::EmailState,
    // Rebuilt from encrypted custody records, including addresses replaced by the operator.
    provider_emails: Vec<Zeroizing<String>>,
    closed_purchases: Vec<provisioning::Purchase>,
    completed_purchases: Vec<provisioning::Purchase>,
    procurement_selection: Option<provisioning::ReviewedSelection>,
    provider_vendor: crate::poc::provisioning::Vendor,
    provider_origin: String,
    provider_accounts: std::collections::BTreeMap<
        crate::poc::provisioning::Vendor,
        std::collections::BTreeMap<String, provider::HeldAccount>,
    >,
    deployment_origin: Option<String>,
    deployment_relay: Option<crate::credential::RelayKey>,
    authority: Rc<crate::lifecycle::Authority>,
    response_calls: std::collections::BTreeSet<u64>,
    exposure_ledger: Vec<Exposure>,
    exposures_by_session: std::collections::BTreeMap<String, usize>,
    unpinned_machines: std::collections::BTreeSet<String>,
    ended_sessions: std::collections::BTreeSet<String>,
    conduct_acceptances: Vec<Acceptance>,
    acceptances_by_session: std::collections::BTreeMap<String, usize>,
    goals: Vec<crate::goals::Goal>,
    goals_by_session: std::collections::BTreeMap<String, usize>,
    poc: std::collections::BTreeMap<String, poc::Task>,
    poc_by_session: std::collections::BTreeMap<String, String>,
    /// Creation-record order, rebuilt by the same Create/Start projection on unlock.
    poc_creation_order: Vec<String>,
    /// Omitted creation ranks from the last task report.
    #[cfg(any(target_arch = "wasm32", test))]
    poc_earlier_tasks: std::cell::RefCell<Option<EarlierTaskIndex>>,
    #[cfg(any(target_arch = "wasm32", test))]
    // Generation of the routine report that described the current session index.
    session_history_generation: std::cell::Cell<Option<u64>>,
    #[cfg(any(target_arch = "wasm32", test))]
    purchase_history_report: std::cell::Cell<Option<(u64, usize)>>,
    /// Memory-only diagnostics; never substitute for a journaled task transition.
    #[cfg(target_arch = "wasm32")]
    poc_reconciliation_failures: std::collections::BTreeMap<String, (u64, String)>,
    pending_requirements: std::collections::BTreeMap<String, goals::Pending>,
    poc_requirement_candidate: u64,
    signature_refusals: Vec<SignatureRefusal>,
    connection_refusals: Vec<ConnectionRefusal>,
    /// Set by a failed append, whose move may have landed: no append follows in this worker.
    failed: Option<String>,
    /// Set when a purchase record or a successful order reply is refused before anything is
    /// written: no purchase step follows in this worker, while other appends still do. Never
    /// saved; only a reopened store clears it.
    procurement_failed: Option<String>,
    uncommitted_evidence: Option<crate::dispatch::EvidenceDiagnostic>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum OperationError {
    Policy(crate::dispatch::RequestRefusal),
    Storage(String),
}

/// Creates a store where there is none: the envelope first, then the seed record. A worker killed
/// between the two leaves an envelope with no record, which an unlock with that envelope's
/// passphrase finishes by generating the seed (`Store::finish_creation`); a worker killed before
/// the envelope's move leaves no store, at most a staging file.
pub async fn create<S: Storage>(
    storage: S,
    kdf: &impl Kdf,
    passphrase: LocalPassphrase,
) -> Result<Store<S>, Failure> {
    // Validate UTF-8 without enforcing a length, normalizing or trimming.
    std::str::from_utf8(&passphrase.0)
        .map_err(|_| Failure::Input("The passphrase is not UTF-8.".into()))?;
    match probe(&storage).await {
        Ok(Found::NoStore) => {}
        Ok(Found::Envelope) => return Err(Failure::Refused("a store already exists".into())),
        Err(e) => return Err(Failure::Refused(e)),
    }
    let (key, id, envelope) = new_envelope(kdf, passphrase).await?;
    storage
        .write(STAGING, &envelope)
        .await
        .map_err(Failure::Refused)?;
    storage
        .rename(STAGING, ENVELOPE)
        .await
        .map_err(Failure::Refused)?;
    let mut store = Store::new(storage, key, id);
    store.finish_creation().await.map_err(Failure::Refused)?;
    Ok(store)
}

/// A fresh data key, its store's identifier, and the v1 local envelope that wraps the key under
/// the passphrase. Nothing is written here.
async fn new_envelope(
    kdf: &impl Kdf,
    passphrase: LocalPassphrase,
) -> Result<(DataKey, String, Vec<u8>), Failure> {
    let refused = Failure::Refused;
    let id = URL_SAFE_NO_PAD.encode(StoreId(random()?).0);
    let salt = Salt(random().map_err(refused)?);
    let nonce: [u8; 12] = random().map_err(refused)?;
    let mut key = DataKey([0; 32]);
    getrandom::fill(&mut key.0)
        .map_err(|e| Failure::Refused(crate::poc::wait::ENTROPY.render(0, "", &e.to_string())))?;
    let wrapping = kdf.derive(passphrase, &salt).await.map_err(refused)?;
    let wrapped_key = cipher(&wrapping.0)
        .encrypt(
            &nonce.into(),
            Payload {
                msg: &key.0,
                aad: envelope_aad(&id).as_bytes(),
            },
        )
        .expect("AES-GCM seals 32 bytes");
    drop(wrapping);
    let envelope = serde_json::to_vec(&EnvelopeJson {
        version: 1,
        purpose: "local".into(),
        id: id.clone(),
        kdf: "PBKDF2-SHA256".into(),
        iterations: ITERATIONS.into(),
        salt: URL_SAFE_NO_PAD.encode(salt.0),
        nonce: URL_SAFE_NO_PAD.encode(nonce),
        wrapped_key: URL_SAFE_NO_PAD.encode(wrapped_key),
    })
    .expect("the envelope serializes");
    Ok((key, id, envelope))
}

impl From<String> for Failure {
    fn from(why: String) -> Failure {
        Failure::Refused(why)
    }
}

/// Unlocks the store: the envelope is parsed strictly, then the wrapping key derived and
/// cleared once the data key is unwrapped, then every record replayed in order. Any failure is a
/// refusal, and nothing is written.
pub async fn unlock<S: Storage>(
    storage: S,
    kdf: &impl Kdf,
    passphrase: LocalPassphrase,
) -> Result<Store<S>, String> {
    let _unlock_end = unlock_marks::begin();
    let envelope_timing = unlock_marks::Timer::new(unlock_marks::Mark::Envelope);
    if probe(&storage).await? != Found::Envelope {
        return Err("there is no store to unlock".into());
    }
    let envelope = Envelope::parse(&storage.read(ENVELOPE).await?)
        .map_err(|e| format!("the envelope is not a v1 local envelope: {e}"))?;
    drop(envelope_timing);
    let kdf_timing = unlock_marks::Timer::new(unlock_marks::Mark::Kdf);
    let wrapping = kdf.derive(passphrase, &envelope.salt).await?;
    drop(kdf_timing);
    let unwrapped = cipher(&wrapping.0).decrypt(
        &envelope.nonce.into(),
        Payload {
            msg: &envelope.wrapped_key,
            aad: envelope_aad(&envelope.id).as_bytes(),
        },
    );
    drop(wrapping);
    let unwrapped = Zeroizing::new(unwrapped.map_err(|_| WRONG.to_string())?);
    let mut key = DataKey([0; 32]);
    key.0.copy_from_slice(&unwrapped);
    let mut store = Store::new(storage, key, envelope.id);
    store.replay().await.map_err(journal::refusal)?;
    let _restore_timing = unlock_marks::Timer::new(unlock_marks::Mark::Restore);
    store.inference.recovered = store.inference_revocations().into_iter().collect();
    if store.next == FIRST {
        store.finish_creation().await?;
    }
    Ok(store)
}

impl<S: Storage> Store<S> {
    pub(crate) fn check_box_job(&self, machine: &str) -> Result<(), AppendRefusal> {
        if self.inference.ended {
            return Err(AppendRefusal::Storage(
                crate::poc::wait::SESSIONS_ENDED.into(),
            ));
        }
        self.dispatch
            .check_command(machine)
            .map_err(AppendRefusal::Policy)?;
        if self.pending_machine(machine) {
            return Err(AppendRefusal::Storage("proposal approval pending".into()));
        }
        Ok(())
    }

    fn new(storage: S, key: DataKey, id: String) -> Store<S> {
        let authority = crate::lifecycle::owner();
        authority.seal_identity();
        Store {
            storage,
            key,
            id,
            next: FIRST,
            previous: Address([0; 32]),
            seed: None,
            allocation: None,
            seed_keys: std::cell::RefCell::new(None),
            #[cfg(any(test, target_arch = "wasm32"))]
            command_history_protection: std::cell::Cell::new(None),
            #[cfg(any(test, target_arch = "wasm32"))]
            holdings_protection: std::cell::Cell::new(None),
            report_matchers: std::cell::RefCell::new(Vec::new()),
            commands: Vec::new(),
            dispatch: Dispatch::default(),
            renewal_command_calls: poc::RenewalCommandCalls::default(),
            delivery: delivery::State::default(),
            sessions: Vec::new(),
            sessions_by_id: Default::default(),
            sessions_by_machine: Default::default(),
            inference: inference::State::default(),
            credit: credit::State::default(),
            ai_keys: Vec::new(),
            ai_key_retirements: Default::default(),
            reinstall: Default::default(),
            pins: Default::default(),
            certificate_introductions: Vec::new(),
            poc_targets: Default::default(),
            utility: Default::default(),
            held: Default::default(),
            devices: Default::default(),
            paid_pass: Default::default(),
            restored_targets: Default::default(),
            procurement: None,
            provisiond_balance_states: Default::default(),
            balance_accounts: Vec::new(),
            provisiond_mints: Default::default(),
            provisiond_purchases: Default::default(),
            provisiond_owned: Default::default(),
            provisiond_latest_deposits: Default::default(),
            provisiond_attempts: Default::default(),
            provisiond_extensions: Default::default(),
            procurement_recovery: Default::default(),
            procurement_email: Default::default(),
            provider_emails: Vec::new(),
            closed_purchases: Vec::new(),
            completed_purchases: Vec::new(),
            procurement_selection: None,
            // The page has one configured purchase provider.
            provider_vendor: crate::poc::provisioning::Vendor::Lnvps,
            provider_origin: String::new(),
            provider_accounts: Default::default(),
            deployment_origin: None,
            deployment_relay: None,
            authority,
            response_calls: std::collections::BTreeSet::new(),
            exposure_ledger: Vec::new(),
            exposures_by_session: Default::default(),
            unpinned_machines: Default::default(),
            ended_sessions: Default::default(),
            conduct_acceptances: Vec::new(),
            acceptances_by_session: Default::default(),
            goals: Vec::new(),
            goals_by_session: Default::default(),
            poc: Default::default(),
            poc_by_session: Default::default(),
            poc_creation_order: Vec::new(),
            #[cfg(any(target_arch = "wasm32", test))]
            poc_earlier_tasks: Default::default(),
            #[cfg(any(target_arch = "wasm32", test))]
            session_history_generation: Default::default(),
            #[cfg(any(target_arch = "wasm32", test))]
            purchase_history_report: Default::default(),
            #[cfg(target_arch = "wasm32")]
            poc_reconciliation_failures: Default::default(),
            pending_requirements: Default::default(),
            poc_requirement_candidate: 0,
            signature_refusals: Vec::new(),
            connection_refusals: Vec::new(),
            failed: None,
            procurement_failed: None,
            uncommitted_evidence: None,
        }
    }

    pub fn uncommitted_evidence(&self) -> Option<&crate::dispatch::EvidenceDiagnostic> {
        self.uncommitted_evidence.as_ref()
    }

    /// The storage the store writes to.
    pub fn storage(&self) -> &S {
        &self.storage
    }

    /// The operator seed, from the first record.
    pub fn seed(&self) -> Option<&Seed> {
        self.seed.as_ref()
    }

    /// The record numbers, in order.
    pub fn records(&self) -> std::ops::Range<u64> {
        FIRST..self.next
    }

    /// The allocation metadata (`STA-22b`), as journaled.
    pub fn allocation(&self) -> &Metadata {
        self.allocation
            .as_ref()
            .expect("a created or unlocked store holds its seed")
    }

    /// Reserves `family`'s next unused index (`STA-22`, `STA-22b`): the core issues it, the
    /// reservation is appended, applied once the append commits (`STA-3`), and only then
    /// returned. The caller names no index, so no call reserves a recorded one (`CNF-72`).
    pub async fn allocate(&mut self, family: Family) -> Result<Identity, String> {
        let identity = self.allocation().issue(family).map_err(|e| e.to_string())?;
        self.record(allocation::Event::Reserve(identity.clone()))
            .await?;
        Ok(identity)
    }

    /// Journals the stated seed-backup ceremony completion for this store's seed (`STA-23`, `STA-3`).
    /// The seed-backup ceremony state machine calls this after checking or explicit skip.
    pub async fn seed_backup(&mut self, completion: allocation::Completion) -> Result<(), String> {
        self.record(allocation::Event::SeedBackup {
            seed: self.allocation().seed().into(),
            completion,
        })
        .await
    }

    /// Imports all twelve re-entered words and compares the current seed identifier.
    /// The owned input is zeroized on every return, including malformed UTF-8.
    pub async fn seed_backup_reentry(&mut self, words: Zeroizing<Vec<u8>>) -> Result<(), String> {
        let text = std::str::from_utf8(&words).map_err(|_| "The entry is not UTF-8.")?;
        let entered = Seed::import(text).map_err(|e| match e {
            crate::seed::ImportError::WordCount(_) => "Enter exactly twelve words.".into(),
            crate::seed::ImportError::UnknownWord { position } => {
                format!("The word at position {position} is not on the English word list.")
            }
            crate::seed::ImportError::Checksum => {
                "The words do not pass the checksum check.".into()
            }
        })?;
        if entered.id() != self.allocation().seed() {
            return Err("The entry does not match this seed.".into());
        }
        self.seed_backup(allocation::Completion::FullReentry).await
    }

    /// Journals an adapter's observation of an identity: created or destroyed. One the metadata
    /// cannot apply is refused and never journaled. An adapter cannot observe Failed: that takes
    /// the writer's own proof, [`Store::fail_unsent`] (`STA-22b`).
    pub async fn observe(&mut self, observation: allocation::Event) -> Result<(), String> {
        use allocation::Event::{Created, Destroyed};
        if !matches!(observation, Created(_) | Destroyed(_)) {
            return Err("only created and destroyed are observations".into());
        }
        self.record(observation).await
    }

    /// Journals an approved create for a reserved allocation before its handoff (`STA-22b`):
    /// refused once the allocation is no longer reserved or its create is already possibly sent, and
    /// always for a reservation that a Restore brought in or whose seed Replace retired.
    pub async fn create_intent(&mut self, identity: Identity) -> Result<(), String> {
        self.record(allocation::Event::CreateIntent(identity)).await
    }

    /// The sole writer's Failed (`STA-22b`): checks that this reserved allocation's create was
    /// never possibly sent against the current allocation history, and appends that proof
    /// before applying Failed. Refused, journaling nothing, when the proof does not hold.
    pub async fn fail_unsent(&mut self, identity: Identity) -> Result<(), String> {
        let checked_sequence = self.allocation().sequence();
        self.record(allocation::Event::FailUnsent(allocation::FailureProof {
            identity,
            checked_sequence,
        }))
        .await
    }

    /// Appends `event` if the core applies it, then applies it once committed.
    async fn record(&mut self, event: allocation::Event) -> Result<(), String> {
        let mut next = self.allocation().clone();
        next.apply(&event).map_err(|e| e.to_string())?;
        self.commit(&Event::Allocation(event)).await?;
        self.allocation = Some(next);
        Ok(())
    }

    /// One atomic operator approval: reserve on a clone, commit, then apply both projections.
    pub async fn approve_setup(
        &mut self,
        entries: Vec<crate::dispatch::MachineEntry>,
    ) -> Result<crate::dispatch::SetupApproval, String> {
        use crate::dispatch::*;
        let (monthly_sat, annual_sat) = totals(&entries)?;
        let mut allocation = self.allocation().clone();
        let mut approved = Vec::new();
        for entry in entries {
            let identity = allocation
                .issue(Family::Machines)
                .map_err(|e| e.to_string())?;
            allocation
                .apply(&allocation::Event::Reserve(identity.clone()))
                .map_err(|e| e.to_string())?;
            approved.push(ApprovedEntry {
                entry,
                identity,
                access: Some(Access::ad_hoc()),
            });
        }
        let approval = SetupApproval {
            entries: approved,
            monthly_sat,
            annual_sat,
            class_default: true,
        };
        self.setup_record(SetupRecord::Approval(approval.clone()))
            .await?;
        Ok(approval)
    }

    pub async fn answer_class(
        &mut self,
        machine: String,
        answer: crate::dispatch::ClassAnswer,
    ) -> Result<(), String> {
        self.allocation()
            .issue(Family::Machines)
            .map_err(|e| e.to_string())?;
        // `ARC-36a`: once bound under the harness default, the question path is closed.
        if self
            .dispatch
            .approved_entries
            .get(&machine)
            .is_some_and(crate::dispatch::ApprovedMachine::harness_default)
            && self.ever_bound(&machine)
        {
            return Err(CLASS_BOUND.into());
        }
        // A purchase's later records restate the class it was approved with until its handoff.
        if self
            .procurement
            .as_ref()
            .is_some_and(|p| p.machine == machine && p.target.is_none())
        {
            return Err("Finish connecting this server before answering.".into());
        }
        self.setup_record(crate::dispatch::SetupRecord::Class(
            crate::dispatch::ClassRecord {
                machine,
                answer,
                class: answer.class(),
            },
        ))
        .await
    }

    /// Whether any session, ended ones included, was ever bound to this machine.
    pub(crate) fn ever_bound(&self, machine: &str) -> bool {
        self.exposure_ledger
            .iter()
            .any(|e| e.bound_set.iter().any(|b| b.machine == machine))
    }

    async fn setup_record(&mut self, record: crate::dispatch::SetupRecord) -> Result<(), String> {
        if let crate::dispatch::SetupRecord::Requirements(approval) = &record {
            // Requirements change one approved machine and no allocation metadata.
            // Validate before commit without copying unrelated calls and evidence.
            self.dispatch.check_requirements(approval)?;
            let number = self.commit(&Event::Setup(record.clone())).await?;
            self.apply_requirements_task(number, &record);
            self.dispatch
                .apply_setup(self.allocation.as_mut().expect("seed first"), &record)
                .expect("validated requirements apply after commit");
            return Ok(());
        }
        let mut dispatch = self.measured_dispatch_copy();
        let mut allocation = self.allocation().clone();
        dispatch.apply_setup(&mut allocation, &record)?;
        if matches!(record, crate::dispatch::SetupRecord::Approval(_)) {
            dispatch.setup_approval = Some(self.next);
        }
        let number = self.commit(&Event::Setup(record.clone())).await?;
        self.apply_requirements_task(number, &record);
        self.apply_class_answer(&record);
        self.dispatch = dispatch;
        self.allocation = Some(allocation);
        Ok(())
    }

    /// Bare binding grants no session authority.
    pub async fn bind(&mut self, _machine: &str) -> Result<String, String> {
        Err("explicit inference approval required".into())
    }

    #[cfg(any(
        test,
        feature = "tracer",
        all(feature = "history-bench", not(target_arch = "wasm32"))
    ))]
    pub async fn admit_fixture(&mut self, machine: &str) -> Result<String, String> {
        self.admit(machine, &[], crate::binding::InferenceApproval::synthetic())
            .await
    }

    #[cfg(any(test, feature = "tracer"))]
    pub async fn admit_fixture_with_modes(
        &mut self,
        machine: &str,
        modes: &[Mode],
    ) -> Result<String, String> {
        self.admit(
            machine,
            modes,
            crate::binding::InferenceApproval::synthetic(),
        )
        .await
    }

    /// Admission allocates nothing. The key uses the approved entry's journaled identity.
    pub async fn admit(
        &mut self,
        machine: &str,
        modes: &[Mode],
        inference_approval: crate::binding::InferenceApproval,
    ) -> Result<String, String> {
        self.admit_with_credit(machine, modes, inference_approval, false)
            .await
    }

    pub(crate) async fn admit_with_credit(
        &mut self,
        machine: &str,
        modes: &[Mode],
        inference_approval: crate::binding::InferenceApproval,
        credit: bool,
    ) -> Result<String, String> {
        self.authority.ordinary()?;
        if credit && !self.credit_can_start() {
            return Err("Read a positive inference credit balance before Start.".into());
        }
        self.admit_unfunded(machine, modes, inference_approval, credit)
            .await
    }

    /// The standard setup's fixed steps ask no AI, so its session needs no balance. AI help
    /// inside it pays from the credit account once there is one.
    pub(crate) async fn admit_unfunded(
        &mut self,
        machine: &str,
        modes: &[Mode],
        inference_approval: crate::binding::InferenceApproval,
        credit: bool,
    ) -> Result<String, String> {
        self.authority.ordinary()?;
        inference_approval.validate()?;

        if !crate::poc::inference::safe(
            self,
            &serde_json::to_value(&inference_approval).map_err(|_| "approval encoding")?,
            &[],
        ) {
            return Err("inference approval contains protected or unscannable material".into());
        }
        if self.inference.ended {
            return Err(crate::poc::wait::SESSIONS_ENDED.into());
        }
        self.check_binding_modes(machine, modes)?;
        self.dispatch
            .check_binding(machine)
            .map_err(|e| format!("{e:?}"))?;
        if self.machine_bound(machine) {
            return Err("already bound".into());
        }
        if self.connecting(machine) {
            return Err("T3 Code is being connected or disconnected on this server. Wait a minute, then start again.".into());
        }
        if self.step_holds(machine) {
            return Err("A restore point step is still open on this server. Open the server and let it finish first.".into());
        }
        let identity = self.dispatch.approved_entries[machine]
            .approved
            .identity
            .clone();
        self.check_bindable_identity(&identity, "binding")?;
        let signing = self.active_identity(machine).ok_or("no approved machine")?;
        self.check_bindable_identity(&signing, "binding")?;
        let key = self
            .seed()
            .expect("seed first")
            .ssh_client_key(signing.derivation_version, signing.index)
            .map_err(|_| "client key derivation refused")?;
        let session = format!("session-{}", self.next);
        let exposure = Exposure {
            inference_approval,
            accepted_modes: modes.to_vec(),
            session: session.clone(),
            bound_set: vec![BoundMachine {
                machine: machine.into(),
                identity,
            }],
        };
        let event = if credit {
            Event::PocCreditExposure(exposure.clone())
        } else {
            Event::Exposure(exposure.clone())
        };
        self.commit(&event).await?;
        // One open session per machine: the goal takes it from a health read in flight.
        self.end_utility(machine);
        if credit {
            self.credit.sessions.insert(session.clone());
        }
        self.pending_requirements.retain(|owner, _| {
            self.sessions_by_id
                .get(owner)
                .is_some_and(|index| !self.sessions[*index].ended.get())
        });
        self.push_exposure(exposure);
        self.push_session(Session::new(session.clone(), machine.into(), key));
        Ok(session)
    }

    // These vectors retain journal order; the indexes borrow their positions and
    // are populated only when the corresponding committed projection is applied.
    fn push_exposure(&mut self, exposure: Exposure) {
        if exposure.accepted_modes.contains(&Mode::NoArtifactPin) {
            self.unpinned_machines
                .extend(exposure.bound_set.iter().map(|bound| bound.machine.clone()));
        }
        self.exposures_by_session
            .entry(exposure.session.clone())
            .or_insert(self.exposure_ledger.len());
        self.exposure_ledger.push(exposure);
    }

    fn session_exposure(&self, session: &str) -> Option<&Exposure> {
        self.exposures_by_session
            .get(session)
            .map(|index| &self.exposure_ledger[*index])
    }

    fn push_session(&mut self, session: Session) {
        for machine in &session.bound_set {
            self.sessions_by_machine
                .entry(machine.clone())
                .or_default()
                .push(self.sessions.len());
        }
        self.sessions_by_id
            .entry(session.identity.clone())
            .or_insert(self.sessions.len());
        self.sessions.push(Rc::new(session));
        self.invalidate_session_history();
    }

    fn invalidate_session_history(&self) {
        #[cfg(any(target_arch = "wasm32", test))]
        self.session_history_generation.set(None);
    }

    fn stored_session(&self, session: &str) -> Option<&Rc<Session>> {
        self.sessions_by_id
            .get(session)
            .map(|index| &self.sessions[*index])
    }

    fn last_machine_session(&self, machine: &str) -> Option<&Session> {
        let &index = self.sessions_by_machine.get(machine)?.last()?;
        Some(&self.sessions[index])
    }

    fn earlier_session_count(&self, machine: &str) -> usize {
        let Some(indices) = self.sessions_by_machine.get(machine) else {
            return 0;
        };
        indices.len()
            - usize::from(
                indices
                    .last()
                    .is_some_and(|&i| !self.sessions[i].ended.get()),
            )
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn protect_session_history_page(
        &self,
        generation: u64,
        machine: &str,
        page: u32,
        request: &str,
    ) -> Option<Value> {
        // A compact report describes the session index. Other journal appends
        // leave that window open, and each reply projects the current row facts.
        if generation != self.authority.generation()
            || self.session_history_generation.get() != Some(generation)
            || !self.dispatch.approved_entries.contains_key(machine)
        {
            return None;
        }
        let count = self.earlier_session_count(machine);
        let indices = self
            .sessions_by_machine
            .get(machine)
            .map_or(&[][..], Vec::as_slice);
        // The live binding, if any, is after the ended prefix. A slice picks the page
        // directly in admission order without walking any other machine or older page.
        let rows = indices[..count]
            .chunks(SESSION_HISTORY_PAGE_SIZE)
            .nth(page as usize)
            .unwrap_or_default();
        let sessions: Vec<_> = rows
            .iter()
            .map(|&i| self.session_view(&self.sessions[i]))
            .collect();
        let value = json!({"task_details":{
            "machine":machine,"page":page,"request":request,"generation":generation.to_string(),
            "count":count,"sessions":sessions,
        }});
        let protected = self.protect_page_publication(&value).ok()?;
        let before = &value["task_details"];
        let after = &protected["task_details"];
        let sessions = after["sessions"].as_array()?;
        (["machine", "page", "request", "generation", "count"]
            .iter()
            .all(|field| before[*field] == after[*field])
            && sessions.len() == rows.len()
            && sessions.iter().zip(rows).all(|(row, &i)| {
                let session = &self.sessions[i];
                row["identity"] == session.identity
                    && row["session_state"] == "ended"
                    && row["bound_set"] == json!(session.bound_set)
            }))
        .then_some(protected)
    }

    fn push_acceptance(&mut self, acceptance: Acceptance) {
        self.acceptances_by_session
            .entry(acceptance.session.clone())
            .or_insert(self.conduct_acceptances.len());
        self.conduct_acceptances.push(acceptance);
    }

    fn accepted_no_brief(&self, session: &str) -> bool {
        self.acceptances_by_session
            .get(session)
            .is_some_and(|index| self.conduct_acceptances[*index].mode == Mode::NoBrief)
    }

    fn page_latest_ended_task(&self) -> Option<&str> {
        #[cfg(test)]
        PAGE_LATEST_ENDED_LOOKUPS.with(|lookups| lookups.set(lookups.get() + 1));
        self.poc_creation_order
            .iter()
            .rev()
            .find(|id| self.poc.get(*id).is_some_and(poc::Task::ended))
            .map(String::as_str)
    }

    fn page_task_has_live_session(&self, task: &poc::Task) -> bool {
        self.stored_session(&task.start_session)
            .is_some_and(|session| !session.ended.get())
    }

    fn page_in_use_machines(&self, latest_ended: Option<&str>) -> std::collections::BTreeSet<&str> {
        // Seed the rule with live bindings and tasks that are full independently of
        // machine use. Old unfinished tasks cannot keep each other full in a cycle.
        self.sessions
            .iter()
            .filter(|session| !session.ended.get())
            .flat_map(|session| session.bound_set.iter().map(String::as_str))
            .chain(self.poc.values().filter_map(|task| {
                (self.page_task_has_live_session(task) || latest_ended == Some(task.id.as_str()))
                    .then_some(task.machine.as_str())
            }))
            .collect()
    }

    fn page_task_is_full(
        &self,
        task: &poc::Task,
        latest_on_machine: Option<&str>,
        latest_ended: Option<&str>,
    ) -> bool {
        self.page_task_has_live_session(task)
            || latest_on_machine == Some(task.id.as_str())
            || latest_ended == Some(task.id.as_str())
    }

    #[cfg(any(target_arch = "wasm32", test))]
    fn earlier_task_page(&self, page: u32) -> Option<Value> {
        let snapshot = self.poc_earlier_tasks.borrow();
        let EarlierTaskIndex {
            generation,
            position,
            ranks,
        } = snapshot.as_ref()?;
        // An append or lifecycle transition may shift the window before a new report.
        if *position != self.next || *generation != self.authority.generation() {
            return None;
        }
        let tasks: Vec<_> = ranks
            .rchunks(TASK_HISTORY_PAGE_SIZE)
            .nth(page as usize)
            .unwrap_or_default()
            .iter()
            .rev()
            .map(|&rank| {
                let id = &self.poc_creation_order[rank];
                let mut summary = self.poc_task_summary_view(&self.poc[id]);
                summary["creation_rank"] = json!(page_task_creation_rank(rank));
                summary
            })
            .collect();
        Some(json!({"count": ranks.len(), "tasks": tasks}))
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn protect_task_history_page(
        &self,
        generation: u64,
        page: u32,
        request: &str,
    ) -> Option<Value> {
        let mut details = self.earlier_task_page(page)?;
        details["generation"] = json!(generation.to_string());
        details["page"] = json!(page);
        details["request"] = json!(request);
        let value = json!({"task_details": details});
        let protected = self.protect_page_publication(&value).ok()?;
        let before = &value["task_details"];
        let after = &protected["task_details"];
        if ["count", "generation", "page", "request"]
            .iter()
            .any(|field| after[*field] != before[*field])
        {
            return None;
        }
        let rows = after["tasks"].as_array()?;
        let originals = before["tasks"].as_array().expect("task history has rows");
        (rows.len() == originals.len()
            && rows.iter().zip(originals).all(|(row, original)| {
                ["id", "creation_rank", "summary", "revision"]
                    .iter()
                    .all(|field| row[*field] == original[*field])
            }))
        .then_some(protected)
    }

    pub fn sessions(&self) -> Vec<Value> {
        self.sessions
            .iter()
            .map(|session| self.session_view(session))
            .collect()
    }

    pub(crate) fn live_session_views(&self) -> Vec<Value> {
        self.sessions
            .iter()
            .filter(|session| !session.ended.get())
            .map(|session| self.session_view(session))
            .filter(|row| row["session_state"] != "ended")
            .collect()
    }

    fn session_view(&self, s: &Session) -> Value {
        let readiness = self.check_session_authority(&s.identity, self.session_pair(&s.identity));
        let mut view = s.inspect();
        view["inference_configuration"] =
            serde_json::to_value(self.session_configuration(&s.identity).ok())
                .expect("configuration serializes");
        view["inference_limits"] = self.limit_state(&s.identity);
        if self.check_ai_connection(&s.identity).is_err() {
            view["no_ai"] = true.into();
        }
        if self.credit_session(&s.identity) {
            view["credit_backed"] = true.into();
        }
        view["session_state"] = if s.ended.get() {
            json!("ended")
        } else if readiness.is_err() {
            json!("waiting")
        } else {
            json!("running")
        };
        view["readiness_reason"] = readiness.err().into();
        #[cfg(target_arch = "wasm32")]
        if !s.ended.get()
            && self.poc_targets.contains_key(&s.bound_set[0])
            && !self
                .poc_session_task(&s.identity)
                .is_some_and(crate::poc::standard_setup::fixed)
            && !crate::poc::inference::key_is_set()
        {
            view["session_state"] = "waiting".into();
            if view["readiness_reason"].is_null() {
                view["readiness_reason"] = "Inference key required for another request; existing job collection remains available.".into();
            }
        }
        #[cfg(target_arch = "wasm32")]
        if !s.ended.get()
            && self.poc_target(&s.bound_set[0]).is_some()
            && crate::poc::inference::key_is_set()
            && crate::poc::inference::configuration().as_ref()
                != self.session_configuration(&s.identity).ok().as_ref()
        {
            view["session_state"] = "waiting".into();
            view["readiness_reason"] = "Automatic inference waits for the admitted endpoint and model. Restore them, or explicitly Resume with the displayed configuration. Existing job collection remains available.".into();
        }
        view["goal"] = serde_json::to_value(self.goal(&s.identity)).expect("goal serializes");
        view["pending_requirements"] = self.pending_requirements_view(&s.identity);
        view["unaccounted_spend"] = self.unaccounted_spend(&s.identity);
        view["standing_modes"] = self
            .standing_modes(&s.bound_set[0])
            .iter()
            .map(|m| m.label())
            .collect::<Vec<_>>()
            .into();
        view
    }

    fn check_binding_modes(&self, machine: &str, modes: &[Mode]) -> Result<(), String> {
        if modes.is_empty() {
            return Ok(());
        }
        if modes != [Mode::NoArtifactPin]
            || self
                .exposure_ledger
                .iter()
                .any(|e| e.bound_set.iter().any(|b| b.machine == machine))
        {
            return Err("mode is not acceptable at this binding".into());
        }
        Ok(())
    }

    fn check_acceptance(&self, acceptance: &Acceptance) -> Result<(), String> {
        if self.ended_sessions.contains(&acceptance.session)
            || acceptance.mode != Mode::NoBrief
            || self.session_exposure(&acceptance.session).is_none()
            || self
                .acceptances_by_session
                .contains_key(&acceptance.session)
            || self.dispatch.has_session_command(&acceptance.session)
        {
            return Err("mode acceptance is outside its window".into());
        }
        Ok(())
    }

    pub async fn accept_mode(&mut self, session: &str, mode: Mode) -> Result<(), String> {
        if self.inference.ended || self.stored_session(session).is_none() {
            return Err("mode acceptance requires a live session".into());
        }
        self.check_session_authority(session, self.session_pair(session))?;
        let acceptance = Acceptance {
            session: session.into(),
            mode,
        };
        self.check_acceptance(&acceptance)?;
        self.commit(&Event::ModeAcceptance(acceptance.clone()))
            .await?;
        self.push_acceptance(acceptance);
        Ok(())
    }

    pub fn installation_unpinned(&self, machine: &str) -> bool {
        self.unpinned_machines.contains(machine)
    }

    /// One restatement hook, keyed on the target's holder rather than the requester.
    pub fn standing_modes(&self, machine: &str) -> Vec<Mode> {
        let mut modes = Vec::new();
        if self.installation_unpinned(machine) {
            modes.push(Mode::NoArtifactPin);
        }
        if self.last_machine_session(machine).is_some_and(|session| {
            !session.ended.get() && self.accepted_no_brief(&session.identity)
        }) {
            modes.push(Mode::NoBrief);
        }
        modes
    }

    pub fn mode_acceptances(&self) -> Vec<Value> {
        let history = self.exposure_ledger.iter().flat_map(|exposure| {
            exposure
                .accepted_modes
                .iter()
                .map(move |mode| (&exposure.session, *mode, true))
        });
        let conduct = self.conduct_acceptances.iter().map(|acceptance| {
            let standing = self
                .sessions
                .iter()
                .any(|s| s.identity == acceptance.session);
            (&acceptance.session, acceptance.mode, standing)
        });
        history.chain(conduct).map(|(session, mode, standing)| {
            let exposure = self.exposure_ledger.iter().find(|e| &e.session == session).expect("acceptance follows exposure");
            json!({"session":session,"mode":mode.label(),"bound_set":exposure.bound_set.iter().map(|b| &b.machine).collect::<Vec<_>>(),"standing":standing})
        }).collect()
    }

    pub fn signature_refusals(&self) -> &[SignatureRefusal] {
        &self.signature_refusals
    }

    pub fn exposure_ledger(&self) -> &[Exposure] {
        &self.exposure_ledger
    }

    pub fn connection_refusals(&self) -> &[ConnectionRefusal] {
        &self.connection_refusals
    }

    /// Host-testable connection admission, before holds, pin lookup or contact.
    pub async fn connection_session(
        &mut self,
        machine: &str,
    ) -> Result<Rc<Session>, AdmissionRefusal> {
        self.connection_session_for(machine, None).await
    }

    /// Read-only connection admission, without recording an unbound refusal.
    pub(crate) fn check_connection_session_for(
        &self,
        machine: &str,
        origin: Option<&Rc<Session>>,
    ) -> Result<Rc<Session>, AdmissionRefusal> {
        if let Some(origin) = origin {
            self.check_current_session(origin)
                .map_err(AdmissionRefusal::Journal)?;
            if !origin.bound_set.iter().any(|m| m == machine) {
                return Err(AdmissionRefusal::Journal("stale session binding".into()));
            }
            if !self.dispatch.approved_entries.contains_key(machine) {
                return Err(AdmissionRefusal::NoEntry);
            }
            return Ok(Rc::clone(origin));
        }
        if self.inference.ended {
            return Err(AdmissionRefusal::Journal(
                crate::poc::wait::SESSIONS_ENDED.into(),
            ));
        }
        if !self.dispatch.approved_entries.contains_key(machine) {
            return Err(AdmissionRefusal::NoEntry);
        }
        if let Some(session) = self
            .sessions
            .iter()
            .find(|s| !s.ended.get() && s.bound_set.iter().any(|m| m == machine))
        {
            self.check_current_session(session)
                .map_err(AdmissionRefusal::Journal)?;
            return Ok(Rc::clone(session));
        }
        Err(AdmissionRefusal::Unbound)
    }

    pub async fn connection_session_for(
        &mut self,
        machine: &str,
        origin: Option<&Rc<Session>>,
    ) -> Result<Rc<Session>, AdmissionRefusal> {
        match self.check_connection_session_for(machine, origin) {
            Err(AdmissionRefusal::Unbound) => {}
            result => return result,
        }
        let refusal = ConnectionRefusal {
            machine: machine.into(),
            reason: Reason::Unbound,
        };
        self.commit(&Event::ConnectionRefusal(refusal.clone()))
            .await
            .map_err(AdmissionRefusal::Journal)?;
        self.connection_refusals.push(refusal);
        Err(AdmissionRefusal::Unbound)
    }

    /// The relay key this vault signs AUTH with, or the one it will sign with once its first
    /// server is saved: the deployment's key, or the next pass a save reserves. Nothing changes.
    pub fn pairing_relay_key(&self) -> Option<crate::credential::RelayKey> {
        self.relay_key().or_else(|| {
            if let Some(key) = &self.deployment_relay {
                return Some(crate::credential::RelayKey(key.0));
            }
            let pass = self.allocation().issue(Family::Passes).ok()?;
            self.seed()?
                .relay_key(pass.derivation_version, pass.index)
                .ok()
        })
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) async fn reserve_paid_pass(
        &mut self,
        url: &str,
        terms: &allocation::PaidTerms,
    ) -> Result<(), String> {
        if !terms.valid() {
            return Err("Invalid relay terms.".into());
        }
        if self.deployment_relay.is_some() || !crate::poc::targets::paid_origin(url) {
            return Err("A paid relay needs its own key and a secure origin.".into());
        }
        if let Some(pass) = &self.allocation().paid_pass {
            if pass.relay_locator.url != url {
                return Err("This pass belongs to another relay.".into());
            }
            if pass.approved_terms.as_ref() != Some(terms) {
                return Err("The saved purchase has different relay terms.".into());
            }
            return Ok(());
        }
        let pass = self.next_paid_pass(url, terms)?;
        self.record(allocation::Event::PurchasePass(Box::new(pass)))
            .await
    }

    /// The harness derives this per attempt; no session receives the relay key.
    pub fn relay_key(&self) -> Option<crate::credential::RelayKey> {
        let identity = &self
            .allocation()
            .entries()
            .iter()
            .find(|e| {
                e.identity.family == Family::Passes
                    && e.identity.seed == self.allocation().seed()
                    && matches!(
                        e.status,
                        allocation::Status::Reserved | allocation::Status::Created
                    )
            })?
            .identity;
        if let Some(pass) = &self.allocation().paid_pass {
            if &pass.identity != identity {
                return None;
            }
            let key = self
                .seed()?
                .relay_key(identity.derivation_version, identity.index)
                .ok()?;
            return (hex::encode(key.public_key()) == pass.public_key).then_some(key);
        }
        if let Some(key) = &self.deployment_relay {
            return Some(crate::credential::RelayKey(key.0));
        }
        self.seed()?
            .relay_key(identity.derivation_version, identity.index)
            .ok()
    }

    /// Adapter admission uses the harness's caller, before composing or comparing an approval.
    pub fn check_bound_operation(
        &self,
        caller: Option<&str>,
        request: &crate::dispatch::Request,
    ) -> Result<(), crate::dispatch::RequestRefusal> {
        use crate::dispatch::{RequestRefusal, Requester, Resource};
        if request.requester != Requester::Session {
            return if caller.is_none() {
                Ok(())
            } else {
                Err(RequestRefusal::BoundSet)
            };
        }
        let session = self
            .sessions
            .iter()
            .find(|s| Some(s.identity.as_str()) == caller)
            .ok_or(RequestRefusal::BoundSet)?;
        if self.check_current_session(session).is_err() || request.session != session.identity {
            return Err(RequestRefusal::BoundSet);
        }
        let resource = self
            .dispatch
            .resolve(&request.target)
            .ok_or(RequestRefusal::Unmapped)?;
        match resource {
            Resource::Entry(machine) if session.bound_set.contains(&machine) => Ok(()),
            _ => Err(RequestRefusal::BoundSet),
        }
    }

    fn check_bindable_identity(
        &self,
        identity: &allocation::Identity,
        context: &str,
    ) -> Result<(), String> {
        let entry = self
            .allocation()
            .entries()
            .iter()
            .find(|e| identity.seed == self.allocation().seed() && e.identity == *identity)
            .ok_or_else(|| format!("{context} identity is not listed under the current seed"))?;
        match entry.status {
            allocation::Status::Reserved | allocation::Status::Created => Ok(()),
            allocation::Status::Failed | allocation::Status::Destroyed => {
                Err(format!("{context} identity is a tombstoned allocation"))
            }
        }
    }

    fn replay_exposure(&mut self, number: u64, exposure: &Exposure) -> Result<(), String> {
        exposure.inference_approval.validate()?;
        if self.exposure_ledger.iter().any(|e| {
            e.session == exposure.session
                || (!self.ended_sessions.contains(&e.session)
                    && e.bound_set.iter().any(|b| {
                        exposure
                            .bound_set
                            .iter()
                            .any(|new| new.machine == b.machine)
                    }))
        }) {
            return Err("session identity or binding already owned".into());
        }
        if exposure.session != format!("session-{number}") || exposure.bound_set.len() != 1 {
            return Err("invalid exposure ledger entry".into());
        }
        for bound in &exposure.bound_set {
            self.check_binding_modes(&bound.machine, &exposure.accepted_modes)?;
            let approved = self
                .dispatch
                .approved_entries
                .get(&bound.machine)
                .ok_or("exposure names no approved entry")?;
            if bound.identity != approved.approved.identity {
                return Err("exposure identity differs from approved entry".into());
            }
            // Replay owns the allocation projection at this record, before later tombstones.
            self.check_bindable_identity(&bound.identity, "exposure")?;
            self.dispatch
                .check_binding(&bound.machine)
                .map_err(|_| "exposure lacks binding prerequisites")?;
        }
        self.push_exposure(exposure.clone());
        Ok(())
    }

    /// The recorded commands, by call identity; their states are in the dispatch projection.
    pub fn commands(&self) -> &[(u64, Entry)] {
        &self.commands
    }

    pub fn dispatch(&self) -> &Dispatch {
        &self.dispatch
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn dispatch_mut(&mut self) -> &mut Dispatch {
        &mut self.dispatch
    }

    /// Authenticated preapproved fixture history for tests of later dispatch boundaries.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn fixture_requirements(&mut self, machine: &str) {
        // Fixtures declare single-purpose machines, so they answer over the harness default.
        let entry = &self.dispatch.approved_entries[machine];
        if entry.class.is_none() || entry.harness_default() {
            block_on(self.answer_class(machine.into(), crate::dispatch::ClassAnswer::No)).unwrap();
        }
        self.fixture_contract(machine);
    }

    /// The preapproved declaration alone, under whatever class the machine carries.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) fn fixture_contract(&mut self, machine: &str) {
        block_on(
            self.setup_record(crate::dispatch::SetupRecord::Requirements(
                crate::declaration::ApprovalRecord {
                    session: format!("fixture-contract-{machine}"),
                    candidate: 0,
                    access: self.dispatch.approved_entries[machine]
                        .approved
                        .access
                        .clone()
                        .unwrap(),
                    proposal: crate::declaration::Proposal::Declaration {
                        machine: machine.into(),
                        declaration: crate::declaration::ad_hoc_minimum(),
                    },
                }
                .into(),
            )),
        )
        .unwrap();
    }

    /// Historical invalid dispositions cannot be produced by the live writer, which
    /// refuses them without a record. Fixtures commit them to exercise replay's reports.
    #[cfg(all(test, not(target_arch = "wasm32")))]
    pub(crate) async fn dispatch_fixture_record(&mut self, event: Event) -> Result<(), String> {
        let Event::Disposition(disposition) = &event else {
            return Err("only historical dispositions need this fixture writer".into());
        };
        if !matches!(
            self.dispatch.check_disposition(self.next, disposition),
            DispositionReport::Refused { .. }
        ) {
            return Err("a valid disposition must use the production writer".into());
        }
        let number = self.commit(&event).await?;
        self.dispatch.disposition(number, disposition.clone());
        Ok(())
    }

    /// An index is associated only once the allocation core holds it in the machine family
    /// (`STA-22b`), so no create can name an index that was never reserved.
    fn check_association(&self, association: &crate::dispatch::Association) -> Result<(), String> {
        if let crate::dispatch::Target::AllocationIndex(index) = &association.target
            && !self
                .allocation()
                .entries()
                .iter()
                .any(|e| e.identity.family == Family::Machines && e.identity.index == *index)
        {
            return Err("allocation index not reserved".into());
        }
        Ok(())
    }

    pub async fn associate(
        &mut self,
        association: crate::dispatch::Association,
    ) -> Result<(), String> {
        self.check_association(&association)?;
        if self.dispatch.association_duplicate(&association)? {
            return Ok(());
        }
        let evidence = if matches!(
            association.target,
            crate::dispatch::Target::VendorMachine(_)
        ) && self.dispatch.has_identity_risk()
        {
            self.dispatch
                .protect_association(
                    self.next,
                    association,
                    crate::dispatch::EvidenceProtection::default(),
                )?
                .ok_or("unexpected duplicate")?
        } else {
            association.into()
        };
        self.append_association(evidence).await
    }

    /// Journals an already admitted alias-to-machine fact for the deletion-contact check. One
    /// already admitted appends nothing; a conflicting one is refused.
    pub async fn admit_contact_mapping(
        &mut self,
        mapping: crate::dispatch::ContactMapping,
    ) -> Result<(), String> {
        if self.dispatch.check_contact_mapping(&mapping)? {
            return Ok(());
        }
        self.commit(&Event::ContactMapping(mapping.clone())).await?;
        self.dispatch.contact_mapping(mapping);
        Ok(())
    }

    /// Journals an already admitted deletion of a vendor machine, applied only once durable.
    /// It settles no call; a repeated deletion appends nothing.
    pub async fn machine_deleted(&mut self, vendor: String) -> Result<(), String> {
        if self.dispatch.check_deletion(&vendor)? {
            return Ok(());
        }
        self.commit(&Event::MachineDeleted {
            vendor: vendor.clone(),
        })
        .await?;
        self.dispatch.deletion(vendor);
        Ok(())
    }

    /// Consume genuine input and complete omission before the first append await.
    pub fn association_evidence(
        &mut self,
        association: crate::dispatch::Association,
        protection: crate::dispatch::EvidenceProtection,
    ) -> impl std::future::Future<Output = Result<(), String>> + '_ {
        let prepared = self
            .dispatch
            .protect_association(self.next, association, protection);
        async move {
            if let Some(evidence) = prepared? {
                self.append_association(evidence).await?;
            }
            Ok(())
        }
    }

    async fn append_association(
        &mut self,
        evidence: crate::dispatch::StoredAssociation,
    ) -> Result<(), String> {
        self.dispatch.check_associate_stored(self.next, &evidence)?;
        let number = self.next;
        let prior_diagnostic = self.uncommitted_evidence.clone();
        if matches!(evidence, crate::dispatch::StoredAssociation::Protected(_)) {
            self.uncommitted_evidence = Some(crate::dispatch::EvidenceDiagnostic::Association {
                committed: false,
                association: evidence.clone(),
            });
        }
        if let Err(why) = self.commit(&Event::Association(evidence.clone())).await {
            if why == crate::poc::wait::JOURNAL_REFUSED && self.failed.is_none() {
                self.uncommitted_evidence = prior_diagnostic;
            }
            return Err(why);
        }
        self.uncommitted_evidence = None;
        self.dispatch
            .associate_stored(number, evidence)
            .expect("validated association applies after commit");
        Ok(())
    }

    pub fn check_operation(
        &self,
        request: &crate::dispatch::Request,
    ) -> Result<(), crate::dispatch::RequestRefusal> {
        self.check_operation_except(request, None)
    }

    fn check_operation_except(
        &self,
        request: &crate::dispatch::Request,
        except: Option<u64>,
    ) -> Result<(), crate::dispatch::RequestRefusal> {
        use crate::dispatch::{Operation, RequestRefusal, Resource};
        if self.inference.ended {
            return Err(RequestRefusal::SessionsEnded);
        }
        let resource = self.dispatch.check_request_except(request, except)?;
        if !matches!(request.operation, Operation::Read | Operation::Inference)
            && let Resource::Entry(machine) = &resource
            && self.pending_machine(machine)
        {
            return Err(RequestRefusal::InstallationFacts {
                why: "proposal approval pending".into(),
            });
        }
        let expected = match (&resource, request.operation) {
            (Resource::Entry(machine), Operation::Destroy | Operation::Reinstall) => {
                self.standing_modes(machine)
            }
            _ => Vec::new(),
        };
        if request
            .approved
            .as_ref()
            .is_none_or(|a| a.restated_modes != expected)
        {
            return Err(RequestRefusal::Modes);
        }
        Ok(())
    }

    fn pending_machine(&self, machine: &str) -> bool {
        self.pending_requirements.iter().any(|(owner, pending)| {
            pending.proposal.machine() == machine
                && self
                    .stored_session(owner)
                    .is_some_and(|session| !session.ended.get())
        })
    }

    /// Typed adapters check before contact and again under the writer at append. The return
    /// is read back from committed state; an adapter sends these facts, never rebuilt arguments.
    pub async fn operation(
        &mut self,
        request: &crate::dispatch::Request,
    ) -> Result<crate::dispatch::OperationIntent, OperationError> {
        use crate::dispatch::Operation;
        if !request.operation.mutation() && request.operation != Operation::Read {
            return Err(OperationError::Policy(
                crate::dispatch::RequestRefusal::UnsupportedOperation {
                    operation: request.operation,
                },
            ));
        }
        self.check_operation(request)
            .map_err(OperationError::Policy)?;
        let intent = self
            .dispatch
            .prepare(self.next, request)
            .map_err(OperationError::Policy)?;
        let number = self
            .commit(&Event::OperationIntent(intent.clone()))
            .await
            .map_err(OperationError::Storage)?;
        self.dispatch
            .operation_intent(number, intent)
            .expect("a prepared intent applies");
        Ok(self.dispatch.typed_calls[&number].intent.clone())
    }

    /// The only response entry: enumerate current holdings, redact, commit, then release output.
    /// A response records no observation and never settles its call.
    pub async fn operation_response(
        &mut self,
        call: u64,
        body: &[u8],
        fields: &[&str],
    ) -> Result<crate::redaction::Redacted, String> {
        self.check_response(call)?;
        let output = crate::redaction::Redacted::for_store(self, body, fields)?;
        self.append_response(call, &output).await?;
        Ok(output)
    }

    async fn append_response(
        &mut self,
        call: u64,
        output: &crate::redaction::Redacted,
    ) -> Result<(), String> {
        self.commit(&Event::OperationResponse {
            call,
            body: hex::encode(output.as_bytes()),
        })
        .await?;
        self.response_calls.insert(call);
        Ok(())
    }

    fn check_response(&self, call: u64) -> Result<(), String> {
        if !self.dispatch.typed_calls.contains_key(&call) {
            return Err("response names no earlier typed call".into());
        }
        if self.response_calls.contains(&call) {
            return Err("typed call already has a response".into());
        }
        Ok(())
    }

    pub(crate) fn held_credentials(&self) -> Result<crate::redaction::Held<'_>, String> {
        self.held_credentials_excluding(&[])
    }

    fn held_credentials_excluding(
        &self,
        retiring: &[&Session],
    ) -> Result<crate::redaction::Held<'_>, String> {
        use crate::redaction::{CheckValue, Held, SeedKeyCache, SeedKeys};
        let timing = unlock_marks::Timer::new(unlock_marks::Mark::HeldCredentials);
        timing.count(unlock_marks::Counter::HeldCredentials, 1);
        let seed = self.seed.as_ref().ok_or(crate::poc::wait::UNLOCKED_SEED)?;
        let mut borrowed: Vec<&[u8]> = vec![seed.bytes(), &self.key.0];
        let mut derived = Vec::new();
        let mut bindings = Vec::new();
        if let Some(account) = &self.inference.account {
            borrowed.push(&account.0);
        }
        for key in &self.inference.operator_keys {
            borrowed.push(&key.0);
        }
        if let Some(account) = &self.credit.account {
            borrowed.push(&account.credit_id.0);
            borrowed.push(&account.default_key.0);
        }
        #[cfg(target_arch = "wasm32")]
        {
            if let Some(key) = crate::poc::inference::held_key() {
                derived.push(CheckValue::Inference(key));
            }
            if let Some(key) = crate::poc::credit::browser::held_key() {
                derived.push(CheckValue::Session(key));
            }
        }
        for entry in &self.ai_keys {
            if let Some(key) = &entry.key {
                borrowed.push(key.0.as_bytes());
            }
        }
        if let Some(key) = &self.deployment_relay {
            derived.push(CheckValue::Text(Zeroizing::new(hex::encode(key.0))));
        }
        for accounts in self.provider_accounts.values() {
            for held in accounts.values() {
                derived.push(CheckValue::Text(held.account.held_text()));
            }
        }
        for account in &self.balance_accounts {
            borrowed.push(account.spending_token.text().as_bytes());
        }
        for email in &self.provider_emails {
            borrowed.push(email.as_bytes());
        }
        for session in &self.sessions {
            let given = session.given.borrow();
            // Empty holders contribute no values. A currently held credential that can
            // retire belongs to the projection's short-lived part of the check.
            if given.is_empty()
                || retiring
                    .iter()
                    .any(|item| std::ptr::eq(*item, session.as_ref()))
            {
                continue;
            }
            crate::redaction::check_bindings(&given)?;
            bindings.push(given);
        }
        let cached = self.seed_keys.try_borrow().ok().and_then(|cache| {
            if cache
                .as_ref()
                .is_some_and(|cache| cache.is_current(seed, self.allocation()))
            {
                std::cell::Ref::filter_map(cache, Option::as_ref).ok()
            } else {
                None
            }
        });
        let cached = if cached.is_some() {
            cached
        } else if let Ok(mut cache) = self.seed_keys.try_borrow_mut() {
            SeedKeyCache::synchronize(&mut cache, seed, self.allocation(), &timing)?;
            drop(cache);
            self.seed_keys
                .try_borrow()
                .ok()
                .and_then(|cache| std::cell::Ref::filter_map(cache, Option::as_ref).ok())
        } else {
            None
        };
        let seed_keys = if let Some(cache) = cached {
            SeedKeys::Borrowed(cache)
        } else {
            // A nested protection call can already hold a cache borrow. Derive a fresh
            // per-call set rather than panic or accept an unverified cached set.
            let mut fresh = None;
            SeedKeyCache::synchronize(&mut fresh, seed, self.allocation(), &timing)?;
            SeedKeys::Owned(Box::new(fresh.expect("fresh seed keys")))
        };
        Ok(Held::new(
            borrowed,
            seed.phrase(),
            derived,
            bindings,
            seed_keys,
        ))
    }

    pub async fn operation_observation(
        &mut self,
        observation: crate::dispatch::Observation,
    ) -> Result<Vec<u64>, String> {
        self.dispatch.check_observation(&observation)?;
        let number = self
            .commit(&Event::OperationObservation(observation.clone()))
            .await?;
        let settled = self
            .dispatch
            .observe(number, observation)
            .expect("validated observation applies after commit");
        Ok(settled)
    }

    /// Receipt evidence is separate from arbitrary mutation response bytes and status reads.
    pub async fn operation_receipt(
        &mut self,
        receipt: crate::dispatch::Receipt,
    ) -> Result<Vec<u64>, String> {
        self.append_receipt(receipt.into()).await
    }

    /// Scoped canonical conversion; omitted originals are gone before append is polled.
    pub fn protected_operation_receipt(
        &mut self,
        receipt: crate::dispatch::Receipt,
        protection: crate::dispatch::EvidenceProtection,
    ) -> impl std::future::Future<Output = Result<Vec<u64>, String>> + '_ {
        let prepared = self
            .dispatch
            .protect_receipt(self.next, receipt, protection);
        async move { self.append_receipt(prepared?).await }
    }

    async fn append_receipt(
        &mut self,
        evidence: crate::dispatch::StoredReceipt,
    ) -> Result<Vec<u64>, String> {
        self.dispatch.validate_receipt(self.next, &evidence)?;
        let number = self.next;
        let prior_diagnostic = self.uncommitted_evidence.clone();
        if matches!(evidence, crate::dispatch::StoredReceipt::Protected(_)) {
            self.uncommitted_evidence = Some(crate::dispatch::EvidenceDiagnostic::Receipt {
                committed: false,
                receipt: evidence.clone(),
            });
        }
        if let Err(why) = self
            .commit(&Event::OperationReceipt(evidence.clone()))
            .await
        {
            if why == crate::poc::wait::JOURNAL_REFUSED && self.failed.is_none() {
                self.uncommitted_evidence = prior_diagnostic;
            }
            return Err(why);
        }
        self.uncommitted_evidence = None;
        let settled = self
            .dispatch
            .receive_stored(number, evidence)
            .expect("validated receipt applies after commit");
        Ok(settled)
    }

    /// The operator's act: refusal writes nothing; acceptance commits before apply (`STA-3`).
    pub async fn dispose(&mut self, disposition: Disposition) -> Result<DispositionReport, String> {
        let report = self.dispatch.check_disposition(self.next, &disposition);
        if matches!(report, DispositionReport::Refused { .. }) {
            return Ok(report);
        }
        let tasks = self.project_command_disposition(self.next, &disposition)?;
        let number = self
            .commit(&Event::PocCommandDisposition(disposition.clone()))
            .await?;
        #[cfg(all(test, not(target_arch = "wasm32")))]
        poc::disposition::crash_point(1).await;
        let report = self.dispatch.disposition(number, disposition);
        #[cfg(all(test, not(target_arch = "wasm32")))]
        poc::disposition::crash_point(2).await;
        for task in tasks {
            self.save_poc_task(task);
        }
        Ok(report)
    }

    fn apply_intent(&mut self, number: u64, intent: Intent) -> Result<(), String> {
        self.dispatch.intent(number, intent.clone())?;
        self.commands.push((
            number,
            Entry {
                provenance: intent.provenance.clone(),
                machine: intent.machine,
                command: hex::decode(intent.command).expect("core checked hex"),
            },
        ));
        Ok(())
    }

    /// Generates the seed inside the worker and appends it as the first record. Only for a
    /// store with no record: a store that holds a seed never gets another.
    async fn finish_creation(&mut self) -> Result<(), String> {
        assert_eq!(self.next, FIRST, "a seed only for a store with no record");
        let seed = Seed::generate()
            .map_err(|e| crate::poc::wait::ENTROPY.render(0, "", &e.to_string()))?;
        #[cfg(all(test, not(target_arch = "wasm32")))]
        let seed = poc::tests::fixed_seed().unwrap_or(seed);
        self.commit(&Event::Seed {
            mnemonic: seed.phrase().to_string(),
        })
        .await?;
        self.allocation = Some(Metadata::new(seed.id()));
        self.seed = Some(seed);
        Ok(())
    }

    /// Replays every record from the first, in order: a record that fails to parse, decrypt or
    /// chain, or a missing number before a later record, stops replay and refuses the store.
    /// Names that are not record names are not records, and are ignored.
    async fn replay(&mut self) -> Result<(), String> {
        let mut numbers = Vec::new();
        let list_timing = unlock_marks::Timer::new(unlock_marks::Mark::List);
        let names = self.storage.list().await?;
        drop(list_timing);
        for name in names {
            if is_record_name(&name) {
                let number: u64 = name.parse().map_err(|_| "record number is out of range")?;
                numbers.push(number);
            }
        }
        numbers.sort_unstable();
        let mut reader = None;
        for (expected, &number) in (FIRST..).zip(&numbers) {
            if number != expected {
                return Err(format!(
                    "record {expected} is missing before record {number}; replay stopped"
                ));
            }
            let read_timing = unlock_marks::Timer::new(unlock_marks::Mark::Read);
            read_timing.count(unlock_marks::Counter::Records, 1);
            let reader = reader.get_or_insert_with(|| self.storage.reader(&numbers));
            let bytes = reader.read(&self.storage, number).await?;
            read_timing.count(unlock_marks::Counter::RecordBytes, bytes.len() as u64);
            drop(read_timing);
            #[cfg(all(target_arch = "wasm32", feature = "read-hooks"))]
            opfs::read_hooks::order("open", number);
            let (event, _plaintext) = self
                .open_record(number, &bytes)
                .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
            // Release this record's buffers before reading the next one. With multiple faults,
            // an earlier apply refusal precedes a later missing/read/open refusal.
            let apply_timing = unlock_marks::Timer::new(unlock_marks::Mark::Apply);
            #[cfg(all(target_arch = "wasm32", feature = "read-hooks"))]
            opfs::read_hooks::order("apply", number);
            match (number, &event) {
                (FIRST, Event::Seed { mnemonic }) => {
                    let seed = Seed::import(mnemonic).map_err(|e| {
                        format!("record {number}: the seed does not import ({e:?}); replay stopped")
                    })?;
                    self.allocation = Some(Metadata::new(seed.id()));
                    self.seed = Some(seed);
                }
                (FIRST, _) => return Err("the first record is not the seed; replay stopped".into()),
                (
                    _,
                    Event::InferenceAccount { .. }
                    | Event::OperatorKey { .. }
                    | Event::InferenceIntent(_)
                    | Event::InferenceTerminal(_),
                ) => {
                    self.apply_inference(number, &event)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::PocProviderAccount(account)) => self.replay_provider_account(account)?,
                (_, Event::PocCreditAccount(account)) => self.replay_credit_account(account)?,
                (_, Event::PocCredit(record)) => self.replay_credit(record)?,
                (_, Event::PocAiKey(record)) => self.replay_ai_key(record)?,
                (_, Event::PocTarget(record)) => {
                    self.replay_poc_target(number, record)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::PocRestoredTarget(record)) => {
                    self.replay_restored_target(number, record)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::Procurement(record)) => self.replay_procurement(number, record)?,
                (_, Event::ProvisiondRecoverySaved(origin)) => {
                    self.replay_provisiond_recovery_saved(origin)?
                }
                (_, Event::ProvisiondMint(mint)) => self.replay_provisiond_mint(mint)?,
                (_, Event::ProvisiondAccount(account)) => self.replay_balance_account(account)?,
                (_, Event::ProvisiondPurchase(change)) => {
                    self.replay_provisiond_journey(number, change)?
                }
                (_, Event::Provisiond(record)) => self.replay_provisiond(record)?,
                (_, Event::ProviderProtection(_)) => {}
                (_, Event::DedicatedReinstall(record)) => {
                    self.replay_reinstall(number, record)?;
                }
                (_, Event::End(end)) => self.apply_end(end)?,
                (_, Event::Utility(record)) => self
                    .replay_utility(record)
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::Held(record)) => self
                    .replay_held(record)
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::Devices(record)) => self
                    .replay_devices(record)
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::PaidPass(record)) => self
                    .replay_paid_pass(record)
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::Exposure(exposure) | Event::PocCreditExposure(exposure)) => {
                    if matches!(event, Event::PocCreditExposure(_))
                        && !self.credit.sessions.insert(exposure.session.clone())
                    {
                        return Err("Credit session replay refused.".into());
                    }
                    self.replay_exposure(number, exposure)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::Poc(record)) => {
                    self.apply_poc(number, record)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::Goal(goal)) => {
                    self.check_goal(goal)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                    self.push_goal(goal.clone());
                }
                (_, Event::ModeAcceptance(acceptance)) => {
                    self.check_acceptance(acceptance)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                    self.push_acceptance(acceptance.clone());
                }
                (_, Event::SignatureRefusal(refusal)) => {
                    if !self.installation_unpinned(&refusal.machine) {
                        return Err(format!(
                            "record {number}: signature refusal has no installation mode; replay stopped"
                        ));
                    }
                    self.signature_refusals.push(refusal.clone());
                }
                (_, Event::ConnectionRefusal(refusal)) => {
                    if !self
                        .dispatch
                        .approved_entries
                        .contains_key(&refusal.machine)
                    {
                        return Err(format!(
                            "record {number}: refusal names no approved entry; replay stopped"
                        ));
                    }
                    self.connection_refusals.push(refusal.clone());
                }
                (_, Event::Setup(record)) => {
                    self.apply_requirements_task(number, record);
                    self.dispatch
                        .apply_setup(self.allocation.as_mut().expect("seed first"), record)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                    self.apply_class_answer(record);
                    if matches!(record, crate::dispatch::SetupRecord::Approval(_)) {
                        self.dispatch.setup_approval = Some(number);
                    }
                }
                (_, Event::Delivery(record)) => {
                    self.delivery = self
                        .validate_delivery(record)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::Command { machine, command }) => {
                    self.apply_intent(
                        number,
                        Intent {
                            call: number,
                            machine: machine.clone(),
                            command: command.clone(),
                            approval: Some(Approval::LegacyCommand),
                            job: None,
                            provenance: None,
                        },
                    )
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::Intent(intent)) => self
                    .apply_intent(number, intent.clone())
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::LaunchPrepared(prepared)) => self
                    .dispatch
                    .prepare_launch(prepared.clone())
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::LaunchTransmission(attempt) | Event::Resend(attempt)) => self
                    .dispatch
                    .launch_attempt(attempt, matches!(&event, Event::Resend(_)))
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::OperationIntent(intent)) => {
                    if !intent.operation.mutation()
                        && intent.operation != crate::dispatch::Operation::Read
                    {
                        return Err(format!(
                            "record {number}: operation_intent cannot record {:?}; replay stopped",
                            intent.operation
                        ));
                    }
                    if intent.resource == crate::dispatch::Resource::Inference
                        || intent.target == crate::dispatch::Target::Inference
                    {
                        return Err(format!(
                            "record {number}: operation_intent cannot name inference; replay stopped"
                        ));
                    }
                    self.dispatch
                        .operation_intent(number, intent.clone())
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::OperationResponse { call, body }) => {
                    self.check_response(*call)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                    if hex::decode(body).is_err() || *body != body.to_ascii_lowercase() {
                        return Err(format!(
                            "record {number}: response body is not lowercase hex; replay stopped"
                        ));
                    }
                    self.response_calls.insert(*call);
                }
                (_, Event::OperationObservation(observation)) => {
                    self.dispatch
                        .observe(number, observation.clone())
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::OperationReceipt(receipt)) => {
                    self.dispatch
                        .receive_stored(number, receipt.clone())
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::ContactMapping(mapping)) => {
                    if self
                        .dispatch
                        .check_contact_mapping(mapping)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?
                    {
                        return Err(format!(
                            "record {number}: a repeated contact mapping; replay stopped"
                        ));
                    }
                    self.dispatch.contact_mapping(mapping.clone());
                }
                (_, Event::MachineDeleted { vendor }) => {
                    if self
                        .dispatch
                        .check_deletion(vendor)
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?
                    {
                        return Err(format!(
                            "record {number}: a repeated deletion; replay stopped"
                        ));
                    }
                    self.dispatch.deletion(vendor.clone());
                }
                (_, Event::Association(association)) => {
                    (|| {
                        if let crate::dispatch::StoredAssociation::Legacy(raw) = association {
                            self.check_association(raw)?;
                        }
                        self.dispatch.associate_stored(number, association.clone())
                    })()
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::Terminal(terminal)) => self
                    .dispatch
                    .terminal(number, terminal.clone())
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::JobTerminal(evidence) | Event::JobObservation(evidence)) => {
                    self.dispatch
                        .job_evidence(
                            number,
                            evidence.clone(),
                            matches!(event, Event::JobTerminal(_)),
                        )
                        .map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (
                    _,
                    Event::Disposition(disposition) | Event::PocCommandDisposition(disposition),
                ) => {
                    // Project against this journal prefix, before later task revisions.
                    let tasks = if matches!(
                        self.dispatch.check_disposition(number, disposition),
                        DispositionReport::Accepted { .. }
                    ) {
                        if matches!(event, Event::PocCommandDisposition(_)) {
                            self.project_command_disposition(number, disposition)?
                        } else {
                            self.project_disposition(number, disposition)?
                        }
                    } else {
                        Vec::new()
                    };
                    // A semantically refused disposition is shown, not corruption.
                    self.dispatch.disposition(number, disposition.clone());
                    for task in tasks {
                        self.save_poc_task(task);
                    }
                }
                (_, Event::Allocation(event)) => {
                    let allocation = self.allocation.as_mut().expect("record 0 is the seed");
                    let applied = match event {
                        // The store holds one seed, record 0's: a replace would move allocation
                        // to a seed it cannot derive from (twr-ggw.29 opens this).
                        allocation::Event::Replace { .. } => {
                            Err("a replace, and the store holds one seed".to_string())
                        }
                        allocation::Event::Restore(export)
                            if export.seed() != allocation.seed() =>
                        {
                            Err("a restore of another seed's metadata".to_string())
                        }
                        event => allocation.apply(event).map_err(|e| e.to_string()),
                    };
                    applied.map_err(|e| format!("record {number}: {e}; replay stopped"))?;
                }
                (_, Event::HostCertificate(record)) => self
                    .replay_host_certificate(record)
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::HostPin(event)) => self
                    .replay_host_pin(event)
                    .map_err(|e| format!("record {number}: {e}; replay stopped"))?,
                (_, Event::Seed { .. }) => {
                    return Err(format!(
                        "record {number}: a second seed record; replay stopped"
                    ));
                }
            }
            drop(apply_timing);
            self.next = number + 1;
            self.previous = unlock_marks::measure(unlock_marks::Mark::Hash, || {
                Address(Sha256::digest(&bytes).into())
            });
        }
        let _restore_timing = unlock_marks::Timer::new(unlock_marks::Mark::Restore);
        self.pins = self.pins.restarted();
        self.restore_sessions()?;
        Ok(())
    }

    /// Parses, checks and decrypts the record stored as `bytes` under `number`.
    fn open_record(
        &self,
        number: u64,
        bytes: &[u8],
    ) -> Result<(Event, Zeroizing<Vec<u8>>), String> {
        let parse_timing = unlock_marks::Timer::new(unlock_marks::Mark::Parse);
        let record: RecordJson =
            serde_json::from_slice(bytes).map_err(|_| "invalid record envelope")?;
        // Only this serialization is ever written, so any other bytes are a modification, even
        // one the parser tolerates (whitespace after the last record, where no successor's
        // `previous` would catch it). It is compared, never hashed in place of the stored bytes.
        if serde_json::to_vec(&record).ok().as_deref() != Some(bytes) {
            return Err("it is not stored as written".into());
        }
        if record.id != self.id {
            return Err("it belongs to another store".into());
        }
        match record.kind.as_str() {
            EVENT => {}
            "snapshot" => return Err("snapshots are not supported".into()),
            _ => return Err("unknown record type".into()),
        }
        if record.number != number {
            return Err(format!("it carries number {}", record.number));
        }
        let previous = hex::encode(self.previous.0);
        if record.previous != previous {
            return Err("it does not follow its predecessor".into());
        }
        let nonce: [u8; 12] = decode("nonce", &record.nonce)?;
        let ciphertext = URL_SAFE_NO_PAD
            .decode(&record.ciphertext)
            .map_err(|e| format!("ciphertext: not unpadded base64url ({e})"))?;
        drop(parse_timing);
        let decrypt_timing = unlock_marks::Timer::new(unlock_marks::Mark::Decrypt);
        let plaintext = Zeroizing::new(
            cipher(&self.key.0)
                .decrypt(
                    &nonce.into(),
                    Payload {
                        msg: &ciphertext,
                        aad: record_aad(&self.id, EVENT, number, &previous).as_bytes(),
                    },
                )
                .map_err(|_| "authentication failed".to_string())?,
        );
        drop(decrypt_timing);
        let _parse_timing = unlock_marks::Timer::new(unlock_marks::Mark::Parse);
        // Parser errors must never quote decrypted plaintext. Parse directly into Event so
        // duplicate members are rejected and mnemonic buffers retain Event's zeroization.
        let event = journal::decode(&plaintext)?;
        if let Event::Poc(_) = &event {
            let value: Value = serde_json::from_slice::<Value>(&plaintext)
                .map(|mut wrapper| wrapper["event"].take())
                .map_err(|_| "task record shape")?;
            if serde_json::to_value(&event).map_err(|_| "task record shape")? != value {
                return Err("task record shape".into());
            }
        }
        if matches!(
            &event,
            Event::DedicatedReinstall(_)
                | Event::PocTarget(_)
                | Event::PocRestoredTarget(_)
                | Event::HostPin(_)
        ) {
            let mut value: Value = serde_json::from_slice::<Value>(&plaintext)
                .map(|mut wrapper| wrapper["event"].take())
                .map_err(|_| "dedicated record shape")?;
            // Earlier enrollments omitted this additive, empty-by-default list.
            if matches!(&event, Event::PocTarget(_)) {
                value["poc_target"]
                    .as_object_mut()
                    .ok_or("dedicated record shape")?
                    .entry("application_inference_keys")
                    .or_insert_with(|| json!([]));
            }
            if serde_json::to_value(&event).map_err(|_| "dedicated record shape")? != value {
                return Err("dedicated record shape".into());
            }
        }
        if let Event::Delivery(_) = &event {
            let value: Value = serde_json::from_slice::<Value>(&plaintext)
                .map(|mut wrapper| wrapper["event"].take())
                .map_err(|_| "delivery record shape")?;
            if serde_json::to_value(&event).map_err(|_| "delivery record shape")? != value {
                return Err("delivery record shape".into());
            }
        }
        if matches!(event, Event::OperationReceipt(_) | Event::Association(_)) {
            let value: Value = serde_json::from_slice::<Value>(&plaintext)
                .map(|mut wrapper| wrapper["event"].take())
                .map_err(|_| "invalid receipt or association shape")?;
            if serde_json::to_value(&event).map_err(|_| "invalid receipt or association shape")?
                != value
            {
                return Err("invalid receipt or association shape".into());
            }
        }
        if let Event::Setup(crate::dispatch::SetupRecord::Requirements(_)) = &event {
            let value: Value = serde_json::from_slice::<Value>(&plaintext)
                .map(|mut wrapper| wrapper["event"].take())
                .map_err(|_| "requirements record shape")?;
            let record = &value["setup"]["requirements"];
            if !record.is_object() || !record["access"].is_object() {
                return Err("requirements record shape".into());
            }
            crate::declaration::Proposal::parse(&record["proposal"])?;
        }
        if matches!(
            event,
            Event::Exposure(_)
                | Event::End(_)
                | Event::ConnectionRefusal(_)
                | Event::Goal(_)
                | Event::ModeAcceptance(_)
                | Event::SignatureRefusal(_)
                | Event::OperationResponse { .. }
        ) {
            let value: Value = serde_json::from_slice::<Value>(&plaintext)
                .map(|mut wrapper| wrapper["event"].take())
                .map_err(|_| "invalid binding record shape".to_string())?;
            if value.get("goal").is_some_and(|g| {
                g.as_object().is_none_or(|o| {
                    !["session", "text", "source", "document_source"]
                        .iter()
                        .all(|name| o.contains_key(*name))
                        || o.keys().any(|name| {
                            ![
                                "session",
                                "text",
                                "source",
                                "document_source",
                                "template",
                                "options",
                                "inputs",
                            ]
                            .contains(&name.as_str())
                        })
                })
            }) {
                return Err("invalid goal record shape".into());
            }
            for kind in ["mode_acceptance", "signature_refusal"] {
                if value.get(kind).is_some_and(|body| !body.is_object()) {
                    return Err("invalid mode record shape".into());
                }
            }
            if value
                .get("operation_response")
                .is_some_and(|body| !body.is_object())
            {
                return Err("invalid operation response shape".into());
            }
            if value.get("end").is_some_and(|end| !end.is_object()) {
                return Err("invalid End record shape".into());
            }
            if let Some(exposure) = value.get("exposure") {
                let objects = exposure.is_object()
                    && exposure.get("inference_approval").is_some_and(|a| {
                        a.is_object() && a.get("configuration").is_some_and(Value::is_object)
                    })
                    && exposure
                        .get("bound_set")
                        .and_then(Value::as_array)
                        .is_some_and(|set| {
                            set.iter().all(|b| {
                                b.is_object() && b.get("identity").is_some_and(Value::is_object)
                            })
                        });
                if !objects {
                    return Err("invalid exposure ledger shape".into());
                }
            }
            if value
                .get("connection_refusal")
                .is_some_and(|body| !body.is_object())
            {
                return Err("invalid connection refusal shape".into());
            }
        }
        if matches!(
            event,
            Event::PocProviderAccount(_)
                | Event::PocCreditAccount(_)
                | Event::PocCredit(_)
                | Event::PocAiKey(_)
                | Event::PocCreditExposure(_)
                | Event::InferenceAccount { .. }
                | Event::OperatorKey { .. }
                | Event::InferenceIntent(_)
                | Event::InferenceTerminal(_)
        ) {
            struct ClearedValue(Value);
            impl Drop for ClearedValue {
                fn drop(&mut self) {
                    fn clear(v: &mut Value) {
                        match v {
                            Value::String(s) => s.zeroize(),
                            Value::Array(a) => a.iter_mut().for_each(clear),
                            Value::Object(o) => o.values_mut().for_each(clear),
                            _ => {}
                        }
                    }
                    clear(&mut self.0);
                }
            }
            let original = ClearedValue(
                serde_json::from_slice::<Value>(&plaintext)
                    .map(|mut wrapper| wrapper["event"].take())
                    .map_err(|_| "invalid inference shape")?,
            );
            let encoded =
                ClearedValue(serde_json::to_value(&event).map_err(|_| "invalid inference shape")?);
            if encoded.0 != original.0 {
                return Err("invalid inference record shape".into());
            }
        }
        Ok((event, plaintext))
    }

    #[cfg(any(
        all(test, not(target_arch = "wasm32")),
        all(feature = "tracer", target_arch = "wasm32")
    ))]
    fn open(&self, number: u64, bytes: &[u8]) -> Result<Event, String> {
        self.open_record(number, bytes).map(|(event, _)| event)
    }

    /// Encrypts `event` as the record numbered `next` and commits it: written whole under the
    /// staging name, then moved onto its own name. The caller applies it only once this returns.
    async fn commit(&mut self, event: &Event) -> Result<u64, String> {
        // Change calls measure their entire protection/project/commit path in poc_change.
        // Other command records measure this append, including protection and encryption.
        #[cfg(target_arch = "wasm32")]
        let _cycle_timing = {
            use crate::poc::timings::{self, Mark, Timer};
            let bindings = match event {
                Event::Poc(poc::Record::Command { binding, .. }) => {
                    vec![(binding.task.as_str(), "Command")]
                }
                Event::JobTerminal(evidence) | Event::JobObservation(evidence) => self
                    .poc
                    .values()
                    .find(|task| {
                        task.pending
                            .as_ref()
                            .is_some_and(|pending| pending.call == evidence.call)
                    })
                    .map(|task| {
                        (
                            task.id.as_str(),
                            if matches!(event, Event::JobTerminal(_)) {
                                "JobTerminal"
                            } else {
                                "JobObservation"
                            },
                        )
                    })
                    .into_iter()
                    .collect(),
                Event::Terminal(terminal) => self
                    .poc
                    .values()
                    .filter(|task| {
                        task.pending
                            .as_ref()
                            .is_some_and(|p| p.call == terminal.call)
                    })
                    .map(|task| (task.id.as_str(), "Terminal"))
                    .collect(),
                Event::SignatureRefusal(refusal) => self
                    .poc
                    .values()
                    .filter(|task| task.machine == refusal.machine)
                    .map(|task| (task.id.as_str(), "SignatureRefusal"))
                    .collect(),
                Event::ConnectionRefusal(refusal) => self
                    .poc
                    .values()
                    .filter(|task| task.machine == refusal.machine)
                    .map(|task| (task.id.as_str(), "ConnectionRefusal"))
                    .collect(),
                Event::End(end) => self
                    .poc
                    .values()
                    .filter(|task| task.start_session == end.session)
                    .map(|task| (task.id.as_str(), "End"))
                    .collect(),
                _ => Vec::new(),
            };
            bindings
                .into_iter()
                .filter_map(|(id, label)| {
                    let cycle = timings::recording(id)?;
                    Some(Timer::new(Some(cycle), Mark::Journal(label)))
                })
                .collect::<Vec<_>>()
        };
        if let Some(why) = &self.failed {
            return Err(crate::poc::wait::EARLIER_APPEND.render(0, "", why));
        }
        if let Event::PocProviderAccount(record) = event {
            self.check_provider_record(record)?;
        }
        let number = self.next;
        // Credential format v1: "Never perform 2^32 encryptions under one data key". Record 0 is
        // the first, so record 2^32 - 1 would be the 2^32nd. Nothing is written, so no move can
        // have landed. Re-encrypting under a fresh key does not exist yet: appends stop here.
        if number >= u64::from(u32::MAX) {
            return Err(crate::poc::wait::ENCRYPTION_CAP.render(number, "", ""));
        }
        if self.seed.is_some() {
            let metadata = match event {
                Event::Seed { .. }
                | Event::InferenceAccount { .. }
                | Event::OperatorKey { .. }
                | Event::PocCreditAccount(_) => Value::Null,
                Event::Procurement(provisioning::Record::EmailEntered { .. }) => Value::Null,
                Event::ProvisiondAccount(account) => json!({"origin":account.origin}),
                Event::PocProviderAccount(account) => {
                    json!({"origin":account.origin,"source":account.source})
                }
                Event::PocAiKey(ai_keys::Record::Held {
                    machine,
                    name,
                    issuer_id,
                    expires,
                    ..
                }) => {
                    json!({"machine":machine,"name":name,"issuer_id":issuer_id,"expires":expires})
                }
                _ => serde_json::to_value(event).expect("an event serializes"),
            };
            if !self
                .protect_output(&metadata)
                .is_ok_and(|safe| safe == metadata)
            {
                return Err(crate::poc::wait::JOURNAL_REFUSED.into());
            }
        }
        let previous = hex::encode(self.previous.0);
        let plaintext = Zeroizing::new(
            serde_json::to_vec(&journal::versioned(event)).expect("an event serializes"),
        );
        if self.seed.is_some() {
            let (public, credentials) = journal::public_bytes(event, &plaintext)?;
            self.check_output_bytes_with_credentials(&public, &credentials)
                .map_err(|_| crate::poc::wait::JOURNAL_REFUSED.to_string())?;
        }
        let nonce: [u8; 12] = random()?;
        let ciphertext = cipher(&self.key.0)
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: &plaintext,
                    aad: record_aad(&self.id, EVENT, number, &previous).as_bytes(),
                },
            )
            .map_err(|_| crate::poc::wait::ENCRYPTION_REFUSED.to_string())?;
        let bytes = serde_json::to_vec(&RecordJson {
            id: self.id.clone(),
            kind: EVENT.into(),
            number,
            previous,
            nonce: URL_SAFE_NO_PAD.encode(nonce),
            ciphertext: URL_SAFE_NO_PAD.encode(ciphertext),
        })
        .expect("a record serializes");
        let written = match self.storage.write(STAGING, &bytes).await {
            Ok(()) => self.storage.rename(STAGING, &number.to_string()).await,
            Err(e) => Err(e),
        };
        if let Err(e) = written {
            self.failed = Some(e.clone());
            return Err(e);
        }
        #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
        match event {
            Event::End(_) => crate::testonly::session_point("poc_end_committed").await,
            Event::HostCertificate(host_certificate::Record::Consumed { .. }) => {
                crate::testonly::session_point("first_contact_consumed_append").await;
            }
            Event::HostCertificate(host_certificate::Record::Removed { .. }) => {
                crate::testonly::session_point("first_contact_removed_append").await;
            }
            _ => {}
        }
        #[cfg(all(test, not(target_arch = "wasm32")))]
        inference::tests::confinement::committed(self, event);
        self.next = number + 1;
        self.previous = Address(Sha256::digest(&bytes).into());
        #[cfg(target_arch = "wasm32")]
        if let Event::End(end) = event {
            drop(_cycle_timing);
            let ended = crate::poc::timings::now();
            for task in self
                .poc
                .values()
                .filter(|task| task.start_session == end.session)
            {
                crate::poc::timings::close_after_settle(&task.id, ended);
            }
        }
        Ok(number)
    }
}

impl<S: Storage> Journal for Store<S> {
    async fn check_signature(
        &mut self,
        machine: &str,
        command: &[u8],
    ) -> Result<(), AppendRefusal> {
        if self.inference.ended {
            return Err(AppendRefusal::Storage(
                crate::poc::wait::SESSIONS_ENDED.into(),
            ));
        }
        if self.installation_unpinned(machine)
            && let Some(form) = crate::modes::lowering(command)
        {
            let refusal = SignatureRefusal {
                machine: machine.into(),
                form,
            };
            self.commit(&Event::SignatureRefusal(refusal.clone()))
                .await
                .map_err(AppendRefusal::Storage)?;
            self.signature_refusals.push(refusal.clone());
            return Err(AppendRefusal::SignatureLowering(refusal));
        }
        Ok(())
    }

    async fn check(&self, machine: &str) -> Result<(), AppendRefusal> {
        if self.inference.ended {
            return Err(AppendRefusal::Storage(
                crate::poc::wait::SESSIONS_ENDED.into(),
            ));
        }
        self.dispatch
            .check_command(machine)
            .map_err(AppendRefusal::Policy)?;
        self.dispatch
            .check_installation(machine)
            .map_err(AppendRefusal::Storage)?;
        if self.pending_machine(machine) {
            return Err(AppendRefusal::Storage("proposal approval pending".into()));
        }
        Ok(())
    }

    async fn append(&mut self, entry: &Entry, approval: &Approval) -> Result<u64, AppendRefusal> {
        self.check_signature(&entry.machine, &entry.command).await?;
        self.check(&entry.machine).await?;
        if let Some(provenance) = &entry.provenance
            && self.dispatch.resolve(&provenance.target)
                != Some(crate::dispatch::Resource::Entry(entry.machine.clone()))
        {
            return Err(AppendRefusal::Policy(
                crate::dispatch::DispatchRefusal::Provenance,
            ));
        }
        // The final send decision: a command never reaches a machine recorded as deleted.
        let target = entry.provenance.as_ref().map_or_else(
            || crate::dispatch::Target::Entry(entry.machine.clone()),
            |p| p.target.clone(),
        );
        self.dispatch
            .check_contact(&target)
            .map_err(|r| AppendRefusal::Policy(crate::dispatch::DispatchRefusal::Contact(r)))?;
        let intent = Intent {
            call: self.next,
            machine: entry.machine.clone(),
            command: hex::encode(&entry.command),
            approval: Some(approval.clone()),
            job: Some(hex::encode(random::<24>().map_err(AppendRefusal::Storage)?)),
            provenance: entry.provenance.clone(),
        };
        let number = self
            .commit(&Event::Intent(intent.clone()))
            .await
            .map_err(AppendRefusal::Storage)?;
        self.apply_intent(number, intent)
            .expect("a newly issued intent applies");
        Ok(number)
    }

    async fn terminal(&mut self, terminal: &Terminal) -> Result<u64, String> {
        self.dispatch.check_terminal(terminal)?;
        let number = self.commit(&Event::Terminal(terminal.clone())).await?;
        self.dispatch
            .terminal(number, terminal.clone())
            .expect("validated terminal applies after commit");
        Ok(number)
    }

    async fn read(&self, seq: u64) -> Option<Entry> {
        self.commands
            .iter()
            .find(|(number, _)| *number == seq)
            .map(|(_, entry)| entry.clone())
    }

    async fn intent(&self, call: u64) -> Option<Intent> {
        self.dispatch.calls.get(&call).map(|c| c.intent.clone())
    }

    async fn collectable(&self, machine: &str) -> Result<Vec<Intent>, String> {
        Ok(self.dispatch.collectable(machine))
    }

    async fn job_evidence(
        &mut self,
        evidence: &crate::jobs::Evidence,
    ) -> Result<crate::jobs::Report, String> {
        let call = self.dispatch.calls.get(&evidence.call);
        let intent = call.map(|c| &c.intent);
        let report = self.job_report(
            evidence,
            Some(self.next),
            intent.map_or("", |i| i.machine.as_str()),
            intent.map_or("", |i| i.command.as_str()),
        )?;
        if matches!(
            report.state,
            crate::jobs::State::Running | crate::jobs::State::Background
        ) && call.is_some_and(|call| {
            call.state == crate::dispatch::CallState::Unresolved
                && call.intent.job.as_ref() == Some(&evidence.job)
        }) && self.poc.values().any(|task| {
            task.verification_pending()
                .is_some_and(|pending| pending.call == evidence.call && pending.job == evidence.job)
        }) {
            // A verification needs its exit. Live evidence, including the runner's
            // background marker, cannot be replayed or release the command hold.
            if self
                .dispatch
                .launches
                .get(&evidence.call)
                .is_some_and(|fence| !fence.attempted && !fence.resent)
            {
                return Err("live verification record precedes the saved launch attempt".into());
            }
            return Ok(crate::jobs::Report {
                number: None,
                ..report
            });
        }
        let terminal = report.state == crate::jobs::State::Finished;
        let mut report = self
            .dispatch
            .check_job_evidence(self.next, &report.evidence, terminal)?;
        // Replay derives this same canonical projection from the committed evidence.
        // Protect display copies of the journal command without changing that authority.
        report.comparison = serde_json::from_value(self.protect_output(
            &serde_json::to_value(&report.comparison).map_err(|_| "job comparison encoding")?,
        )?)
        .map_err(|_| "job comparison protection")?;
        // The durable evidence must itself be stable under release protection.
        let value = serde_json::to_value(&report).map_err(|_| "job report encoding")?;
        if self.protect_output(&value)? != value {
            return Err(crate::poc::wait::PROTECTED_UNAVAILABLE.into());
        }
        if report.settles_call() {
            self.preflight_job_release(&report)?;
            #[cfg(all(feature = "tracer", target_arch = "wasm32"))]
            crate::testonly::session_point("poc_terminal_append").await;
        }
        let evidence = &report.evidence;
        let event = if terminal {
            Event::JobTerminal(evidence.clone())
        } else {
            Event::JobObservation(evidence.clone())
        };
        let number = self.commit(&event).await?;
        self.dispatch
            .job_evidence(number, evidence.clone(), terminal)
            .expect("validated job evidence applies after commit");
        Ok(report)
    }
}

/// The harness worker's store, as the page sees it: exactly one state at a time. A refusal is
/// final for this worker: it never becomes "no store", so Create is never offered after a failed
/// unlock or a corrupt store (`STA-23`: they "fail closed without creating a replacement store").
pub enum State<S> {
    /// The directory has not been read yet: the worker has not got the writer lock.
    Unopened,
    NoStore,
    Locked,
    Unlocked(Box<Store<S>>),
    Refused(String),
}

/// Only Display permits words to leave the worker. AppendFailed requires a reload.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum BackupStage {
    Inactive,
    #[serde(rename = "showing_words")]
    Display,
    Answering,
    AppendFailed,
}

/// The store's state machine, which the worker's exports drive.
pub struct Local<S, K> {
    storage: S,
    kdf: K,
    state: State<S>,
    seed_backup: BackupStage,
    deployment_origin: Option<String>,
    deployment_relay: Option<crate::credential::RelayKey>,
}

struct ReportProtection<'a, S> {
    store: &'a Store<S>,
    retiring: Vec<&'a Session>,
    matcher: Option<Rc<crate::redaction::ReportMatcher>>,
    held: Option<Result<crate::redaction::Held<'a>, String>>,
}

impl<'a, S: Storage> ReportProtection<'a, S> {
    fn new(store: &'a Store<S>) -> Self {
        let retiring = store.sessions_with_retiring_holdings();
        let matcher = (!retiring.is_empty()).then(|| {
            let matcher = Rc::new(crate::redaction::ReportMatcher::default());
            store
                .report_matchers
                .borrow_mut()
                .push(Rc::downgrade(&matcher));
            matcher
        });
        Self {
            store,
            retiring,
            matcher,
            held: None,
        }
    }

    fn check<T>(
        &mut self,
        check: impl FnOnce(&crate::redaction::Held<'a>) -> Result<T, String>,
    ) -> Result<T, String> {
        // Authority clears the matcher when ending a session. Borrow only its
        // surviving bindings for the projection that follows.
        self.retiring.retain(|session| !session.ended.get());
        self.held
            .get_or_insert_with(|| {
                let mut held = self.store.held_credentials_excluding(&self.retiring)?;
                if let Some(matcher) = &self.matcher {
                    held.share_report_matcher(matcher.clone());
                }
                Ok(held)
            })
            .as_mut()
            .map_err(|err| err.clone())?
            .with_retiring_bindings(&self.retiring, check)
    }
}

impl<S> Drop for ReportProtection<'_, S> {
    fn drop(&mut self) {
        if let Some(matcher) = &self.matcher {
            self.store
                .report_matchers
                .borrow_mut()
                .retain(|entry| !std::ptr::eq(entry.as_ptr(), Rc::as_ptr(matcher)));
        }
    }
}

impl<S: Storage + Clone, K: Kdf> Local<S, K> {
    /// Called after the runtime fence, with the writer acquired after any begun append.
    pub fn retire(&mut self) {
        if let State::Unlocked(store) = &mut self.state {
            for session in &store.sessions {
                session.given.borrow_mut().clear();
            }
        }
        self.seed_backup = BackupStage::Inactive;
        self.state = State::Locked;
        self.deployment_origin = None;
        self.deployment_relay = None;
    }

    pub fn new(storage: S, kdf: K) -> Local<S, K> {
        Local {
            storage,
            kdf,
            state: State::Unopened,
            seed_backup: BackupStage::Inactive,
            deployment_origin: None,
            deployment_relay: None,
        }
    }

    /// Reads the directory, once the worker holds the writer lock.
    pub async fn open(&mut self) -> Value {
        if let State::Unopened = self.state {
            self.state = match probe(&self.storage).await {
                Ok(Found::NoStore) => State::NoStore,
                Ok(Found::Envelope) => State::Locked,
                Err(e) => State::Refused(e),
            };
        }
        self.report(None)
    }

    /// Creates a store, only where there is none.
    pub async fn create(&mut self, passphrase: LocalPassphrase) -> Value {
        if !matches!(self.state, State::NoStore) {
            return self.report(Some("a store is created only where there is none"));
        }
        match create(self.storage.clone(), &self.kdf, passphrase).await {
            Ok(mut store) => {
                self.restore_deployment(&mut store);
                if store.allocation().seed_backup_owed() {
                    self.seed_backup = BackupStage::Display;
                }
                self.state = State::Unlocked(Box::new(store));
            }
            Err(Failure::Input(why)) => return self.report(Some(&why)),
            Err(Failure::Refused(why)) => self.state = State::Refused(why),
        }
        self.report(None)
    }

    /// Unlocks the store, only when locked. A failure refuses it for this worker.
    pub async fn unlock(&mut self, passphrase: LocalPassphrase) -> Value {
        if !matches!(self.state, State::Locked) {
            return self.report(Some("only a locked store is unlocked"));
        }
        // Under local(): previous abandoned browser calls keep their rejection handlers
        // until settlement. A retire followed by unlock must drain them before another reader.
        #[cfg(target_arch = "wasm32")]
        opfs::drain_reads().await;
        self.state = match unlock(self.storage.clone(), &self.kdf, passphrase).await {
            Ok(mut store) => {
                self.restore_deployment(&mut store);
                // A new worker has no live request future. Retire it durably before
                // exposing the task to the page's automatic, counted continuation.
                #[cfg(target_arch = "wasm32")]
                store.poc_recover_interrupted_requests(true).await;
                if store.allocation().seed_backup_owed() {
                    self.seed_backup = BackupStage::Display;
                }
                State::Unlocked(Box::new(store))
            }
            Err(why) => State::Refused(why),
        };
        #[cfg(target_arch = "wasm32")]
        if let State::Unlocked(store) = &self.state {
            crate::poc::provisioning::browser::restore(store.provider_account());
        }
        #[cfg(target_arch = "wasm32")]
        if let State::Unlocked(store) = &self.state
            && let Some(exposure) = store
                .exposure_ledger
                .iter()
                .find(|e| !store.ended_sessions.contains(&e.session))
        {
            crate::poc::inference::restore(exposure.inference_approval.configuration.clone());
        }
        unlock_marks::after_replay();
        let report = unlock_marks::measure(unlock_marks::Mark::UnlockReportBuild, || {
            self.try_build_report(None)
        });
        unlock_marks::measure(unlock_marks::Mark::UnlockReportProtect, || {
            self.protect_built_report(report)
        })
    }

    /// Re-display uses a fresh, locked worker: the passphrase really unwraps the envelope.
    pub async fn seed_backup_redisplay(&mut self, passphrase: LocalPassphrase) -> Value {
        if !matches!(self.state, State::Locked) {
            return self.report(Some("Re-display requires a fresh locked worker."));
        }
        self.unlock(passphrase).await;
        if matches!(self.state, State::Unlocked(_)) {
            self.seed_backup = BackupStage::Display;
        }
        self.report(None)
    }

    /// The sole display shape; never part of a store report or inspection.
    pub fn seed_backup_display(&self) -> Value {
        if self.seed_backup == BackupStage::Display
            && let State::Unlocked(store) = &self.state
            && let Some(seed) = store.seed()
            && seed.id() == store.allocation().seed()
        {
            return json!({"seed_backup_display": &*seed.phrase()});
        }
        Value::Null
    }

    pub fn seed_backup_answer(&mut self) -> Value {
        if self.seed_backup == BackupStage::Display {
            self.seed_backup = BackupStage::Answering;
        }
        self.report(None)
    }

    /// Refused before contact while the seed-backup ceremony is active, including re-display.
    pub fn dispatch_refusal(&self) -> Option<&'static str> {
        if !matches!(self.state, State::Unlocked(_)) {
            Some("locked")
        } else if self.seed_backup != BackupStage::Inactive {
            Some("seed_backup")
        } else {
            None
        }
    }

    pub async fn seed_backup_complete(&mut self, words: Option<Zeroizing<Vec<u8>>>) -> Value {
        if self.seed_backup != BackupStage::Answering {
            return self.report(Some("Show and hide the twelve words before answering."));
        }
        let Some(store) = self.store() else {
            return self.report(Some("The store is locked."));
        };
        let result = match words {
            Some(words) => store.seed_backup_reentry(words).await,
            None => store.seed_backup(allocation::Completion::Skipped).await,
        };
        match result {
            Ok(()) => {
                self.seed_backup = BackupStage::Inactive;
                self.report(None)
            }
            Err(error) => {
                let failed = self.store().is_some_and(|store| store.failed.is_some());
                self.seed_backup = if failed {
                    BackupStage::AppendFailed
                } else {
                    BackupStage::Display
                };
                if failed {
                    let message = match self.store().unwrap().allocation().seed_backup() {
                        None if self.store().unwrap().allocation().seed_backup_owed() => {
                            "The completion was not recorded. The seed-backup ceremony is still owed. Reload and unlock to try again."
                        }
                        None => {
                            "The completion was not recorded. No earlier seed-backup completion is recorded. Reload and unlock to try again."
                        }
                        Some(allocation::Completion::FullReentry) => {
                            "The completion was not recorded. The earlier record stands: all twelve words re-entered. Reload and unlock to try again."
                        }
                        Some(allocation::Completion::Skipped) => {
                            "The completion was not recorded. The earlier record stands: re-entry check skipped. Reload and unlock to try again."
                        }
                    };
                    self.report(Some(message))
                } else {
                    self.report(Some(&error))
                }
            }
        }
    }

    pub async fn setup_approve(&mut self) -> Value {
        if let Some(reason) = self.dispatch_refusal() {
            return self.report(Some(reason));
        }
        let result = self
            .store()
            .expect("unlocked")
            .approve_setup(crate::dispatch::fixture_setup())
            .await;
        self.report(result.as_ref().err().map(String::as_str))
    }

    pub async fn setup_answer(&mut self, request: &str) -> Value {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Answer {
            machine: String,
            answer: crate::dispatch::ClassAnswer,
        }
        if let Some(reason) = self.dispatch_refusal() {
            return self.report(Some(reason));
        }
        let Ok(value) = serde_json::from_str::<Value>(request) else {
            return self.report(Some("invalid class answer"));
        };
        if !value.is_object() {
            return self.report(Some("invalid class answer"));
        }
        let Ok(answer) = serde_json::from_value::<Answer>(value) else {
            return self.report(Some("invalid class answer"));
        };
        let result = self
            .store()
            .expect("unlocked")
            .answer_class(answer.machine, answer.answer)
            .await;
        self.report(result.as_ref().err().map(String::as_str))
    }

    pub async fn bind(&mut self, request: &str) -> Value {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Bind {
            machine: String,
            inference_approval: crate::binding::InferenceApproval,
        }
        if let Some(reason) = self.dispatch_refusal() {
            return self.report(Some(reason));
        }
        let Ok(value) = serde_json::from_str::<Value>(request) else {
            return self.report(Some("invalid binding"));
        };
        if !value.is_object() {
            return self.report(Some("invalid binding"));
        }
        let Ok(bind) = serde_json::from_str::<Bind>(request) else {
            return self.report(Some("invalid binding"));
        };
        let result = self
            .store()
            .expect("unlocked")
            .admit(&bind.machine, &[], bind.inference_approval)
            .await;
        self.report(result.as_ref().err().map(String::as_str))
    }

    /// The unlocked store, if any.
    pub fn store(&mut self) -> Option<&mut Store<S>> {
        match &mut self.state {
            State::Unlocked(store) => Some(store),
            _ => None,
        }
    }

    /// The state the page shows: `none`, `locked`, `unlocked` or `refused` with its reason, and
    /// an `error` for a request that changed nothing.
    pub fn report(&self, error: Option<&str>) -> Value {
        self.protect_built_report(self.try_build_report(error))
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn report_after_reread(
        &mut self,
        completed: Option<(crate::poc::run::RereadPublication, poc::Task)>,
        error: Option<&str>,
    ) -> Option<Value> {
        if let Some((reread, task)) = completed
            && self.dispatch_refusal().is_none()
            && let Some(store) = self.store()
            && reread.unchanged(&task, store)
        {
            return None;
        }
        Some(self.report(error))
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn report_timed(&self, error: Option<&str>, cycle: Option<u64>) -> Value {
        use crate::poc::timings::{Mark, measure};
        let report = unlock_marks::measure(unlock_marks::Mark::PublishBuild, || {
            measure(cycle, Mark::PublishBuild, || self.try_build_report(error))
        });
        unlock_marks::measure(unlock_marks::Mark::PublishProtect, || {
            measure(cycle, Mark::PublishProtect, || {
                self.protect_built_report(report)
            })
        })
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    fn build_report(&self, error: Option<&str>) -> Value {
        self.try_build_report(error).expect("fixture report builds")
    }

    fn try_build_report(&self, error: Option<&str>) -> Result<Value, String> {
        self.try_build_report_with_history(error, false)
    }

    fn try_build_report_with_history(
        &self,
        error: Option<&str>,
        include_history: bool,
    ) -> Result<Value, String> {
        #[cfg(any(target_arch = "wasm32", test))]
        crate::poc::run::report_build_started();
        let mut report = match &self.state {
            State::Unopened => json!({ "state": "unopened" }),
            State::NoStore => json!({ "state": "none" }),
            State::Locked => json!({ "state": "locked" }),
            State::Refused(why) => json!({ "state": "refused", "reason": why }),
            State::Unlocked(store) => self.build_unlocked_report(store, include_history)?,
        };
        if let Some(error) = error {
            report["error"] = error.into();
        }
        #[cfg(target_arch = "wasm32")]
        {
            crate::poc::inference::retry_progress(&mut report);
            report["lifecycle_generation"] =
                crate::lifecycle::owner().generation().to_string().into();
            if matches!(self.state, State::Unlocked(_)) {
                report["lifecycle_state"] = crate::lifecycle::owner().state().into();
            }
        }
        Ok(report)
    }

    fn build_unlocked_report(
        &self,
        store: &Store<S>,
        include_history: bool,
    ) -> Result<Value, String> {
        let latest_ended = store.page_latest_ended_task();
        let mut protection = ReportProtection::new(store);
        let delivery = store.delivery_entries(latest_ended, |entry| {
            protection
                .check(|held| store.protect_value_with(&entry, held, true, false))
                .ok()
        });
        // Checking a live binding can retire it, so count ended rows afterwards.
        let sessions = if include_history {
            store.sessions()
        } else {
            store.live_session_views()
        };
        let setup = if include_history {
            store.dispatch.setup_view()
        } else {
            let in_use = store.page_in_use_machines(latest_ended);
            let crowded = store.dispatch.approved_entries.len() > FULL_SETUP_ROWS;
            let buying = store.procurement.as_ref().map(|p| p.machine.as_str());
            store.dispatch.setup_report(
                |machine| store.earlier_session_count(machine),
                // The page of a server of a prepaid balance starts from its vendor.
                |machine| {
                    crowded
                        && !in_use.contains(machine)
                        && buying != Some(machine)
                        && store.dispatch.approved_entries[machine]
                            .approved
                            .entry
                            .vendor
                            != "provisiond"
                },
            )
        };
        let signature_refusals = store.signature_refusals();
        let connection_refusals = store.connection_refusals();
        let signature_rows = if include_history {
            signature_refusals
        } else {
            &signature_refusals[signature_refusals.len().saturating_sub(1)..]
        };
        let connection_rows = if include_history {
            connection_refusals
        } else {
            &connection_refusals[connection_refusals.len().saturating_sub(1)..]
        };
        let mut report = json!({
                "state": "unlocked",
                "seed_backup_owed": store.allocation().seed_backup_owed(),
                "seed_backup_completion": store.allocation().seed_backup(),
                "seed_backup_stage": self.seed_backup,
                "setup": setup,
                "delivery": delivery,
                "sessions": sessions,
                "goal_templates": [{"id":crate::poc::template::ID,"name":crate::poc::template::NAME,"text":crate::poc::template::USER_TEXT,"options":crate::poc::template::OPTIONS.iter().map(|(name, label, default)| json!({"name":name,"label":label,"default":default})).collect::<Vec<_>>(),"inputs":crate::poc::template::INPUTS.iter().map(|(name, label)| json!({"name":name,"label":label})).collect::<Vec<_>>()}],
                "signature_refusals": signature_rows,
                "installations": store.dispatch.approved_entries.keys().filter(|m| store.installation_unpinned(m)).map(|m| json!({"machine":m,"installation":"unpinned"})).collect::<Vec<_>>(),
                "connection_refusals": connection_rows,
                "setup_offer": if cfg!(any(test, feature = "tracer")) && store.dispatch.approved_entries.is_empty() { serde_json::to_value(crate::dispatch::fixture_setup()).expect("fixture serializes") } else { Value::Null },
        });
        // Named only while a revocation waits, so every other report keeps its shape.
        let revocations = store.revocations_view();
        if !revocations.is_empty() {
            report["revocations"] = json!(revocations);
        }
        // Named only while a tap is held, so every other report keeps its shape.
        let held = store.held_view();
        if !held.is_empty() {
            report["held"] = held.into();
        }
        // Named only on a vault a recovery phrase brought back, so every other report keeps its shape.
        if store.allocation().restored_from_import() {
            report["restored"] = true.into();
        }
        if include_history {
            report["goals"] = json!(store.goals);
            report["mode_acceptances"] = json!(store.mode_acceptances());
            report["exposure_ledger"] = store
                .exposure_ledger()
                .iter()
                .map(|e| {
                    json!({
                        "session":e.session,"bound_set":e.bound_set.iter().map(|b| json!({
                            "machine":b.machine,"family":b.identity.family,"index":b.identity.index
                        })).collect::<Vec<_>>()
                    })
                })
                .collect::<Vec<_>>()
                .into();
        } else {
            // Completed purchases always have a saved target. Keep the marker on the
            // existing setup row so selecting that machine needs no history fetch.
            let completed: std::collections::HashSet<_> = store
                .completed_purchases
                .iter()
                .map(|purchase| purchase.machine.as_str())
                .collect();
            if let Some(setup) = report["setup"].as_array_mut() {
                for row in setup {
                    if row["entry"]["machine"]
                        .as_str()
                        .is_some_and(|machine| completed.contains(machine))
                    {
                        row["completed_purchase"] = true.into();
                    }
                }
            }
            if signature_refusals.len() > signature_rows.len() {
                report["signature_refusal_count"] = signature_refusals.len().into();
            }
            if connection_refusals.len() > connection_rows.len() {
                report["connection_refusal_count"] = connection_refusals.len().into();
            }
            report["goal_count"] = store.goals.len().into();
            report["mode_acceptance_count"] =
                (store.conduct_acceptances.len() + store.unpinned_machines.len()).into();
            report["exposure_count"] = store.exposure_ledger.len().into();
        }
        #[cfg(feature = "tracer")]
        {
            report["fixture_admission"] =
                serde_json::to_value(crate::binding::InferenceApproval::synthetic())
                    .expect("fixture approval");
        }
        if store.credit.account.is_some() {
            report["credit"] = store.credit_view();
        }
        if store.procurement.is_some()
            || store.procurement_selection.is_some()
            || !store.closed_purchases.is_empty()
            || !store.completed_purchases.is_empty()
        {
            report["procurement"] = if include_history {
                store.procurement_view()
            } else {
                store.procurement_report()
            };
        }
        if !store.poc_targets.is_empty() {
            report["journal_position"] = (store.next - 1).into();
            report["poc_targets"] = if include_history {
                store.poc_targets_view_with_history(true)
            } else {
                store.poc_targets_view()
            };
        }
        #[cfg(any(target_arch = "wasm32", test))]
        if store.poc.is_empty() {
            store.poc_earlier_tasks.replace(Some(EarlierTaskIndex {
                generation: store.authority.generation(),
                position: store.next,
                ranks: Vec::new(),
            }));
        }
        if !store.poc.is_empty() {
            // Session authority checks above can retire bindings during this report.
            let in_use = store.page_in_use_machines(latest_ended);
            // Keep the setup shown in the progress steps even when its machine has
            // no live session and newer tasks belong to other machines.
            let progress_machine = report["procurement"]["machine"].as_str().or_else(|| {
                (store.poc_targets.len() == 1 && !store.sessions.iter().any(|s| !s.ended.get()))
                    .then(|| {
                        store
                            .poc_targets
                            .keys()
                            .next()
                            .expect("one saved target")
                            .as_str()
                    })
            });
            // Task ids are random; the page orders finished tasks by when they were created.
            let mut ranks = std::collections::BTreeMap::new();
            let mut latest_on_in_use_machines = std::collections::BTreeMap::new();
            let mut latest_work = std::collections::BTreeMap::new();
            for (rank, id) in store.poc_creation_order.iter().enumerate() {
                ranks.insert(id.as_str(), rank);
                if let Some(task) = store.poc.get(id) {
                    let machine = task.machine.as_str();
                    if in_use.contains(machine) {
                        latest_on_in_use_machines.insert(machine, id.as_str());
                    }
                    if !crate::poc::key_renewal::is_renewal(task)
                        && (progress_machine == Some(machine)
                            || store.poc_targets.contains_key(machine))
                    {
                        latest_work.insert(machine, task);
                    }
                }
            }
            let progress_task = progress_machine
                .and_then(|machine| latest_work.get(machine))
                .map(|task| task.id.as_str());
            if let Some(targets) = report["poc_targets"].as_array_mut() {
                for target in targets {
                    if let Some(task) = target["machine"]
                        .as_str()
                        .and_then(|name| latest_work.get(name))
                    {
                        target["latest_work"] =
                            json!({"status": task.status, "verdict": task.verdict});
                    }
                }
            }
            let mut summary_ranks = vec![false; store.poc_creation_order.len()];
            let full: Vec<_> = store
                .poc
                .values()
                .map(|task| {
                    let latest_on_machine = latest_on_in_use_machines
                        .get(task.machine.as_str())
                        .copied();
                    let full = progress_task == Some(task.id.as_str())
                        || store.page_task_is_full(task, latest_on_machine, latest_ended);
                    if !full && let Some(&rank) = ranks.get(task.id.as_str()) {
                        summary_ranks[rank] = true;
                    }
                    full
                })
                .collect();
            let mut summaries: Vec<_> = summary_ranks
                .into_iter()
                .enumerate()
                .filter_map(|(rank, summary)| summary.then_some(rank))
                .collect();
            let recent = summaries.split_off(summaries.len().saturating_sub(RECENT_TASK_SUMMARIES));
            report["earlier_task_count"] = json!(summaries.len());
            // An excerpt error aborts the report before any disposition can retire a session.
            let projected = if full.contains(&true) {
                protection.check(|held| {
                    let protect = Store::<S>::protect_task_excerpts(held);
                    store
                        .poc
                        .values()
                        .zip(&full)
                        .filter(|(_, full)| **full)
                        .map(|(task, _)| task.page_view(&protect))
                        .collect::<Result<Vec<_>, _>>()
                })?
            } else {
                Vec::new()
            };
            let mut projected = projected.into_iter();
            let tasks: Vec<Value> = store
                .poc
                .values()
                .zip(full)
                .filter_map(|(task, full)| {
                    let rank = ranks.get(task.id.as_str()).copied();
                    let mut view = if full {
                        let mut view = projected.next().expect("full card projected");
                        let disposition =
                            store.prepare_task_page_disposition(task, &mut protection);
                        store.add_task_page_controls(task, &mut view, disposition, &mut protection);
                        if !include_history
                            && store
                                .stored_session(&task.start_session)
                                .is_some_and(|session| session.ended.get())
                        {
                            view["session_ended"] = true.into();
                        }
                        view
                    } else if rank.is_some_and(|rank| recent.contains(&rank)) {
                        store.poc_task_summary_view(task)
                    } else {
                        return None;
                    };
                    // Keep the rank width fixed as older tasks shift the positions of retained cards.
                    view["creation_rank"] = json!(rank.map(page_task_creation_rank));
                    Some(view)
                })
                .collect();
            // Expanded compact deliveries also read these flags from the current
            // report, since cached delivery details can outlive the task window.
            let mut retained_verdicts = std::collections::BTreeMap::new();
            for task in &tasks {
                if task["ai_key_renewal"] != true
                    && task["verdict"].is_string()
                    && let Some(machine) = task["machine"].as_str()
                {
                    *retained_verdicts.entry(machine).or_insert(0) += 1;
                }
            }
            let mut earlier_by_machine = std::collections::BTreeMap::new();
            for &rank in &summaries {
                let task = &store.poc[&store.poc_creation_order[rank]];
                if !crate::poc::key_renewal::is_renewal(task) {
                    *earlier_by_machine
                        .entry(task.machine.as_str())
                        .or_insert(false) |= task.verdict.is_some();
                }
            }
            if let Some(deliveries) = report["delivery"].as_array_mut() {
                for delivery in deliveries {
                    let Some(machine) = delivery["machine"].as_str() else {
                        continue;
                    };
                    let earlier = earlier_by_machine.get(machine);
                    let show_summary = earlier.is_some() && store.poc_targets.contains_key(machine);
                    let show_urls =
                        retained_verdicts.get(machine) == Some(&1) && earlier != Some(&true);
                    if show_summary {
                        delivery["earlier_task_summary"] = true.into();
                    }
                    if show_urls {
                        // The page requires explicit permission so a protected
                        // field name cannot turn missing information into a link.
                        delivery["task_urls_eligible"] = true.into();
                    }
                }
            }
            report["tasks"] = Value::Array(tasks);
            #[cfg(any(target_arch = "wasm32", test))]
            store.poc_earlier_tasks.replace(Some(EarlierTaskIndex {
                generation: store.authority.generation(),
                position: store.next,
                ranks: summaries,
            }));
        }
        let approvals = if include_history {
            store.reinstall_approvals()
        } else {
            let (approvals, count) = store.reinstall_report();
            if count > approvals.len() {
                report["reinstall_approval_count"] = count.into();
            }
            approvals.into()
        };
        if approvals.as_array().is_some_and(|a| !a.is_empty()) {
            report["reinstall_approvals"] = approvals;
        }
        #[cfg(any(target_arch = "wasm32", test))]
        if !include_history {
            store
                .session_history_generation
                .set(Some(store.authority.generation()));
            store.publish_purchase_history_window();
        }
        Ok(report)
    }

    /// Protect fields and the final bytes after a caller adds report members.
    #[cfg(any(test, target_arch = "wasm32", feature = "history-bench"))]
    pub(crate) fn encode_report(&self, report: Value) -> String {
        let encoded = self.protect_report(report).to_string();
        if let State::Unlocked(store) = &self.state
            && store.check_output_bytes(encoded.as_bytes()).is_err()
        {
            return String::new();
        }
        encoded
    }

    fn protect_report(&self, report: Value) -> Value {
        self.protect_built_report(Ok(report))
    }

    fn protect_built_report(&self, report: Result<Value, String>) -> Value {
        let protected = match &self.state {
            State::Unlocked(store) if store.authority.state() == "ended" => {
                // Durable history remains readable; no runtime session or action survives end.
                let mut history = serde_json::Map::new();
                for field in ["seed_backup_owed","seed_backup_completion","setup","delivery","goals","tasks","earlier_task_count","lifecycle_generation",
                    "mode_acceptances","signature_refusals","signature_refusal_count","installations","exposure_ledger",
                    "goal_count","mode_acceptance_count","exposure_count",
                    "connection_refusals","connection_refusal_count","reinstall_approvals","reinstall_approval_count","locked","inference_calls","records",
                    "calls","terminals","dispositions","standing","jobs","typed_calls","observations",
                    "uncommitted_evidence","receipts","association_records","current_installations","commands",
                    "encryption_eligibility"] {
                    if let Some(value) = report.as_ref().ok().and_then(|report| report.get(field)) { history.insert(field.into(),value.clone()); }
                }
                let mut history = Value::Object(history);
                history["state"] = "unlocked".into();
                history["lifecycle_state"] = "ended".into();
                history["seed_backup_stage"] = "inactive".into();
                history["sessions"] = json!([]);
                history["error"] = crate::poc::wait::SESSIONS_ENDED.into();
                if let Some(deliveries) = history["delivery"].as_array_mut() {
                    for delivery in deliveries {
                        if delivery["summary"] == true { continue; }
                        delivery["placement_eligible"] = false.into();
                        delivery["verdict_is_historical"] = true.into();
                    }
                }
                report.and_then(|_| store.protect_report_publication(history, true)).unwrap_or_else(|_| json!({"state":"unlocked","lifecycle_state":"ended","seed_backup_stage":"inactive","error":"sessions ended; protected history unavailable"}))
            }
            State::Unlocked(store) if store.authority.state() == "reconciling" => {
                let endable = store.exposure_ledger.iter()
                    .filter(|exposure| !store.ended_sessions.contains(&exposure.session))
                    .map(|exposure| json!({"identity":exposure.session,
                        "bound_set":exposure.bound_set.iter().map(|bound| &bound.machine).collect::<Vec<_>>()}))
                    .collect::<Vec<_>>();
                let controls = json!({"state":"unlocked","lifecycle_state":"reconciling",
                    "lifecycle_generation":store.authority.generation().to_string(),
                    "seed_backup_stage":self.seed_backup,"endable_sessions":endable,
                    "error":"Reconciliation or clock verification required after suspension."});
                store.protect_page_publication(&controls).unwrap_or_else(|_| json!({"state":"unlocked",
                    "lifecycle_state":"reconciling","error":"Protected session controls unavailable."}))
            }
            State::Unlocked(store) => report.and_then(|report| store.protect_report_publication(report, true)).and_then(|mut protected| {
                // Keep durable delivery facts distinct from the current caller's ability to act.
                if let Some(deliveries) = protected["delivery"].as_array_mut() {
                    for delivery in deliveries {
                        if delivery["summary"] == true { continue; }
                        let entitled = delivery["machine"].as_str().is_some_and(|machine| store.sessions.iter().any(|session| {
                            !session.ended.get() && session.bound_set.iter().any(|bound| bound == machine)
                                && store.check_current_session(session).is_ok()
                        }));
                        if !entitled {
                            delivery["placement_eligible"] = false.into();
                            delivery["verdict_is_historical"] = true.into();
                        }
                    }
                }
                check_report_with_delivery_hints(&mut protected, |report| {
                    store.check_output_bytes(report.to_string().as_bytes())
                })?;
                Ok(protected)
            }).unwrap_or_else(
                |why| json!({"state":"unlocked","lifecycle_state":if store.sessions.iter().any(|s| s.ended.get()) { "ended" } else { "reconciling" },"error":why}),
            ),
            _ => report.expect("only unlocked reports require task projection"),
        };
        // A fixed withheld report can itself collide with a credential's exact spelling.
        // Withhold the envelope too instead of releasing that collision.
        if let State::Unlocked(store) = &self.state
            && store
                .check_output_bytes(protected.to_string().as_bytes())
                .is_err()
        {
            return Value::Null;
        }
        protected
    }

    /// The journal's projections: calls (including cancelled ones), terminal evidence,
    /// disposition reports and standing continuations. No key material or seed plaintext.
    pub fn inspect(&self) -> Value {
        let mut report = self.protect_built_report(self.try_build_report_with_history(None, true));
        report["locked"] = (!matches!(self.state, State::Unlocked(_))).into();
        if let State::Unlocked(store) = &self.state {
            report["inference_calls"] = store.inference_calls();
            report["records"] = store.records().collect::<Vec<_>>().into();
            report["calls"] =
                serde_json::to_value(store.dispatch.calls.values().collect::<Vec<_>>())
                    .expect("calls serialize");
            report["terminals"] =
                serde_json::to_value(&store.dispatch.terminals).expect("terminals serialize");
            report["dispositions"] =
                serde_json::to_value(&store.dispatch.dispositions).expect("dispositions serialize");
            report["standing"] = serde_json::to_value(&store.dispatch.standing)
                .expect("standing dispositions serialize");
            report["jobs"] =
                serde_json::to_value(&store.dispatch.jobs).expect("job evidence serializes");
            report["typed_calls"] =
                serde_json::to_value(store.dispatch.typed_calls.values().collect::<Vec<_>>())
                    .expect("typed calls serialize");
            report["observations"] =
                serde_json::to_value(&store.dispatch.observations).expect("observations serialize");
            if let Some(diagnostic) = store.uncommitted_evidence() {
                report["uncommitted_evidence"] =
                    serde_json::to_value(diagnostic).expect("diagnostic serializes");
            }
            report["receipts"] =
                serde_json::to_value(&store.dispatch.receipts).expect("receipts serialize");
            report["association_records"] =
                serde_json::to_value(&store.dispatch.association_records)
                    .expect("associations serialize");
            report["current_installations"] =
                serde_json::to_value(&store.dispatch.current_installations)
                    .expect("installations serialize");
            report["commands"] = store
                .commands()
                .iter()
                .map(|(number, entry)| {
                    json!({
                        "number": number,
                        "machine": entry.machine,
                        "command": hex::encode(&entry.command),
                    })
                })
                .collect::<Vec<_>>()
                .into();
        }
        if let State::Unlocked(store) = &self.state {
            store.withhold_renewal_output(&mut report);
        }
        self.protect_report(report)
    }
}

/// The host tests' storage: files in memory, with OPFS's behaviour as measured in Chromium 154 —
/// `write` makes an empty entry under the name at once and commits the contents only at its
/// close, and `rename` silently replaces an existing name. A `Fault` makes one operation fail,
/// land and then report failure, or "die": that operation and every later one do nothing, as
/// when the worker is killed. Clones share the files.
#[cfg(any(
    test,
    feature = "tracer",
    all(feature = "history-bench", not(target_arch = "wasm32"))
))]
#[derive(Clone, Default)]
pub struct MemoryStorage(std::rc::Rc<std::cell::RefCell<Memory>>);

#[cfg(any(
    test,
    feature = "tracer",
    all(feature = "history-bench", not(target_arch = "wasm32"))
))]
#[derive(Default)]
pub struct Memory {
    pub files: std::collections::BTreeMap<String, Vec<u8>>,
    /// Every operation, in order: `list`, `read`, `create`, `close` and `move`.
    pub log: Vec<String>,
    fault: Option<Fault>,
    dead: bool,
}

/// One storage operation that goes wrong, counted from 1 since the fault was set.
#[cfg(any(
    test,
    feature = "tracer",
    all(feature = "history-bench", not(target_arch = "wasm32"))
))]
#[derive(Clone, Copy, Debug)]
pub enum Fault {
    /// The operation fails and does nothing.
    Fail(usize),
    /// The operation does what it does, then reports a failure.
    LandThenFail(usize),
    /// The operation and every later one fail and do nothing.
    Die(usize),
}

#[cfg(any(
    test,
    feature = "tracer",
    all(feature = "history-bench", not(target_arch = "wasm32"))
))]
impl MemoryStorage {
    /// A fresh storage holding a copy of `files`: a reopened store, after a reload.
    pub fn with_files(files: std::collections::BTreeMap<String, Vec<u8>>) -> MemoryStorage {
        let storage = MemoryStorage::default();
        storage.0.borrow_mut().files = files;
        storage
    }

    pub fn files(&self) -> std::collections::BTreeMap<String, Vec<u8>> {
        self.0.borrow().files.clone()
    }

    pub fn memory(&self) -> std::cell::RefMut<'_, Memory> {
        self.0.borrow_mut()
    }

    /// Sets `fault`, counted from the next operation.
    pub fn fault(&self, fault: Fault) {
        let mut memory = self.0.borrow_mut();
        memory.log.clear();
        memory.fault = Some(fault);
    }

    fn step<T>(
        &self,
        op: &str,
        effect: impl FnOnce(&mut std::collections::BTreeMap<String, Vec<u8>>) -> Result<T, String>,
    ) -> Result<T, String> {
        let mut memory = self.0.borrow_mut();
        memory.log.push(op.to_string());
        let at = memory.log.len();
        if memory.dead {
            return Err(format!("{op}: the worker is dead"));
        }
        match memory.fault {
            Some(Fault::Fail(n)) if n == at => Err(format!("{op}: made to fail")),
            Some(Fault::Die(n)) if n == at => {
                memory.dead = true;
                Err(format!("{op}: the worker died"))
            }
            Some(Fault::LandThenFail(n)) if n == at => {
                effect(&mut memory.files)?;
                Err(format!("{op}: landed, then reported failure"))
            }
            _ => effect(&mut memory.files),
        }
    }
}

#[cfg(any(
    test,
    feature = "tracer",
    all(feature = "history-bench", not(target_arch = "wasm32"))
))]
impl Storage for MemoryStorage {
    async fn list(&self) -> Result<Vec<String>, String> {
        self.step("list", |files| Ok(files.keys().cloned().collect()))
    }

    async fn read(&self, name: &str) -> Result<Vec<u8>, String> {
        self.step("read", |files| {
            files
                .get(name)
                .cloned()
                .ok_or_else(|| format!("{name}: not found"))
        })
    }

    async fn write(&self, name: &str, bytes: &[u8]) -> Result<(), String> {
        self.step("create", |files| {
            files.entry(name.to_string()).or_default();
            Ok(())
        })?;
        self.step("close", |files| {
            files.insert(name.to_string(), bytes.to_vec());
            Ok(())
        })
    }

    async fn rename(&self, from: &str, to: &str) -> Result<(), String> {
        self.step("move", |files| {
            let bytes = files
                .remove(from)
                .ok_or_else(|| format!("{from}: not found"))?;
            files.insert(to.to_string(), bytes);
            Ok(())
        })
    }
}

/// Runs a future that never waits, as every `MemoryStorage` and host KDF call is.
#[cfg(any(
    test,
    feature = "tracer",
    all(feature = "history-bench", not(target_arch = "wasm32"))
))]
pub fn block_on<F: std::future::Future>(future: F) -> F::Output {
    let mut future = std::pin::pin!(future);
    let mut context = std::task::Context::from_waker(std::task::Waker::noop());
    match future.as_mut().poll(&mut context) {
        std::task::Poll::Ready(output) => output,
        std::task::Poll::Pending => panic!("a host store future waited"),
    }
}

/// `CNF-82`'s host half, on `MemoryStorage`: what fails closed and leaves the store's bytes as
/// they were, append before apply, a worker killed at every storage operation, the passphrase's
/// rules, and no plaintext in the persisted bytes. The independent reader's tests are the
/// tracer's (`tracer/src/reader.rs`). Host only: the KDF here is the `pbkdf2` crate's.
#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::allocation::tests::keys;
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, HashMap};

    impl<S: Storage> Store<S> {
        pub(crate) fn hold_test_credential(&mut self, value: &[u8]) {
            self.provider_emails.push(Zeroizing::new(
                std::str::from_utf8(value).unwrap().to_owned(),
            ));
        }
    }

    const PASS: &str = "correct horse battery staple";
    const OTHER: &str = "a different passphrase entirely";

    /// The host KDF, counting its calls. It derives each passphrase and salt once and remembers
    /// the result, so the matrix runs 600,000 iterations a handful of times, not once per case.
    /// Wrapping keys by passphrase and salt.
    type Derived = HashMap<(Vec<u8>, [u8; 16]), [u8; 32]>;

    #[derive(Default)]
    struct Counting {
        calls: Cell<u32>,
        derived: RefCell<Derived>,
    }

    impl Kdf for Counting {
        async fn derive(
            &self,
            passphrase: LocalPassphrase,
            salt: &Salt,
        ) -> Result<WrappingKey, String> {
            self.calls.set(self.calls.get() + 1);
            let mut derived = self.derived.borrow_mut();
            let key = derived
                .entry((passphrase.0.clone(), salt.0))
                .or_insert_with(|| {
                    let mut key = [0; 32];
                    pbkdf2_sha256(&passphrase.0, &salt.0, ITERATIONS, &mut key);
                    key
                });
            Ok(WrappingKey(*key))
        }
    }

    thread_local! {
        static KDF: &'static Counting = Box::leak(Box::default());
    }

    /// One KDF per test thread, shared by its tests, so a passphrase and salt seen before costs
    /// nothing; its call count is read as a difference.
    fn kdf() -> &'static Counting {
        KDF.with(|kdf| *kdf)
    }

    impl Kdf for &Counting {
        async fn derive(
            &self,
            passphrase: LocalPassphrase,
            salt: &Salt,
        ) -> Result<WrappingKey, String> {
            (**self).derive(passphrase, salt).await
        }
    }

    fn pass(text: &str) -> LocalPassphrase {
        LocalPassphrase::new(text.as_bytes().to_vec())
    }

    fn command(n: u8) -> Entry {
        Entry {
            provenance: None,
            machine: "fixture".into(),
            command: format!("echo {n}; printf '\\xff'").into_bytes(),
        }
    }

    #[test]
    fn replay_refuses_typed_exec_and_inference_naming_the_record() {
        use crate::dispatch::*;
        for (operation, resource, target) in [
            (
                Operation::Exec,
                Resource::Entry("fixture".into()),
                Target::Entry("fixture".into()),
            ),
            (Operation::Inference, Resource::Inference, Target::Inference),
            (
                Operation::Create,
                Resource::Inference,
                Target::Entry("fixture".into()),
            ),
            (
                Operation::Create,
                Resource::Entry("fixture".into()),
                Target::Inference,
            ),
            (Operation::Read, Resource::Inference, Target::Inference),
        ] {
            let (storage, mut store) = store(PASS, 0);
            let facts = Facts {
                arguments: BTreeMap::new(),
                cost_bound: 0,
                bundle_commit: crate::SPEC_COMMIT.into(),
            };
            let intent = OperationIntent {
                receipt_binding: None,
                restated_modes: Vec::new(),
                call: 1,
                resource: resource.clone(),
                target: target.clone(),
                operation,
                session: "fixture-session".into(),
                requester: Requester::Session,
                facts: facts.clone(),
                approved: OperationApproval {
                    receipt_binding: None,
                    restated_modes: Vec::new(),
                    resource,
                    target,
                    operation,
                    session: "fixture-session".into(),
                    requester: Requester::Session,
                    facts,
                },
            };
            // Craft an authenticated record that no production writer emits.
            block_on(store.commit(&Event::OperationIntent(intent))).unwrap();
            let why = reopen(&storage.files(), PASS)
                .err()
                .expect("unsupported typed record");
            assert!(
                why.contains("record 1") && why.contains("operation_intent"),
                "{why}"
            );
        }
    }

    fn independent_command(n: u8) -> Entry {
        Entry {
            provenance: None,
            machine: format!("fixture-{n}"),
            ..command(n)
        }
    }

    fn independent_approval(n: u8) -> Approval {
        Approval::HarnessPin {
            machine: format!("fixture-{n}"),
            fingerprint: "SHA256:test-pin".into(),
        }
    }

    fn approval() -> Approval {
        Approval::HarnessPin {
            machine: "fixture".into(),
            fingerprint: "SHA256:test-pin".into(),
        }
    }

    type Files = BTreeMap<String, Vec<u8>>;

    /// A store with the seed record and `commands` commands: records 0 to `commands`.
    fn store(passphrase: &str, commands: u8) -> (MemoryStorage, Store<MemoryStorage>) {
        let storage = MemoryStorage::default();
        let mut store = block_on(create(storage.clone(), &kdf(), pass(passphrase))).unwrap();
        for n in 1..=commands {
            // An older journal may contain several unresolved commands on one machine.
            // Craft those records: replay preserves them without rechecking admission.
            let intent = Intent {
                call: u64::from(n),
                machine: "fixture".into(),
                command: hex::encode(command(n).command),
                approval: Some(approval()),
                job: Some(hex::encode([n; 24])),
                provenance: None,
            };
            let number = block_on(store.commit(&Event::Intent(intent.clone()))).unwrap();
            assert_eq!(number, u64::from(n));
            store.apply_intent(number, intent).unwrap();
        }
        (storage, store)
    }

    /// Admission fixtures retain historical calls, then approve the entries before new dispatch.
    fn admitted_store(passphrase: &str, commands: u8) -> (MemoryStorage, Store<MemoryStorage>) {
        let (storage, mut store) = store(passphrase, commands);
        block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
        let entries = ["fixture", "fixture-2", "fixture-3", "other"]
            .into_iter()
            .map(|name| {
                let mut entry = crate::dispatch::fixture_setup().remove(0);
                entry.machine = name.into();
                entry
            })
            .collect();
        block_on(store.approve_setup(entries)).unwrap();
        for machine in ["fixture", "fixture-2", "fixture-3", "other"] {
            store.fixture_requirements(machine);
        }
        (storage, store)
    }

    fn report_history_fixture() -> (Local<MemoryStorage, &'static Counting>, String) {
        let (storage, mut store) = admitted_store(PASS, 0);
        let session = block_on(store.admit_fixture("fixture")).unwrap();
        block_on(
            store.set_inference_account(crate::credential::InferenceAccountCredential::new(
                b"fixture-account-private-value".to_vec(),
            )),
        )
        .unwrap();
        store.synthetic_confirm_limits(100).unwrap();
        block_on(store.enter_goal(&session, "set up a service".into(), None)).unwrap();
        block_on(store.accept_mode(&session, Mode::NoBrief)).unwrap();
        let task = block_on(store.poc_create(&session)).unwrap();
        let mut local = Local::new(storage, kdf());
        local.state = State::Unlocked(Box::new(store));
        (local, task.id)
    }

    fn report_history_step(index: usize, stdout: &str, stderr: &str) -> poc::Step {
        (
            format!("fixture-step-{index:02}"),
            crate::goals::Tool::Exec {
                machine: "fixture".into(),
                command: "print fixture".into(),
            },
            json!({"content":{"stdout":stdout,"stderr":stderr}}),
        )
    }

    fn insert_older_ended_tasks(
        store: &mut Store<MemoryStorage>,
        template: &poc::Task,
        numbers: std::ops::Range<usize>,
    ) {
        let mut ids = Vec::new();
        for number in numbers {
            let id = fixture_history_task_id(number);
            store.poc.insert(
                id.clone(),
                poc::Task {
                    id: id.clone(),
                    machine: "fixture-2".into(),
                    start_session: "retired-fixture-session".into(),
                    status: poc::Status::Complete,
                    ..template.clone()
                },
            );
            ids.push(id);
        }
        store.poc_creation_order.splice(..0, ids);
    }

    #[test]
    fn entry_and_progress_publications_bound_the_tasks_section() {
        let (mut local, open) = report_history_fixture();
        let store = local.store().unwrap();
        let mut latest = store.poc[&open].clone();
        latest.id = "latest-ended-task".into();
        latest.start_session = "retired-fixture-session".into();
        latest.status = poc::Status::Complete;
        latest.completed = vec![report_history_step(0, "fixed result", "")];
        store.poc.insert(latest.id.clone(), latest.clone());
        store.poc_creation_order.insert(0, latest.id.clone());
        insert_older_ended_tasks(store, &latest, 55..62);

        let publications = |local: &Local<_, _>| {
            let entry: Value = serde_json::from_str(&local.encode_report(local.report(None)))
                .expect("protected entry report");
            // Empty-input progress rebuilds and protects the current report under the writer.
            let progress = local.protect_built_report(local.try_build_report(None));
            [entry, progress]
        };
        let small = publications(&local);
        insert_older_ended_tasks(local.store().unwrap(), &latest, 0..55);
        let large = publications(&local);
        for (name, (small, large)) in ["entry", "progress"]
            .into_iter()
            .zip(small.iter().zip(&large))
        {
            let cards = small["tasks"].as_array().unwrap();
            assert_eq!(
                cards.len(),
                5,
                "{name} has two full cards and three summaries"
            );
            assert_eq!(large["tasks"].as_array().unwrap().len(), 5, "{name}");
            assert_eq!(
                small["tasks"].to_string().len(),
                large["tasks"].to_string().len(),
                "{name}"
            );
            assert_eq!(small["earlier_task_count"], 4, "{name}");
            assert_eq!(large["earlier_task_count"], 59, "{name}");
            for id in [&open, &latest.id] {
                let card = cards.iter().find(|card| card["id"] == id.as_str()).unwrap();
                assert!(card["completed"].is_array(), "{name} full card {id}");
            }
            let summaries: Vec<_> = cards
                .iter()
                .filter(|card| card["summary"] == true)
                .map(|card| card["id"].as_str().unwrap())
                .collect();
            assert_eq!(
                summaries,
                (59..62).map(fixture_history_task_id).collect::<Vec<_>>(),
                "{name}"
            );
        }
    }

    #[test]
    fn earlier_task_pages_follow_the_current_creation_order_and_protect_each_row() {
        let (mut local, open) = report_history_fixture();
        let _ = local.report(None);
        let store = local.store().unwrap();
        let empty = store.protect_task_history_page(7, 0, "empty").unwrap();
        assert_eq!(empty["task_details"]["count"], 0);
        assert_eq!(empty["task_details"]["tasks"], json!([]));

        let template = store.poc[&open].clone();
        insert_older_ended_tasks(store, &template, 0..48);
        let old_attempt = "old-attempt-on-bound-machine";
        store.poc.insert(
            old_attempt.into(),
            poc::Task {
                id: old_attempt.into(),
                machine: "fixture-3".into(),
                start_session: "retired-fixture-session".into(),
                status: poc::Status::Paused,
                ..template
            },
        );
        store.poc_creation_order.insert(48, old_attempt.into());
        let held = "held-value-in-earlier-task-fixture";
        let numeric_key = "0000000000000043";
        store
            .poc
            .get_mut(&fixture_history_task_id(43))
            .unwrap()
            .goal = held.into();
        store.hold_test_credential(held.as_bytes());
        store.hold_test_credential(numeric_key.as_bytes());
        let session = block_on(store.admit_fixture("fixture-3")).unwrap();
        block_on(store.enter_goal(&session, "another setup".into(), None)).unwrap();
        block_on(store.accept_mode(&session, Mode::NoBrief)).unwrap();

        let report = local.report(None);
        assert_eq!(report["earlier_task_count"], 44);
        let cards = report["tasks"].as_array().unwrap();
        assert_eq!(cards.len(), 6);
        assert!(
            cards
                .iter()
                .any(|card| { card["id"] == old_attempt && card["completed"].is_array() })
        );
        let store = local.store().unwrap();
        let read = |store: &Store<_>, page, expected: std::ops::Range<usize>| {
            let protected = store
                .protect_task_history_page(7, page, "page-request")
                .unwrap_or_else(|| panic!("earlier task page {page} should be available"));
            assert!(!protected.to_string().contains(held));
            assert!(!protected.to_string().contains(numeric_key));
            let details = &protected["task_details"];
            assert_eq!(details["generation"], "7");
            assert_eq!(details["request"], "page-request");
            assert_eq!(details["page"], page);
            let tasks = details["tasks"].as_array().unwrap();
            assert_eq!(tasks.len(), expected.len());
            for (task, rank) in tasks.iter().zip(expected.rev()) {
                assert_eq!(task["creation_rank"], page_task_creation_rank(rank));
                assert_eq!(task["id"], fixture_history_task_id(rank));
                assert_eq!(task["summary"], true);
                assert!(task.get("completed").is_none());
            }
            protected
        };
        let first = read(store, 0, 24..44);
        assert_eq!(
            first["task_details"]["tasks"][0]["creation_rank"],
            "0000 0000 0000 002b"
        );
        assert_eq!(
            first["task_details"]["tasks"][0]["goal"],
            crate::redaction::MARKER
        );
        read(store, 1, 4..24);
        read(store, 2, 0..4);
        read(store, 3, 0..0);

        let task = block_on(store.poc_create(&session)).unwrap();
        assert!(store.protect_task_history_page(7, 0, "old-order").is_none());

        let report = local.report(None);
        assert_eq!(report["earlier_task_count"], 45);
        assert!(
            report["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|card| { card["id"] == task.id && card["completed"].is_array() })
        );
        let first = read(local.store().unwrap(), 0, 25..45);
        assert_eq!(first["task_details"]["count"], 45);

        let store = local.store().unwrap();
        store.authority.end();
        assert!(
            store
                .protect_task_history_page(7, 0, "old-generation")
                .is_none()
        );
        let ended = local.report(None);
        assert_eq!(ended["lifecycle_state"], "ended");
        assert!(ended["earlier_task_count"].as_u64().unwrap() > 0);
        let store = local.store().unwrap();
        let archived = store
            .protect_task_history_page(7, 0, "ended-history")
            .unwrap();
        assert_eq!(
            archived["task_details"]["count"],
            ended["earlier_task_count"]
        );
    }

    #[test]
    fn compact_delivery_uses_the_current_retained_task_verdicts() {
        let (mut local, open) = report_history_fixture();
        let store = local.store().unwrap();
        let template = store.poc[&open].clone();
        insert_older_ended_tasks(store, &template, 0..5);
        for rank in [2, 3] {
            store
                .poc
                .get_mut(&fixture_history_task_id(rank))
                .unwrap()
                .verdict = Some("Verified".into());
        }
        store
            .poc
            .get_mut(&fixture_history_task_id(4))
            .unwrap()
            .machine = "fixture-3".into();
        let delivery = |report: &Value, retained_verdicts| {
            let entry = report["delivery"]
                .as_array()
                .unwrap()
                .iter()
                .find(|entry| entry["machine"] == "fixture-2")
                .unwrap();
            assert_eq!(entry["summary"], true);
            let verdicts = report["tasks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|task| task["machine"] == "fixture-2" && task["verdict"].is_string())
                .count();
            assert_eq!(verdicts, retained_verdicts);
            entry["task_urls_eligible"].clone()
        };
        assert_eq!(delivery(&local.report(None), 2), Value::Null);

        let store = local.store().unwrap();
        for rank in 5..7 {
            let id = fixture_history_task_id(rank);
            store.poc.insert(
                id.clone(),
                poc::Task {
                    id: id.clone(),
                    machine: "fixture-3".into(),
                    start_session: "retired-fixture-session".into(),
                    status: poc::Status::Complete,
                    ..template.clone()
                },
            );
            store.poc_creation_order.push(id);
        }
        assert_eq!(delivery(&local.report(None), 1), Value::Null);

        local
            .store()
            .unwrap()
            .poc
            .get_mut(&fixture_history_task_id(2))
            .unwrap()
            .verdict = None;
        assert_eq!(delivery(&local.report(None), 1), true);

        let raw = local.build_report(None).to_string();
        for held_key in [
            "task_urls_eligible",
            r#""task_urls_eligible":true"#,
            r#""task_urls_eligible":true,"verdict":"#,
        ] {
            crate::poc::inference::valid_key(held_key.as_bytes()).unwrap();
            assert!(raw.contains(held_key), "{held_key}");
            local
                .store()
                .unwrap()
                .hold_test_credential(held_key.as_bytes());
            let protected = local.report(None);
            assert!(!protected.to_string().contains(held_key), "{held_key}");
            assert_eq!(delivery(&protected, 1), Value::Null, "{held_key}");
            local.store().unwrap().provider_emails.pop().unwrap();
        }
    }

    #[test]
    fn withholding_delivery_eligibility_preserves_the_earlier_task_hint() {
        let (mut local, _) = report_history_fixture();
        let store = local.store().unwrap();
        let key = r#""task_urls_eligible":true"#;
        crate::poc::inference::valid_key(key.as_bytes()).unwrap();
        store.hold_test_credential(key.as_bytes());
        let earlier = json!({"machine":"fixture", "earlier_task_summary":true});
        let eligible = json!({"machine":"fixture-2", "task_urls_eligible":true});

        for (entries, expected_count) in [(json!([earlier]), 1), (json!([earlier, eligible]), 2)] {
            let report = json!({"delivery":entries, "earlier_task_count":4});
            let safe = local.protect_report(report);
            let delivery = safe["delivery"].as_array().unwrap();
            assert_eq!(delivery.len(), expected_count);
            assert_eq!(delivery[0]["machine"], "fixture");
            assert_eq!(delivery[0]["earlier_task_summary"], true);
            if let Some(entry) = delivery.get(1) {
                assert_eq!(entry["machine"], "fixture-2");
                assert!(entry.get("task_urls_eligible").is_none());
            }
            assert_eq!(safe["earlier_task_count"], 4);
        }
    }

    #[test]
    fn unlock_report_protection_input_is_bounded_by_shown_streams() {
        let (mut local, id) = report_history_fixture();
        let measure = |local: &mut Local<_, _>, steps, stream_len| {
            let output = "z".repeat(stream_len);
            let task = local.store().unwrap().poc.get_mut(&id).unwrap();
            task.completed = (0..steps)
                .map(|index| report_history_step(index, &output, &output))
                .collect();
            let raw = local.build_report(None);
            let input_bytes = raw["tasks"][0].to_string().len();
            let safe = local.protect_report(raw);
            let card = &safe["tasks"][0];
            assert_eq!(card["completed"].as_array().unwrap().len(), steps);
            assert_eq!(
                card["completed"][0][2]["content"]["stdout"]
                    .as_str()
                    .unwrap()
                    .len(),
                1024
            );
            assert_eq!(card["completed"][0][2]["content"]["stderr_truncated"], true);
            let output_bytes = card.to_string().len();
            eprintln!(
                "{steps} steps x {stream_len} bytes per stream: before={input_bytes}, shown={output_bytes}"
            );
            (input_bytes, output_bytes)
        };
        let short_excerpt = measure(&mut local, 2, 1025);
        let short_large = measure(&mut local, 2, 65_536);
        let long_excerpt = measure(&mut local, 32, 1025);
        let long_large = measure(&mut local, 32, 65_536);
        assert_eq!(short_excerpt.1, short_large.1);
        assert_eq!(long_excerpt.1, long_large.1);
        assert_eq!(
            (short_excerpt.0, long_excerpt.0),
            (short_large.0, long_large.0),
            "unpublished tails must not increase the report protection input"
        );
    }

    #[test]
    fn unlock_report_protects_a_credential_across_the_excerpt_cut() {
        let (mut local, id) = report_history_fixture();
        let store = local.store().unwrap();
        let credential = "XYZ-fixture-edge-value";
        store.hold_test_credential(credential.as_bytes());
        let before = "é".repeat(1023);
        let stdout = format!("{before}{credential} trailing output");
        let stderr = format!("{before}{}", &credential[..9]);
        let stderr = format!("{stderr} unrelated characters");
        store.poc.get_mut(&id).unwrap().completed = vec![report_history_step(0, &stdout, &stderr)];

        let built = local.build_report(None);
        let projected = &built["tasks"][0]["completed"][0][2]["content"]["stdout"];
        assert_eq!(
            projected.as_str().unwrap().strip_prefix(&before),
            Some(crate::redaction::MARKER)
        );
        let report = local.protect_report(built);
        let content = &report["tasks"][0]["completed"][0][2]["content"];
        assert_eq!(
            content["stdout"].as_str().unwrap().strip_prefix(&before),
            Some("<")
        );
        assert_eq!(content["stdout_truncated"], true);
        assert_eq!(
            content["stderr"].as_str().unwrap().strip_prefix(&before),
            Some("X")
        );
        assert_eq!(content["stderr_truncated"], true);
    }

    #[test]
    fn unlock_report_checks_excerpt_json_framing() {
        let (mut local, id) = report_history_fixture();
        let store = local.store().unwrap();
        store.hold_test_credential(br#""stdout_truncated":true"#);
        let stdout = "z".repeat(1025);
        store.poc.get_mut(&id).unwrap().completed = vec![report_history_step(0, &stdout, "")];

        let report = local.report(None);
        assert_eq!(report["error"], crate::poc::wait::PROTECTED_UNAVAILABLE);
        assert!(report.get("tasks").is_none());
    }

    #[test]
    fn unlock_report_withholds_for_a_marker_collision_only_in_retained_output() {
        let (mut local, id) = report_history_fixture();
        let marker = crate::redaction::MARKER;
        let credential = format!("{marker}-fixture-collision");
        let collision = format!("{credential}-fixture-collision");
        let shown = "z".repeat(1024);
        let store = local.store().unwrap();
        store.hold_test_credential(credential.as_bytes());
        let tail_only = format!("{shown}{collision}");
        store.poc.get_mut(&id).unwrap().completed = vec![report_history_step(0, &tail_only, "")];

        let report = local.report(None);
        assert!(report.get("error").is_none());
        assert_eq!(
            report["tasks"][0]["completed"][0][2]["content"]["stdout"],
            shown
        );
        assert_eq!(
            report["tasks"][0]["completed"][0][2]["content"]["stdout_truncated"],
            true
        );

        let visible = format!("{collision}{shown}");
        local.store().unwrap().poc.get_mut(&id).unwrap().completed =
            vec![report_history_step(0, &visible, "")];
        let refused = local.report(None);
        assert_eq!(refused["error"], crate::poc::wait::REDACTION_MARKER);
        assert!(refused.get("tasks").is_none());
    }

    const PARTIAL_CREDENTIAL: &str = "XYZ-fixture-edge-value";

    /// Holds the fixture credential and records stdout as multibyte text, then the credential's
    /// first eleven bytes and `ending`.
    fn report_partial_credential(before: &str, ending: &str) -> (Value, Value) {
        let (mut local, id) = report_history_fixture();
        let store = local.store().unwrap();
        store.hold_test_credential(PARTIAL_CREDENTIAL.as_bytes());
        let stdout = format!("{before}{}{ending}", &PARTIAL_CREDENTIAL[..11]);
        store.poc.get_mut(&id).unwrap().completed = vec![report_history_step(0, &stdout, "")];
        let built = local.build_report(None)["tasks"][0]["completed"][0][2]["content"].clone();
        let shown = local.report(None)["tasks"][0]["completed"][0][2]["content"].clone();
        (built, shown)
    }

    /// A partial credential that starts 1, 3 or 7 bytes before the cut and ends at `ending`.
    fn assert_partial_credential_across_the_cut(ending: &str) {
        for shown_bytes in [1, 3, 7] {
            let before = "é".repeat(1024 - shown_bytes);
            let (built, shown) = report_partial_credential(&before, ending);
            assert_eq!(
                built["stdout"].as_str().unwrap().strip_prefix(&before),
                Some(crate::redaction::MARKER),
                "{shown_bytes} shown bytes, source ending {ending:?}"
            );
            assert_eq!(
                shown["stdout"].as_str().unwrap().strip_prefix(&before),
                Some(&crate::redaction::MARKER[..shown_bytes]),
                "{shown_bytes} shown bytes, source ending {ending:?}"
            );
            assert_eq!(shown["stdout_truncated"], true);
        }
    }

    #[test]
    fn unlock_report_protects_a_partial_credential_at_the_source_end() {
        assert_partial_credential_across_the_cut("");
    }

    #[test]
    fn unlock_report_protects_a_partial_credential_at_an_ellipsis() {
        assert_partial_credential_across_the_cut("… suffix");
    }

    #[test]
    fn unlock_report_protects_a_partial_credential_at_a_truncation_marker() {
        assert_partial_credential_across_the_cut("\n[truncated] suffix");
    }

    #[test]
    fn unlock_report_protects_a_partial_credential_before_a_marker_across_the_cut() {
        let before = "é".repeat(1012);
        let (_, shown) = report_partial_credential(&before, "\n[truncated] suffix");
        let safe = format!("{}\n", crate::redaction::MARKER);
        assert_eq!(
            shown["stdout"].as_str().unwrap().strip_prefix(&before),
            Some(safe.as_str())
        );
        assert_eq!(shown["stdout_truncated"], true);
    }

    #[test]
    fn unlock_report_protects_a_long_credential_suffix_that_starts_the_stream() {
        let (mut local, id) = report_history_fixture();
        let body: String = (0..200).map(|index| format!("{index:07}-")).collect();
        let credential = format!("fixture-long-{body}");
        assert!(credential.len() > 1024);
        local
            .store()
            .unwrap()
            .hold_test_credential(credential.as_bytes());
        let suffix = &credential[100..];
        assert!(suffix.len() > 1024);
        let stdout = format!("{suffix} trailing output");
        local.store().unwrap().poc.get_mut(&id).unwrap().completed =
            vec![report_history_step(0, &stdout, "")];

        let built = local.build_report(None);
        let projected = &built["tasks"][0]["completed"][0][2]["content"]["stdout"];
        assert_eq!(projected, crate::redaction::MARKER);
        let report = local.report(None);
        let content = &report["tasks"][0]["completed"][0][2]["content"];
        assert_eq!(content["stdout"], crate::redaction::MARKER);
        assert_eq!(content["stdout_truncated"], true);
    }

    #[cfg(feature = "history-bench")]
    #[test]
    fn unlock_report_shares_excerpt_protection_across_full_cards() {
        let (mut local, id) = report_history_fixture();
        let stdout = "z".repeat(1025);
        local.store().unwrap().poc.get_mut(&id).unwrap().completed =
            vec![report_history_step(0, &stdout, "")];
        let measure = |local: &Local<_, _>| {
            let _marks = unlock_marks::begin();
            let report = local.build_report(None);
            let setups = unlock_marks::snapshot()["held_credentials"];
            let tasks = report["tasks"].as_array().unwrap();
            assert!(
                tasks
                    .iter()
                    .all(|task| task["completed"][0][2]["content"]["stdout_truncated"] == true)
            );
            (tasks.len(), setups)
        };
        let (cards, setups) = measure(&local);
        assert_eq!(cards, 1);
        assert!(setups > 0.0);

        let store = local.store().unwrap();
        let mut second = store.poc.get(&id).unwrap().clone();
        second.id = format!("{id}-second");
        store.poc_creation_order.push(second.id.clone());
        store.poc.insert(second.id.clone(), second);
        assert_eq!(measure(&local), (2, setups));
    }

    #[test]
    fn page_report_shares_latest_ended_task_lookup() {
        use poc::Status::{Abandoned, Complete, Paused};

        let (storage, mut store) = admitted_store(PASS, 0);
        let session = block_on(store.admit_fixture("fixture")).unwrap();
        block_on(
            store.set_inference_account(crate::credential::InferenceAccountCredential::new(
                b"fixture-account-private-value".to_vec(),
            )),
        )
        .unwrap();
        store.synthetic_confirm_limits(100).unwrap();
        block_on(store.enter_goal(&session, "set up a service".into(), None)).unwrap();
        block_on(store.accept_mode(&session, Mode::NoBrief)).unwrap();
        let task = block_on(store.poc_create(&session)).unwrap();
        block_on(store.end_session(&session)).unwrap();
        block_on(store.admit_fixture("other")).unwrap();

        // Set up the report's task projection directly, with no active binding for the
        // task whose start session never ended. Task IDs do not encode creation order.
        store.poc.clear();
        store.poc_creation_order.clear();
        let cases = [
            ("z-old-ended", "fixture", Abandoned, true, false),
            ("old-unused-ended", "fixture-3", Complete, true, false),
            ("latest-ended", "fixture", Complete, true, true),
            ("never-ended-session", "fixture-2", Paused, false, false),
            ("unfinished-on-latest", "fixture", Paused, true, true),
            ("unfinished-on-binding", "other", Paused, true, true),
            ("unfinished-unused", "fixture-3", Paused, true, false),
        ];
        for (id, machine, status, session_ended, _) in cases {
            let start_session = format!("session-{id}");
            if session_ended {
                store.ended_sessions.insert(start_session.clone());
            }
            store.poc_creation_order.push(id.into());
            store.poc.insert(
                id.into(),
                poc::Task {
                    id: id.into(),
                    machine: machine.into(),
                    status,
                    start_session,
                    ..task.clone()
                },
            );
        }
        let mut local = Local::new(storage, kdf());
        local.state = State::Unlocked(Box::new(store));
        PAGE_LATEST_ENDED_LOOKUPS.with(|lookups| lookups.set(0));
        let report = local.build_report(None);

        let tasks = report["tasks"].as_array().unwrap();
        let earlier = local.store().unwrap().earlier_task_page(0).unwrap();
        let older = earlier["tasks"].as_array().unwrap();
        assert_eq!(report["earlier_task_count"], 1);
        assert_eq!(tasks.len() + older.len(), cases.len());
        for (rank, (id, _, _, _, full)) in cases.into_iter().enumerate() {
            let card = tasks
                .iter()
                .chain(older)
                .find(|card| card["id"] == id)
                .unwrap();
            assert_eq!(card["creation_rank"], page_task_creation_rank(rank), "{id}");
            assert_eq!(card.get("completed").is_some(), full, "{id}");
            assert_eq!(card["summary"] == true, !full, "{id}");
        }
        let delivery = report["delivery"].as_array().unwrap();
        assert_eq!(delivery.len(), 4);
        let in_use: Vec<_> = delivery
            .iter()
            .filter(|card| card["summary"] != true)
            .map(|card| card["machine"].as_str().unwrap())
            .collect();
        assert_eq!(in_use, ["fixture", "other"]);

        // A binding exhausted by delivery's authority check still selects the full
        // delivery card, but no longer keeps an old unfinished task full.
        let store = local.store().unwrap();
        let session = block_on(store.admit_fixture("fixture-3")).unwrap();
        store.synthetic_confirm_limits(100).unwrap();
        store
            .inference
            .limits
            .borrow_mut()
            .get_mut(&session)
            .unwrap()
            .spent = crate::inference_limits::Decimal::parse("0.10").unwrap();
        let first_lookups = PAGE_LATEST_ENDED_LOOKUPS.with(Cell::get);
        let report = local.build_report(None);
        let delivery = report["delivery"].as_array().unwrap();
        let card = delivery
            .iter()
            .find(|card| card["machine"] == "fixture-3")
            .unwrap();
        assert_ne!(card["summary"], true);
        let tasks = report["tasks"].as_array().unwrap();
        let card = tasks
            .iter()
            .find(|card| card["id"] == "unfinished-unused")
            .unwrap();
        assert_eq!(card["summary"], true);
        assert_eq!(first_lookups, 1);
        PAGE_LATEST_ENDED_LOOKUPS.with(|lookups| assert_eq!(lookups.get() - first_lookups, 1));
    }

    #[test]
    fn page_report_compacts_unfinished_tasks_from_retired_sessions() {
        const OLD_TASKS: usize = 24;
        let (storage, mut store) = store(PASS, 0);
        block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
        let machines: Vec<_> = (0..=OLD_TASKS).map(|n| format!("fixture-{n}")).collect();
        let template = crate::dispatch::fixture_setup().remove(0);
        let entries = machines
            .iter()
            .map(|machine| crate::dispatch::MachineEntry {
                machine: machine.clone(),
                ..template.clone()
            })
            .collect();
        block_on(store.approve_setup(entries)).unwrap();
        block_on(
            store.set_inference_account(crate::credential::InferenceAccountCredential::new(
                b"fixture-account-private-value".to_vec(),
            )),
        )
        .unwrap();

        let mut current = None;
        for (n, machine) in machines.iter().enumerate() {
            store.fixture_requirements(machine);
            let session = block_on(store.admit_fixture(machine)).unwrap();
            store.synthetic_confirm_limits(100).unwrap();
            block_on(store.enter_goal(&session, "check the service".into(), None)).unwrap();
            block_on(store.accept_mode(&session, Mode::NoBrief)).unwrap();
            let task = block_on(store.poc_create(&session)).unwrap();
            let task = block_on(store.poc_change(
                &task.id,
                task.revision,
                poc::Change::Pause("waiting for a service check".into()),
            ))
            .unwrap();
            if n < OLD_TASKS {
                store
                    .synthetic_session_transition(&session, "exhausted")
                    .unwrap();
                assert!(store.stored_session(&session).unwrap().ended.get());
                assert!(store.poc_authority(&task.id, &session).is_err());
            } else {
                current = Some(task.id);
            }
        }
        assert!(store.ended_sessions.is_empty());
        let current = current.unwrap();
        let mut local = Local::new(storage, kdf());
        local.state = State::Unlocked(Box::new(store));
        let report = local.report(None);
        let cards = report["tasks"].as_array().unwrap();
        assert_eq!(cards.len(), RECENT_TASK_SUMMARIES + 1);
        assert_eq!(
            report["earlier_task_count"],
            OLD_TASKS - RECENT_TASK_SUMMARIES
        );
        let full: Vec<_> = cards
            .iter()
            .filter(|card| card.get("completed").is_some())
            .collect();
        assert_eq!(full.len(), 1, "only the current session needs a full card");
        assert_eq!(full[0]["id"], current);
        for card in cards.iter().filter(|card| card["id"] != current) {
            assert_eq!(card["summary"], true);
            assert_eq!(card["status"], "paused");
            assert_eq!(card["pause_reason"], "waiting for a service check");
        }
    }

    #[test]
    fn page_report_compacts_older_attempts_on_a_machine_in_use() {
        let (storage, mut store) = admitted_store(PASS, 0);
        let mut attempts = Vec::new();
        for _ in 0..3 {
            let session = block_on(store.admit_fixture("fixture")).unwrap();
            block_on(store.enter_goal(&session, "check the service".into(), None)).unwrap();
            block_on(store.accept_mode(&session, Mode::NoBrief)).unwrap();
            let task = block_on(store.poc_create(&session)).unwrap();
            assert!(!task.ended());
            attempts.push(task.id);
            block_on(store.end_session(&session)).unwrap();
        }
        block_on(store.admit_fixture("fixture")).unwrap();

        let mut local = Local::new(storage, kdf());
        local.state = State::Unlocked(Box::new(store));
        let report = local.report(None);
        let cards = report["tasks"].as_array().unwrap();
        assert_eq!(cards.len(), attempts.len());
        let full: Vec<_> = cards
            .iter()
            .filter(|card| card.get("completed").is_some())
            .collect();
        assert_eq!(full.len(), 1, "only the latest attempt needs a full card");
        assert_eq!(full[0]["id"], attempts.last().unwrap().as_str());
    }

    fn reopen(files: &Files, passphrase: &str) -> Result<Store<MemoryStorage>, String> {
        block_on(unlock(
            MemoryStorage::with_files(files.clone()),
            &kdf(),
            pass(passphrase),
        ))
    }

    #[test]
    fn paid_pass_reopens_without_reallocating() {
        let phrase = "a dedicated test phrase";
        let (storage, mut s) = store(phrase, 0);
        let url = "wss://relay.example/";
        let terms = allocation::PaidTerms {
            operator: "Example operator".into(),
            price_sat: 100,
            length_secs: 3600,
            max_destinations: 4,
        };
        assert!(block_on(s.reserve_paid_pass(url, &terms)).is_err());
        block_on(s.seed_backup(allocation::Completion::Skipped)).unwrap();
        block_on(s.reserve_paid_pass(url, &terms)).unwrap();
        let pk = s.relay_key().unwrap().public_key();
        drop(s);
        let mut s = block_on(unlock(storage, &kdf(), pass(phrase))).unwrap();
        block_on(s.reserve_paid_pass(url, &terms)).unwrap();
        assert!(block_on(s.reserve_paid_pass("wss://other.example/", &terms)).is_err());
        let different = allocation::PaidTerms {
            price_sat: 200,
            ..terms.clone()
        };
        assert!(block_on(s.reserve_paid_pass(url, &different)).is_err());
        assert_eq!(s.allocation().next_unused().passes, 1);
        assert_eq!(s.relay_key().unwrap().public_key(), pk);
        assert_eq!(
            s.allocation().paid_pass.as_ref().unwrap().public_key,
            hex::encode(pk)
        );
    }

    fn recorded(store: &Store<MemoryStorage>) -> Vec<Entry> {
        store.commands().iter().map(|(_, e)| e.clone()).collect()
    }

    fn json(files: &Files, name: &str) -> Value {
        serde_json::from_slice(&files[name]).unwrap()
    }

    /// Stores `value` under `name`, a record in the serialization the store writes.
    fn set_json(files: &mut Files, name: &str, value: &Value) {
        let bytes = if is_record_name(name) {
            serde_json::to_vec(&serde_json::from_value::<RecordJson>(value.clone()).unwrap())
        } else {
            serde_json::to_vec(value)
        };
        files.insert(name.into(), bytes.unwrap());
    }

    /// One byte of a base64url field, flipped.
    fn flip(value: &mut Value, field: &str, at: usize) {
        let mut bytes = URL_SAFE_NO_PAD
            .decode(value[field].as_str().unwrap())
            .unwrap();
        let at = if at == usize::MAX {
            bytes.len() - 1
        } else {
            at
        };
        bytes[at] ^= 0x01;
        value[field] = URL_SAFE_NO_PAD.encode(bytes).into();
    }

    /// What the worker makes of `files` unlocked with `passphrase`: the store must be refused,
    /// stay refused (no Create, and a create request creates nothing), and leave every byte as
    /// it was. The refusal's reason and the KDF calls it took.
    fn refused(files: &Files, passphrase: &str) -> (String, u32) {
        let storage = MemoryStorage::with_files(files.clone());
        let mut local = Local::new(storage.clone(), kdf());
        assert_eq!(block_on(local.open()), json!({ "state": "locked" }));
        let calls = kdf().calls.get();
        let report = block_on(local.unlock(pass(passphrase)));
        let calls = kdf().calls.get() - calls;
        assert_eq!(report["state"], "refused", "{report}");
        let again = block_on(local.create(pass(PASS)));
        assert_eq!(again["state"], "refused", "never \"no store\": {again}");
        assert_eq!(block_on(local.unlock(pass(PASS)))["state"], "refused");
        assert!(local.store().is_none());
        assert_eq!(storage.files(), *files, "the store's bytes are unchanged");
        (report["reason"].as_str().unwrap().to_string(), calls)
    }

    #[test]
    fn the_host_kdf_matches_rfc_7914_section_11() {
        // RFC 7914, section 11: "Test Vectors for PBKDF2 with HMAC-SHA-256".
        for (passphrase, salt, iterations, expected) in [
            (
                "passwd",
                "salt",
                1,
                "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc\
                 49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783",
            ),
            (
                "Password",
                "NaCl",
                80_000,
                "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56\
                 a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d",
            ),
        ] {
            let mut out = [0; 64];
            pbkdf2_sha256(passphrase.as_bytes(), salt.as_bytes(), iterations, &mut out);
            assert_eq!(hex::encode(out), expected, "{passphrase}");
        }
    }

    #[test]
    fn a_created_store_unlocks_and_replays_in_order() {
        let (storage, store) = store(PASS, 2);
        let files = storage.files();
        assert_eq!(
            files.keys().collect::<Vec<_>>(),
            ["0", "1", "2", ENVELOPE],
            "the staging file was moved each time"
        );
        let envelope = json(&files, ENVELOPE);
        assert_eq!(
            envelope.as_object().unwrap().keys().collect::<Vec<_>>(),
            [
                "id",
                "iterations",
                "kdf",
                "nonce",
                "purpose",
                "salt",
                "version",
                "wrapped_key"
            ]
        );
        assert_eq!(envelope["version"], 1);
        assert_eq!(envelope["iterations"], 600_000);
        let reopened = reopen(&files, PASS).unwrap();
        assert_eq!(reopened.records(), 0..3);
        assert_eq!(recorded(&reopened), [command(1), command(2)]);
        assert_eq!(
            reopened.seed().unwrap().id(),
            store.seed().unwrap().id(),
            "the seed record carries the seed"
        );
        assert_eq!(storage.files(), files, "an unlock writes nothing");
    }

    #[test]
    fn a_wrong_passphrase_and_each_modified_envelope_field_fail_closed() {
        let (storage, _) = store(PASS, 1);
        let files = storage.files();
        assert_eq!(refused(&files, OTHER), (WRONG.to_string(), 1));
        assert_eq!(refused(&files, &format!("{PASS} ")), (WRONG.to_string(), 1));
        // Each authenticated field: one byte flipped. The tag fails, after the KDF.
        for (field, at) in [
            ("salt", 0),
            ("nonce", 5),
            ("wrapped_key", 0),
            ("wrapped_key", usize::MAX),
            ("id", 15),
        ] {
            let mut changed = files.clone();
            let mut envelope = json(&changed, ENVELOPE);
            flip(&mut envelope, field, at);
            set_json(&mut changed, ENVELOPE, &envelope);
            let (reason, calls) = refused(&changed, PASS);
            assert_eq!((reason.as_str(), calls), (WRONG, 1), "{field}");
        }
        // Each parameter and structural defect: refused before the KDF runs.
        type Change = Box<dyn Fn(&mut Value)>;
        let structural: Vec<(&str, Change)> = vec![
            ("version 2", Box::new(|e| e["version"] = 2.into())),
            ("version 0", Box::new(|e| e["version"] = 0.into())),
            ("purpose sheet", Box::new(|e| e["purpose"] = "sheet".into())),
            ("kdf", Box::new(|e| e["kdf"] = "PBKDF2-SHA512".into())),
            (
                "599999 iterations",
                Box::new(|e| e["iterations"] = 599_999.into()),
            ),
            (
                "600001 iterations",
                Box::new(|e| e["iterations"] = 600_001.into()),
            ),
            ("an unknown field", Box::new(|e| e["note"] = "x".into())),
            (
                "a missing field",
                Box::new(|e| {
                    e.as_object_mut().unwrap().remove("nonce");
                }),
            ),
            ("a wrong type", Box::new(|e| e["version"] = "1".into())),
            ("a float version", Box::new(|e| e["version"] = 1.0.into())),
            (
                "a short salt",
                Box::new(|e| e["salt"] = URL_SAFE_NO_PAD.encode([7; 15]).into()),
            ),
            (
                "a long nonce",
                Box::new(|e| e["nonce"] = URL_SAFE_NO_PAD.encode([7; 13]).into()),
            ),
            (
                "a short wrapped key",
                Box::new(|e| e["wrapped_key"] = URL_SAFE_NO_PAD.encode([7; 47]).into()),
            ),
            (
                "a short id",
                Box::new(|e| e["id"] = URL_SAFE_NO_PAD.encode([7; 15]).into()),
            ),
            (
                "padded base64url",
                Box::new(|e| e["salt"] = format!("{}==", e["salt"].as_str().unwrap()).into()),
            ),
            (
                "standard base64",
                Box::new(|e| {
                    e["salt"] = base64::engine::general_purpose::STANDARD_NO_PAD
                        .encode([0xfb; 16])
                        .into()
                }),
            ),
        ];
        for (what, change) in structural {
            let mut changed = files.clone();
            let mut envelope = json(&changed, ENVELOPE);
            change(&mut envelope);
            set_json(&mut changed, ENVELOPE, &envelope);
            let (reason, calls) = refused(&changed, PASS);
            assert!(
                reason.starts_with("the envelope is not a v1 local envelope"),
                "{what}: {reason}"
            );
            assert_eq!(calls, 0, "{what}: no KDF");
        }
        let mut changed = files.clone();
        changed.insert(ENVELOPE.into(), b"not JSON".to_vec());
        assert_eq!(refused(&changed, PASS).1, 0, "not JSON: no KDF");
        changed.insert(ENVELOPE.into(), Vec::new());
        assert_eq!(refused(&changed, PASS).1, 0, "empty: no KDF");
    }

    #[test]
    fn a_modified_record_fails_closed() {
        let (storage, _) = store(PASS, 2);
        let files = storage.files();
        let mut cases: Vec<(String, Files)> = Vec::new();
        for name in ["0", "1", "2"] {
            let record = json(&files, name);
            let mut variants = Vec::new();
            for field in ["id", "previous"] {
                let mut changed = record.clone();
                let text = changed[field].as_str().unwrap().to_string();
                let first = if text.starts_with('a') { "b" } else { "a" };
                changed[field] = format!("{first}{}", &text[1..]).into();
                variants.push((format!("header {field}"), changed));
            }
            let mut changed = record.clone();
            changed["number"] = (changed["number"].as_u64().unwrap() + 1).into();
            variants.push(("header number".into(), changed));
            for (part, field, at) in [
                ("nonce", "nonce", 0),
                ("ciphertext", "ciphertext", 0),
                ("tag", "ciphertext", usize::MAX),
            ] {
                let mut changed = record.clone();
                flip(&mut changed, field, at);
                variants.push((part.into(), changed));
            }
            for kind in ["snapshot", "intent"] {
                let mut changed = record.clone();
                changed["type"] = kind.into();
                variants.push((format!("type {kind}"), changed));
            }
            for (what, changed) in variants {
                let mut modified = files.clone();
                set_json(&mut modified, name, &changed);
                cases.push((format!("record {name}, {what}"), modified));
            }
            let mut padded = files.clone();
            let mut bytes = files[name].clone();
            bytes.push(b' ');
            padded.insert(name.into(), bytes);
            cases.push((format!("record {name}, one byte appended"), padded));
        }
        let mut renamed = files.clone();
        let two = renamed.remove("2").unwrap();
        renamed.insert("3".into(), two);
        cases.push(("record 2 renamed to 3".into(), renamed));
        let mut swapped = files.clone();
        swapped.insert("1".into(), files["2"].clone());
        swapped.insert("2".into(), files["1"].clone());
        cases.push(("records 1 and 2 swapped".into(), swapped));
        let mut gap = files.clone();
        gap.remove("1");
        cases.push(("record 1 missing before 2".into(), gap));
        let mut empty = files.clone();
        empty.insert("3".into(), Vec::new());
        cases.push(("an empty file under a record name".into(), empty));
        let mut not_json = files.clone();
        not_json.insert("1".into(), b"{\"id\":".to_vec());
        cases.push(("a truncated record".into(), not_json));
        let mut no_envelope = files.clone();
        no_envelope.remove(ENVELOPE);
        let storage = MemoryStorage::with_files(no_envelope.clone());
        let mut local = Local::new(storage.clone(), kdf());
        assert_eq!(
            block_on(local.open())["state"],
            "refused",
            "records without an envelope"
        );
        assert_eq!(block_on(local.create(pass(PASS)))["state"], "refused");
        assert_eq!(storage.files(), no_envelope);
        for (what, modified) in cases {
            let (reason, calls) = refused(&modified, PASS);
            assert!(
                reason.contains("replay stopped. Data was left unchanged."),
                "{what}: {reason}"
            );
            assert_eq!(calls, 1, "{what}");
        }
    }

    /// The type of a record the format does not support yet is refused as such, before it is
    /// decrypted, never skipped.
    #[test]
    fn a_snapshot_record_is_refused_as_unsupported() {
        let (storage, _) = store(PASS, 1);
        let mut files = storage.files();
        let mut record = json(&files, "1");
        record["type"] = "snapshot".into();
        set_json(&mut files, "1", &record);
        let (reason, _) = refused(&files, PASS);
        assert_eq!(
            reason,
            journal::refusal("record 1: snapshots are not supported; replay stopped".into())
        );
    }

    #[test]
    fn a_record_from_another_store_is_refused() {
        // Another data key, at the same number.
        let (ours, _) = store(PASS, 2);
        let (theirs, _) = store(PASS, 2);
        let mut files = ours.files();
        files.insert("2".into(), theirs.files()["2"].clone());
        let (reason, _) = refused(&files, PASS);
        assert_eq!(
            reason,
            journal::refusal("record 2: it belongs to another store; replay stopped".into())
        );
        // The same data key and another ID, the header's ID rewritten to ours and its
        // predecessor the same: only the ID in the AAD refuses it.
        let (ours, store) = store(PASS, 0);
        let other = MemoryStorage::default();
        let mut foreign = Store::new(
            other.clone(),
            DataKey(store.key.0),
            URL_SAFE_NO_PAD.encode([9; 16]),
        );
        block_on(foreign.finish_creation()).unwrap();
        let mut files = ours.files();
        let mut record = json(&other.files(), "0");
        record["id"] = json(&files, ENVELOPE)["id"].clone();
        set_json(&mut files, "0", &record);
        let (reason, _) = refused(&files, PASS);
        assert_eq!(
            reason,
            journal::refusal("record 0: authentication failed; replay stopped".into())
        );
    }

    #[test]
    fn another_stores_envelope_is_refused_with_either_passphrase() {
        let (ours, _) = store(PASS, 1);
        let (theirs, _) = store(OTHER, 1);
        let mut files = ours.files();
        files.insert(ENVELOPE.into(), theirs.files()[ENVELOPE].clone());
        assert_eq!(refused(&files, PASS).0, WRONG);
        assert_eq!(
            refused(&files, OTHER).0,
            journal::refusal("record 0: it belongs to another store; replay stopped".into())
        );
    }

    #[test]
    fn a_failed_append_is_not_applied() {
        // The staging write's create, its close, and the move: each fails.
        for at in 1..=3 {
            let (storage, mut store) = admitted_store(PASS, 1);
            storage.fault(Fault::Fail(at));
            assert!(
                matches!(
                    block_on(store.append(&independent_command(2), &independent_approval(2))),
                    Err(AppendRefusal::Storage(_))
                ),
                "op {at}"
            );
            assert_eq!(recorded(&store), [command(1)], "op {at}: nothing applied");
            assert_eq!(block_on(store.read(2)), None);
            assert_eq!(store.records(), 0..12);
            let reopened = reopen(&storage.files(), PASS).unwrap();
            assert_eq!(
                recorded(&reopened),
                [command(1)],
                "op {at}: nothing replayed"
            );
        }
    }

    #[test]
    fn a_move_that_lands_but_reports_failure_is_never_overwritten() {
        let (storage, mut store) = admitted_store(PASS, 1);
        storage.fault(Fault::LandThenFail(3));
        assert!(matches!(
            block_on(store.append(&independent_command(2), &independent_approval(2))),
            Err(AppendRefusal::Storage(_))
        ));
        assert_eq!(storage.memory().log, ["create", "close", "move"]);
        assert_eq!(recorded(&store), [command(1)], "not applied");
        let landed = storage.files()["12"].clone();
        let refused =
            block_on(store.append(&independent_command(3), &independent_approval(3))).unwrap_err();
        assert!(
            refused.to_string().contains("until the worker restarts"),
            "{refused}"
        );
        assert_eq!(
            storage.files()["12"],
            landed,
            "record 12 is not overwritten"
        );
        assert!(!storage.files().contains_key("13"));
        // After a restart the directory is read again: the landed record is replayed, and the
        // next append takes the next number.
        let files = storage.files();
        let storage = MemoryStorage::with_files(files);
        let mut reopened = block_on(unlock(storage.clone(), &kdf(), pass(PASS))).unwrap();
        assert_eq!(recorded(&reopened), [command(1), independent_command(2)]);
        assert_eq!(
            block_on(reopened.append(&independent_command(3), &independent_approval(3))),
            Ok(13)
        );
        assert_eq!(storage.files()["12"], landed);
    }

    #[test]
    fn appends_stop_before_the_2_to_the_32nd_encryption_under_the_data_key() {
        let (storage, mut store) = admitted_store(PASS, 1);
        let last = u64::from(u32::MAX) - 1;
        store.next = last;
        assert_eq!(
            block_on(store.append(&independent_command(2), &independent_approval(2))),
            Ok(last)
        );
        let files = storage.files();
        let log = storage.memory().log.clone();
        let refused =
            block_on(store.append(&independent_command(3), &independent_approval(3))).unwrap_err();
        assert!(refused.to_string().contains("2^32nd"), "{refused}");
        assert_eq!(storage.files(), files, "nothing written");
        assert_eq!(storage.memory().log, log, "no storage operation");
        assert_eq!(
            recorded(&store),
            [command(1), independent_command(2)],
            "nothing applied"
        );
        assert_eq!(block_on(store.read(last + 1)), None);
    }

    /// A worker killed at each storage operation of an append: the reopened store holds the
    /// record wholly or not at all, and ignores what staging left.
    #[test]
    fn a_killed_append_leaves_the_record_wholly_present_or_absent() {
        for at in 1.. {
            let (storage, mut store) = admitted_store(PASS, 1);
            storage.fault(Fault::Die(at));
            let appended =
                block_on(store.append(&independent_command(2), &independent_approval(2)));
            let files = storage.files();
            let reopened = reopen(&files, PASS).unwrap_or_else(|e| panic!("op {at}: {e}"));
            match recorded(&reopened).as_slice() {
                [one] if *one == command(1) => {
                    assert!(matches!(appended, Err(AppendRefusal::Storage(_))))
                }
                [one, two] if *one == command(1) && *two == independent_command(2) => {}
                other => panic!("op {at}: {other:?}"),
            }
            if appended.is_ok() {
                assert_eq!(at, 4, "an append is three operations: create, close, move");
                break;
            }
        }
    }

    /// A worker killed at each storage operation of a creation: what is left is no store, or an
    /// envelope whose unlock finishes the creation; never a refusal, and never a second seed.
    #[test]
    fn a_killed_creation_is_no_store_or_finishes_at_unlock() {
        let mut outcomes = Vec::new();
        for at in 1.. {
            let storage = MemoryStorage::default();
            storage.fault(Fault::Die(at));
            let created = block_on(create(storage.clone(), &kdf(), pass(PASS)));
            let files = storage.files();
            let reopened = MemoryStorage::with_files(files.clone());
            let mut local = Local::new(reopened.clone(), kdf());
            let state = block_on(local.open())["state"].clone();
            outcomes.push(state.clone());
            if state == "none" {
                assert!(!files.contains_key(ENVELOPE), "op {at}");
                assert_eq!(block_on(local.create(pass(PASS)))["state"], "unlocked");
            } else {
                assert_eq!(state, "locked", "op {at}");
                assert_eq!(
                    block_on(local.unlock(pass(PASS)))["state"],
                    "unlocked",
                    "op {at}"
                );
                assert_eq!(local.store().unwrap().records(), 0..1);
                if files.contains_key("0") {
                    assert_eq!(reopened.files(), files, "op {at}: the seed record is kept");
                }
            }
            if created.is_ok() {
                break;
            }
        }
        // Killed at the list, or at the envelope's create, close or move: no store. At the seed
        // record's create, close or move: an envelope to unlock. Then no kill: created.
        assert_eq!(
            outcomes,
            [
                "none", "none", "none", "none", "locked", "locked", "locked", "locked"
            ],
        );
    }

    #[test]
    fn a_passphrase_of_any_length_is_accepted_and_is_neither_trimmed_nor_normalized() {
        let create_with =
            |text: &str| block_on(create(MemoryStorage::default(), &kdf(), pass(text)));
        assert!(create_with("").is_ok(), "0 code points");
        assert!(create_with("fifteen chars!!").is_ok(), "15 code points");
        assert!(create_with("sixteen chars!!!").is_ok(), "16 code points");
        assert!(
            create_with(&"\u{1F600}".repeat(8)).is_ok(),
            "8 astral characters, 16 UTF-16 units"
        );
        assert!(create_with(&"\u{1F600}".repeat(16)).is_ok());
        assert!(matches!(
            block_on(create(
                MemoryStorage::default(),
                &kdf(),
                LocalPassphrase::new(vec![0xff; 20])
            )),
            Err(Failure::Input(_))
        ));
        let spaced = "  sixteen chars!!!  ";
        let storage = MemoryStorage::default();
        block_on(create(storage.clone(), &kdf(), pass(spaced))).unwrap();
        let files = storage.files();
        assert!(reopen(&files, spaced.trim()).is_err());
        assert!(reopen(&files, spaced.trim_end()).is_err());
        assert!(reopen(&files, spaced).is_ok());
        // Not normalized: the composed and decomposed forms of "é" are different passphrases.
        let composed = "caf\u{e9} au lait, s'il vous pla\u{ee}t";
        let decomposed = "cafe\u{301} au lait, s'il vous pla\u{ee}t";
        let storage = MemoryStorage::default();
        block_on(create(storage.clone(), &kdf(), pass(composed))).unwrap();
        assert!(reopen(&storage.files(), decomposed).is_err());
        assert!(reopen(&storage.files(), composed).is_ok());
    }

    /// A record the core never issued, committed with the data key as the store commits any.
    fn craft(store: &mut Store<MemoryStorage>, event: allocation::Event) {
        block_on(store.commit(&Event::Allocation(event))).unwrap();
    }

    #[test]
    fn allocation_needs_a_durable_ceremony_record_across_reopen() {
        for completion in [
            allocation::Completion::FullReentry,
            allocation::Completion::Skipped,
        ] {
            let (storage, mut store) = store(PASS, 0);
            let before = storage.files();
            for family in Family::ALL {
                assert!(
                    block_on(store.allocate(family))
                        .unwrap_err()
                        .contains("seed-backup ceremony")
                );
            }
            assert_eq!(storage.files(), before);
            store = reopen(&before, PASS).unwrap();
            for family in Family::ALL {
                assert!(
                    block_on(store.allocate(family))
                        .unwrap_err()
                        .contains("seed-backup ceremony")
                );
            }
            block_on(store.seed_backup(completion)).unwrap();
            for family in Family::ALL {
                assert_eq!(block_on(store.allocate(family)).unwrap().index, 0);
            }
            store = reopen(&store.storage().files(), PASS).unwrap();
            assert_eq!(store.allocation().seed_backup(), Some(completion));
            for family in Family::ALL {
                assert_eq!(block_on(store.allocate(family)).unwrap().index, 1);
            }
        }
    }

    #[test]
    fn a_failed_ceremony_append_leaves_no_record_and_still_refuses_allocation() {
        for at in 1..=3 {
            let (storage, mut store) = store(PASS, 0);
            let before = store.allocation().clone();
            storage.fault(Fault::Fail(at));
            assert!(
                block_on(store.seed_backup(allocation::Completion::Skipped)).is_err(),
                "op {at}"
            );
            assert_eq!(*store.allocation(), before, "op {at}: not applied");
            let mut reopened = reopen(&storage.files(), PASS).unwrap();
            assert_eq!(*reopened.allocation(), before, "op {at}: nothing replayed");
            for family in Family::ALL {
                assert!(
                    block_on(store.allocate(family)).unwrap_err()
                        == allocation::Refusal::BackupMissing.to_string(),
                    "op {at}: {family:?}"
                );
                assert!(
                    block_on(reopened.allocate(family))
                        .unwrap_err()
                        .contains("seed-backup ceremony"),
                    "op {at}: reopened {family:?}"
                );
            }
        }
    }

    fn backup_local(storage: MemoryStorage) -> Local<MemoryStorage, &'static Counting> {
        let mut local = Local::new(storage, kdf());
        block_on(local.open());
        local
    }

    fn assert_backup_missing(store: &mut Store<MemoryStorage>) {
        assert!(store.allocation().seed_backup_owed());
        for family in Family::ALL {
            assert_eq!(
                block_on(store.allocate(family)).unwrap_err(),
                allocation::Refusal::BackupMissing.to_string()
            );
        }
    }

    fn assert_inspection_has_no_mnemonic(inspected: &str, phrase: &str) {
        assert!(!inspected.contains(phrase));
        let words: Vec<_> = phrase.split(' ').collect();
        fn check(value: &Value, words: &[&str]) {
            match value {
                Value::Array(items) => {
                    for pair in items.windows(2) {
                        assert!(!words.windows(2).any(|w| pair == [json!(w[0]), json!(w[1])]));
                    }
                    for item in items {
                        check(item, words);
                    }
                }
                Value::Object(fields) => {
                    for value in fields.values() {
                        check(value, words);
                    }
                }
                _ => {}
            }
        }
        check(&serde_json::from_str::<Value>(inspected).unwrap(), &words);
    }

    #[test]
    fn seed_backup_fixed_text_and_inspection_accept_collision_controls_in_every_stage() {
        let controls: Vec<_> = include_str!("../tests/vectors/seed-backup-collisions.txt")
            .lines()
            .collect();
        for (i, phrase) in controls.iter().enumerate() {
            let (_, created) = store(PASS, 0);
            let storage = MemoryStorage::with_files(BTreeMap::from([(
                ENVELOPE.into(),
                created.storage().files()[ENVELOPE].clone(),
            )]));
            let mut seeded =
                Store::new(storage.clone(), DataKey(created.key.0), created.id.clone());
            block_on(seeded.commit(&Event::Seed {
                mnemonic: phrase.to_string(),
            }))
            .unwrap();
            let mut local = backup_local(storage.clone());
            block_on(local.unlock(pass(PASS)));
            assert_inspection_has_no_mnemonic(&local.inspect().to_string(), phrase);
            local.seed_backup_answer();
            assert_inspection_has_no_mnemonic(&local.inspect().to_string(), phrase);
            let report = block_on(local.seed_backup_complete(Some(Zeroizing::new(
                controls[(i + 1) % controls.len()].as_bytes().to_vec(),
            ))));
            assert_eq!(report["error"], "The entry does not match this seed.");
            assert_eq!(local.seed_backup_display()["seed_backup_display"], *phrase);
            assert_inspection_has_no_mnemonic(&local.inspect().to_string(), phrase);
            local.seed_backup_answer();
            storage.fault(Fault::Fail(3));
            block_on(local.seed_backup_complete(None));
            assert_eq!(local.inspect()["seed_backup_stage"], "append_failed");
            assert_inspection_has_no_mnemonic(&local.inspect().to_string(), phrase);
            let mut local = backup_local(MemoryStorage::with_files(storage.files()));
            block_on(local.unlock(pass(PASS)));
            local.seed_backup_answer();
            block_on(local.seed_backup_complete(Some(Zeroizing::new(phrase.as_bytes().to_vec()))));
            assert_eq!(local.inspect()["seed_backup_stage"], "inactive");
            assert_inspection_has_no_mnemonic(&local.inspect().to_string(), phrase);
        }
    }

    #[test]
    fn seed_backup_owed_after_create_reopen_and_creation_finishing_unlock() {
        let storage = MemoryStorage::default();
        let mut local = backup_local(storage.clone());
        block_on(local.create(pass(PASS)));
        assert_eq!(local.dispatch_refusal(), Some("seed_backup"));
        assert_eq!(local.inspect()["seed_backup_owed"], true);
        let display = local.seed_backup_display();
        assert!(Seed::import(display["seed_backup_display"].as_str().unwrap()).is_ok());
        let mut files = storage.files();
        let mut reopened = backup_local(MemoryStorage::with_files(files.clone()));
        block_on(reopened.unlock(pass(PASS)));
        assert_eq!(reopened.inspect()["seed_backup_owed"], true);
        files.remove("0");
        let mut interrupted = backup_local(MemoryStorage::with_files(files));
        block_on(interrupted.unlock(pass(PASS)));
        assert_eq!(interrupted.inspect()["seed_backup_owed"], true);
        assert!(!interrupted.seed_backup_display().is_null());
    }

    #[test]
    fn seed_backup_full_reentry_and_skip_are_distinct_durable_completions() {
        for completion in [
            allocation::Completion::FullReentry,
            allocation::Completion::Skipped,
        ] {
            let storage = MemoryStorage::default();
            let mut local = backup_local(storage.clone());
            block_on(local.create(pass(PASS)));
            let phrase = local.store().unwrap().seed().unwrap().phrase();
            for stage in 0..3 {
                if stage == 1 {
                    local.seed_backup_answer();
                }
                if stage == 2 {
                    let words = (completion == allocation::Completion::FullReentry).then(|| {
                        Zeroizing::new(
                            format!(" \t{}\r\n", phrase.replace(' ', "  \n")).into_bytes(),
                        )
                    });
                    block_on(local.seed_backup_complete(words));
                }
                let inspected = local.inspect().to_string();
                assert_inspection_has_no_mnemonic(&inspected, &phrase);
                if stage == 1 {
                    assert!(local.seed_backup_display().is_null());
                }
            }
            assert_eq!(local.dispatch_refusal(), None);
            assert_eq!(
                local.store().unwrap().allocation().seed_backup(),
                Some(completion)
            );
            assert!(!local.store().unwrap().allocation().restored_from_import());
            for family in Family::ALL {
                assert_eq!(
                    block_on(local.store().unwrap().allocate(family))
                        .unwrap()
                        .index,
                    0
                );
            }
            let mut reopened = backup_local(MemoryStorage::with_files(storage.files()));
            block_on(reopened.unlock(pass(PASS)));
            assert_eq!(reopened.inspect()["seed_backup_owed"], false);
            assert!(reopened.seed_backup_display().is_null());
            assert_eq!(
                reopened.store().unwrap().allocation().seed_backup(),
                Some(completion)
            );
        }
    }

    #[test]
    fn seed_backup_mismatch_returns_to_display_without_record_or_allocation() {
        let storage = MemoryStorage::default();
        let mut local = backup_local(storage.clone());
        block_on(local.create(pass(PASS)));
        let original = storage.files();
        let phrase = local.store().unwrap().seed().unwrap().phrase();
        let different = include_str!("../tests/vectors/seed-backup-collisions.txt")
            .lines()
            .find(|words| {
                Seed::import(words).unwrap().id() != local.store().unwrap().allocation().seed()
            })
            .unwrap();
        let inputs = [
            (different.to_string(), "The entry does not match this seed."),
            (
                phrase.split(' ').take(11).collect::<Vec<_>>().join(" "),
                "Enter exactly twelve words.",
            ),
            (
                format!("{} abandon", *phrase),
                "Enter exactly twelve words.",
            ),
            (
                "abandon ".repeat(12),
                "The words do not pass the checksum check.",
            ),
            (
                phrase
                    .split(' ')
                    .enumerate()
                    .map(|(i, w)| if i == 2 { "unknownword" } else { w })
                    .collect::<Vec<_>>()
                    .join(" "),
                "The word at position 3 is not on the English word list.",
            ),
            (
                "unknownword ".repeat(12),
                "The word at position 1 is not on the English word list.",
            ),
            (
                String::from_utf8_lossy(&[255]).into_owned(),
                "Enter exactly twelve words.",
            ),
        ];
        for (input, expected) in inputs {
            local.seed_backup_answer();
            let report =
                block_on(local.seed_backup_complete(Some(Zeroizing::new(input.into_bytes()))));
            assert!(report["error"].is_string());
            assert!(!local.seed_backup_display().is_null());
            assert_eq!(storage.files(), original);
            assert_backup_missing(local.store().unwrap());
            assert_eq!(report["error"], expected);
        }
        local.seed_backup_answer();
        let report = block_on(local.seed_backup_complete(Some(Zeroizing::new(vec![255]))));
        assert_eq!(report["error"], "The entry is not UTF-8.");
        assert!(!local.seed_backup_display().is_null());
        assert_eq!(storage.files(), original);
        assert_backup_missing(local.store().unwrap());
    }

    #[test]
    fn seed_backup_failed_append_applies_nothing_for_both_completions_and_every_operation() {
        for at in 1..=3 {
            for full in [false, true] {
                let storage = MemoryStorage::default();
                let mut local = backup_local(storage.clone());
                block_on(local.create(pass(PASS)));
                let before = local.store().unwrap().allocation().clone();
                let words = full.then(|| {
                    Zeroizing::new(
                        local
                            .store()
                            .unwrap()
                            .seed()
                            .unwrap()
                            .phrase()
                            .as_bytes()
                            .to_vec(),
                    )
                });
                local.seed_backup_answer();
                storage.fault(Fault::Fail(at));
                let report = block_on(local.seed_backup_complete(words));
                assert!(report["error"].as_str().unwrap().contains("not recorded"));
                assert!(report["error"].as_str().unwrap().contains("still owed"));
                assert_eq!(local.store().unwrap().allocation(), &before);
                assert_backup_missing(local.store().unwrap());
                assert!(local.seed_backup_display().is_null());
                assert_eq!(local.inspect()["seed_backup_stage"], "append_failed");
                let phrase = local.store().unwrap().seed().unwrap().phrase();
                assert_inspection_has_no_mnemonic(&local.inspect().to_string(), &phrase);
                let mut reopened = backup_local(MemoryStorage::with_files(storage.files()));
                block_on(reopened.unlock(pass(PASS)));
                assert_backup_missing(reopened.store().unwrap());
            }
        }
    }

    #[test]
    fn seed_backup_imported_store_with_or_without_completion_owes_no_new_display() {
        for completion in [
            None,
            Some(allocation::Completion::FullReentry),
            Some(allocation::Completion::Skipped),
        ] {
            let (storage, mut store) = store(PASS, 0);
            if let Some(completion) = completion {
                block_on(store.seed_backup(completion)).unwrap();
            }
            let export = store.allocation().export();
            craft(&mut store, allocation::Event::Restore(export));
            let mut local = backup_local(MemoryStorage::with_files(storage.files()));
            block_on(local.unlock(pass(PASS)));
            assert_eq!(local.inspect()["seed_backup_owed"], false);
            assert_eq!(local.dispatch_refusal(), None);
            assert!(local.seed_backup_display().is_null());
            for family in Family::ALL {
                assert_eq!(
                    block_on(local.store().unwrap().allocate(family)).unwrap_err(),
                    allocation::Refusal::Restored.to_string()
                );
            }
            let copy = MemoryStorage::with_files(storage.files());
            let mut redisplay = backup_local(copy.clone());
            block_on(redisplay.seed_backup_redisplay(pass(PASS)));
            redisplay.seed_backup_answer();
            copy.fault(Fault::Fail(3));
            let report = block_on(redisplay.seed_backup_complete(None));
            assert_eq!(report["seed_backup_owed"], false);
            assert!(!report["error"].as_str().unwrap().contains("still owed"));
            assert_eq!(
                redisplay.store().unwrap().allocation().seed_backup(),
                completion
            );
        }
    }

    #[test]
    fn seed_backup_redisplay_requires_unwrap_and_replaces_only_after_append() {
        let (storage, mut store) = store(PASS, 0);
        block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
        let before = storage.files();
        let mut wrong = backup_local(MemoryStorage::with_files(before.clone()));
        block_on(wrong.seed_backup_redisplay(pass("wrong passphrase")));
        assert!(wrong.seed_backup_display().is_null());
        assert!(wrong.store().is_none());
        let mut unlocked = backup_local(storage.clone());
        block_on(unlocked.unlock(pass(PASS)));
        let refused = block_on(unlocked.seed_backup_redisplay(pass("wrong passphrase")));
        assert!(refused["error"].is_string());
        assert!(unlocked.seed_backup_display().is_null());
        for full in [true, false] {
            let mut local = backup_local(storage.clone());
            block_on(local.seed_backup_redisplay(pass(PASS)));
            assert!(!local.seed_backup_display().is_null());
            assert_eq!(local.dispatch_refusal(), Some("seed_backup"));
            let words = full.then(|| {
                Zeroizing::new(
                    local
                        .store()
                        .unwrap()
                        .seed()
                        .unwrap()
                        .phrase()
                        .as_bytes()
                        .to_vec(),
                )
            });
            local.seed_backup_answer();
            block_on(local.seed_backup_complete(words));
            let reopened = reopen(&storage.files(), PASS).unwrap();
            assert_eq!(
                reopened.allocation().seed_backup(),
                Some(if full {
                    allocation::Completion::FullReentry
                } else {
                    allocation::Completion::Skipped
                })
            );
        }
        for standing in [
            allocation::Completion::Skipped,
            allocation::Completion::FullReentry,
        ] {
            let (storage, mut store) = self::store(PASS, 0);
            block_on(store.seed_backup(standing)).unwrap();
            for at in 1..=3 {
                let copy = MemoryStorage::with_files(storage.files());
                let mut local = backup_local(copy.clone());
                block_on(local.seed_backup_redisplay(pass(PASS)));
                let phrase = local.store().unwrap().seed().unwrap().phrase();
                let words = (standing == allocation::Completion::Skipped)
                    .then(|| Zeroizing::new(phrase.as_bytes().to_vec()));
                local.seed_backup_answer();
                copy.fault(Fault::Fail(at));
                let report = block_on(local.seed_backup_complete(words));
                let error = report["error"].as_str().unwrap();
                assert_eq!(
                    error,
                    match standing {
                        allocation::Completion::FullReentry =>
                            "The completion was not recorded. The earlier record stands: all twelve words re-entered. Reload and unlock to try again.",
                        allocation::Completion::Skipped =>
                            "The completion was not recorded. The earlier record stands: re-entry check skipped. Reload and unlock to try again.",
                    }
                );
                assert!(!error.contains("still owed"));
                assert_eq!(report["seed_backup_owed"], false);
                assert_eq!(
                    local.store().unwrap().allocation().seed_backup(),
                    Some(standing),
                    "op {at}: standing {standing:?}"
                );
                assert_inspection_has_no_mnemonic(&local.inspect().to_string(), &phrase);
                for family in Family::ALL {
                    assert!(local.store().unwrap().allocation().issue(family).is_ok());
                }
                assert_eq!(
                    reopen(&copy.files(), PASS)
                        .unwrap()
                        .allocation()
                        .seed_backup(),
                    Some(standing)
                );
            }
        }
    }

    #[test]
    fn a_completion_for_another_seed_refuses_replay() {
        let (storage, mut store) = store(PASS, 0);
        craft(
            &mut store,
            allocation::Event::SeedBackup {
                seed: "other".into(),
                completion: allocation::Completion::FullReentry,
            },
        );
        let (reason, _) = refused(&storage.files(), PASS);
        assert!(
            reason.contains("seed-backup completion names another seed"),
            "{reason}"
        );
    }

    /// `CNF-72` and `STA-22`: an identity allocated through the store derives the same keys
    /// after a reopen, and another index different ones. Each family counts on its own.
    #[test]
    fn allocated_identities_derive_the_same_keys_after_a_reopen() {
        let (storage, mut store) = store(PASS, 1);
        block_on(store.seed_backup(allocation::Completion::FullReentry)).unwrap();
        let mut allocated = Vec::new();
        for family in [
            Family::Machines,
            Family::Machines,
            Family::Passes,
            Family::Handoffs,
            Family::Passes,
        ] {
            allocated.push(block_on(store.allocate(family)).unwrap());
        }
        let indices: Vec<_> = allocated.iter().map(|i| (i.family, i.index)).collect();
        assert_eq!(
            indices,
            [
                (Family::Machines, 0),
                (Family::Machines, 1),
                (Family::Passes, 0),
                (Family::Handoffs, 0),
                (Family::Passes, 1)
            ]
        );
        assert!(
            allocated
                .iter()
                .all(|i| i.seed == store.seed().unwrap().id())
        );
        let reopened = reopen(&storage.files(), PASS).unwrap();
        assert_eq!(reopened.allocation(), store.allocation());
        assert_eq!(recorded(&reopened), [command(1)]);
        for identity in &allocated {
            let before = keys(store.seed().unwrap(), identity);
            assert_eq!(
                keys(reopened.seed().unwrap(), identity),
                before,
                "{identity:?}"
            );
            let other = Identity {
                index: identity.index + 7,
                ..identity.clone()
            };
            let others = keys(reopened.seed().unwrap(), &other);
            assert!(
                before.iter().zip(&others).all(|(a, b)| a != b),
                "{identity:?}"
            );
        }
    }

    /// `CNF-72`: an observation the core cannot apply is refused and journals nothing.
    #[test]
    fn an_observation_that_does_not_apply_is_not_journaled() {
        let (storage, mut store) = store(PASS, 0);
        block_on(store.seed_backup(allocation::Completion::FullReentry)).unwrap();
        let created = block_on(store.allocate(Family::Machines)).unwrap();
        block_on(store.observe(allocation::Event::Created(created.clone()))).unwrap();
        let failed = block_on(store.allocate(Family::Machines)).unwrap();
        block_on(store.fail_unsent(failed.clone())).unwrap();
        let files = storage.files();
        let metadata = store.allocation().clone();
        for observation in [
            allocation::Event::Created(created.clone()),
            allocation::Event::Created(failed.clone()),
            allocation::Event::Destroyed(failed.clone()),
            allocation::Event::Failed(created.clone()),
            allocation::Event::Reserve(created.clone()),
            allocation::Event::Replace { seed: "x".into() },
        ] {
            assert!(
                block_on(store.observe(observation.clone())).is_err(),
                "{observation:?}"
            );
            assert_eq!(storage.files(), files, "{observation:?}: nothing journaled");
            assert_eq!(*store.allocation(), metadata);
        }
        assert_eq!(reopen(&files, PASS).unwrap().allocation(), &metadata);
    }

    /// `CNF-72`: a journal that would put a second machine at a recorded identity, or skip an
    /// index, or carry what this store cannot apply, is refused at unlock.
    #[test]
    fn a_reservation_the_core_did_not_issue_fails_closed_at_replay() {
        let (storage, mut store) = store(PASS, 0);
        block_on(store.seed_backup(allocation::Completion::FullReentry)).unwrap();
        let first = block_on(store.allocate(Family::Machines)).unwrap();
        let files = storage.files();
        let at = |index| Identity {
            index,
            ..first.clone()
        };
        let cases = [
            ("not the next unused", allocation::Event::Reserve(at(0))),
            ("not the next unused", allocation::Event::Reserve(at(2))),
            (
                "not the next unused",
                allocation::Event::Reserve(Identity {
                    seed: "0".repeat(64),
                    ..at(1)
                }),
            ),
            (
                "unknown derivation version 2",
                allocation::Event::Reserve(Identity {
                    derivation_version: 2,
                    ..at(1)
                }),
            ),
            (
                "a replace, and the store holds one seed",
                allocation::Event::Replace {
                    seed: "f".repeat(64),
                },
            ),
            ("does not apply", allocation::Event::Created(at(5))),
        ];
        for (why, event) in cases {
            let mut store = reopen(&files, PASS).unwrap();
            craft(&mut store, event);
            let (reason, _) = refused(&store.storage().files(), PASS);
            assert!(
                reason.starts_with("record 3: ") && reason.contains(why),
                "{reason}"
            );
        }
    }

    /// `STA-3`, `STA-22b`: the reservation's move commits before the identity is returned.
    #[test]
    fn a_reservation_is_committed_before_its_identity_is_returned() {
        let (storage, mut store) = store(PASS, 0);
        block_on(store.seed_backup(allocation::Completion::FullReentry)).unwrap();
        storage.memory().log.clear();
        let identity = block_on(store.allocate(Family::Passes)).unwrap();
        assert_eq!(storage.memory().log, ["create", "close", "move"]);
        let reopened = reopen(&storage.files(), PASS).unwrap();
        assert_eq!(reopened.allocation().entries()[0].identity, identity);
    }

    /// A failed append returns no identity and moves no counter, in memory or on disk.
    #[test]
    fn a_failed_reservation_returns_no_identity_and_moves_no_counter() {
        for at in 1..=3 {
            let (storage, mut store) = store(PASS, 0);
            block_on(store.seed_backup(allocation::Completion::FullReentry)).unwrap();
            let before = store.allocation().clone();
            storage.fault(Fault::Fail(at));
            assert!(
                block_on(store.allocate(Family::Machines)).is_err(),
                "op {at}"
            );
            assert_eq!(*store.allocation(), before, "op {at}: not applied");
            let reopened = reopen(&storage.files(), PASS).unwrap();
            assert_eq!(*reopened.allocation(), before, "op {at}: nothing replayed");
        }
    }

    /// A move that lands and reports failure: no identity now, and the index is consumed after
    /// the restart, so the next allocation takes the following one.
    #[test]
    fn a_reservation_that_landed_but_reported_failure_stays_consumed() {
        let (storage, mut store) = store(PASS, 0);
        block_on(store.seed_backup(allocation::Completion::FullReentry)).unwrap();
        storage.fault(Fault::LandThenFail(3));
        assert!(block_on(store.allocate(Family::Handoffs)).is_err());
        assert_eq!(store.allocation().next_unused().handoffs, 0, "not applied");
        let mut reopened = reopen(&storage.files(), PASS).unwrap();
        let entries = reopened.allocation().entries().to_vec();
        assert_eq!(entries.len(), 1);
        assert_eq!(
            (entries[0].identity.index, entries[0].status),
            (0, allocation::Status::Reserved)
        );
        assert_eq!(
            block_on(reopened.allocate(Family::Handoffs)).unwrap().index,
            1
        );
    }

    /// A reservation committed and then the worker killed, before any observation: consumed.
    #[test]
    fn a_reservation_never_observed_stays_consumed_after_a_kill() {
        let (storage, mut store) = store(PASS, 0);
        block_on(store.seed_backup(allocation::Completion::FullReentry)).unwrap();
        let reserved = block_on(store.allocate(Family::Machines)).unwrap();
        storage.fault(Fault::Die(1));
        assert!(block_on(store.observe(allocation::Event::Created(reserved.clone()))).is_err());
        let mut reopened = reopen(&storage.files(), PASS).unwrap();
        assert_eq!(
            reopened.allocation().entries(),
            [allocation::Entry {
                identity: reserved,
                status: allocation::Status::Reserved
            }]
        );
        assert_eq!(
            block_on(reopened.allocate(Family::Machines)).unwrap().index,
            1
        );
    }

    /// `STA-22b`: failed and destroyed entries are tombstones, before and after a reopen.
    #[test]
    fn failed_and_destroyed_indices_are_never_issued_again() {
        let (storage, mut store) = store(PASS, 0);
        block_on(store.seed_backup(allocation::Completion::FullReentry)).unwrap();
        let failed = block_on(store.allocate(Family::Machines)).unwrap();
        block_on(store.fail_unsent(failed.clone())).unwrap();
        let destroyed = block_on(store.allocate(Family::Machines)).unwrap();
        block_on(store.observe(allocation::Event::Created(destroyed.clone()))).unwrap();
        block_on(store.observe(allocation::Event::Destroyed(destroyed.clone()))).unwrap();
        assert_eq!(block_on(store.allocate(Family::Machines)).unwrap().index, 2);
        let mut reopened = reopen(&storage.files(), PASS).unwrap();
        let statuses: Vec<_> = reopened
            .allocation()
            .entries()
            .iter()
            .map(|e| (e.identity.index, e.status))
            .collect();
        use allocation::Status::{Destroyed, Failed, Reserved};
        assert_eq!(statuses, [(0, Failed), (1, Destroyed), (2, Reserved)]);
        assert!(block_on(reopened.observe(allocation::Event::Created(failed))).is_err());
        assert_eq!(
            block_on(reopened.allocate(Family::Machines)).unwrap().index,
            3
        );
    }

    /// The consultation's condition on criterion 3: a restore event is an ordinary allocation
    /// record, so it goes through the store's encoding and back into the core, and the restriction
    /// holds after replay. The store's own writer of one is `restore::restore`.
    #[test]
    fn a_journaled_restore_refuses_allocation_in_every_family_after_replay() {
        let (storage, mut ours) = store(PASS, 0);
        block_on(ours.seed_backup(allocation::Completion::FullReentry)).unwrap();
        for family in Family::ALL {
            block_on(ours.allocate(family)).unwrap();
        }
        let export = ours.allocation().export();
        craft(&mut ours, allocation::Event::Restore(export.clone()));
        let files = storage.files();
        let mut reopened = reopen(&files, PASS).unwrap();
        assert!(reopened.allocation().restored_from_import());
        assert_eq!(reopened.allocation().entries(), export.entries());
        let storage = reopened.storage().clone();
        for family in Family::ALL {
            let refused = block_on(reopened.allocate(family)).unwrap_err();
            assert!(
                refused.to_string().contains("restored"),
                "{family:?}: {refused}"
            );
        }
        assert_eq!(storage.files(), files, "nothing appended");
        // Observations still apply under the restriction, which survives them.
        let machine = export.entries()[0].identity.clone();
        block_on(reopened.observe(allocation::Event::Created(machine))).unwrap();
        let mut again = reopen(&storage.files(), PASS).unwrap();
        assert!(block_on(again.allocate(Family::Machines)).is_err());
        // A reservation journaled after the restore is refused at unlock.
        let next = Identity {
            index: 1,
            ..export.entries()[0].identity.clone()
        };
        craft(&mut again, allocation::Event::Reserve(next));
        let (reason, _) = refused(&again.storage().files(), PASS);
        assert!(reason.contains("restored"), "{reason}");
        // So is a restore of another seed's metadata.
        let (storage, mut other) = store(PASS, 0);
        craft(&mut other, allocation::Event::Restore(export));
        let (reason, _) = refused(&storage.files(), PASS);
        assert!(reason.contains("another seed"), "{reason}");
    }

    /// Every way the item could be written in a file: raw, hex in either case, base64, base64url,
    /// and the last two inside a longer encoded value too. There the item starts at a byte offset
    /// `k` modulo 3, so for each `k` it is the characters of `k` filler bytes and the item that
    /// depend on the item's bits alone.
    pub(super) fn encodings(what: &str, bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        let mut out = vec![
            (format!("{what}, raw"), bytes.to_vec()),
            (format!("{what}, hex"), hex::encode(bytes).into_bytes()),
            (
                format!("{what}, HEX"),
                hex::encode_upper(bytes).into_bytes(),
            ),
        ];
        for (name, engine) in [("base64", STANDARD_NO_PAD), ("base64url", URL_SAFE_NO_PAD)] {
            out.push((format!("{what}, {name}"), engine.encode(bytes).into_bytes()));
            for k in 0..3 {
                let mut value = vec![0; k];
                value.extend_from_slice(bytes);
                let encoded = engine.encode(&value).into_bytes();
                out.push((
                    format!("{what}, {name} at offset {k} mod 3"),
                    encoded[(8 * k).div_ceil(6)..8 * value.len() / 6].to_vec(),
                ));
            }
        }
        out
    }

    #[test]
    fn the_encodings_find_a_secret_inside_a_longer_encoded_value() {
        use base64::engine::general_purpose::STANDARD_NO_PAD;
        let secret: Vec<u8> = (0x80..0xa0).collect();
        let needles = encodings("the secret", &secret);
        for offset in 0..6 {
            let mut value = vec![0x55; offset];
            value.extend_from_slice(&secret);
            value.extend_from_slice(b"and more");
            for (name, encoded) in [
                ("base64", STANDARD_NO_PAD.encode(&value)),
                ("base64url", URL_SAFE_NO_PAD.encode(&value)),
            ] {
                assert!(
                    needles.iter().any(|(_, needle)| encoded
                        .as_bytes()
                        .windows(needle.len())
                        .any(|w| w == needle.as_slice())),
                    "offset {offset}, {name}"
                );
            }
        }
    }

    #[test]
    fn the_persisted_bytes_hold_no_plaintext_secret() {
        let (storage, store) = store(PASS, 2);
        let files = storage.files();
        let seed = store.seed().unwrap();
        let phrase = seed.phrase();
        let mnemonic = bip39::Mnemonic::parse_normalized(&phrase).unwrap();
        let envelope = Envelope::parse(&files[ENVELOPE]).unwrap();
        let mut wrapping = [0; 32];
        pbkdf2_sha256(PASS.as_bytes(), &envelope.salt.0, ITERATIONS, &mut wrapping);
        let mut needles = Vec::new();
        needles.extend(encodings("the passphrase", PASS.as_bytes()));
        needles.extend(encodings("the mnemonic", phrase.as_bytes()));
        let (entropy, length) = mnemonic.to_entropy_array();
        needles.extend(encodings("the entropy", &entropy[..length]));
        needles.extend(encodings(
            "the 64-byte seed",
            &mnemonic.to_seed_normalized(""),
        ));
        needles.extend(encodings("the seed identifier", seed.id().as_bytes()));
        needles.extend(encodings(
            "the seed identifier's bytes",
            &hex::decode(seed.id()).unwrap(),
        ));
        needles.extend(encodings("the data key", &store.key.0));
        needles.extend(encodings("the wrapping key", &wrapping));
        for index in 0..2 {
            let keys = [
                (
                    "role 0",
                    seed.ssh_client_key(1, index).unwrap().0,
                    seed.ssh_client_key(1, index).unwrap().public_key(),
                ),
                (
                    "role 1",
                    seed.attest_sender_key(1, index).unwrap().0,
                    seed.attest_sender_key(1, index).unwrap().public_key(),
                ),
                (
                    "role 2",
                    seed.attest_recipient_key(1, index).unwrap().0,
                    seed.attest_recipient_key(1, index).unwrap().public_key(),
                ),
                (
                    "role 3",
                    seed.relay_key(1, index).unwrap().0,
                    seed.relay_key(1, index).unwrap().public_key(),
                ),
                (
                    "role 4",
                    seed.post_harness_credential(1, index).unwrap().0,
                    seed.post_harness_credential(1, index).unwrap().public_key(),
                ),
            ];
            for (role, private, public) in keys {
                needles.extend(encodings(
                    &format!("{role} index {index}, private"),
                    &private,
                ));
                needles.extend(encodings(&format!("{role} index {index}, public"), &public));
            }
        }
        let mut found = Vec::new();
        for (name, bytes) in &files {
            for (what, needle) in &needles {
                if bytes.windows(needle.len()).any(|w| w == needle.as_slice()) {
                    found.push(format!("{name}: {what}"));
                }
            }
        }
        assert!(found.is_empty(), "{found:?}");
        assert!(needles.len() > 100);
    }
    fn job_evidence(
        store: &Store<MemoryStorage>,
        call: u64,
        status: Option<u32>,
    ) -> crate::jobs::Evidence {
        crate::jobs::Evidence {
            call,
            job: store.dispatch.calls[&call].intent.job.clone().unwrap(),
            record: crate::jobs::Record::Present {
                machine: hex::encode("fixture"),
                command: store.dispatch.calls[&call].intent.command.clone(),
                boot: "old-boot".into(),
                current_boot: "new-boot".into(),
                pid: 123,
                alive: true,
                exit_status: status,
                stdout: hex::encode("from record\n"),
                stderr: hex::encode("error output\n"),
            },
        }
    }

    #[test]
    fn historical_intents_without_approved_entries_replay_with_their_command_hold() {
        use crate::dispatch::{
            CallState, DispatchRefusal, Operation, RequestRefusal, Requester, Resource,
        };
        let (storage, store) = store(PASS, 1);
        let intent = store.dispatch.calls[&1].intent.clone();
        let reopened = reopen(&storage.files(), PASS).unwrap();
        for store in [&store, &reopened] {
            assert_eq!(store.dispatch.calls[&1].intent, intent);
            assert_eq!(state(store, 1), CallState::Unresolved);
            assert_eq!(
                store.dispatch.check_operation(
                    &Resource::Entry("fixture".into()),
                    Operation::Exec,
                    Requester::Session,
                ),
                Err(RequestRefusal::Barrier { calls: vec![1] })
            );
            assert_eq!(
                store.dispatch.check_command("fixture"),
                Err(DispatchRefusal::NoEntry {
                    machine: "fixture".into()
                })
            );
        }
    }

    #[test]
    fn historical_intents_without_approved_entries_remain_collectable_after_reopen() {
        use crate::dispatch::{CallState, DispatchRefusal};
        let (storage, store) = store(PASS, 1);
        let intent = store.dispatch.calls[&1].intent.clone();
        let reopened = reopen(&storage.files(), PASS).unwrap();
        for store in [&store, &reopened] {
            assert_eq!(
                block_on(store.collectable("fixture")).unwrap(),
                vec![intent.clone()]
            );
            assert_eq!(
                store.dispatch.check_command("fixture"),
                Err(DispatchRefusal::NoEntry {
                    machine: "fixture".into()
                })
            );
            assert_eq!(state(store, 1), CallState::Unresolved);
        }
    }

    #[test]
    fn job_terminal_carries_output_and_finding_through_replay_and_settles_mismatch() {
        use crate::jobs::{Comparison, Record};
        let (storage, mut store) = admitted_store(PASS, 1);
        assert!(
            matches!(
                store.dispatch.check_command("fixture"),
                Err(crate::dispatch::DispatchRefusal::Held(_))
            ),
            "criterion 3: unresolved command holds before finished evidence"
        );
        let mut evidence = job_evidence(&store, 1, Some(7));
        if let Record::Present { command, .. } = &mut evidence.record {
            *command = hex::encode("truncated");
        }
        let report = block_on(store.job_evidence(&evidence)).unwrap();
        assert_eq!(report.state, crate::jobs::State::Finished);
        assert!(matches!(report.comparison, Comparison::Finding { .. }));
        assert_eq!(report.stdout, "from record\n");
        assert_eq!(report.stderr, "error output\n");
        assert_eq!(report.exit_status, Some(7));
        assert!(matches!(
            state(&store, 1),
            crate::dispatch::CallState::Finished { exit_status: 7, .. }
        ));
        let reopened = reopen(&storage.files(), PASS).unwrap();
        assert!(
            store.dispatch.check_command("fixture").is_ok()
                && reopened.dispatch.check_command("fixture").is_ok(),
            "criterion 3: finished record releases hold before and after replay"
        );
        assert_eq!(reopened.dispatch.jobs, store.dispatch.jobs);
        assert_eq!(state(&reopened, 1), state(&store, 1));
        assert!(
            block_on(reopened.collectable("fixture"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn ended_missing_and_other_machine_observations_never_write_terminals() {
        use crate::jobs::{Record, State};
        for expected in [
            State::Ended,
            State::Missing,
            State::Incomplete,
            State::OtherMachine,
        ] {
            let (storage, mut store) = admitted_store(PASS, 1);
            let mut evidence = job_evidence(&store, 1, None);
            match expected {
                State::Missing => evidence.record = Record::Missing,
                State::Incomplete => {
                    evidence.record = Record::Incomplete {
                        machine: None,
                        command: None,
                    }
                }
                State::OtherMachine => {
                    if let Record::Present {
                        machine,
                        exit_status,
                        ..
                    } = &mut evidence.record
                    {
                        *machine = hex::encode("another");
                        *exit_status = Some(0);
                    }
                }
                _ => {}
            }
            let report = block_on(store.job_evidence(&evidence)).unwrap();
            assert_eq!(report.state, expected);
            for s in [&store, &reopen(&storage.files(), PASS).unwrap()] {
                assert_eq!(state(s, 1), crate::dispatch::CallState::Unresolved);
                assert!(
                    matches!(
                        s.dispatch.check_command("fixture"),
                        Err(crate::dispatch::DispatchRefusal::Held(_))
                    ),
                    "criterion 3: ended, missing, incomplete and other-machine evidence retain hold"
                );
                assert!(s.dispatch.terminals.is_empty());
                assert_eq!(s.dispatch.jobs.as_slice(), std::slice::from_ref(&report));
            }
            assert_eq!(block_on(store.collectable("fixture")).unwrap().len(), 1);
        }
    }

    #[test]
    fn collection_evidence_preserves_all_four_dispositions_in_core_and_store() {
        use crate::dispatch::Continuation::*;
        for continuation in [DestructiveReinstall, Abandonment, AsIfDone, AsIfNotDone] {
            let (storage, mut store) = admitted_store(PASS, 1);
            accepted(&mut store, continuation, &[1]);
            let standing = store.dispatch.standing.clone();
            let before = state(&store, 1);
            let verdict = store.dispatch.check_command("fixture");
            assert_eq!(
                verdict,
                if continuation.destructive() {
                    Err(crate::dispatch::DispatchRefusal::Disposition(
                        crate::dispatch::DestructiveDisposition {
                            disposition: standing["fixture"].number,
                            continuation,
                        },
                    ))
                } else {
                    Ok(())
                }
            );
            assert_eq!(block_on(store.collectable("fixture")).unwrap().len(), 1);
            let evidence = job_evidence(&store, 1, Some(7));
            let mut core = store.dispatch.clone();
            core.job_evidence(13, evidence.clone(), true).unwrap();
            let report = block_on(store.job_evidence(&evidence)).unwrap();
            assert_eq!(report.number, Some(13));
            assert_eq!(store.commands.len(), 1, "collection appended an intent");
            for projection in [
                &core,
                &store.dispatch,
                &reopen(&storage.files(), PASS).unwrap().dispatch,
            ] {
                assert_eq!(projection.standing, standing);
                assert_eq!(projection.calls[&1].state, before);
                assert_eq!(projection.check_command("fixture"), verdict);
                assert_eq!(projection.jobs.as_slice(), std::slice::from_ref(&report));
                assert!(projection.collectable("fixture").is_empty());
            }
        }
    }

    #[test]
    fn job_evidence_append_failures_apply_nothing_and_landed_move_replays() {
        for finished in [false, true] {
            for fault in [
                Fault::Fail(1),
                Fault::Fail(2),
                Fault::Fail(3),
                Fault::LandThenFail(3),
            ] {
                let (storage, mut store) = store(PASS, 1);
                let evidence = job_evidence(&store, 1, finished.then_some(7));
                storage.fault(fault);
                assert!(block_on(store.job_evidence(&evidence)).is_err());
                assert!(
                    store.dispatch.jobs.is_empty(),
                    "evidence applied before append"
                );
                assert!(store.dispatch.terminals.is_empty());
                assert_eq!(state(&store, 1), crate::dispatch::CallState::Unresolved);
                let reopened = reopen(&storage.files(), PASS).unwrap();
                let landed = matches!(fault, Fault::LandThenFail(_));
                assert_eq!(reopened.dispatch.jobs.len(), usize::from(landed));
                assert_eq!(
                    reopened.dispatch.terminals.len(),
                    usize::from(landed && finished)
                );
            }
        }
    }

    #[test]
    fn malformed_job_evidence_refuses_replay() {
        use crate::jobs::Record;
        for case in 0..9 {
            let (storage, mut store) = store(PASS, 1);
            let mut evidence = job_evidence(&store, 1, Some(0));
            match case {
                0 => evidence.call = 99,
                1 => {
                    store.dispatch.calls.get_mut(&1).unwrap().intent.approval = None;
                    // Write the cancelled shape using authenticated records.
                    let mut intent = store.dispatch.calls[&1].intent.clone();
                    intent.call = 2;
                    intent.job = Some("b".repeat(48));
                    evidence.call = 2;
                    evidence.job = intent.job.clone().unwrap();
                    craft_dispatch(&mut store, Event::Intent(intent));
                }
                2 => {
                    block_on(store.terminal(&terminal(1))).unwrap();
                }
                3 => evidence.job = "c".repeat(48),
                4 => evidence.record = Record::Missing,
                5 => {
                    if let Record::Present { exit_status, .. } = &mut evidence.record {
                        *exit_status = None;
                    }
                }
                6 => {
                    if let Record::Present { command, .. } = &mut evidence.record {
                        *command = "FF".into();
                    }
                }
                7 => {
                    if let Record::Present { machine, .. } = &mut evidence.record {
                        *machine = hex::encode("other");
                    }
                }
                8 => {
                    block_on(store.job_evidence(&evidence)).unwrap();
                }
                _ => unreachable!(),
            }
            craft_dispatch(&mut store, Event::JobTerminal(evidence));
            assert!(
                reopen(&storage.files(), PASS).is_err(),
                "malformed evidence case {case}"
            );
        }
    }

    #[test]
    fn job_terminal_above_128_refuses_replay() {
        let (storage, mut store) = store(PASS, 1);
        let evidence = job_evidence(&store, 1, Some(137));
        craft_dispatch(&mut store, Event::JobTerminal(evidence));
        let why = reopen(&storage.files(), PASS)
            .err()
            .expect("invalid exit must refuse replay");
        assert!(why.contains("invalid boot identity or exit code"), "{why}");
        assert!(
            why.contains("replay stopped. Data was left unchanged."),
            "{why}"
        );
    }

    #[test]
    fn old_intents_without_job_identity_are_not_collected() {
        let (storage, mut store) = store(PASS, 0);
        craft_dispatch(
            &mut store,
            Event::Intent(Intent {
                call: 1,
                machine: "fixture".into(),
                command: hex::encode("exit 0"),
                approval: Some(approval()),
                job: None,
                provenance: None,
            }),
        );
        block_on(store.seed_backup(allocation::Completion::Skipped)).unwrap();
        block_on(store.approve_setup(crate::dispatch::fixture_setup())).unwrap();
        let reopened = reopen(&storage.files(), PASS).unwrap();
        assert_eq!(state(&reopened, 1), crate::dispatch::CallState::Unresolved);
        assert!(
            matches!(
                reopened.dispatch.check_command("fixture"),
                Err(crate::dispatch::DispatchRefusal::Held(_))
            ),
            "criterion 3: no job identity still holds"
        );
        assert!(
            block_on(reopened.collectable("fixture"))
                .unwrap()
                .is_empty()
        );
    }

    fn disposition(continuation: crate::dispatch::Continuation, calls: &[u64]) -> Disposition {
        Disposition {
            machine: "fixture".into(),
            calls: calls.to_vec(),
            continuation,
            uncertainty: "the command outcome is unknown".into(),
        }
    }

    fn state(store: &Store<MemoryStorage>, call: u64) -> crate::dispatch::CallState {
        store.dispatch.calls[&call].state.clone()
    }

    fn terminal(call: u64) -> Terminal {
        Terminal {
            call,
            exit_status: 7,
        }
    }

    fn accepted(
        store: &mut Store<MemoryStorage>,
        continuation: crate::dispatch::Continuation,
        calls: &[u64],
    ) -> u64 {
        let report = block_on(store.dispose(disposition(continuation, calls))).unwrap();
        let DispositionReport::Accepted { number, .. } = report else {
            panic!("{report:?}")
        };
        number
    }

    fn craft_dispatch(store: &mut Store<MemoryStorage>, event: Event) {
        block_on(store.commit(&event)).unwrap();
    }

    #[test]
    fn intent_identity_is_returned_only_after_commit_and_failure_sends_nothing() {
        let (storage, mut store) = admitted_store(PASS, 0);
        storage.memory().log.clear();
        let id = block_on(store.append(&command(1), &approval())).unwrap();
        assert_eq!(id, 11);
        assert_eq!(storage.memory().log, ["create", "close", "move"]);
        assert!(storage.files().contains_key("11"));
        assert_eq!(store.dispatch.calls[&id].intent.approval, Some(approval()));
        for at in 1..=3 {
            let (storage, mut store) = self::admitted_store(PASS, 0);
            storage.fault(Fault::Fail(at));
            assert!(matches!(
                block_on(store.append(&command(1), &approval())),
                Err(AppendRefusal::Storage(_))
            ));
            assert!(store.dispatch.calls.is_empty());
            assert!(
                reopen(&storage.files(), PASS)
                    .unwrap()
                    .dispatch
                    .calls
                    .is_empty()
            );
        }
    }

    #[test]
    fn unresolved_command_holds_another_command_and_same_bytes_without_writes_after_replay() {
        use crate::dispatch::{CallState, DispatchRefusal};
        let (storage, mut store) = admitted_store(PASS, 1);
        let before = storage.files();
        assert_eq!(state(&store, 1), CallState::Unresolved);
        for entry in [
            command(2),
            command(1),
            Entry {
                provenance: None,
                machine: "fixture".into(),
                command: b"cat /etc/os-release".to_vec(),
            },
        ] {
            assert!(
                matches!(
                    block_on(store.append(&entry, &approval())),
                    Err(AppendRefusal::Policy(DispatchRefusal::Held(_)))
                ),
                "criterion 1: another command, same bytes and reads are held at append"
            );
            assert_eq!(
                storage.files(),
                before,
                "criterion 9: held request records nothing"
            );
            assert_eq!(store.commands().len(), 1);
        }
        let reopened = reopen(&before, PASS).unwrap();
        assert!(
            matches!(
                block_on(reopened.check("fixture")),
                Err(AppendRefusal::Policy(DispatchRefusal::Held(_)))
            ),
            "criterion 9: unresolved-command hold survives replay"
        );
        let other = Entry {
            provenance: None,
            machine: "other".into(),
            command: b"true".to_vec(),
        };
        assert!(
            block_on(store.append(
                &other,
                &Approval::HarnessPin {
                    machine: "other".into(),
                    fingerprint: "SHA256:other".into()
                }
            ))
            .is_ok(),
            "criterion 4: other machines admitted and policy refusal does not poison storage"
        );
        assert!(store.failed.is_none());
    }

    #[test]
    fn terminal_append_failures_preserve_uncertainty_and_landed_evidence_replays() {
        use crate::dispatch::CallState;
        for at in 1..=3 {
            let (storage, mut store) = store(PASS, 1);
            storage.fault(Fault::Fail(at));
            assert!(block_on(store.terminal(&terminal(1))).is_err());
            assert_eq!(state(&store, 1), CallState::Unresolved);
            assert!(store.dispatch.terminals.is_empty());
            assert_eq!(
                state(&reopen(&storage.files(), PASS).unwrap(), 1),
                CallState::Unresolved
            );
        }
        let (storage, mut store) = store(PASS, 1);
        storage.fault(Fault::LandThenFail(3));
        assert!(block_on(store.terminal(&terminal(1))).is_err());
        assert_eq!(state(&store, 1), CallState::Unresolved);
        let reopened = reopen(&storage.files(), PASS).unwrap();
        assert_eq!(
            state(&reopened, 1),
            CallState::Finished {
                terminal: 2,
                exit_status: 7
            }
        );
        assert_eq!(reopened.dispatch.terminals.len(), 1);
    }

    #[test]
    fn destructive_dispositions_refuse_only_their_machine_without_poisoning_storage() {
        use crate::dispatch::Continuation::{Abandonment, DestructiveReinstall};
        for continuation in [DestructiveReinstall, Abandonment] {
            let (storage, mut store) = admitted_store(PASS, 1);
            let number = accepted(&mut store, continuation, &[1]);
            let before = storage.files();
            for entry in [command(1), command(2)] {
                assert_eq!(
                    block_on(store.append(&entry, &approval())),
                    Err(AppendRefusal::Policy(
                        crate::dispatch::DispatchRefusal::Disposition(
                            crate::dispatch::DestructiveDisposition {
                                disposition: number,
                                continuation
                            }
                        )
                    ))
                );
                assert_eq!(storage.files(), before);
            }
            let entry = Entry {
                provenance: None,
                machine: "other".into(),
                command: command(1).command,
            };
            let other = Approval::HarnessPin {
                machine: "other".into(),
                fingerprint: "SHA256:other".into(),
            };
            assert_eq!(block_on(store.append(&entry, &other)), Ok(13));
            assert!(store.failed.is_none());
            assert_eq!(
                store.dispatch.check_command("fixture"),
                Err(crate::dispatch::DispatchRefusal::Disposition(
                    crate::dispatch::DestructiveDisposition {
                        disposition: number,
                        continuation,
                    }
                ))
            );
        }
    }

    #[test]
    fn continuing_dispositions_show_unknown_outcome_and_permit_commands() {
        use crate::dispatch::{
            CallState,
            Continuation::{AsIfDone, AsIfNotDone},
            Unknown,
        };
        for continuation in [AsIfDone, AsIfNotDone] {
            let (storage, mut store) = admitted_store(PASS, 1);
            let number = accepted(&mut store, continuation, &[1]);
            assert_eq!(
                state(&store, 1),
                CallState::Disposed {
                    disposition: number,
                    outcome: Unknown::Unknown
                }
            );
            assert_eq!(
                store.dispatch.standing["fixture"].disposition.continuation,
                continuation
            );
            assert_eq!(block_on(store.append(&command(2), &approval())), Ok(13));
            assert_eq!(block_on(store.terminal(&terminal(13))), Ok(14));
            assert_eq!(block_on(store.append(&command(1), &approval())), Ok(15));
            assert_eq!(
                state(&reopen(&storage.files(), PASS).unwrap(), 1),
                state(&store, 1)
            );
        }
    }

    #[test]
    fn historical_intents_without_approved_entries_accept_dispositions_after_reopen() {
        use crate::dispatch::{CallState, Continuation::Abandonment, DispatchRefusal, Unknown};
        let (storage, mut store) = store(PASS, 1);
        let disposition = disposition(Abandonment, &[1]);
        let report = block_on(store.dispose(disposition.clone())).unwrap();
        let expected = DispositionReport::Accepted {
            number: 2,
            replaces: None,
            dropped: vec![],
            assumption: None,
        };
        assert_eq!(report, expected);
        let reopened = reopen(&storage.files(), PASS).unwrap();
        for store in [&store, &reopened] {
            assert_eq!(store.dispatch.dispositions[0].report, expected);
            let standing = &store.dispatch.standing["fixture"];
            assert_eq!(standing.number, 2);
            assert_eq!(standing.disposition, disposition);
            assert_eq!(standing.report, expected);
            assert_eq!(
                state(store, 1),
                CallState::Disposed {
                    disposition: 2,
                    outcome: Unknown::Unknown,
                }
            );
            assert_eq!(
                store.dispatch.check_command("fixture"),
                Err(DispatchRefusal::NoEntry {
                    machine: "fixture".into()
                })
            );
        }
    }

    #[test]
    fn dispositions_refuse_empty_finished_foreign_and_missing_calls_without_writes() {
        use crate::dispatch::Continuation::Abandonment;
        let (storage, mut store) = store(PASS, 2);
        assert_eq!(block_on(store.terminal(&terminal(1))), Ok(3));
        for (calls, machine, settling) in [
            (vec![], "fixture", None),
            (vec![1], "fixture", Some(3)),
            (vec![2], "other", None),
            (vec![99], "fixture", None),
        ] {
            let before = storage.files();
            let mut request = disposition(Abandonment, &calls);
            request.machine = machine.into();
            let report = block_on(store.dispose(request)).unwrap();
            let DispositionReport::Refused { issues, unresolved } = report else {
                panic!("{report:?}")
            };
            assert_eq!(issues.len(), 1);
            assert_eq!(issues[0].settled_by, settling);
            if let Some(number) = settling {
                assert_eq!(
                    issues[0].settling_record,
                    Some(crate::dispatch::SettlingRecord::Terminal(
                        crate::dispatch::TerminalRecord {
                            number,
                            terminal: terminal(1)
                        }
                    ))
                );
            }
            assert_eq!(
                unresolved,
                if machine == "fixture" {
                    vec![2]
                } else {
                    vec![]
                }
            );
            assert_eq!(storage.files(), before);
            assert!(store.dispatch.standing.is_empty());
        }
    }

    #[test]
    fn subset_and_replacement_preserve_the_latest_disposition_after_replay() {
        use crate::dispatch::{
            CallState,
            Continuation::{Abandonment, AsIfDone, AsIfNotDone, DestructiveReinstall},
        };
        let (storage, mut store) = admitted_store(PASS, 2);
        let first = accepted(&mut store, DestructiveReinstall, &[1]);
        assert_eq!(state(&store, 2), CallState::Unresolved);
        let replacement = block_on(store.dispose(disposition(AsIfNotDone, &[1]))).unwrap();
        assert_eq!(
            replacement,
            DispositionReport::Accepted {
                number: 14,
                replaces: Some(first),
                dropped: vec![],
                assumption: Some(crate::dispatch::Assumption {
                    continuation: AsIfNotDone,
                    outcome: crate::dispatch::Unknown::Unknown
                }),
            }
        );
        assert!(
            matches!(
                block_on(store.append(&command(1), &approval())),
                Err(AppendRefusal::Policy(
                    crate::dispatch::DispatchRefusal::Held(_)
                ))
            ),
            "criterion 3: unnamed unresolved command retains its hold after replacement"
        );
        assert_eq!(block_on(store.terminal(&terminal(2))), Ok(15));
        assert_eq!(block_on(store.append(&command(1), &approval())), Ok(16));
        let current = accepted(&mut store, AsIfDone, &[1]);
        let last = block_on(store.dispose(disposition(Abandonment, &[1]))).unwrap();
        assert_eq!(
            last,
            DispositionReport::Accepted {
                number: 18,
                replaces: Some(current),
                dropped: vec![],
                assumption: None,
            }
        );
        for s in [&mut store, &mut reopen(&storage.files(), PASS).unwrap()] {
            assert_eq!(s.dispatch.standing["fixture"].number, 18);
            let Err(AppendRefusal::Policy(crate::dispatch::DispatchRefusal::Held(hold))) =
                block_on(s.append(&command(2), &approval()))
            else {
                panic!("criterion 3: unnamed call still holds under destructive replacement")
            };
            assert_eq!(hold.calls.iter().map(|c| c.call).collect::<Vec<_>>(), [16]);
            assert_eq!(hold.disposition.unwrap().disposition, 18);
        }
    }

    #[test]
    fn later_terminal_evidence_keeps_disposition_and_destructive_restriction() {
        use crate::dispatch::Continuation::{Abandonment, AsIfNotDone};
        for continuation in [Abandonment, AsIfNotDone] {
            let (storage, mut store) = admitted_store(PASS, 1);
            let number = accepted(&mut store, continuation, &[1]);
            let disposed = state(&store, 1);
            assert_eq!(block_on(store.terminal(&terminal(1))), Ok(13));
            assert_eq!(state(&store, 1), disposed);
            assert_eq!(store.dispatch.terminals[0].terminal, terminal(1));
            assert_eq!(store.dispatch.standing["fixture"].number, number);
            let reopened = reopen(&storage.files(), PASS).unwrap();
            assert_eq!(state(&reopened, 1), disposed);
            assert_eq!(reopened.dispatch.standing["fixture"].number, number);
            assert_eq!(
                reopened.dispatch.check_command("fixture"),
                if continuation.destructive() {
                    Err(crate::dispatch::DispatchRefusal::Disposition(
                        crate::dispatch::DestructiveDisposition {
                            disposition: number,
                            continuation,
                        },
                    ))
                } else {
                    Ok(())
                }
            );
            let entry = Entry {
                provenance: None,
                machine: "other".into(),
                command: vec![1],
            };
            let other = Approval::HarnessPin {
                machine: "other".into(),
                fingerprint: "SHA256:other".into(),
            };
            assert!(block_on(store.append(&entry, &other)).is_ok());
            assert_eq!(store.dispatch.standing["fixture"].number, number);
            if continuation.destructive() {
                assert_eq!(
                    block_on(store.append(&command(1), &approval())),
                    Err(AppendRefusal::Policy(
                        crate::dispatch::DispatchRefusal::Disposition(
                            crate::dispatch::DestructiveDisposition {
                                disposition: number,
                                continuation,
                            }
                        )
                    ))
                );
            }
        }
    }

    #[test]
    fn replay_shows_refused_dispositions_without_ending_calls_or_restricting_dispatch() {
        use crate::dispatch::{
            CallState,
            Continuation::{Abandonment, AsIfDone},
        };
        for case in 0..4 {
            let (storage, mut store) = admitted_store(PASS, 2);
            let bad = match case {
                0 => disposition(Abandonment, &[]),
                1 => {
                    block_on(store.terminal(&terminal(1))).unwrap();
                    disposition(Abandonment, &[1, 2])
                }
                2 => {
                    let mut d = disposition(Abandonment, &[1]);
                    d.machine = "other".into();
                    d
                }
                3 => {
                    accepted(&mut store, AsIfDone, &[1, 2]);
                    accepted(&mut store, AsIfDone, &[2]);
                    disposition(Abandonment, &[1])
                }
                _ => unreachable!(),
            };
            craft_dispatch(&mut store, Event::Disposition(bad));
            let files = storage.files();
            let replay_storage = MemoryStorage::with_files(files.clone());
            let mut local = Local::new(replay_storage.clone(), kdf());
            assert_eq!(block_on(local.open())["state"], "locked");
            assert_eq!(block_on(local.unlock(pass(PASS)))["state"], "unlocked");
            assert_eq!(replay_storage.files(), files);
            let report = local.inspect();
            let reopened = local.store().unwrap();
            assert!(matches!(
                reopened.dispatch.dispositions.last().unwrap().report,
                DispositionReport::Refused { .. }
            ));
            assert_eq!(
                report["dispositions"].as_array().unwrap().last().unwrap()["report"]["decision"],
                "refused"
            );
            let verdict = reopened.dispatch.check_command("fixture");
            if case == 3 {
                assert_eq!(verdict, Ok(()));
            } else {
                assert!(
                    matches!(verdict, Err(crate::dispatch::DispatchRefusal::Held(_))),
                    "refused disposition adds no restriction; unresolved calls still hold"
                );
            }
            assert!(reopened.dispatch.check_command("other").is_ok());
            if case == 3 {
                assert_eq!(reopened.dispatch.standing["fixture"].number, 14);
                assert_eq!(state(reopened, 1), state(&store, 1));
            } else {
                assert!(reopened.dispatch.standing.is_empty());
                assert_eq!(state(reopened, 2), CallState::Unresolved);
                if case != 1 {
                    assert_eq!(state(reopened, 1), CallState::Unresolved);
                }
            }
        }
    }

    #[test]
    fn disposition_append_failures_and_kills_apply_only_committed_records() {
        use crate::dispatch::{CallState, Continuation::Abandonment};
        for kill in [false, true] {
            for at in 1..=4 {
                let (storage, mut store) = admitted_store(PASS, 1);
                storage.fault(if kill {
                    Fault::Die(at)
                } else {
                    Fault::Fail(at)
                });
                let result = block_on(store.dispose(disposition(Abandonment, &[1])));
                assert_eq!(result.is_ok(), at == 4);
                let reopened = reopen(&storage.files(), PASS).unwrap();
                for s in [&store, &reopened] {
                    assert!(
                        matches!(s.dispatch.check_command("fixture"),
                        Err(crate::dispatch::DispatchRefusal::Disposition(_)) if at == 4)
                            || matches!(s.dispatch.check_command("fixture"),
                        Err(crate::dispatch::DispatchRefusal::Held(_)) if at != 4)
                    );
                    assert_eq!(s.dispatch.standing.contains_key("fixture"), at == 4);
                    assert_eq!(matches!(state(s, 1), CallState::Unresolved), at != 4);
                }
            }
        }
        let (storage, mut store) = admitted_store(PASS, 1);
        storage.fault(Fault::LandThenFail(3));
        assert!(block_on(store.dispose(disposition(Abandonment, &[1]))).is_err());
        assert_eq!(state(&store, 1), CallState::Unresolved);
        assert!(store.dispatch.standing.is_empty());
        assert!(matches!(
            store.dispatch.check_command("fixture"),
            Err(crate::dispatch::DispatchRefusal::Held(_))
        ));
        assert!(matches!(
            reopen(&storage.files(), PASS)
                .unwrap()
                .dispatch
                .check_command("fixture"),
            Err(crate::dispatch::DispatchRefusal::Disposition(_))
        ));
    }

    #[test]
    fn killed_intent_and_terminal_appends_replay_the_committed_classification() {
        use crate::dispatch::CallState;
        for terminal_append in [false, true] {
            for at in 1..=4 {
                let (storage, mut store) = admitted_store(PASS, u8::from(terminal_append));
                storage.fault(Fault::Die(at));
                let committed = if terminal_append {
                    block_on(store.terminal(&terminal(1))).is_ok()
                } else {
                    let result = block_on(store.append(&command(1), &approval()));
                    if at != 4 {
                        assert!(
                            matches!(result, Err(AppendRefusal::Storage(_))),
                            "killed append must fail at storage"
                        );
                    }
                    result.is_ok()
                };
                assert_eq!(committed, at == 4);
                let replay_storage = MemoryStorage::with_files(storage.files());
                let before = replay_storage.files();
                let mut local = Local::new(replay_storage.clone(), kdf());
                assert_eq!(block_on(local.open())["state"], "locked");
                assert_eq!(block_on(local.unlock(pass(PASS)))["state"], "unlocked");
                assert_eq!(replay_storage.files(), before);
                let calls = local.inspect()["calls"].as_array().unwrap().clone();
                let reopened = local.store().unwrap();
                if terminal_append {
                    assert_eq!(
                        state(reopened, 1),
                        if committed {
                            CallState::Finished {
                                terminal: 12,
                                exit_status: 7,
                            }
                        } else {
                            CallState::Unresolved
                        }
                    );
                    assert_eq!(
                        calls[0]["state"],
                        if committed { "finished" } else { "unresolved" }
                    );
                } else if committed {
                    assert_eq!(state(reopened, 11), CallState::Unresolved);
                    assert_eq!(calls[0]["state"], "unresolved");
                } else {
                    assert!(calls.is_empty());
                }
            }
        }
    }

    #[test]
    fn dispatch_replay_errors_name_the_record_and_stop() {
        let intent = |call, command: &str, approval| {
            Event::Intent(Intent {
                job: None,
                provenance: None,
                call,
                machine: "fixture".into(),
                command: command.into(),
                approval,
            })
        };
        let cases = [
            (
                vec![intent(2, "00", Some(approval()))],
                "record 1: intent identity is not its unique record number; replay stopped",
            ),
            (
                vec![intent(1, "zz", Some(approval()))],
                "record 1: intent command is not hex; replay stopped",
            ),
            (
                vec![intent(1, "FF", Some(approval()))],
                "record 1: intent command is not lowercase hex; replay stopped",
            ),
            (
                vec![Event::Command {
                    machine: "fixture".into(),
                    command: "zz".into(),
                }],
                "record 1: intent command is not hex; replay stopped",
            ),
            (
                vec![Event::Terminal(terminal(1))],
                "record 1: terminal names no call; replay stopped",
            ),
            (
                vec![intent(1, "00", None), Event::Terminal(terminal(1))],
                "record 2: terminal names a cancelled or already finished call; replay stopped",
            ),
            (
                vec![
                    intent(1, "00", Some(approval())),
                    Event::Terminal(terminal(1)),
                    Event::Terminal(terminal(1)),
                ],
                "record 3: terminal names a cancelled or already finished call; replay stopped",
            ),
        ];
        for (events, reason) in cases {
            let (storage, mut store) = store(PASS, 0);
            for event in events {
                craft_dispatch(&mut store, event);
            }
            assert_eq!(
                refused(&storage.files(), PASS).0,
                journal::refusal(reason.into())
            );
        }
    }

    #[test]
    fn an_intent_with_legacy_approval_refuses_unlock_without_quoting_plaintext() {
        let (storage, mut store) = store(PASS, 0);
        craft_dispatch(
            &mut store,
            Event::Intent(Intent {
                job: None,
                provenance: None,
                call: 1,
                machine: "private machine name".into(),
                command: hex::encode("private command"),
                approval: Some(Approval::LegacyCommand),
            }),
        );
        assert_eq!(
            refused(&storage.files(), PASS).0,
            "record 1: journal decoding failed. Data was left unchanged. Clearing site data permanently deletes the store, including its seed record.; replay stopped"
        );
    }

    #[test]
    fn replay_cancels_only_new_undecided_intents_and_never_legacy_commands() {
        use crate::dispatch::{CallState, Continuation::Abandonment};
        let (storage, mut store) = store(PASS, 1);
        craft_dispatch(
            &mut store,
            Event::Intent(Intent {
                job: None,
                provenance: None,
                call: 2,
                machine: "fixture".into(),
                command: "ff00".into(),
                approval: None,
            }),
        );
        craft_dispatch(
            &mut store,
            Event::Command {
                machine: "fixture".into(),
                command: "00".into(),
            },
        );
        let files = storage.files();
        let replay_storage = MemoryStorage::with_files(files.clone());
        let mut local = Local::new(replay_storage.clone(), kdf());
        assert_eq!(block_on(local.open())["state"], "locked");
        assert_eq!(block_on(local.unlock(pass(PASS)))["state"], "unlocked");
        assert_eq!(replay_storage.files(), files);
        let report = local.inspect();
        assert_eq!(report["calls"][1]["state"], "cancelled");
        assert_eq!(report["calls"][0]["state"], "unresolved");
        assert_eq!(report["calls"][2]["state"], "unresolved");
        let reopened = local.store().unwrap();
        assert_eq!(state(reopened, 2), CallState::Cancelled);
        assert!(matches!(
            block_on(reopened.dispose(disposition(Abandonment, &[2]))).unwrap(),
            DispositionReport::Refused { .. }
        ));
        assert_eq!(replay_storage.files(), files);
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod setup_tests;

impl<S: Storage> crate::harness::BoundJournal for Store<S> {
    async fn uncommitted(
        &self,
        evidence: &crate::jobs::Evidence,
        machine: &str,
        command: &str,
    ) -> Result<crate::jobs::Report, String> {
        self.job_report(evidence, None, machine, command)
    }
    async fn machine_contact(&self, session: &Session, machine: &str) -> Result<(), String> {
        self.check_bound_contact(session, machine)
    }
    async fn current(&self, session: &Session) -> Result<(), String> {
        self.check_current_session(session)
    }
    async fn release(&self, value: Value) -> Result<Value, String> {
        self.protect_command_results(&value)
    }

    async fn connection_session(
        &mut self,
        machine: &str,
        origin: Option<&Rc<Session>>,
    ) -> Result<Rc<Session>, AdmissionRefusal> {
        Store::connection_session_for(self, machine, origin).await
    }
    async fn relay_key(&self) -> Option<crate::credential::RelayKey> {
        Store::relay_key(self)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod binding_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod redaction_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod mode_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod declaration_tests;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod receipt_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod lifecycle_tests;
#[cfg(all(test, not(target_arch = "wasm32")))]
mod protected_tests;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod upgrade_tests;
