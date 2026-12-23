//! Allocation (`STA-22`, `STA-22b`): the allocation metadata the journal owns, and the one core
//! every allocation event goes through. Per role family — machines, passes, handoffs — a
//! monotonic counter issues the next unused index; an issued index stays consumed, and an entry
//! that failed or was destroyed is a tombstone, never revived and never issued again. Indices run
//! from 0 through 2^31−1 with no wraparound (credential format v1, "Seed and child keys": "a
//! failed reserved allocation remains consumed").
//!
//! Pure and synchronous, on every target: no I/O, no seed and no key material. The seed is known
//! by its identifier alone. The local store (`src/store.rs`) journals each event before it is
//! applied (`STA-3`) and replays the journal through this core; the companion comparison
//! (`comparison`, a host test) drives the same core with the allocation witness file's traces.
//! Each transition is `TauWeb.Allocation`'s own, extracted into `tau-web-lean`; a call passes it
//! only the fields the transition reads, so replay stays linear in the journal.
//!
//! A new Failed record is the writer's local proof that the allocation's create was never sent
//! (`STA-22b`, "Failed requires local proof"): the allocation is reserved under the current,
//! non-imported seed, no create intent for it is recorded, and the proof names the allocation
//! history's current sequence. A create intent is refused once the allocation is no longer
//! reserved, which fences a pending sender against terminalization. Earlier builds journaled
//! Failed as an adapter observation; replay still applies those records, and nothing writes them.
//!
//! An imported seed keeps the listed identities and refuses every allocation, in every family,
//! until a Replace (`STA-22b`). A generated seed needs its `STA-23` ceremony record first. Restore
//! is an ordinary event here; `store::restore` journals one for a vault restored from its twelve
//! words and exported server list, after [`Metadata::check_import`] passes.

use crate::seed::VERSION;
use serde::{Deserialize, Serialize};
use tau_web_lean::allocation as lean;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod comparison;

/// A role family, each with its own counter. Roles 0–2 share the machine index; role 3 takes
/// a pass index and role 4 a handoff index (`STA-22`, credential format v1's role table).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    Machines,
    Passes,
    Handoffs,
}

impl Family {
    pub const ALL: [Family; 3] = [Family::Machines, Family::Passes, Family::Handoffs];
}

/// One allocated identity: seed identifier, derivation version, family and index. Every
/// reservation records the version and the seed it derives under (`STA-22a`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Identity {
    pub seed: String,
    pub derivation_version: u32,
    pub family: Family,
    pub index: u32,
}

/// An entry's status. `Failed` and `Destroyed` are `STA-22b`'s tombstones.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Reserved,
    Created,
    Failed,
    Destroyed,
}

/// An allocated entry: its identity and its status.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    pub identity: Identity,
    pub status: Status,
}

/// The next unused index of each family. 2^31 is a family with no index left.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NextUnused {
    pub machines: u32,
    pub passes: u32,
    pub handoffs: u32,
}

impl NextUnused {
    pub fn get(&self, family: Family) -> u32 {
        match family {
            Family::Machines => self.machines,
            Family::Passes => self.passes,
            Family::Handoffs => self.handoffs,
        }
    }
}

/// `STA-22b`'s allocation metadata: the seed identifier, the derivation version, the next unused
/// index of each family, the allocated entries oldest first, the seed-backup ceremony record,
/// whether the seed was imported with no Replace since, and the local create history: recorded
/// create intents and admitted failure proofs. It changes only through [`apply`]. Its export
/// leaves out the local create history, which is local journal evidence and never proves
/// anything in another journal (credential format v1, "Allocation failure record").
///
/// [`apply`]: Metadata::apply
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Metadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) paid_pass: Option<Box<PaidPass>>,
    seed: String,
    derivation_version: u32,
    next_unused: NextUnused,
    entries: Vec<Entry>,
    restored_from_import: bool,
    seed_backup: Option<Completion>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    create_intents: Vec<Identity>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    failures: Vec<FailureProof>,
}

/// The writer's proof that an allocation's create was never sent (`STA-22b`): the allocation and
/// the allocation history's sequence the writer checked it against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FailureProof {
    pub identity: Identity,
    pub checked_sequence: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaidPass {
    pub identity: Identity,
    pub relay_locator: DirectLocator,
    pub public_key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_terms: Option<PaidTerms>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PaidTerms {
    pub operator: String,
    pub price_sat: u64,
    pub length_secs: u32,
    pub max_destinations: u32,
}

impl PaidTerms {
    pub(crate) fn valid(&self) -> bool {
        !self.operator.trim().is_empty()
            && self.operator.len() <= 120
            && !self.operator.chars().any(char::is_control)
            && (1..=2_100_000_000_000_000).contains(&self.price_sat)
            && self.length_secs != 0
            && self.max_destinations != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectLocator {
    pub url: String,
}

/// The recorded completion of the seed-backup ceremony (`STA-23`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Completion {
    FullReentry,
    Skipped,
}

/// An allocation event, as the store journals it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Event {
    /// A completion for the named seed, applied after its durable append (`STA-23`).
    SeedBackup {
        seed: String,
        completion: Completion,
    },
    /// A family's next unused index, reserved before any external effect (`STA-22b`).
    Reserve(Identity),
    PurchasePass(Box<PaidPass>),
    /// The adapter's observations of a reserved or created identity.
    Created(Identity),
    /// An adapter's failure observation as earlier builds journaled it. Replay applies it; new
    /// failures are [`Event::FailUnsent`].
    Failed(Identity),
    Destroyed(Identity),
    /// An approved create for a reserved allocation, appended before its handoff: from here on
    /// the create is possibly sent.
    CreateIntent(Identity),
    /// The writer's local proof that the allocation's create was never sent, appended before
    /// the allocation becomes Failed.
    FailUnsent(FailureProof),
    /// Imported metadata, including its ceremony record (`STA-22b`, `STA-17`'s Restore).
    Restore(Metadata),
    /// A freshly generated seed, by its identifier (`STA-17`'s Replace).
    Replace {
        seed: String,
    },
}

/// Why an event was not applied. A refused event changes nothing.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `STA-22b`: every imported seed "MUST NOT allocate new ones".
    Restored,
    /// The current seed has no journaled ceremony record (`STA-22b`).
    BackupMissing,
    /// A ceremony completion names another seed.
    WrongSeed,
    /// The family has issued 2^31−1 and allocates nothing more: indices never wrap.
    Exhausted(Family),
    /// `STA-22a`: "Unknown versions are refused".
    UnknownVersion(u32),
    /// A reservation that is not the family's next unused index under the current seed: a
    /// recorded identity, a skipped index or another seed's.
    NotNext(Identity),
    /// An observation the metadata cannot apply: `created` or `failed` for an identity that is
    /// not reserved, `destroyed` for one that is not created.
    Inapplicable(Identity),
    /// A Replace to the current seed or one an entry already names: it would issue a recorded
    /// identity again.
    NotFresh,
    /// A create intent for an allocation that is not reserved, or whose create is already
    /// possibly sent: the sender fence.
    Fenced(Identity),
    /// A failure proof that does not hold: the allocation is not reserved under the current,
    /// non-imported seed, a create for it is possibly sent, or the checked sequence is stale.
    Unproven(Identity),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Refusal::Restored => write!(f, "a restored seed allocates nothing until a Replace"),
            Refusal::BackupMissing => {
                write!(f, "the seed-backup ceremony is not recorded for this seed")
            }
            Refusal::WrongSeed => write!(f, "the seed-backup completion names another seed"),
            Refusal::Exhausted(family) => write!(f, "the {family:?} family has no index left"),
            Refusal::UnknownVersion(version) => write!(f, "unknown derivation version {version}"),
            Refusal::NotNext(identity) => write!(
                f,
                "{:?} {} is not the next unused index under this seed",
                identity.family, identity.index
            ),
            Refusal::Inapplicable(identity) => write!(
                f,
                "the observation does not apply to {:?} {}",
                identity.family, identity.index
            ),
            Refusal::NotFresh => write!(f, "a Replace needs a freshly generated seed"),
            Refusal::Fenced(identity) => write!(
                f,
                "{:?} {} is not reserved with no create sent",
                identity.family, identity.index
            ),
            Refusal::Unproven(identity) => write!(
                f,
                "{:?} {} has no local proof that its create was never sent",
                identity.family, identity.index
            ),
        }
    }
}

/// Why exported metadata is not importable (`STA-22b`'s import checks that need no key).
#[derive(Debug, PartialEq, Eq)]
pub enum ImportRefusal {
    /// The metadata belongs to another seed identifier.
    WrongSeed,
    /// `STA-22a`: "Unknown versions are refused".
    UnknownVersion(u32),
    /// Two entries share one identity.
    Duplicate(Family, u32),
    /// A family's next unused index is not above every index listed under the seed, or is
    /// beyond 2^31.
    Counter(Family),
}

impl std::fmt::Display for ImportRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            ImportRefusal::WrongSeed => write!(f, "the metadata belongs to another seed"),
            ImportRefusal::UnknownVersion(version) => {
                write!(f, "unknown derivation version {version}")
            }
            ImportRefusal::Duplicate(family, index) => {
                write!(f, "{family:?} {index} is listed twice")
            }
            ImportRefusal::Counter(family) => {
                write!(f, "the {family:?} counter is not above its listed indices")
            }
        }
    }
}

impl Metadata {
    /// `STA-22b`: "Import checks the seed identifier … validates unique indices within each
    /// family and next-unused counters above all listed indices". `seed` is the identifier of the
    /// seed being imported. Changes nothing; [`Event::Restore`] applies metadata that passed.
    pub fn check_import(&self, seed: &str) -> Result<(), ImportRefusal> {
        if self.seed != seed {
            return Err(ImportRefusal::WrongSeed);
        }
        let mut versions = std::iter::once(self.derivation_version)
            .chain(self.entries.iter().map(|e| e.identity.derivation_version));
        if let Some(version) = versions.find(|v| *v != VERSION) {
            return Err(ImportRefusal::UnknownVersion(version));
        }
        for family in Family::ALL {
            if self.next_unused.get(family) > lean::index_limit() {
                return Err(ImportRefusal::Counter(family));
            }
        }
        for (at, entry) in self.entries.iter().enumerate() {
            let Identity { family, index, .. } = entry.identity;
            let same = |other: &Entry| {
                other.identity.seed == entry.identity.seed
                    && other.identity.family == family
                    && other.identity.index == index
            };
            if self.entries[..at].iter().any(same) {
                return Err(ImportRefusal::Duplicate(family, index));
            }
            if entry.identity.seed == self.seed && index >= self.next_unused.get(family) {
                return Err(ImportRefusal::Counter(family));
            }
        }
        Ok(())
    }

    /// The metadata of a freshly generated seed: nothing allocated.
    pub fn new(seed: String) -> Metadata {
        Metadata {
            seed,
            derivation_version: VERSION,
            next_unused: NextUnused::default(),
            entries: Vec::new(),
            paid_pass: None,
            restored_from_import: false,
            seed_backup: None,
            create_intents: Vec::new(),
            failures: Vec::new(),
        }
    }

    pub fn seed(&self) -> &str {
        &self.seed
    }

    pub fn derivation_version(&self) -> u32 {
        self.derivation_version
    }

    pub fn next_unused(&self) -> NextUnused {
        self.next_unused
    }

    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }

    pub fn restored_from_import(&self) -> bool {
        self.restored_from_import
    }

    /// A generated seed owes its own seed-backup ceremony until its durable record.
    pub fn seed_backup_owed(&self) -> bool {
        !self.restored_from_import && self.seed_backup.is_none()
    }

    pub fn seed_backup(&self) -> Option<Completion> {
        self.seed_backup
    }

    /// Whether this metadata has members the 1.0 journal format does not (`docs/upgrade.md`).
    pub(crate) fn needs_newer_journal(&self) -> bool {
        self.paid_pass.is_some() || !self.create_intents.is_empty() || !self.failures.is_empty()
    }

    /// The allocations whose create is possibly sent, oldest first.
    pub fn create_intents(&self) -> &[Identity] {
        &self.create_intents
    }

    /// The admitted failure proofs, oldest first.
    pub fn failures(&self) -> &[FailureProof] {
        &self.failures
    }

    /// The allocation history's sequence: one per reservation, create intent and admitted
    /// failure proof. A failure proof names the sequence it was checked against.
    pub fn sequence(&self) -> u64 {
        (self.entries.len() + self.create_intents.len() + self.failures.len()) as u64
    }

    /// The export (`STA-22b`), as the server list carries it: the metadata without its local
    /// create history. The recovery sheet's export time and journal sequence are twr-ggw.27's.
    pub fn export(&self) -> Metadata {
        Metadata {
            create_intents: Vec::new(),
            failures: Vec::new(),
            ..self.clone()
        }
    }

    /// The identity a reservation of `family` would take now, changing nothing: the caller
    /// journals `Event::Reserve` with it, then applies it.
    pub fn issue(&self, family: Family) -> Result<Identity, Refusal> {
        // `admits` and `Journal.fresh` read the counters, the record and the restriction alone.
        let table = SeedTable(vec![self.seed.as_str()]);
        let journal = encode_journal(self, &table, &[]);
        if lean::admits(lean::current_params(), &journal, family.to_lean()) {
            let id = lean::fresh(&journal, family.to_lean());
            assert!(
                id.index < lean::index_limit(),
                "admitted identity index must stay below indexLimit"
            );
            return Ok(table.decode(&id));
        }
        if self.restored_from_import {
            Err(Refusal::Restored)
        } else if self.seed_backup.is_none() {
            Err(Refusal::BackupMissing)
        } else {
            assert!(
                self.next_unused.get(family) >= lean::index_limit(),
                "Lean admits refused without restored, backup missing, or exhausted counter"
            );
            Err(Refusal::Exhausted(family))
        }
    }

    /// Applies `event` wholly, or refuses it and changes nothing.
    pub fn apply(&mut self, event: &Event) -> Result<(), Refusal> {
        match event {
            Event::SeedBackup { seed, completion } => {
                if *seed != self.seed {
                    return Err(Refusal::WrongSeed);
                }
                // `ceremony` writes the record alone.
                let table = SeedTable(vec![self.seed.as_str()]);
                let world = encode_world(self, &table, &[], None);
                let event = lean::Event::Ceremony {
                    completion: completion.to_lean(),
                    appended: true,
                };
                let next = lean::step(lean::current_params(), &world, &event).journal;
                self.seed_backup = next.ceremony.map(Completion::from_lean);
            }
            Event::PurchasePass(pass) => {
                if pass.identity.family != Family::Passes
                    || self.paid_pass.is_some()
                    || self.entries.iter().any(|e| {
                        e.identity.seed == self.seed
                            && e.identity.family == Family::Passes
                            && matches!(e.status, Status::Reserved | Status::Created)
                    })
                {
                    return Err(Refusal::Inapplicable(pass.identity.clone()));
                }
                self.apply(&Event::Reserve(pass.identity.clone()))?;
                self.paid_pass = Some(pass.clone());
            }
            Event::Reserve(identity) => {
                if identity.derivation_version != VERSION {
                    return Err(Refusal::UnknownVersion(identity.derivation_version));
                }
                if *identity != self.issue(identity.family)? {
                    return Err(Refusal::NotNext(identity.clone()));
                }
                // `allocate` prepends one entry and moves one counter, whatever the history:
                // run it on none and append what it adds.
                let table = SeedTable(vec![self.seed.as_str()]);
                let world = encode_world(self, &table, &[], None);
                let event = lean::Event::Allocate(identity.family.to_lean());
                let next = lean::step(lean::current_params(), &world, &event).journal;
                let [added] = next.entries.as_slice() else {
                    panic!("an admitted Allocate adds exactly one entry");
                };
                let added = decode_entry(added, &table);
                self.next_unused = decode_next(next.next);
                self.entries.push(added);
            }
            Event::Created(identity) | Event::Failed(identity) | Event::Destroyed(identity) => {
                let Some(at) = self.oldest(identity) else {
                    return Err(Refusal::Inapplicable(identity.clone()));
                };
                // An earlier build's Failed is an adapter observation with no local proof.
                let params = lean::Params {
                    unsent_failure: !matches!(event, Event::Failed(_)),
                    ..lean::current_params()
                };
                let next = self.step_entry(at, params, |id| match event {
                    Event::Created(_) => lean::Event::Created(id),
                    Event::Destroyed(_) => lean::Event::Destroy(id),
                    _ => lean::Event::Failed {
                        id,
                        checked_sequence: 0,
                        appended: true,
                    },
                });
                let status = Status::from_lean(next.entries[0].status);
                if status == self.entries[at].status {
                    return Err(Refusal::Inapplicable(identity.clone()));
                }
                self.entries[at].status = status;
            }
            Event::CreateIntent(identity) => {
                let admitted = self.oldest(identity).is_some_and(|at| {
                    let event = |id| lean::Event::CreateIntent { id, appended: true };
                    let next = self.step_entry(at, lean::current_params(), event);
                    next.sequence != self.lean_sequence()
                });
                if !admitted {
                    return Err(Refusal::Fenced(identity.clone()));
                }
                self.create_intents.push(identity.clone());
            }
            Event::FailUnsent(proof) => {
                let unproven = || Refusal::Unproven(proof.identity.clone());
                let at = self.oldest(&proof.identity).ok_or_else(unproven)?;
                let checked_sequence =
                    u32::try_from(proof.checked_sequence).map_err(|_| unproven())?;
                let next = self.step_entry(at, lean::current_params(), |id| lean::Event::Failed {
                    id,
                    checked_sequence,
                    appended: true,
                });
                if next.failures.is_empty() {
                    return Err(unproven());
                }
                self.entries[at].status = Status::from_lean(next.entries[0].status);
                self.failures.push(proof.clone());
            }
            Event::Restore(export) => {
                let mut versions = std::iter::once(export.derivation_version)
                    .chain(export.entries.iter().map(|e| e.identity.derivation_version));
                if let Some(version) = versions.find(|v| *v != VERSION) {
                    return Err(Refusal::UnknownVersion(version));
                }
                // Local create history never crosses journals.
                let export = export.export();
                let mut table = SeedTable::from_metadata(self);
                table.extend_from_metadata(&export);
                let sheet = encode_history(&export, &table);
                let world = encode_world(self, &table, &self.entries, Some(sheet));
                let next = lean::step(lean::current_params(), &world, &lean::Event::Restore);
                *self = decode_journal(&next.journal, &table, export.paid_pass.clone());
            }
            Event::Replace { seed } => {
                if *seed == self.seed || self.entries.iter().any(|e| e.identity.seed == *seed) {
                    return Err(Refusal::NotFresh);
                }
                let mut table = SeedTable::from_metadata(self);
                let next_seed = table.len_u32();
                let assigned = table.intern(seed);
                debug_assert_eq!(assigned, next_seed);
                let world = lean::World {
                    journal: encode_history(self, &table),
                    sheet: None,
                    next_seed,
                    issued: Vec::new(),
                    pending: Vec::new(),
                    sent: Vec::new(),
                };
                let next = lean::step(lean::current_params(), &world, &lean::Event::Replace);
                *self = decode_journal(&next.journal, &table, None);
            }
        }
        Ok(())
    }

    /// The oldest entry with this identity: the one every observation, create intent and failure
    /// proof reads and moves.
    fn oldest(&self, identity: &Identity) -> Option<usize> {
        self.entries.iter().position(|e| e.identity == *identity)
    }

    fn lean_sequence(&self) -> u32 {
        u32::try_from(self.sequence()).expect("the allocation history exceeds u32::MAX")
    }

    /// Runs one transition on the entry at `at` alone. `mark` and the unsent-create guards read
    /// that entry, its own create intent, the sequence and the restriction, and nothing else.
    fn step_entry(
        &self,
        at: usize,
        params: lean::Params,
        event: impl FnOnce(lean::Identity) -> lean::Event,
    ) -> lean::Journal {
        let identity = &self.entries[at].identity;
        let mut table = SeedTable(vec![self.seed.as_str()]);
        table.intern(&identity.seed);
        let mut world = encode_world(self, &table, &self.entries[at..=at], None);
        let id = world.journal.entries[0].id;
        if self.create_intents.contains(identity) {
            world.journal.create_intents.push(id);
        }
        lean::step(params, &world, &event(id)).journal
    }
}

impl Family {
    fn to_lean(self) -> lean::Family {
        match self {
            Family::Machines => lean::Family::Machine,
            Family::Passes => lean::Family::Pass,
            Family::Handoffs => lean::Family::Handoff,
        }
    }

    fn from_lean(family: lean::Family) -> Self {
        match family {
            lean::Family::Machine => Family::Machines,
            lean::Family::Pass => Family::Passes,
            lean::Family::Handoff => Family::Handoffs,
        }
    }
}

impl Status {
    fn to_lean(self) -> lean::Status {
        match self {
            Status::Reserved => lean::Status::Reserved,
            Status::Created => lean::Status::Created,
            Status::Failed => lean::Status::Failed,
            Status::Destroyed => lean::Status::Destroyed,
        }
    }

    fn from_lean(status: lean::Status) -> Self {
        match status {
            lean::Status::Reserved => Status::Reserved,
            lean::Status::Created => Status::Created,
            lean::Status::Failed => Status::Failed,
            lean::Status::Destroyed => Status::Destroyed,
        }
    }
}

impl Completion {
    fn to_lean(self) -> lean::Completion {
        match self {
            Completion::FullReentry => lean::Completion::FullReentry,
            Completion::Skipped => lean::Completion::Skipped,
        }
    }

    fn from_lean(completion: lean::Completion) -> Self {
        match completion {
            lean::Completion::FullReentry => Completion::FullReentry,
            lean::Completion::Skipped => Completion::Skipped,
        }
    }
}

/// Deterministic per-call bijection between opaque seed identifiers and Lean `epoch : Nat`.
struct SeedTable<'a>(Vec<&'a str>);

impl<'a> SeedTable<'a> {
    fn from_metadata(meta: &'a Metadata) -> Self {
        let mut table = Self(Vec::new());
        table.extend_from_metadata(meta);
        table
    }

    fn extend_from_metadata(&mut self, meta: &'a Metadata) {
        for entry in &meta.entries {
            self.intern(&entry.identity.seed);
        }
        let failed = meta.failures.iter().map(|f| &f.identity);
        for identity in meta.create_intents.iter().chain(failed) {
            self.intern(&identity.seed);
        }
        self.intern(&meta.seed);
    }

    fn intern(&mut self, seed: &'a str) -> u32 {
        if let Some(epoch) = self.lookup(seed) {
            return epoch;
        }
        assert!(
            self.0.len() < u32::MAX as usize,
            "seed table cardinality exceeds u32::MAX"
        );
        let epoch = self.0.len() as u32;
        self.0.push(seed);
        epoch
    }

    fn lookup(&self, seed: &str) -> Option<u32> {
        self.0.iter().position(|s| *s == seed).map(|i| i as u32)
    }

    fn epoch(&self, seed: &str) -> u32 {
        self.lookup(seed).expect("seed present in SeedTable")
    }

    fn encode(&self, identity: &Identity) -> lean::Identity {
        lean::Identity {
            epoch: self.epoch(&identity.seed),
            version: identity.derivation_version,
            family: identity.family.to_lean(),
            index: identity.index,
        }
    }

    fn decode(&self, id: &lean::Identity) -> Identity {
        Identity {
            seed: self.0[id.epoch as usize].to_string(),
            derivation_version: id.version,
            family: Family::from_lean(id.family),
            index: id.index,
        }
    }

    fn len_u32(&self) -> u32 {
        u32::try_from(self.0.len()).expect("seed table cardinality exceeds u32::MAX")
    }
}

/// `meta`'s journal with `entries` (oldest first) as its history.
fn encode_journal(meta: &Metadata, table: &SeedTable<'_>, entries: &[Entry]) -> lean::Journal {
    lean::Journal {
        epoch: table.epoch(&meta.seed),
        version: meta.derivation_version,
        next: lean::Next {
            machine: meta.next_unused.machines,
            pass: meta.next_unused.passes,
            handoff: meta.next_unused.handoffs,
        },
        // `Metadata::entries` is oldest-first; `Allocation.lean` keeps newest-first.
        entries: entries
            .iter()
            .rev()
            .map(|e| lean::Entry {
                id: table.encode(&e.identity),
                status: e.status.to_lean(),
            })
            .collect(),
        restored: meta.restored_from_import,
        ceremony: meta.seed_backup.map(Completion::to_lean),
        create_intents: Vec::new(),
        // Entry, predecessor and machine associations live in the setup records, not here.
        mappings: Vec::new(),
        sequence: meta.lean_sequence(),
        failures: Vec::new(),
    }
}

/// `meta`'s whole journal, its local create history included.
fn encode_history(meta: &Metadata, table: &SeedTable<'_>) -> lean::Journal {
    let failure = |f: &FailureProof| lean::Failure {
        id: table.encode(&f.identity),
        checked_sequence: u32::try_from(f.checked_sequence)
            .expect("an admitted proof names a sequence of this history"),
    };
    lean::Journal {
        create_intents: (meta.create_intents.iter().rev())
            .map(|i| table.encode(i))
            .collect(),
        failures: meta.failures.iter().rev().map(failure).collect(),
        ..encode_journal(meta, table, &meta.entries)
    }
}

fn encode_world(
    meta: &Metadata,
    table: &SeedTable<'_>,
    entries: &[Entry],
    sheet: Option<lean::Journal>,
) -> lean::World {
    lean::World {
        journal: encode_journal(meta, table, entries),
        sheet,
        next_seed: table.len_u32(),
        issued: Vec::new(),
        pending: Vec::new(),
        sent: Vec::new(),
    }
}

fn decode_next(next: lean::Next) -> NextUnused {
    NextUnused {
        machines: next.machine,
        passes: next.pass,
        handoffs: next.handoff,
    }
}

fn decode_entry(e: &lean::Entry, table: &SeedTable<'_>) -> Entry {
    Entry {
        identity: table.decode(&e.id),
        status: Status::from_lean(e.status),
    }
}

fn decode_journal(
    journal: &lean::Journal,
    table: &SeedTable<'_>,
    paid_pass: Option<Box<PaidPass>>,
) -> Metadata {
    Metadata {
        paid_pass,
        seed: table.0[journal.epoch as usize].to_string(),
        derivation_version: journal.version,
        next_unused: decode_next(journal.next),
        // Restore oldest-first ordering for OPFS/JSON serialization compatibility.
        entries: (journal.entries.iter().rev())
            .map(|e| decode_entry(e, table))
            .collect(),
        restored_from_import: journal.restored,
        seed_backup: journal.ceremony.map(Completion::from_lean),
        create_intents: (journal.create_intents.iter().rev())
            .map(|id| table.decode(id))
            .collect(),
        failures: (journal.failures.iter().rev())
            .map(|f| FailureProof {
                identity: table.decode(&f.id),
                checked_sequence: f.checked_sequence.into(),
            })
            .collect(),
    }
}

/// The core's own tests: `STA-22b`'s counters, tombstones, exhaustion and restriction. The store's
/// journaling of it is tested in `src/store.rs`, the companion comparison in `comparison`, and
/// native Lean parity in `tau-web-lean`.
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod tests {
    use super::*;
    use crate::seed::{MAX_INDEX, Seed};

    fn recorded(seed: String) -> Metadata {
        let mut core = Metadata::new(seed.clone());
        core.apply(&Event::SeedBackup {
            seed,
            completion: Completion::FullReentry,
        })
        .unwrap();
        core
    }

    #[test]
    fn each_family_needs_its_current_seeds_ceremony_record() {
        let mut core = Metadata::new("s".into());
        let before = core.clone();
        for family in Family::ALL {
            assert_eq!(core.issue(family), Err(Refusal::BackupMissing));
            assert_eq!(
                core.apply(&Event::Reserve(Identity {
                    seed: "s".into(),
                    derivation_version: VERSION,
                    family,
                    index: 0,
                })),
                Err(Refusal::BackupMissing)
            );
            assert_eq!(core, before);
        }
        assert_eq!(
            core.apply(&Event::SeedBackup {
                seed: "other".into(),
                completion: Completion::Skipped,
            }),
            Err(Refusal::WrongSeed)
        );
        assert_eq!(core, before);
        for completion in [Completion::FullReentry, Completion::Skipped] {
            core.apply(&Event::SeedBackup {
                seed: "s".into(),
                completion,
            })
            .unwrap();
            assert_eq!(core.seed_backup(), Some(completion));
            for family in Family::ALL {
                reserve(&mut core, family).unwrap();
            }
        }
    }

    #[test]
    fn restore_copies_the_record_and_every_import_refuses_allocation() {
        for completion in [
            None,
            Some(Completion::FullReentry),
            Some(Completion::Skipped),
        ] {
            let mut original = Metadata::new("s".into());
            if let Some(completion) = completion {
                original
                    .apply(&Event::SeedBackup {
                        seed: "s".into(),
                        completion,
                    })
                    .unwrap();
            }
            let export = original.export();
            let mut core = Metadata::new("other".into());
            core.apply(&Event::Restore(export)).unwrap();
            assert_eq!(core.seed_backup(), completion);
            assert!(!core.seed_backup_owed());
            for family in Family::ALL {
                assert_eq!(reserve(&mut core, family), Err(Refusal::Restored));
            }
            // A completion can be recorded after Restore, but cannot lift the import bar.
            core.apply(&Event::SeedBackup {
                seed: "s".into(),
                completion: Completion::Skipped,
            })
            .unwrap();
            for family in Family::ALL {
                assert_eq!(reserve(&mut core, family), Err(Refusal::Restored));
            }
        }
    }

    /// `STA-22b`'s keyless import checks: the seed identifier, unique identities and counters
    /// above every listed index. Metadata the core itself produced always passes.
    #[test]
    fn import_checks_the_seed_unique_indices_and_counters() {
        let seed = "seed-a".to_string();
        let mut core = recorded(seed.clone());
        for family in [Family::Machines, Family::Machines, Family::Passes] {
            let identity = core.issue(family).unwrap();
            core.apply(&Event::Reserve(identity)).unwrap();
        }
        let export = core.export();
        assert_eq!(export.check_import(&seed), Ok(()));
        assert_eq!(export.check_import("seed-b"), Err(ImportRefusal::WrongSeed));
        let edited = |edit: &dyn Fn(&mut Metadata)| {
            let mut changed = export.clone();
            edit(&mut changed);
            changed.check_import(&seed)
        };
        assert_eq!(
            edited(&|m| m.entries[1].identity.index = 0),
            Err(ImportRefusal::Duplicate(Family::Machines, 0))
        );
        assert_eq!(
            edited(&|m| m.next_unused.machines = 1),
            Err(ImportRefusal::Counter(Family::Machines))
        );
        assert_eq!(
            edited(&|m| m.next_unused.handoffs = MAX_INDEX + 2),
            Err(ImportRefusal::Counter(Family::Handoffs))
        );
        assert_eq!(
            edited(&|m| m.entries[2].identity.derivation_version = 2),
            Err(ImportRefusal::UnknownVersion(2))
        );
        // A counter at 2^31 is a family with no index left, and still imports.
        assert_eq!(edited(&|m| m.next_unused.handoffs = MAX_INDEX + 1), Ok(()));
        // What passed is what Restore applies, and the restriction follows.
        let mut restored = Metadata::new(seed.clone());
        restored.apply(&Event::Restore(export.clone())).unwrap();
        assert_eq!(restored.entries(), export.entries());
        assert_eq!(restored.issue(Family::Machines), Err(Refusal::Restored));
    }

    #[test]
    fn replace_clears_the_record_and_generation_is_never_gated() {
        for completion in [
            None,
            Some(Completion::FullReentry),
            Some(Completion::Skipped),
        ] {
            let mut core = Metadata::new("s".into());
            if let Some(completion) = completion {
                core.apply(&Event::SeedBackup {
                    seed: "s".into(),
                    completion,
                })
                .unwrap();
            }
            core.apply(&Event::Replace {
                seed: "fresh".into(),
            })
            .unwrap();
            assert_eq!(core.seed_backup(), None);
            assert!(core.seed_backup_owed());
            for family in Family::ALL {
                assert_eq!(reserve(&mut core, family), Err(Refusal::BackupMissing));
            }
            core.apply(&Event::SeedBackup {
                seed: "fresh".into(),
                completion: Completion::Skipped,
            })
            .unwrap();
            for family in Family::ALL {
                assert_eq!(reserve(&mut core, family).unwrap().index, 0);
            }
        }
    }

    /// The public keys of every role at `identity`: roles 0–2 for a machine, 3 for a pass, 4 for
    /// a handoff.
    pub(crate) fn keys(seed: &Seed, identity: &Identity) -> Vec<[u8; 32]> {
        let (v, i) = (identity.derivation_version, identity.index);
        match identity.family {
            Family::Machines => vec![
                seed.ssh_client_key(v, i).unwrap().public_key(),
                seed.attest_sender_key(v, i).unwrap().public_key(),
                seed.attest_recipient_key(v, i).unwrap().public_key(),
            ],
            Family::Passes => vec![seed.relay_key(v, i).unwrap().public_key()],
            Family::Handoffs => vec![seed.post_harness_credential(v, i).unwrap().public_key()],
        }
    }

    fn reserve(core: &mut Metadata, family: Family) -> Result<Identity, Refusal> {
        let identity = core.issue(family)?;
        core.apply(&Event::Reserve(identity.clone()))?;
        Ok(identity)
    }

    fn status(core: &Metadata, identity: &Identity) -> Option<Status> {
        core.entries()
            .iter()
            .find(|e| e.identity == *identity)
            .map(|e| e.status)
    }

    #[test]
    fn each_family_has_its_own_monotonic_counter() {
        let mut core = recorded("s".into());
        for expected in 0..3 {
            assert_eq!(
                reserve(&mut core, Family::Machines).unwrap().index,
                expected
            );
        }
        assert_eq!(reserve(&mut core, Family::Passes).unwrap().index, 0);
        assert_eq!(reserve(&mut core, Family::Handoffs).unwrap().index, 0);
        assert_eq!(reserve(&mut core, Family::Passes).unwrap().index, 1);
        assert_eq!(
            core.next_unused(),
            NextUnused {
                machines: 3,
                passes: 2,
                handoffs: 1
            }
        );
        assert_eq!(core.entries().len(), 6);
        assert!(core.entries().iter().all(|e| e.status == Status::Reserved
            && e.identity.seed == "s"
            && e.identity.derivation_version == VERSION));
    }

    /// `CNF-72`: no event puts a second machine at a recorded identity. A reservation must be
    /// exactly the next unused index, and an observation never revives a tombstone.
    #[test]
    fn a_recorded_identity_is_never_reserved_or_revived() {
        let mut core = recorded("s".into());
        let first = reserve(&mut core, Family::Machines).unwrap();
        let before = core.clone();
        for crafted in [
            first.clone(),
            Identity {
                index: 2,
                ..first.clone()
            },
            Identity {
                seed: "other".into(),
                index: 1,
                ..first.clone()
            },
        ] {
            assert_eq!(
                core.apply(&Event::Reserve(crafted.clone())),
                Err(Refusal::NotNext(crafted))
            );
            assert_eq!(core, before);
        }
        // Created once; a second creation changes nothing.
        core.apply(&Event::Created(first.clone())).unwrap();
        let created = core.clone();
        assert!(core.apply(&Event::Created(first.clone())).is_err());
        assert!(core.apply(&Event::Failed(first.clone())).is_err());
        assert_eq!(core, created);
        // Destroyed: a tombstone. Neither observation revives it.
        core.apply(&Event::Destroyed(first.clone())).unwrap();
        let destroyed = core.clone();
        for event in [
            Event::Created(first.clone()),
            Event::Failed(first.clone()),
            Event::Destroyed(first.clone()),
        ] {
            assert_eq!(
                core.apply(&event),
                Err(Refusal::Inapplicable(first.clone()))
            );
            assert_eq!(core, destroyed);
        }
        // A failed reservation: a tombstone that no creation revives.
        let second = reserve(&mut core, Family::Machines).unwrap();
        core.apply(&Event::Failed(second.clone())).unwrap();
        let failed = core.clone();
        assert!(core.apply(&Event::Created(second.clone())).is_err());
        assert!(core.apply(&Event::Destroyed(second.clone())).is_err());
        assert_eq!(core, failed);
        assert_eq!(status(&core, &second), Some(Status::Failed));
        // An observation of an identity never reserved changes nothing.
        let never = Identity {
            index: 9,
            ..first.clone()
        };
        assert!(core.apply(&Event::Created(never)).is_err());
        assert_eq!(core, failed);
    }

    fn proof(identity: &Identity, checked_sequence: u64) -> Event {
        Event::FailUnsent(FailureProof {
            identity: identity.clone(),
            checked_sequence,
        })
    }

    /// `STA-22b`: Failed needs the writer's proof against the current sequence, from a reserved
    /// allocation under the current, non-imported seed whose create was never possibly sent, and
    /// the create intent is fenced once the allocation is Failed.
    #[test]
    fn failed_needs_local_proof_and_fences_a_later_create() {
        let mut core = recorded("s".into());
        let first = reserve(&mut core, Family::Machines).unwrap();
        let second = reserve(&mut core, Family::Machines).unwrap();
        assert_eq!(core.sequence(), 2);
        let before = core.clone();
        // A stale sequence, an identity never reserved and another seed's prove nothing.
        for event in [
            proof(&first, 1),
            proof(
                &Identity {
                    index: 7,
                    ..first.clone()
                },
                2,
            ),
            proof(
                &Identity {
                    seed: "other".into(),
                    ..first.clone()
                },
                2,
            ),
        ] {
            assert!(matches!(core.apply(&event), Err(Refusal::Unproven(_))));
            assert_eq!(core, before);
        }
        // A possibly sent create is never proved unsent.
        core.apply(&Event::CreateIntent(second.clone())).unwrap();
        assert_eq!(core.create_intents(), std::slice::from_ref(&second));
        assert_eq!(
            core.apply(&Event::CreateIntent(second.clone())),
            Err(Refusal::Fenced(second.clone()))
        );
        assert!(core.apply(&proof(&second, 3)).is_err());
        // The proof admits Failed, keeps the index consumed and fences a later create.
        core.apply(&proof(&first, 3)).unwrap();
        assert_eq!(status(&core, &first), Some(Status::Failed));
        assert_eq!(core.sequence(), 4);
        assert_eq!(
            core.failures(),
            [FailureProof {
                identity: first.clone(),
                checked_sequence: 3
            }]
        );
        assert_eq!(
            core.apply(&Event::CreateIntent(first.clone())),
            Err(Refusal::Fenced(first.clone()))
        );
        assert_eq!(reserve(&mut core, Family::Machines).unwrap().index, 2);
        // The export leaves the local history out, and Restore never brings it back.
        let export = core.export();
        assert!(export.create_intents().is_empty() && export.failures().is_empty());
        let mut restored = Metadata::new("s".into());
        restored.apply(&Event::Restore(core.clone())).unwrap();
        assert!(restored.create_intents().is_empty() && restored.failures().is_empty());
        // An imported seed proves nothing, even for an allocation it lists as reserved.
        let mut imported = recorded("t".into());
        let held = reserve(&mut imported, Family::Machines).unwrap();
        let mut copy = Metadata::new("t".into());
        copy.apply(&Event::Restore(imported.export())).unwrap();
        assert!(copy.apply(&proof(&held, copy.sequence())).is_err());
        // After a Replace, the old seed's allocation proves nothing either.
        copy.apply(&Event::Replace { seed: "u".into() }).unwrap();
        assert!(copy.apply(&proof(&held, copy.sequence())).is_err());
    }

    /// `STA-22b`: a failed or destroyed allocation keeps its index for ever.
    #[test]
    fn a_tombstoned_index_is_never_issued_again() {
        let mut core = recorded("s".into());
        let failed = reserve(&mut core, Family::Machines).unwrap();
        core.apply(&Event::Failed(failed.clone())).unwrap();
        let destroyed = reserve(&mut core, Family::Machines).unwrap();
        core.apply(&Event::Created(destroyed.clone())).unwrap();
        core.apply(&Event::Destroyed(destroyed.clone())).unwrap();
        let next = reserve(&mut core, Family::Machines).unwrap();
        assert_eq!((failed.index, destroyed.index, next.index), (0, 1, 2));
        assert_eq!(core.issue(Family::Machines).unwrap().index, 3);
    }

    /// A deserialized or replayed journal can hold one identity twice; an observation reads and
    /// moves the oldest entry alone.
    #[test]
    fn an_observation_of_a_duplicated_identity_moves_the_oldest_entry_alone() {
        let mut core = recorded("s".into());
        let id = reserve(&mut core, Family::Machines).unwrap();
        core.apply(&Event::Created(id.clone())).unwrap();
        core.entries.push(Entry {
            identity: id.clone(),
            status: Status::Reserved,
        });
        let before = core.clone();
        for event in [Event::Created(id.clone()), Event::Failed(id.clone())] {
            assert_eq!(core.apply(&event), Err(Refusal::Inapplicable(id.clone())));
            assert_eq!(core, before);
        }
        core.apply(&Event::Destroyed(id.clone())).unwrap();
        let statuses: Vec<_> = core.entries().iter().map(|e| e.status).collect();
        assert_eq!(statuses, [Status::Destroyed, Status::Reserved]);
    }

    #[test]
    fn a_family_at_2_to_the_31_minus_1_issues_it_then_refuses_and_never_wraps() {
        let mut core = recorded("s".into());
        core.next_unused.passes = MAX_INDEX;
        assert_eq!(reserve(&mut core, Family::Passes).unwrap().index, MAX_INDEX);
        assert_eq!(core.next_unused().passes, 1 << 31);
        let exhausted = core.clone();
        assert_eq!(
            reserve(&mut core, Family::Passes),
            Err(Refusal::Exhausted(Family::Passes))
        );
        let past = Identity {
            seed: "s".into(),
            derivation_version: VERSION,
            family: Family::Passes,
            index: 1 << 31,
        };
        assert!(core.apply(&Event::Reserve(past)).is_err());
        let wrapped = Identity {
            seed: "s".into(),
            derivation_version: VERSION,
            family: Family::Passes,
            index: 0,
        };
        assert!(core.apply(&Event::Reserve(wrapped)).is_err());
        assert_eq!(core, exhausted);
        assert_eq!(reserve(&mut core, Family::Machines).unwrap().index, 0);
    }

    #[test]
    fn an_unknown_derivation_version_is_refused() {
        let mut core = recorded("s".into());
        let mut identity = core.issue(Family::Handoffs).unwrap();
        identity.derivation_version = 2;
        assert_eq!(
            core.apply(&Event::Reserve(identity)),
            Err(Refusal::UnknownVersion(2))
        );
        let mut export = core.export();
        export.derivation_version = 2;
        assert_eq!(
            core.apply(&Event::Restore(export)),
            Err(Refusal::UnknownVersion(2))
        );
        assert_eq!(core, recorded("s".into()));
    }

    /// Criterion 3 on the core (`STA-22b`, `STA-17`'s Restore): the seed's mnemonic imported after
    /// the store is gone, with the core's own export. Durable import is twr-ggw.27's.
    #[test]
    fn a_seed_imported_after_loss_restores_the_listed_identities_and_allocates_none() {
        let seed = Seed::generate().unwrap();
        let mut core = recorded(seed.id());
        let machine = reserve(&mut core, Family::Machines).unwrap();
        let failed = reserve(&mut core, Family::Machines).unwrap();
        let pass = reserve(&mut core, Family::Passes).unwrap();
        let handoff = reserve(&mut core, Family::Handoffs).unwrap();
        core.apply(&Event::Created(machine.clone())).unwrap();
        core.apply(&Event::Failed(failed.clone())).unwrap();
        core.apply(&Event::Created(pass.clone())).unwrap();
        let export = core.export();
        let listed = |seed: &Seed| -> Vec<_> {
            export
                .entries()
                .iter()
                .map(|e| keys(seed, &e.identity))
                .collect()
        };
        let before = listed(&seed);
        let phrase = seed.phrase();
        // The journal is lost: from here on, only the mnemonic and the export are used.

        let imported = Seed::import(&phrase).unwrap();
        let mut restored = Metadata::new(imported.id());
        restored.apply(&Event::Restore(export.clone())).unwrap();
        assert_eq!(restored.seed(), imported.id());
        assert_eq!(
            restored.entries(),
            export.entries(),
            "every listed identity"
        );
        assert_eq!(status(&restored, &machine), Some(Status::Created));
        assert_eq!(status(&restored, &failed), Some(Status::Failed));
        assert_eq!(status(&restored, &handoff), Some(Status::Reserved));
        assert_eq!(
            listed(&imported),
            before,
            "each listed identity's keys re-derive"
        );
        assert!(restored.restored_from_import());
        let refused_everywhere = |core: &mut Metadata| {
            let before = core.clone();
            for family in Family::ALL {
                assert_eq!(core.issue(family), Err(Refusal::Restored), "{family:?}");
                let next = Identity {
                    seed: core.seed().into(),
                    derivation_version: VERSION,
                    family,
                    index: core.next_unused().get(family),
                };
                assert_eq!(core.apply(&Event::Reserve(next)), Err(Refusal::Restored));
            }
            assert_eq!(*core, before);
        };
        refused_everywhere(&mut restored);
        // Observations and exports leave the restriction in place.
        restored.apply(&Event::Created(handoff.clone())).unwrap();
        restored.apply(&Event::Destroyed(machine.clone())).unwrap();
        let again = restored.export();
        assert!(again.restored_from_import());
        refused_everywhere(&mut restored);
        restored.apply(&Event::Restore(again)).unwrap();
        refused_everywhere(&mut restored);

        // Only Replace with a fresh seed allocates again, and the old entries are retained.
        let old = restored.entries().to_vec();
        assert_eq!(
            restored.apply(&Event::Replace {
                seed: imported.id()
            }),
            Err(Refusal::NotFresh)
        );
        refused_everywhere(&mut restored);
        let fresh = Seed::generate().unwrap();
        restored
            .apply(&Event::Replace { seed: fresh.id() })
            .unwrap();
        assert!(!restored.restored_from_import());
        assert_eq!(restored.entries(), old);
        restored
            .apply(&Event::SeedBackup {
                seed: fresh.id(),
                completion: Completion::FullReentry,
            })
            .unwrap();
        for family in Family::ALL {
            let identity = reserve(&mut restored, family).unwrap();
            assert_eq!((identity.seed.as_str(), identity.index), (&*fresh.id(), 0));
        }
    }
}
