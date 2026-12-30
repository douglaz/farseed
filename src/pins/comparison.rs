//! Pins companion comparison, read at run time from the pinned tree and never compiled in
//! (ADR-0032). Named traces that keep every production rule run on a real [`Store`], where a
//! restart is an unlock and a failed append a failed write. The enumeration, and the traces that
//! turn a guard off, run on the [`Book`] that store holds. SEC-11 leaves CHN-R5a's
//! certificate admission and its provenance outside the companion's source vocabulary.
use super::*;
use crate::allocation::Family;
use crate::credential::{LocalPassphrase, WrappingKey};
use crate::store::pins::Refused;
use crate::store::{self, Fault, Kdf, MemoryStorage, Salt, Store, block_on};
use base64::Engine;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

const FILE: &str = "spec/docs/design/pins-witnesses-v7.json";

macro_rules! guards {
    ($($name:literal => $field:ident),+ $(,)?) => {
        const GUARDS: &[&str] = &[$($name),+];

        fn guard<'a>(p: &'a mut Params, name: &str) -> Result<&'a mut bool, String> {
            // Exhaustive on purpose: a new guard must be named here too.
            let Params { $($field),+ } = p;
            match name {
                $($name => Ok($field),)+
                _ => Err(format!("assumptions: unknown guard `{name}`")),
            }
        }
    };
}

guards! {
    "sourceAdmitsPin" => source_admits_pin,
    "attestAuthorMatches" => attest_author_matches,
    "attestSingleUse" => attest_single_use,
    "attestDurable" => attest_durable,
    "attestFirstContact" => attest_first_contact,
    "publishedComplete" => published_complete,
    "publishedFresh" => published_fresh,
    "publishedWithin" => published_within,
    "reinstallRetiresPin" => reinstall_retires_pin,
    "installedFirstContact" => installed_first_contact,
    "readyAfterReinstallFresh" => ready_after_reinstall_fresh,
    "restoreBeforeContact" => restore_before_contact,
    "restoreReadAuthorized" => restore_read_authorized,
    "restoreSavedPin" => restore_saved_pin,
    "restoreEvidenceDurable" => restore_evidence_durable,
}

/// The assumptions that are prose: what the companion leaves outside.
const PROSE: &[&str] = &[
    "journalAppend",
    "publication",
    "sealAuthor",
    "senderAssociation",
    "window",
];

struct FixtureKdf;
impl Kdf for FixtureKdf {
    async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
        Ok(WrappingKey([19; 32]))
    }
}

fn pass() -> LocalPassphrase {
    LocalPassphrase::new(b"pins comparison fixture passphrase".to_vec())
}

fn array(value: &Value) -> Result<&Vec<Value>, String> {
    value
        .as_array()
        .ok_or_else(|| format!("not an array: {value}"))
}

fn uint(value: &Value) -> Result<u64, String> {
    value
        .as_u64()
        .ok_or_else(|| format!("not an ordinal: {value}"))
}

fn text(value: &Value) -> Result<&str, String> {
    value
        .as_str()
        .ok_or_else(|| format!("not a string: {value}"))
}

fn flag(value: &Value) -> Result<bool, String> {
    value
        .as_bool()
        .ok_or_else(|| format!("not a boolean: {value}"))
}

fn machine(entry: u64) -> String {
    format!("entry-{entry}")
}

fn entry(machine: &str) -> u64 {
    let number = machine.strip_prefix("entry-");
    number.and_then(|n| n.parse().ok()).expect("an entry name")
}

fn system(name: &str) -> Result<System, String> {
    match name {
        "rescue" => Ok(System::Rescue),
        "installed" => Ok(System::Installed),
        _ => Err(format!("unknown system `{name}`")),
    }
}

fn system_name(system: System) -> &'static str {
    match system {
        System::Rescue => "rescue",
        System::Installed => "installed",
    }
}

fn halt_name(halt: Halt) -> &'static str {
    match halt {
        Halt::NoPin => "no_pin",
        Halt::Mismatch => "mismatch",
        Halt::ConfirmsReset => "confirms_reset",
    }
}

/// The fingerprint texts standing for the file's ordinals, both ways.
#[derive(Default)]
struct Names(BTreeMap<String, u64>);

impl Names {
    fn key(&mut self, ordinal: u64) -> String {
        let digest = Sha256::digest(format!("fingerprint {ordinal}"));
        let encoded = base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest);
        let name = format!("SHA256:{encoded}");
        self.0.insert(name.clone(), ordinal);
        name
    }

    fn keys(&mut self, value: &Value) -> Result<Vec<String>, String> {
        array(value)?
            .iter()
            .map(|k| Ok(self.key(uint(k)?)))
            .collect()
    }

    fn some_keys(&mut self, value: &Value) -> Result<Option<Vec<String>>, String> {
        if value.is_null() {
            return Ok(None);
        }
        self.keys(value).map(Some)
    }
}

/// One event of the file: what the adapter is given, and the restart it is not.
enum Step {
    Restart,
    Event {
        event: Event,
        durable: bool,
        /// The entry whose planted sender an introduction's author is.
        author: Option<u64>,
    },
}

/// Reads an event and requires the file to hold exactly its members, provenance included.
fn parse_event(names: &mut Names, value: &Value) -> Result<Step, String> {
    let kind = text(&value["kind"])?;
    if kind == "restart" {
        let expected = json!({"kind": kind, "provenance": "crash"});
        return if *value == expected {
            Ok(Step::Restart)
        } else {
            Err(format!("event: expected {expected}, got {value}"))
        };
    }
    let ordinal = uint(&value["entry"])?;
    let machine = machine(ordinal);
    let mut expected = json!({"kind": kind, "entry": ordinal});
    let mut also = |key: &str, value: Value| expected[key] = value;
    let mut per = || match text(&value["per"])? {
        "machine" => {
            also("per", "machine".into());
            Ok(Per::Machine)
        }
        "boot" => {
            let boot = uint(&value["boot"])?;
            also("per", "boot".into());
            also("boot", boot.into());
            Ok(Per::Boot(boot))
        }
        other => Err(format!("unknown pin scope `{other}`")),
    };
    let (mut durable, mut author) = (true, None);
    let (event, provenance, source) = match kind {
        "reset" => {
            let into = system(text(&value["into"])?)?;
            also("into", system_name(into).into());
            (Event::Reset { machine, into }, "operator act", None)
        }
        "rescue_last" => {
            let keys = names.some_keys(&value["keys"])?;
            let event = Event::RescueLast { machine, keys };
            (event, "adapter observation", Some("rescue_last"))
        }
        "ready_to_reset" => {
            let keys = names.keys(&value["keys"])?;
            let event = Event::ReadyToReset { machine, keys };
            (event, "adapter observation", Some("ready_to_reset"))
        }
        "attest" => {
            let per = per()?;
            let by = uint(&value["author"])?;
            also("author", by.into());
            author = Some(by);
            let event = Event::Attest {
                machine,
                per,
                keys: names.keys(&value["keys"])?,
                author: String::new(),
            };
            (event, "adapter observation", Some("attest"))
        }
        "published" => {
            let per = per()?;
            let keys = names.keys(&value["keys"])?;
            let event = Event::Published { machine, per, keys };
            (event, "adapter observation", Some("published"))
        }
        "reinstall" => (Event::Reinstall { machine }, "operator act", None),
        "restore" => (Event::Restore { machine }, "import or restore", None),
        "verify" => {
            let authorized = flag(&value["authorized"])?;
            also("authorized", authorized.into());
            let event = Event::Verify {
                machine,
                keys: names.some_keys(&value["keys"])?,
                authorized,
            };
            (event, "adapter observation", None)
        }
        "claim" => {
            let per = per()?;
            let keys = names.keys(&value["keys"])?;
            let event = Event::Claim { machine, per, keys };
            (event, "model request", Some("model_text"))
        }
        "connect" => {
            let (system, presents) = (system(text(&value["system"])?)?, uint(&value["presents"])?);
            also("system", system_name(system).into());
            also("presents", presents.into());
            let event = Event::Connect {
                machine,
                system,
                key: names.key(presents),
            };
            (event, "adapter observation", None)
        }
        other => return Err(format!("event: unknown kind `{other}`")),
    };
    also("provenance", provenance.into());
    if let Some(source) = source {
        also("source", source.into());
    }
    if value.get("keys").is_some() && kind != "connect" {
        also("keys", value["keys"].clone());
    }
    if matches!(kind, "attest" | "verify") {
        durable = flag(&value["append"]["durable"])?;
        let append = json!({"durable": durable, "provenance": "storage outcome of an append"});
        also("append", append);
    }
    if *value != expected {
        return Err(format!("event: expected {expected}, got {value}"));
    }
    Ok(Step::Event {
        event,
        durable,
        author,
    })
}

/// What a trace runs on.
enum Subject {
    Book { book: Box<Book>, p: Params },
    Store(Box<Store<MemoryStorage>>),
}

impl Subject {
    fn store() -> Result<Subject, String> {
        let created = block_on(store::create(MemoryStorage::default(), &FixtureKdf, pass()));
        let mut store = created.map_err(|e| format!("create: {e:?}"))?;
        block_on(store.seed_backup(crate::allocation::Completion::Skipped))?;
        let mut entries = crate::dispatch::fixture_setup();
        entries[0].machine = machine(1);
        entries[1].machine = machine(2);
        block_on(store.approve_setup(entries))?;
        Ok(Subject::Store(Box::new(store)))
    }

    fn book(&self) -> &Book {
        match self {
            Subject::Book { book, .. } => book,
            Subject::Store(store) => store.host_pins(),
        }
    }

    fn params(&self) -> Params {
        match self {
            Subject::Book { p, .. } => *p,
            Subject::Store(_) => lean::current_params(),
        }
    }

    fn restart(&mut self) -> Result<(), String> {
        match self {
            Subject::Book { book, .. } => **book = book.restarted(),
            Subject::Store(store) => {
                let files = MemoryStorage::with_files(store.storage().files());
                **store = block_on(store::unlock(files, &FixtureKdf, pass()))?;
            }
        }
        Ok(())
    }

    /// Runs one event; a handshake answers.
    fn step(
        &mut self,
        mut event: Event,
        durable: bool,
        author: Option<u64>,
    ) -> Result<Option<Result<(), Halt>>, String> {
        match self {
            Subject::Book { book, p } => {
                let planted = |identity: &Identity| Some(format!("{:064x}", identity.index));
                let named = [Some(entry(event.machine())), author];
                for ordinal in named.into_iter().flatten() {
                    let identity = Identity {
                        seed: "witness".into(),
                        derivation_version: 1,
                        family: Family::Machines,
                        index: ordinal as u32,
                    };
                    book.enroll(&machine(ordinal), &identity);
                }
                if let (Event::Attest { author, .. }, Some(by)) = (&mut event, author) {
                    *author = format!("{by:064x}");
                }
                let answer = match &event {
                    Event::Connect {
                        machine,
                        system,
                        key,
                    } => Some(book.check(machine, *system, key)),
                    _ => None,
                };
                **book = book.step(*p, &event, durable, &planted)?;
                Ok(answer)
            }
            Subject::Store(store) => {
                if let (Event::Attest { author, .. }, Some(by)) = (&mut event, author) {
                    let approved = &store.dispatch().approved_entries[&machine(by)];
                    let planted = store.planted_sender(&approved.approved.identity);
                    *author = planted.ok_or("no planted sender")?;
                }
                if let Event::Connect {
                    machine,
                    system,
                    key,
                } = &event
                {
                    return match block_on(store.check_host_key(machine, *system, key)) {
                        Ok(()) => Ok(Some(Ok(()))),
                        Err(Refused::Halted(halt)) => Ok(Some(Err(halt))),
                        Err(Refused::Journal(why)) => Err(why),
                        Err(Refused::Introduction(why)) => Err(why.message().into()),
                    };
                }
                let records = store.records().end;
                if !durable {
                    store.storage().fault(Fault::Fail(3));
                }
                match block_on(store.observe_host_pin(event)) {
                    Ok(()) => Ok(None),
                    Err(_) if !durable && store.records().end == records => {
                        // A failed append stops this worker's writer. The handshakes it saw are
                        // compared by the traces whose appends succeed, so it reopens here.
                        self.restart()?;
                        Ok(None)
                    }
                    Err(why) => Err(why),
                }
            }
        }
    }
}

/// The book in the file's words: every list oldest first, every ordinal the file's own.
struct View<'a> {
    book: &'a Book,
    names: &'a Names,
}

impl View<'_> {
    fn entry(&self, ordinal: u64) -> u64 {
        entry(&self.book.machines[ordinal as usize].0)
    }

    fn key(&self, ordinal: u64) -> u64 {
        self.names.0[&self.book.keys[ordinal as usize]]
    }

    fn keys(&self, keys: &[u64]) -> Vec<u64> {
        keys.iter().map(|key| self.key(*key)).collect()
    }

    fn list<T>(&self, items: &[T], f: impl FnMut(&T) -> Value) -> Value {
        items.iter().rev().map(f).collect()
    }

    /// The entries anything is known about, in the companion's order.
    fn entries(&self) -> Vec<u64> {
        let k = &self.book.knowledge;
        let mut all: Vec<u64> = k.pins.iter().map(|v| v.entry).collect();
        all.extend(k.snapshot.iter().map(|v| v.0));
        all.extend(k.boot.iter().map(|v| v.0));
        all.extend(k.awaiting.iter().map(|v| v.entry));
        all.extend(k.publication_groups.iter().map(|v| v.entry));
        all.extend(k.installed_generation.iter().map(|v| v.0));
        all.extend(&k.pending_reinstall);
        all.extend(&k.pending_verification);
        all.extend(k.confirmed.iter().map(|v| v.0));
        all.extend(k.sessions.iter().map(|v| v.entry));
        all.extend(k.halts.iter().map(|v| v.entry));
        all.extend(&k.consumed);
        let mut seen = BTreeSet::new();
        all.into_iter().rev().filter(|m| seen.insert(*m)).collect()
    }

    fn pin(&self, pin: &Pin) -> Value {
        let mut value = json!({
            "entry": self.entry(pin.entry),
            "installation": pin.installation,
            "keys": self.keys(&pin.keys),
        });
        match pin.per {
            lean::Per::Machine => value["per"] = "machine".into(),
            lean::Per::Boot(boot) => {
                value["per"] = "boot".into();
                value["boot"] = boot.into();
            }
        }
        value["source"] = match pin.source {
            Source::RescueLast => "rescue_last",
            Source::ReadyToReset => "ready_to_reset",
            Source::Attest(author) => {
                value["author"] = self.entry(author).into();
                "attest"
            }
            Source::Published => "published",
            Source::ModelText => "model_text",
        }
        .into();
        value
    }

    fn knowledge(&self, planted: &Value) -> Value {
        let k = &self.book.knowledge;
        let latest = |pairs: &[(u64, u64)], m: u64| {
            let found = pairs.iter().find(|(entry, _)| *entry == m);
            found.map_or(0, |(_, value)| *value)
        };
        let entries = self.entries();
        let snapshot = entries.iter().filter_map(|m| {
            let (_, keys) = k.snapshot.iter().find(|(entry, _)| entry == m)?;
            let keys = keys.as_ref().map(|keys| self.keys(keys));
            Some(json!({"entry": self.entry(*m), "keys": keys}))
        });
        let mut installations = BTreeMap::new();
        json!({
            "consumed_introductions": self.list(&k.consumed, |m| self.entry(*m).into()),
            "planted_senders": planted,
            "pins": self.list(&k.pins, |pin| self.pin(pin)),
            "publication_groups": self.list(&k.publication_groups, |group| {
                let next = installations.entry(group.entry).or_insert(0);
                *next += 1;
                json!({
                    "entry": self.entry(group.entry),
                    "installation": *next - 1,
                    "observations": self.list(&group.observations, |o| self.keys(o).into()),
                })
            }),
            "current_installations": entries.iter().map(|m| json!({
                "entry": self.entry(*m),
                "installation": latest(&k.installed_generation, *m),
            })).collect::<Value>(),
            "pending_reinstall": self.list(&k.pending_reinstall, |m| self.entry(*m).into()),
            "pending_verification": self.list(&k.pending_verification, |m| self.entry(*m).into()),
            "snapshot": snapshot.collect::<Value>(),
            "boot": entries.iter().map(|m| json!({
                "entry": self.entry(*m),
                "boot": latest(&k.boot, *m),
            })).collect::<Value>(),
            "awaiting": self.list(&k.awaiting, |a| json!({
                "entry": self.entry(a.entry),
                "into": system_name(a.into),
                "expects": a.expect.as_ref().map(|keys| self.keys(keys)),
            })),
            "confirmed": self.list(&k.confirmed, |(m, into)| json!({
                "entry": self.entry(*m),
                "into": system_name(*into),
            })),
            "sessions": self.list(&k.sessions, |s| json!({
                "entry": self.entry(s.entry),
                "system": system_name(s.system),
                "boot": s.boot,
                "installation": s.installation,
                "presented": self.key(s.key),
                "pin": self.pin(&s.pin),
            })),
            "halts": self.list(&k.halts, |h| json!({
                "entry": self.entry(h.entry),
                "system": system_name(h.system),
                "presented": self.key(h.key),
                "reason": halt_name(h.reason),
            })),
        })
    }
}

/// Names the first member where two objects differ.
fn same(expected: &Value, actual: &Value) -> Result<(), String> {
    let (Some(expected), Some(actual)) = (expected.as_object(), actual.as_object()) else {
        return Err("not an object".into());
    };
    let members: BTreeSet<_> = expected.keys().chain(actual.keys()).collect();
    for member in members {
        let (want, got) = (expected.get(member), actual.get(member));
        if want != got {
            let show = |v: Option<&Value>| v.map_or("nothing".into(), Value::to_string);
            return Err(format!(
                "{member}: expected {}, got {}",
                show(want),
                show(got)
            ));
        }
    }
    Ok(())
}

fn assumptions(value: &Value) -> Result<Params, String> {
    let members = value.as_object().ok_or("assumptions: not an object")?;
    if members.len() != GUARDS.len() + PROSE.len() {
        return Err("assumptions: unexpected members".into());
    }
    let mut p = lean::current_params();
    for (name, value) in members {
        if PROSE.contains(&name.as_str()) {
            text(value)?;
        } else {
            *guard(&mut p, name)? = flag(value)?;
        }
    }
    Ok(p)
}

/// Runs one trace and compares every step, returning how many matched.
fn run(trace: &Value, mut subject: Subject) -> Result<usize, String> {
    let mut names = Names::default();
    let start = &trace["start"];
    let planted = &start["planted_senders"];
    for sender in array(planted)? {
        if sender["entry"] != sender["sender"] {
            return Err("start: a planted sender is not its entry's".into());
        }
    }
    // The one start that knows anything has read one rescue snapshot.
    for read in array(&start["snapshot"])? {
        let event = Event::RescueLast {
            machine: machine(uint(&read["entry"])?),
            keys: names.some_keys(&read["keys"])?,
        };
        subject.step(event, true, None)?;
    }
    let view = |subject: &Subject, names: &Names| {
        let book = subject.book();
        View { book, names }.knowledge(planted)
    };
    same(start, &view(&subject, &names)).map_err(|e| format!("start: {e}"))?;
    let steps = array(&trace["steps"])?;
    for (at, step) in steps.iter().enumerate() {
        let kind = step["event"]["kind"].as_str().unwrap_or("?");
        let name = |e: String| format!("step {} ({kind}): {e}", at + 1);
        let event = parse_event(&mut names, &step["event"]).map_err(name)?;
        let mut actual = json!({"event": step["event"]});
        match event {
            Step::Restart => {
                subject.restart().map_err(name)?;
                actual["replayed"] = true.into();
            }
            Step::Event {
                event,
                durable,
                author,
            } => {
                let before = subject.book().knowledge.pins.len();
                let machine = event.machine().to_string();
                let answer = subject.step(event, durable, author).map_err(name)?;
                let (book, p) = (subject.book(), subject.params());
                // A store reopened after a failed first append holds nothing of the machine.
                let m = book.entry(&machine).unwrap_or(u64::MAX);
                let k = &book.knowledge;
                match kind {
                    "reset" => {
                        let boot = k.boot.iter().find(|(entry, _)| *entry == m);
                        actual["boot"] = boot.map_or(0, |(_, boot)| *boot).into();
                    }
                    "restore" | "verify" => {
                        actual["verification_pending"] = k.pending_verification.contains(&m).into();
                        let retry = lean::retry_available(p, k, m);
                        if p == lean::current_params() && retry != book.retry_available(&machine) {
                            return Err(name("the book's own retry answer differs".into()));
                        }
                        actual["retry_available"] = retry.into();
                    }
                    "reinstall" => actual["pending"] = k.pending_reinstall.contains(&m).into(),
                    "connect" => match answer.ok_or("a handshake gave no answer")? {
                        Ok(()) => actual["check"] = "admitted".into(),
                        Err(halt) => {
                            actual["check"] = "halted".into();
                            actual["halt"] = halt_name(halt).into();
                        }
                    },
                    _ => {
                        actual["pinned"] = (before < k.pins.len()).into();
                        if kind == "attest" {
                            actual["consumed"] = k.consumed.contains(&m).into();
                        }
                    }
                }
            }
        }
        let knowledge = view(&subject, &names);
        same(&step["knowledge"], &knowledge).map_err(|e| name(format!("knowledge.{e}")))?;
        actual["knowledge"] = knowledge;
        same(step, &actual).map_err(name)?;
    }
    Ok(steps.len())
}

#[derive(Debug, Default)]
struct Record {
    stored: usize,
    booked: usize,
    enumerated: usize,
    steps: usize,
    /// Each admitted side, and where the refused side's rules part from it.
    pairs: Vec<(String, String)>,
}

fn label(trace: &Value) -> Result<&str, String> {
    text(&trace["declarations"][0]).map_err(|e| format!("declarations: {e}"))
}

/// Compares the whole file. `broken` turns one guard off in the adapter only, which must fail.
fn compare(bytes: &[u8], broken: Option<&str>) -> Result<Record, String> {
    let file: Value = serde_json::from_slice(bytes).map_err(|_| "not a JSON document")?;
    let head = [
        ("schema", json!(7)),
        ("module", json!("pins")),
        ("namespace", json!("TauWeb.Pins")),
    ];
    for (member, expected) in head {
        if file[member] != expected {
            return Err(format!("{member}: expected {expected}"));
        }
    }
    let bound = &file["bound"];
    let (alphabet, events) = (array(&bound["alphabet"])?, uint(&bound["events"])?);
    let (witnesses, enumeration) = (array(&file["witnesses"])?, array(&file["enumeration"])?);
    let mut record = Record::default();
    let book = |mut p: Params| -> Result<Subject, String> {
        if let Some(name) = broken {
            *guard(&mut p, name)? = false;
        }
        let book = Box::default();
        Ok(Subject::Book { book, p })
    };

    // One declaration may name several traces, but only one side of a pair.
    for trace in witnesses {
        let label = label(trace)?;
        let name = |e: String| format!("{label}, {e}");
        let p = assumptions(&trace["assumptions"]).map_err(name)?;
        let current = p == lean::current_params();
        if current && broken.is_none() {
            record.steps += run(trace, Subject::store()?).map_err(name)?;
            record.stored += 1;
        }
        record.steps += run(trace, book(p)?).map_err(name)?;
        record.booked += 1;
        let Some(pair) = trace.get("pair") else {
            continue;
        };
        let with = text(&pair["with"]).map_err(name)?;
        let mut others = witnesses.iter().filter(|other| {
            other["declarations"][0] == with
                && other["pair"]["with"] == label
                && other["pair"]["side"] != pair["side"]
        });
        let (Some(other), None) = (others.next(), others.next()) else {
            return Err(name("no one pair names it back".into()));
        };
        if pair["side"] == "admitted" {
            let refused = assumptions(&other["assumptions"]).map_err(name)?;
            match run(trace, book(refused)?) {
                Ok(_) => return Err(name("its refused side's rules admit it too".into())),
                Err(at) => record.pairs.push((label.to_string(), at)),
            }
        }
    }

    // Every sequence of the alphabet up to the bound, once each.
    let total: usize = (0..=events).map(|n| alphabet.len().pow(n as u32)).sum();
    let mut sequences = BTreeSet::new();
    for (at, trace) in enumeration.iter().enumerate() {
        let name = |e: String| format!("enumeration[{at}], {e}");
        let steps = array(&trace["steps"]).map_err(name)?;
        let sequence: Option<Vec<usize>> = steps
            .iter()
            .map(|step| alphabet.iter().position(|event| *event == step["event"]))
            .collect();
        record.steps += run(trace, book(assumptions(&trace["assumptions"])?)?).map_err(name)?;
        let sequence = sequence.filter(|s| s.len() as u64 <= events);
        let sequence = sequence.ok_or_else(|| name("outside the bound".into()))?;
        if trace["start"] != bound["start"] || !sequences.insert(sequence) {
            return Err(name("another start, or a repeated sequence".into()));
        }
    }
    if sequences.len() != total {
        return Err(format!(
            "enumeration: {} sequences, not {total}",
            sequences.len()
        ));
    }
    record.enumerated = total;
    Ok(record)
}

fn path() -> String {
    format!("{}/{FILE}", env!("CARGO_MANIFEST_DIR"))
}

fn compare_file(path: &str) -> Result<Record, String> {
    std::fs::read(path)
        .map_err(|e| e.to_string())
        .and_then(|bytes| compare(&bytes, None))
        .map_err(|e| format!("{path}: {e}"))
}

#[test]
fn the_pins_adapter_passes_the_companion_comparison() {
    let record = compare_file(&path()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!((record.booked, record.enumerated), (95, 8421));
    assert_eq!(record.pairs.len(), 20);
    assert!(record.stored >= 70, "{} traces on the store", record.stored);
    println!("pins companion comparison: passed");
    println!(
        "  compared: {} named traces, {} of them on the store too, and {} enumerated, {} steps",
        record.booked, record.stored, record.enumerated, record.steps
    );
    for (admitted, at) in &record.pairs {
        println!("  pair: {admitted} differs under its refused side's rules at {at}");
    }
    println!("  spec commit: {}", crate::SPEC_COMMIT);
}

/// `CNF-3`'s breaks, made in memory from the pinned file or in the adapter: each must fail,
/// naming the trace and the step.
mod breaks {
    use super::*;

    fn fixture() -> Value {
        serde_json::from_slice(&std::fs::read(path()).unwrap()).unwrap()
    }

    fn failure(file: &Value) -> String {
        match compare(&serde_json::to_vec(file).unwrap(), None) {
            Ok(record) => panic!("the comparison passed: {record:?}"),
            Err(why) => why,
        }
    }

    /// The first named trace on production rules with a step `wanted` accepts.
    fn find(file: &Value, wanted: impl Fn(&Value) -> bool) -> (usize, usize, String) {
        let traces = file["witnesses"].as_array().unwrap();
        let found = traces.iter().enumerate().find_map(|(at, trace)| {
            let p = assumptions(&trace["assumptions"]).unwrap();
            let steps = trace["steps"].as_array().unwrap();
            let step = steps.iter().position(&wanted)?;
            let label = label(trace).unwrap().to_string();
            (p == lean::current_params()).then_some((at, step, label))
        });
        found.unwrap()
    }

    #[test]
    fn one_expected_outcome_or_one_known_fact_changed() {
        let mut file = fixture();
        let (trace, step, name) = find(&file, |s| s["check"] == "admitted");
        let changed = &mut file["witnesses"][trace]["steps"][step];
        changed["check"] = "halted".into();
        let e = failure(&file);
        let at = format!("{name}, step {} (connect): check:", step + 1);
        assert!(e.starts_with(&at), "{e}");

        let mut file = fixture();
        let (trace, step, name) = find(&file, |s| s["consumed"] == true);
        let changed = &mut file["witnesses"][trace]["steps"][step]["knowledge"];
        changed["consumed_introductions"] = json!([]);
        let e = failure(&file);
        let at = format!(
            "{name}, step {} (attest): knowledge.consumed_introductions:",
            step + 1
        );
        assert!(e.starts_with(&at), "{e}");

        let mut file = fixture();
        file["enumeration"][30]["steps"][1]["knowledge"]["boot"][0]["boot"] = 9.into();
        let e = failure(&file);
        assert!(e.starts_with("enumeration[30], step 2 ("), "{e}");
        assert!(e.contains("knowledge.boot:"), "{e}");
    }

    #[test]
    fn the_file_empty_or_absent_or_short() {
        let e = compare(b"", None).unwrap_err();
        assert!(e.contains("not a JSON document"), "{e}");
        let absent = path().replace("-v7", "-absent");
        assert!(compare_file(&absent).unwrap_err().starts_with(&absent));
        let mut file = fixture();
        file["enumeration"].as_array_mut().unwrap().pop();
        assert!(failure(&file).contains("8420 sequences, not 8421"));
    }

    #[test]
    fn unknown_vocabulary() {
        let mut file = fixture();
        file["enumeration"][1]["steps"][0]["event"]["kind"] = "repin".into();
        let e = failure(&file);
        assert!(
            e.starts_with("enumeration[1], step 1 (repin): event: unknown kind"),
            "{e}"
        );
        let mut file = fixture();
        file["enumeration"][1]["steps"][0]["event"]["trusted"] = true.into();
        let e = failure(&file);
        assert!(e.starts_with("enumeration[1], step 1 ("), "{e}");
        let mut file = fixture();
        file["enumeration"][1]["steps"][0]["vendor"] = "x".into();
        let e = failure(&file);
        assert!(e.contains("vendor: expected \"x\", got nothing"), "{e}");
    }

    /// An adapter that ran without any one of the rules parts from a named trace.
    #[test]
    fn every_guard_missing_from_the_adapter() {
        let bytes = std::fs::read(path()).unwrap();
        for name in GUARDS {
            let e = compare(&bytes, Some(name)).expect_err(name);
            assert!(
                e.starts_with("TauWeb.Pins.") && e.contains(", step "),
                "{name}: {e}"
            );
        }
    }
}
