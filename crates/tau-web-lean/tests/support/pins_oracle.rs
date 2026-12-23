//! Replays the recorded native Lean oracle against `tau_web_lean::pins`, natively and inside
//! compiled `wasm32`. Text forms and event draws mirror `scripts/run-lean-pins-oracle.sh`.

use tau_web_lean::pins::{
    self as lean, Awaited, Check, Event, Halted, Knowledge, Params, Per, Pin, PublicationGroup,
    Session, Source, System,
};

pub const GOLDEN: &str = include_str!("../pins-oracle.txt");
pub const TRACES_PER_VARIANT: usize = 80;
const STEPS: u64 = 24;
const FNV_OFFSET: u32 = 2_166_136_261;

const ENTRIES: [u64; 3] = [1, 1 << 31, u64::MAX];
/// Four disjoint publications crossing every boundary a fingerprint ordinal can.
const POOL: [u64; 12] = [
    7,
    (1 << 31) - 1,
    1 << 31,
    (1 << 32) - 1,
    1 << 32,
    1 << 63,
    u64::MAX - 2,
    u64::MAX - 1,
    u64::MAX,
    42,
    43,
    44,
];
const SYSTEMS: [System; 2] = [System::Rescue, System::Installed];

/// The compared fields, in column order.
pub const FIELDS: [&str; 17] = [
    "consumed",
    "pins",
    "snapshot",
    "boot",
    "awaiting",
    "confirmed",
    "sessions",
    "halts",
    "publication_groups",
    "installed_generation",
    "pending_reinstall",
    "pending_verification",
    "pin_at",
    "pin_for",
    "check",
    "offers_verification",
    "retry_available",
];

fn b01(b: bool) -> &'static str {
    if b { "1" } else { "0" }
}

fn list<T>(items: impl IntoIterator<Item = T>, f: impl FnMut(T) -> String) -> String {
    let texts: Vec<String> = items.into_iter().map(f).collect();
    format!("[{}]", texts.join(","))
}

fn nats(items: &[u64]) -> String {
    list(items, u64::to_string)
}

fn opt<T>(value: Option<T>, f: impl FnOnce(T) -> String) -> String {
    value.map_or_else(|| "-".into(), f)
}

fn keys(value: &Option<Vec<u64>>) -> String {
    opt(value.as_deref(), nats)
}

fn pin(p: &Pin) -> String {
    let per = match p.per {
        Per::Boot(n) => format!("b{n}"),
        Per::Machine => "m".into(),
    };
    let source = match p.source {
        Source::RescueLast => "r".into(),
        Source::ReadyToReset => "y".into(),
        Source::Attest(author) => format!("a{author}"),
        Source::Published => "p".into(),
        Source::ModelText => "t".into(),
    };
    let (entry, set) = (p.entry, nats(&p.keys));
    format!("{entry}/{per}/{set}/{source}/{}", p.installation)
}

fn session(s: &Session) -> String {
    let (system, held) = (s.system as u8, pin(&s.pin));
    format!(
        "{}/{system}/{}/{}/{held}/{}",
        s.entry, s.boot, s.key, s.installation
    )
}

fn halted(h: &Halted) -> String {
    format!(
        "{}/{}/{}/{}",
        h.entry, h.system as u8, h.key, h.reason as u8
    )
}

fn awaited(a: &Awaited) -> String {
    format!("{}/{}/{}", a.entry, a.into as u8, keys(&a.expect))
}

fn group(g: &PublicationGroup) -> String {
    format!("{}/{}", g.entry, list(&g.observations, |o| nats(o)))
}

fn check_text(c: &Check) -> String {
    match c {
        Check::Admitted(p) => format!("A{}", pin(p)),
        Check::Halted(h) => format!("H{}", *h as u8),
    }
}

/// The whole knowledge, then every query over it.
fn fields(p: Params, k: &Knowledge) -> [String; 17] {
    let pair = |(a, b): &(u64, u64)| format!("{a}/{b}");
    [
        nats(&k.consumed),
        list(&k.pins, pin),
        list(&k.snapshot, |(m, set)| format!("{m}/{}", keys(set))),
        list(&k.boot, pair),
        list(&k.awaiting, awaited),
        list(&k.confirmed, |(m, system)| format!("{m}/{}", *system as u8)),
        list(&k.sessions, session),
        list(&k.halts, halted),
        list(&k.publication_groups, group),
        list(&k.installed_generation, pair),
        nats(&k.pending_reinstall),
        nats(&k.pending_verification),
        list(ENTRIES, |m| {
            list([Per::Machine, Per::Boot(0), Per::Boot(1)], |per| {
                opt(lean::pin_at(k, m, per).as_ref(), pin)
            })
        }),
        list(ENTRIES, |m| {
            list(SYSTEMS, |s| opt(lean::pin_for(k, m, s).as_ref(), pin))
        }),
        list(ENTRIES, |m| {
            list(SYSTEMS, |s| {
                list(POOL, |key| check_text(&lean::check(k, m, s, key)))
            })
        }),
        list(ENTRIES, |m| b01(lean::offers_verification(k, m)).into()),
        list(ENTRIES, |m| b01(lean::retry_available(p, k, m)).into()),
    ]
}

fn triple(set: usize) -> Vec<u64> {
    POOL[3 * set..][..3].to_vec()
}

/// The seeded choices, one draw each, in the oracle's order.
struct Gen(u64);

impl Gen {
    fn draw(&mut self, n: u64) -> usize {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        ((self.0 >> 33) % n) as usize
    }

    fn entry(&mut self) -> u64 {
        ENTRIES[self.draw(4).saturating_sub(1)]
    }

    /// A whole publication, or one cut short, reordered, empty, overlapping another, or the held
    /// installed set again.
    fn keys(&mut self, k: &Knowledge, m: u64) -> Vec<u64> {
        let (what, set) = (self.draw(12), self.draw(4));
        let mut whole = triple(set);
        let held = |whole| lean::pin_at(k, m, Per::Machine).map_or(whole, |pin| pin.keys);
        match what {
            0..5 => {}
            5 => whole.truncate(2),
            6 => whole.reverse(),
            7 => whole.clear(),
            8 => whole[0] = triple((set + 1) % 4)[0],
            9..11 => {
                whole = held(whole);
                whole.reverse();
            }
            _ => whole = held(whole),
        }
        whole
    }

    fn some_keys(&mut self, k: &Knowledge, m: u64) -> Option<Vec<u64>> {
        let empty = self.draw(6);
        let keys = self.keys(k, m);
        (empty != 0).then_some(keys)
    }

    fn per(&mut self) -> Per {
        let (what, boot) = (self.draw(8), self.draw(3));
        if what == 0 {
            Per::Boot(boot as u64)
        } else {
            Per::Machine
        }
    }

    fn system(&mut self) -> System {
        SYSTEMS[self.draw(2)]
    }

    fn event(&mut self, k: &Knowledge) -> Event {
        let (what, entry) = (self.draw(32), self.entry());
        match what {
            0..4 => {
                let (system, known, at) = (self.system(), self.draw(4), self.draw(12));
                let held = k.pins.iter().filter(|pin| pin.entry == entry).nth(at % 3);
                let key = held.and_then(|pin| pin.keys.get(at % 4));
                Event::Connect {
                    entry,
                    system,
                    key: if known == 0 {
                        POOL[at]
                    } else {
                        key.copied().unwrap_or(7)
                    },
                }
            }
            4..7 => Event::Reset {
                entry,
                into: self.system(),
            },
            7..11 => Event::RescueLast {
                entry,
                keys: self.some_keys(k, entry),
            },
            11..14 => Event::ReadyToReset {
                entry,
                keys: self.keys(k, entry),
            },
            14..17 => {
                let (per, keys) = (self.per(), self.keys(k, entry));
                let (other, author, kept) = (self.draw(4), self.entry(), self.draw(4));
                Event::Attest {
                    entry,
                    per,
                    keys,
                    author: if other == 0 { author } else { entry },
                    durable: kept != 0,
                }
            }
            17..21 => Event::Published {
                entry,
                per: self.per(),
                keys: self.keys(k, entry),
            },
            21..24 => Event::Reinstall { entry },
            24..26 => Event::Restore { entry },
            26..30 => Event::Verify {
                entry,
                keys: self.some_keys(k, entry),
                authorized: self.draw(4) != 0,
                durable: self.draw(3) != 0,
            },
            30 => Event::Restart,
            _ => Event::Claim {
                entry,
                per: self.per(),
                keys: self.keys(k, entry),
            },
        }
    }
}

/// A quarter of the traces begin with a confirmed rescue boot and a planned reset under way, a
/// quarter with a restored published pin awaiting revalidation, and a quarter in a new
/// installation of a machine whose introduction was used in the last one.
fn prelude(which: usize) -> Vec<Event> {
    let entry = 1;
    match which {
        0 => vec![
            Event::RescueLast { entry, keys: None },
            Event::Reset {
                entry,
                into: System::Rescue,
            },
            Event::RescueLast {
                entry,
                keys: Some(triple(1)),
            },
            Event::ReadyToReset {
                entry,
                keys: triple(0),
            },
            Event::Reset {
                entry,
                into: System::Installed,
            },
        ],
        1 => vec![
            Event::Published {
                entry,
                per: Per::Machine,
                keys: triple(0),
            },
            Event::Restore { entry },
        ],
        2 => vec![
            Event::Attest {
                entry,
                per: Per::Machine,
                keys: triple(2),
                author: entry,
                durable: true,
            },
            Event::Reinstall { entry },
        ],
        _ => Vec::new(),
    }
}

macro_rules! guards {
    ($($field:ident),+ $(,)?) => {
        /// The rules as they stand, then each guard broken alone, named by field.
        pub fn variants() -> Vec<(&'static str, Params)> {
            let current = lean::current_params();
            vec![("current", current), $((stringify!($field), Params { $field: false, ..current })),+]
        }

        fn constants(p: Params) -> String {
            // Exhaustive on purpose: a new guard must be added to the broken variants too.
            let Params { $($field),+ } = p;
            [$(b01($field)),+].concat()
        }
    };
}

guards!(
    source_admits_pin,
    attest_author_matches,
    attest_single_use,
    attest_durable,
    attest_first_contact,
    published_complete,
    published_fresh,
    published_within,
    reinstall_retires_pin,
    installed_first_contact,
    ready_after_reinstall_fresh,
    restore_before_contact,
    restore_read_authorized,
    restore_saved_pin,
    restore_evidence_durable,
);

/// Every source over both kinds of pin and every machine.
fn admits_row(p: Params) -> String {
    let mut row = format!("ADMITS|{}|", constants(p));
    let plain = [
        Source::RescueLast,
        Source::ReadyToReset,
        Source::Published,
        Source::ModelText,
    ];
    for source in plain.into_iter().chain(ENTRIES.map(Source::Attest)) {
        for per in [Per::Boot(0), Per::Machine] {
            row.extend(ENTRIES.map(|m| b01(lean::admits(p, source, per, m))));
        }
    }
    row
}

/// One machine reinstalled `count` times, each installation publishing a fresh set.
pub fn deep(base: u64, count: u64) -> Knowledge {
    let p = lean::current_params();
    (0..count).fold(lean::init(), |k, n| {
        let key = base - 3 * n;
        let k = lean::step(p, &k, &Event::Reinstall { entry: base });
        let published = Event::Published {
            entry: base,
            per: Per::Machine,
            keys: vec![key, key - 1, key - 2],
        };
        lean::step(p, &k, &published)
    })
}

fn deep_row(base: u64, count: u64) -> String {
    let k = deep(base, count);
    let last = base - 3 * (count - 1);
    // One past the largest ordinal has no `u64`, and the oracle's answer to it is a mismatch.
    let past = last.checked_add(1).map_or("H1".into(), |key| {
        check_text(&lean::check(&k, base, System::Installed, key))
    });
    format!(
        "DEEP|{base}|{count}|{}|{}|{}|{}|{past}",
        k.pins.len(),
        k.publication_groups.len(),
        opt(lean::pin_for(&k, base, System::Installed).as_ref(), pin),
        check_text(&lean::check(&k, base, System::Installed, last)),
    )
}

fn fnv(h: u32, s: &str) -> u32 {
    s.bytes()
        .chain(*b"\n")
        .fold(h, |h, b| (h ^ u32::from(b)).wrapping_mul(16_777_619))
}

/// Names the first field where two rows differ.
fn compare(id: &str, expected: &str, actual: &[String; 17]) -> Result<(), String> {
    let mut cells = expected.split('|');
    for (name, actual) in FIELDS.iter().zip(actual) {
        let expected = cells.next().unwrap_or("<missing>");
        if expected != actual {
            return Err(format!(
                "{id}: field `{name}` diverged: expected `{expected}`, got `{actual}`"
            ));
        }
    }
    match cells.next() {
        None => Ok(()),
        Some(extra) => Err(format!("{id}: unexpected trailing field `{extra}`")),
    }
}

/// Runs one trace under `p`, handing every step's event and fields to `each`.
pub fn trace(
    id: usize,
    p: Params,
    mut each: impl FnMut(u64, &Event, &[String; 17]) -> Result<(), String>,
) -> Result<[u32; 17], String> {
    let mut choices = Gen((id as u64 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut k = prelude(id / variants().len() % 4)
        .iter()
        .fold(lean::init(), |k, event| lean::step(p, &k, event));
    let mut hashes = fields(p, &k).map(|text| fnv(FNV_OFFSET, &text));
    for n in 0..STEPS {
        let event = choices.event(&k);
        k = lean::step(p, &k, &event);
        let now = fields(p, &k);
        for (h, text) in hashes.iter_mut().zip(&now) {
            *h = fnv(*h, text);
        }
        each(n, &event, &now)?;
    }
    Ok(hashes)
}

/// Compares the whole oracle, or only every `stride`-th trace; `full` adds every single step.
pub fn check(oracle: &str, full: Option<&str>, stride: usize) -> Result<usize, String> {
    let mut lines = oracle.lines();
    let mut next = |id: &str| lines.next().ok_or_else(|| format!("{id}: missing line"));
    let row = |id: &str, expected: &str, actual: String| {
        (expected == actual)
            .then_some(())
            .ok_or_else(|| format!("{id}: expected `{expected}`, got `{actual}`"))
    };
    let variants = variants();
    let constant = format!("CONST|{}", constants(variants[0].1));
    row("CONST", next("CONST")?, constant)?;
    for (variant, p) in &variants {
        let id = format!("ADMITS/{variant}");
        row(&id, next(&id)?, admits_row(*p))?;
    }
    for base in [(1 << 31) - 1, 1 << 31, (1 << 32) - 1, 1 << 32, u64::MAX] {
        for count in [1, 32, 48] {
            let id = format!("DEEP/{base}/{count}");
            row(&id, next(&id)?, deep_row(base, count))?;
        }
    }
    let mut full = full.map(str::lines);
    let mut compared = 0;
    for id in 0..variants.len() * TRACES_PER_VARIANT {
        let (variant, p) = variants[id % variants.len()];
        let name = format!("TRACE/{id}/{variant}");
        let expected = next(&name)?
            .strip_prefix(&format!("TRACE|{id}|"))
            .ok_or_else(|| format!("{name}: bad prefix"))?;
        if !id.is_multiple_of(stride) {
            continue;
        }
        let hashes = trace(id, p, |n, _, now| {
            let Some(full) = &mut full else { return Ok(()) };
            let step = format!("{name}/step-{n}");
            let expected = full
                .next()
                .and_then(|line| line.strip_prefix(&format!("STEP|{id}|{n}|")))
                .ok_or_else(|| format!("{step}: missing full row"))?;
            compare(&step, expected, now)
        })?;
        compare(&name, expected, &hashes.map(|h| format!("{h:08x}")))?;
        compared += 1;
    }
    if let Some(extra) = lines
        .next()
        .or_else(|| full.and_then(|mut full| full.next()))
    {
        return Err(format!("ORACLE: unexpected trailing line `{extra}`"));
    }
    Ok(compared)
}
