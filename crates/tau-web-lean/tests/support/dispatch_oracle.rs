//! Replays the recorded native Lean oracle against `tau_web_lean::dispatch`, natively and inside
//! compiled `wasm32`. Text forms and event draws mirror `scripts/run-lean-dispatch-oracle.sh`.

use tau_web_lean::dispatch::{
    self as lean, Approval, Continuation, Disposition, Event, Intent, Key, Kind, Lapse,
    Observation, Params, Provenance, Reach, ReadRoute, Rec, Receipt, ReceiptBinding,
    ReceiptOperation, ReceiptSource, Refusal, Request, Resource, Standing, Target, Verdict, World,
};

pub const GOLDEN: &str = include_str!("../dispatch-oracle.txt");
pub const TRACES_PER_VARIANT: usize = 60;
const STEPS: u64 = 32;
const VENDOR_BASE: u64 = 4_294_967_295;
const FNV_OFFSET: u32 = 2_166_136_261;

/// The compared fields, in column order.
pub const FIELDS: [&str; 18] = [
    "verdict",
    "journal",
    "memory",
    "dispatched",
    "waiting",
    "in_effect",
    "open_intents",
    "unresolved",
    "standing",
    "restricted",
    "restriction",
    "installation_of",
    "offers_reset",
    "identity_risks",
    "association_record",
    "reinstall_approval",
    "receipt_matches",
    "accepts",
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

fn target(t: Target) -> String {
    match t {
        Target::Entry(n) => format!("E{n}"),
        Target::Index(n) => format!("I{n}"),
        Target::Vendor(n) => format!("V{n}"),
        Target::InferenceCap => "C".into(),
    }
}

fn resource(r: Resource) -> String {
    match r {
        Resource::Machine(e) => format!("M{e}"),
        Resource::Inference => "F".into(),
    }
}

fn binding(b: ReceiptBinding) -> String {
    format!("{}.{}.{}", b.operation as u8, b.account, b.signed_request)
}

fn approval(a: &Approval) -> String {
    let bound = opt(a.receipt_binding, binding);
    format!("{}.{}.{bound}", a.session, a.facts)
}

fn intent(i: &Intent) -> String {
    format!(
        "{}/{}/{}/{}/{}/{}",
        i.call,
        target(i.target),
        resource(i.resource),
        i.kind as u8,
        i.session,
        approval(&i.approval)
    )
}

fn disposition(d: &Disposition) -> String {
    format!(
        "{}/{}/{}",
        resource(d.resource),
        nats(&d.calls),
        d.continuation as u8
    )
}

fn rec(r: &Rec) -> String {
    match r {
        Rec::SessionEnd(s) => format!("s{s}"),
        Rec::Deleted(v) => format!("x{v}"),
        Rec::ContactMapping { target: t, vendor } => format!("m{}>{vendor}", target(*t)),
        Rec::Intent(i) => format!("i{}", intent(i)),
        Rec::Observation(o) => format!(
            "o{}/{}/{}/{}",
            o.provenance as u8,
            resource(o.resource),
            o.kind as u8,
            o.standing as u8
        ),
        Rec::Receipt(r) => format!(
            "r{}/{}/{}/{}/{}/{}/{}/{}",
            r.source as u8,
            r.call,
            resource(r.resource),
            target(r.target),
            binding(r.binding),
            b01(r.validated),
            opt(r.returned_vendor, |v| v.to_string()),
            b01(r.returned_withheld)
        ),
        Rec::DeliveryRebootResult {
            call,
            resource: r,
            record_boot,
            observed_boot,
        } => format!(
            "b{call}/{}/{}/{observed_boot}",
            resource(*r),
            opt(*record_boot, |b| b.to_string())
        ),
        Rec::Disposition(d) => format!("d{}", disposition(d)),
        Rec::Association { target: t, entry } => format!("a{}>{entry}", target(*t)),
        Rec::Quarantined { vendor, entry } => {
            format!("q{}>{entry}", opt(*vendor, |v| v.to_string()))
        }
        Rec::ResetPrereqs {
            entry,
            installation,
            keys,
        } => format!("p{entry}/{installation}/{keys}"),
        Rec::ReinstallApproval {
            entry,
            call,
            approval: a,
        } => format!("A{entry}/{call}/{}", approval(a)),
        Rec::ResetCollection {
            entry,
            installation,
        } => format!("c{entry}/{installation}"),
        Rec::ReinstallWithdrawal {
            entry,
            call,
            approval: a,
        } => format!("W{entry}/{call}/{}", approval(a)),
    }
}

fn journal(j: &[Rec]) -> String {
    list(j, rec)
}

fn request(q: &Request) -> String {
    format!(
        "{}/{}/{}/{}/{}/{}/{}",
        q.call,
        target(q.target),
        q.kind as u8,
        q.session,
        q.facts,
        q.read_route as u8,
        opt(q.connection, |c| c.to_string())
    )
}

fn verdict(v: &Verdict) -> String {
    let refusal = match v {
        Verdict::Dispatched(i) => return format!("D{}", intent(i)),
        Verdict::Refused(refusal) => refusal,
    };
    match refusal {
        Refusal::Unmapped => "unmapped".into(),
        Refusal::Deleted => "deleted".into(),
        Refusal::Binding => "binding".into(),
        Refusal::Facts => "facts".into(),
        Refusal::Append => "append".into(),
        Refusal::Barrier(calls) => format!("barrier{}", nats(calls)),
        Refusal::Continuation(c) => format!("continuation{}", *c as u8),
        Refusal::ApprovalActivation => "activation".into(),
        Refusal::WithdrawnApproval {
            resource: r,
            call,
            approval: a,
        } => format!("withdrawn{}/{call}/{}", resource(*r), approval(a)),
        Refusal::IdentityExclusion(risks) => format!("identity{}", nats(risks)),
    }
}

fn intents(j: &[Rec]) -> Vec<Intent> {
    j.iter()
        .filter_map(|r| match r {
            Rec::Intent(i) => Some(*i),
            _ => None,
        })
        .collect()
}

fn approvals(j: &[Rec]) -> Vec<(u64, u64, Approval)> {
    j.iter()
        .filter_map(|r| match r {
            Rec::ReinstallApproval {
                entry,
                call,
                approval,
            } => Some((*entry, *call, *approval)),
            _ => None,
        })
        .collect()
}

fn continuation(c: Option<Continuation>) -> String {
    opt(c, |c| (c as u8).to_string())
}

/// The world and every pure query over its memory, one text per [`FIELDS`] name.
fn fields(p: Params, w: &World) -> [String; 18] {
    const RESOURCES: [Resource; 4] = [
        Resource::Machine(0),
        Resource::Machine(1),
        Resource::Machine(2),
        Resource::Inference,
    ];
    let j = &w.memory[..];
    let sent = intents(j);
    let receipts = j.iter().filter_map(|r| match r {
        Rec::Receipt(r) => Some(r),
        _ => None,
    });
    let association = |e, withheld| {
        let by_vendor = list(0..3, |v| {
            let target = Target::Vendor(VENDOR_BASE + v);
            opt(lean::association_record(j, target, e, withheld), |r| {
                rec(&r)
            })
        });
        // Lean appends the index's own reading to the vendor list's text.
        let by_index = lean::association_record(j, Target::Index(e), 1, withheld);
        (by_vendor, opt(by_index, |r| rec(&r)))
    };
    [
        opt(w.verdict.as_ref(), verdict),
        journal(&w.journal),
        journal(j),
        list(&w.dispatched, intent),
        list(&w.waiting, |(q, a)| {
            format!("{}+{}", request(q), approval(a))
        }),
        journal(&lean::in_effect(p, j)),
        list(RESOURCES, |r| list(&lean::open_intents(p, j, r), intent)),
        list(RESOURCES, |r| nats(&lean::unresolved(p, j, r))),
        list(RESOURCES, |r| {
            opt(lean::standing(p, j, r), |(d, rest)| {
                format!("{}@{}", disposition(&d), journal(&rest))
            })
        }),
        list(RESOURCES, |r| {
            list(Kind::ALL, |k| continuation(lean::restricted(p, j, r, *k)))
        }),
        list(RESOURCES, |r| continuation(lean::restriction(p, j, r))),
        list(0..3, |e| lean::installation_of(p, j, e).to_string()),
        list(0..3, |e| b01(lean::offers_reset(p, j, e)).into()),
        list(0..3, |e| nats(&lean::identity_risks(j, e))),
        list(0..3, |e| {
            list([false, true], |withheld| {
                let (vendors, index) = association(e, withheld);
                vendors + &index
            })
        }),
        list(approvals(j), |(entry, call, approval)| {
            let reset = Intent {
                call,
                target: Target::Entry(entry),
                resource: Resource::Machine(entry),
                kind: Kind::Reset,
                session: approval.session,
                approval,
            };
            [
                b01(lean::accepts_withdrawal(j, entry, call, &approval)),
                b01(lean::approval_withdrawn(p, j, &reset)),
                b01(lean::approved_rescue_reset(p, j, &reset)),
            ]
            .concat()
        }),
        list(receipts, |r| {
            sent.iter()
                .map(|i| b01(lean::receipt_matches(i, r)))
                .collect()
        }),
        list(&sent, |i| {
            let alone = Disposition {
                resource: i.resource,
                calls: vec![i.call],
                continuation: Continuation::Abandon,
            };
            b01(lean::accepts(p, j, &alone)).into()
        }),
    ]
}

/// The seeded choices, one draw each, in the oracle's order.
struct Gen(u64);

impl Gen {
    fn draw(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) % n
    }

    fn pick<T: Clone>(&mut self, fallback: T, items: &[T]) -> T {
        let n = self.draw(1_048_576) as usize;
        let len = items.len().max(1);
        items.get(n % len).cloned().unwrap_or(fallback)
    }

    fn target(&mut self) -> Target {
        let (n, k) = (self.draw(10), self.draw(3));
        match n {
            0..5 => Target::Entry(k),
            5..7 => Target::Index(k),
            7..9 => Target::Vendor(VENDOR_BASE + k),
            _ => Target::InferenceCap,
        }
    }

    fn request(&mut self, fresh: u64, j: &[Rec]) -> (Request, Approval) {
        let target = self.target();
        let kind = self.pick(
            Kind::Create,
            &[
                Kind::Create,
                Kind::Reset,
                Kind::Reset,
                Kind::Reinstall,
                Kind::Destroy,
                Kind::Activate,
                Kind::Activate,
                Kind::Activate,
                Kind::RegisterKey,
                Kind::Exec,
                Kind::Exec,
                Kind::DeliveryReboot,
                Kind::Read,
                Kind::Inference,
            ],
        );
        let (session, facts) = (self.draw(2), self.draw(2));
        let (bound, account, signed_request) = (self.draw(3), self.draw(2), self.draw(2));
        let receipt_binding = (bound != 0).then_some(ReceiptBinding {
            operation: match kind {
                Kind::Destroy => ReceiptOperation::Stop,
                Kind::Reset => ReceiptOperation::Restart,
                _ => ReceiptOperation::Order,
            },
            account,
            signed_request,
        });
        let (odd, route, connection) = (self.draw(16), self.draw(2), self.draw(3));
        let approved = self.draw(3) == 0;
        let approvals = approvals(j);
        let unapproved = Approval {
            session: 0,
            facts: 0,
            receipt_binding: None,
        };
        let (entry, call, approval) = self.pick((0, 0, unapproved), &approvals);
        let mut request = Request {
            call: fresh,
            target,
            kind,
            session,
            facts,
            read_route: if route == 0 {
                ReadRoute::VendorEvidence
            } else {
                ReadRoute::Machine
            },
            connection: (connection != 0).then_some(connection),
        };
        if approved && !approvals.is_empty() {
            request.call = call;
            request.target = Target::Entry(entry);
            request.kind = Kind::Reset;
            request.session = approval.session;
            request.facts = approval.facts;
            return (request, approval);
        }
        let approval = Approval {
            session: session + u64::from(odd == 0),
            facts: facts + u64::from(odd == 1),
            receipt_binding,
        };
        (request, approval)
    }

    fn intent(&mut self, among: &[Intent], kind: Kind) -> Intent {
        let fallback = Intent {
            call: 0,
            target: Target::Entry(0),
            resource: Resource::Machine(0),
            kind,
            session: 0,
            approval: Approval {
                session: 0,
                facts: 0,
                receipt_binding: None,
            },
        };
        self.pick(fallback, among)
    }

    fn disposition(&mut self, p: Params, j: &[Rec]) -> Disposition {
        let i = self.intent(&intents(j), Kind::Create);
        let (other, whole) = (self.draw(8), self.draw(4));
        let continuation = self.pick(
            Continuation::Reinstall,
            &[
                Continuation::Reinstall,
                Continuation::Reinstall,
                Continuation::Abandon,
                Continuation::AsIfDone,
                Continuation::AsIfNotDone,
            ],
        );
        let standing = lean::standing(p, j, i.resource).map_or_else(Vec::new, |(d, _)| d.calls);
        let calls = match whole {
            0 => vec![i.call],
            1 => standing,
            _ => [lean::unresolved(p, j, i.resource), standing].concat(),
        };
        Disposition {
            resource: if other == 0 {
                Resource::Machine(2)
            } else {
                i.resource
            },
            calls,
            continuation,
        }
    }

    fn receipt(&mut self, j: &[Rec]) -> Receipt {
        let i = self.intent(&intents(j), Kind::Create);
        let (wrong, vendor, returned) = (self.draw(16), self.draw(3), self.draw(6));
        let mut binding = i.approval.receipt_binding.unwrap_or(ReceiptBinding {
            operation: ReceiptOperation::Order,
            account: 0,
            signed_request: 0,
        });
        binding.account += u64::from(wrong == 4);
        Receipt {
            source: if wrong == 0 {
                ReceiptSource::NotifyEvent
            } else {
                ReceiptSource::BrowserVendorTls
            },
            call: i.call + u64::from(wrong == 1),
            resource: if wrong == 2 {
                Resource::Inference
            } else {
                i.resource
            },
            target: if wrong == 3 {
                Target::InferenceCap
            } else {
                i.target
            },
            binding,
            validated: wrong != 5,
            returned_vendor: (returned >= 2).then_some(VENDOR_BASE + vendor),
            returned_withheld: returned == 0,
        }
    }

    /// The next world: a modelled event, or a record written with no admission at all.
    fn act(&mut self, p: Params, fresh: u64, w: &World) -> World {
        let what = self.draw(37);
        let appended = self.draw(8) != 0;
        let j = &w.memory[..];
        let event = match what {
            0..12 => {
                let (request, approval) = self.request(fresh, j);
                Event::Request {
                    request,
                    approval,
                    appended,
                }
            }
            12..17 => {
                let i = self.intent(&intents(j), Kind::Create);
                let provenance = self.pick(
                    Provenance::AdapterRead,
                    &[
                        Provenance::AdapterRead,
                        Provenance::AdapterRead,
                        Provenance::AdapterRead,
                        Provenance::PinCheckedHandshake,
                        Provenance::JobRecord,
                        Provenance::NotifyEvent,
                        Provenance::ModelText,
                    ],
                );
                let standing = self.pick(
                    Standing::Succeeded,
                    &[
                        Standing::Succeeded,
                        Standing::Succeeded,
                        Standing::Succeeded,
                        Standing::Ended,
                        Standing::Unknown,
                    ],
                );
                Event::Observe {
                    observation: Observation {
                        provenance,
                        resource: i.resource,
                        kind: i.kind,
                        standing,
                    },
                    appended,
                }
            }
            17..19 => Event::Receive {
                receipt: self.receipt(j),
                appended,
            },
            19 | 34.. => {
                let mut reboots = intents(j);
                reboots.retain(|i| i.kind == Kind::DeliveryReboot);
                let i = self.intent(&reboots, Kind::DeliveryReboot);
                let (boot, observed_boot) = (self.draw(3), self.draw(2));
                Event::CollectReboot {
                    call: i.call,
                    resource: i.resource,
                    record_boot: (boot != 2).then_some(boot),
                    observed_boot,
                    appended,
                }
            }
            20..22 => Event::Dispose {
                disposition: self.disposition(p, j),
                appended,
            },
            22 => Event::Associate {
                target: self.target(),
                entry: self.draw(3),
            },
            23 => Event::AssociateEvidence {
                vendor: VENDOR_BASE + self.draw(3),
                entry: self.draw(3),
                withheld: self.draw(3) == 0,
                appended,
            },
            24..26 => Event::ResetPrereqs {
                entry: self.draw(2),
                keys: self.draw(2),
                appended: self.draw(2) == 0,
            },
            26 => Event::ApproveReinstall {
                entry: self.draw(2),
                call: fresh,
                approval: Approval {
                    session: self.draw(2),
                    facts: self.draw(2),
                    receipt_binding: None,
                },
                appended,
            },
            27 => {
                let wrong_call = self.draw(4) == 0;
                let unapproved = Approval {
                    session: 0,
                    facts: 0,
                    receipt_binding: None,
                };
                let (entry, call, approval) = self.pick((0, 0, unapproved), &approvals(j));
                Event::WithdrawReinstall {
                    entry,
                    call: call + u64::from(wrong_call),
                    approval,
                    appended,
                }
            }
            28 => {
                let (request, approval) = self.request(fresh, j);
                Event::AwaitConnection(request, approval)
            }
            29 => {
                let waiting: Vec<u64> = w.waiting.iter().map(|(q, _)| q.call).collect();
                Event::ConnectionReady {
                    call: self.pick(0, &waiting),
                    appended,
                }
            }
            30 => Event::CloseConnection(self.draw(3)),
            31 => Event::Deletion {
                vendor: VENDOR_BASE + self.draw(3),
                appended,
            },
            32 => {
                let (end, session) = (self.draw(2), self.draw(2));
                if end == 0 {
                    Event::EndSession { session, appended }
                } else {
                    Event::Replay
                }
            }
            33 => {
                let mut d = self.disposition(p, j);
                let (e, vendor, which) = (self.draw(3), self.draw(3), self.draw(2));
                let written = if which == 0 {
                    d.resource = Resource::Machine(e);
                    Rec::Disposition(d)
                } else {
                    Rec::ContactMapping {
                        target: Target::Index(e),
                        vendor: VENDOR_BASE + vendor,
                    }
                };
                let mut next = w.clone();
                next.journal.insert(0, written.clone());
                next.memory.insert(0, written);
                next.verdict = None;
                return next;
            }
        };
        lean::step(p, w, &event)
    }
}

/// A third of the traces begin where an approved reset may leave: a prerequisite read of the
/// installation it ends, a reinstall approval, then a rescue activation that a read confirmed. Another third begin with a delivery reboot in flight.
fn start(which: u64) -> World {
    let mapped = |target, n| Rec::ContactMapping {
        target,
        vendor: VENDOR_BASE + n,
    };
    let associated = |entry| Rec::Association {
        target: Target::Index(entry),
        entry,
    };
    let approval = Approval {
        session: 0,
        facts: 0,
        receipt_binding: None,
    };
    let approved = [
        Rec::Observation(Observation {
            provenance: Provenance::AdapterRead,
            resource: Resource::Machine(0),
            kind: Kind::Activate,
            standing: Standing::Succeeded,
        }),
        Rec::Intent(Intent {
            call: 8,
            target: Target::Entry(0),
            resource: Resource::Machine(0),
            kind: Kind::Activate,
            session: 0,
            approval,
        }),
        Rec::ReinstallApproval {
            entry: 0,
            call: 7,
            approval,
        },
        Rec::ResetPrereqs {
            entry: 0,
            installation: 0,
            keys: 0,
        },
    ];
    let rebooting = Rec::Intent(Intent {
        call: 9,
        target: Target::Entry(1),
        resource: Resource::Machine(1),
        kind: Kind::DeliveryReboot,
        session: 0,
        approval,
    });
    let mut journal = match which {
        0 => approved.to_vec(),
        1 => vec![rebooting],
        _ => Vec::new(),
    };
    journal.extend([
        mapped(Target::Index(0), 0),
        mapped(Target::Entry(1), 1),
        mapped(Target::Entry(0), 0),
        associated(1),
        associated(0),
    ]);
    World {
        memory: journal.clone(),
        journal,
        ..World::default()
    }
}

/// The rules as they stand, then each guard broken alone, named by field.
pub fn variants() -> Vec<(&'static str, Params)> {
    let current = lean::current_params();
    macro_rules! broken {
        ($($field:ident = $value:expr),+ $(,)?) => {
            vec![("current", current), $((stringify!($field), Params { $field: $value, ..current })),+]
        };
    }
    broken![
        resource_key = Key::Index,
        resource_key = Key::Call,
        durable_before_apply = false,
        ended_below_succeeded = false,
        disposition_binds_continuation = false,
        reach = Reach::Resource,
        reach = Reach::EveryDispatch,
        reach = Reach::StillUnresolved,
        destructive_stops = false,
        lapse = Lapse::AnyIntent,
        lapse = Lapse::FirstOperation,
        reset_into_rescue_only = false,
        newest_activation_read = false,
        disposition_own_resource = false,
        session_destroy_refused = false,
        reset_offer_current_installation = false,
        approved_reinstall_boundary = false,
        failed_prerequisite_withdraws = false,
        approval_reset_requires_rescue = false,
        reset_offer_fresh_keys = false,
        reinstall_withdrawal_effective = false,
        command_hold = false,
        reboot_boot_change = false,
        order_association = false,
        identity_exclusion = false,
        deletion_contact = false,
        pending_cleared = false,
    ]
}

fn constants(p: Params) -> String {
    let flags = |flags: &[bool]| flags.iter().map(|f| b01(*f)).collect::<String>();
    format!(
        "{}{}{}{}{}{}",
        p.resource_key as u8,
        flags(&[
            p.durable_before_apply,
            p.ended_below_succeeded,
            p.disposition_binds_continuation
        ]),
        p.reach as u8,
        flags(&[p.destructive_stops]),
        p.lapse as u8,
        flags(&[
            p.reset_into_rescue_only,
            p.newest_activation_read,
            p.disposition_own_resource,
            p.session_destroy_refused,
            p.reset_offer_current_installation,
            p.approved_reinstall_boundary,
            p.failed_prerequisite_withdraws,
            p.approval_reset_requires_rescue,
            p.reset_offer_fresh_keys,
            p.reinstall_withdrawal_effective,
            p.command_hold,
            p.reboot_boot_change,
            p.order_association,
            p.identity_exclusion,
            p.deletion_contact,
            p.pending_cleared,
        ]),
    )
}

/// `count` dispositions replacing each other over one unresolved call, every one in effect.
pub fn deep(base: u64, count: u64) -> Vec<Rec> {
    let mut journal: Vec<Rec> = (0..count)
        .rev()
        .map(|n| {
            Rec::Disposition(Disposition {
                resource: Resource::Machine(base),
                calls: vec![base],
                continuation: if n % 2 == 0 {
                    Continuation::Abandon
                } else {
                    Continuation::AsIfDone
                },
            })
        })
        .collect();
    journal.push(Rec::Intent(Intent {
        call: base,
        target: Target::Entry(base),
        resource: Resource::Machine(base),
        kind: Kind::Create,
        session: base,
        approval: Approval {
            session: base,
            facts: base,
            receipt_binding: Some(ReceiptBinding {
                operation: ReceiptOperation::Order,
                account: base,
                signed_request: base,
            }),
        },
    }));
    journal
}

fn deep_row(base: u64, count: u64) -> String {
    let (p, j, r) = (
        lean::current_params(),
        deep(base, count),
        Resource::Machine(base),
    );
    let request = Request {
        call: base - 1,
        target: Target::Entry(base),
        kind: Kind::Exec,
        session: base,
        facts: base,
        read_route: ReadRoute::Machine,
        connection: Some(base),
    };
    let approval = Approval {
        session: base,
        facts: base,
        receipt_binding: None,
    };
    format!(
        "DEEP|{base}|{count}|{}|{}|{}|{}",
        lean::in_effect(p, &j).len(),
        nats(&lean::unresolved(p, &j, r)),
        opt(lean::standing(p, &j, r), |(d, rest)| {
            format!("{}@{}", disposition(&d), rest.len())
        }),
        verdict(&lean::admit(p, &j, &request, &approval)),
    )
}

fn fnv(h: u32, s: &str) -> u32 {
    s.bytes()
        .chain(*b"\n")
        .fold(h, |h, b| (h ^ u32::from(b)).wrapping_mul(16_777_619))
}

/// Names the first field where two rows differ.
fn compare(id: &str, expected: &str, actual: &[String; 18]) -> Result<(), String> {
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

/// Runs one trace under `p`, handing every step's fields to `each`.
pub fn trace(
    id: u64,
    p: Params,
    mut each: impl FnMut(u64, &[String; 18]) -> Result<(), String>,
) -> Result<[u32; 18], String> {
    let mut choices = Gen((id + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let mut world = start(id / variants().len() as u64 % 3);
    let mut hashes = fields(p, &world).map(|text| fnv(FNV_OFFSET, &text));
    for n in 0..STEPS {
        // Fresh call ids cross 2^31 within every trace.
        world = choices.act(p, 2_147_483_632 + n, &world);
        let now = fields(p, &world);
        for (h, text) in hashes.iter_mut().zip(&now) {
            *h = fnv(*h, text);
        }
        each(n, &now)?;
    }
    Ok(hashes)
}

/// Compares the whole oracle, or only every `stride`-th trace; `full` adds every single step.
pub fn check(oracle: &str, full: Option<&str>, stride: usize) -> Result<usize, String> {
    let mut lines = oracle.lines();
    let mut next = |id: &str| lines.next().ok_or_else(|| format!("{id}: missing line"));
    let expected = next("CONST")?;
    let actual = format!("CONST|{}", constants(lean::current_params()));
    if expected != actual {
        return Err(format!(
            "CONST: field `current` diverged: expected `{expected}`, got `{actual}`"
        ));
    }
    for base in [(1 << 31) - 1, 1 << 31, (1 << 32) - 1, 1 << 32, u64::MAX] {
        for count in [1, 32, 48] {
            let (expected, actual) = (next("DEEP")?, deep_row(base, count));
            if expected != actual {
                return Err(format!(
                    "DEEP/{base}/{count}: expected `{expected}`, got `{actual}`"
                ));
            }
        }
    }
    let variants = variants();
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
        let hashes = trace(id as u64, p, |n, now| {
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
