//! What each dispatch decision reads, projected onto `TauWeb.Dispatch`, which decides.
//!
//! The running state is an index over the whole journal, so a projection carries only the records
//! one decision depends on: the unresolved calls of its resource, the standing disposition with
//! the calls it disposed, and the evidence that names its target. A settled call and a replaced
//! disposition are absent, which is how the model reads them too. Names become ordinals here and
//! nowhere else; record numbers are the model's call ids unchanged. A name is only ever borrowed:
//! a received identity that conversion withholds must leave no copy behind.

use super::*;
use tau_web_lean::dispatch as lean;

/// The vendor name of a machine no record names: admitted mappings and deletions refuse it.
const UNNAMED: &str = "";
/// The id of a request not yet recorded, which no recorded call shares.
const UNRECORDED: u64 = u64::MAX;

pub(super) struct Projection<'a> {
    dispatch: &'a Dispatch,
    names: BTreeMap<&'a str, u64>,
    /// Records with their journal numbers; the admitted facts that carry none come first, at 0.
    records: Vec<(u64, lean::Rec)>,
}

/// One request as the model sees it, beside the records it is decided against.
pub(super) struct Question<'a> {
    pub target: &'a Target,
    pub operation: Operation,
    pub requester: Requester,
    pub route: ReadRoute,
    /// Whether the approval binds the requesting session, and approves these exact facts.
    pub session_bound: bool,
    pub facts_approved: bool,
}

impl<'a> Question<'a> {
    pub fn harness(target: &'a Target, operation: Operation, requester: Requester) -> Self {
        Self {
            target,
            operation,
            requester,
            route: ReadRoute::Machine,
            session_bound: true,
            facts_approved: true,
        }
    }
}

impl Operation {
    fn kind(self) -> lean::Kind {
        match self {
            Self::Create => lean::Kind::Create,
            Self::Reset => lean::Kind::Reset,
            Self::Reinstall => lean::Kind::Reinstall,
            Self::Destroy => lean::Kind::Destroy,
            Self::Exec => lean::Kind::Exec,
            Self::Read => lean::Kind::Read,
            Self::Inference => lean::Kind::Inference,
        }
    }
}

impl Continuation {
    fn to_lean(self) -> lean::Continuation {
        match self {
            Self::DestructiveReinstall => lean::Continuation::Reinstall,
            Self::Abandonment => lean::Continuation::Abandon,
            Self::AsIfDone => lean::Continuation::AsIfDone,
            Self::AsIfNotDone => lean::Continuation::AsIfNotDone,
        }
    }
}

impl ReceiptOperation {
    fn to_lean(self) -> lean::ReceiptOperation {
        match self {
            Self::Order => lean::ReceiptOperation::Order,
            Self::Stop => lean::ReceiptOperation::Stop,
            Self::Restart => lean::ReceiptOperation::Restart,
        }
    }
}

fn source(source: ReceiptSource) -> lean::ReceiptSource {
    match source {
        ReceiptSource::BrowserVendorTls => lean::ReceiptSource::BrowserVendorTls,
        ReceiptSource::ArbitraryResponse => lean::ReceiptSource::ArbitraryResponse,
        ReceiptSource::JobOutput => lean::ReceiptSource::JobOutput,
        ReceiptSource::NotifyEvent => lean::ReceiptSource::NotifyEvent,
        ReceiptSource::ProposedText => lean::ReceiptSource::ProposedText,
    }
}

/// The intent's own value where the receipt's recorded relation says they are the same, and one
/// it cannot equal otherwise.
fn related(relation: Comparison, own: u64) -> u64 {
    match relation {
        Comparison::Same => own,
        Comparison::Different | Comparison::NoIntent => own.wrapping_add(1),
    }
}

impl<'a> Projection<'a> {
    pub fn new(dispatch: &'a Dispatch) -> Self {
        Self {
            dispatch,
            names: BTreeMap::new(),
            records: Vec::new(),
        }
    }

    fn id(&mut self, name: &'a str) -> u64 {
        let next = self.names.len() as u64;
        *self.names.entry(name).or_insert(next)
    }

    fn resource(&mut self, resource: &'a Resource) -> lean::Resource {
        match resource {
            Resource::Entry(entry) => lean::Resource::Machine(self.id(entry)),
            Resource::Inference => lean::Resource::Inference,
        }
    }

    fn target(&mut self, target: &'a Target) -> lean::Target {
        match target {
            Target::Entry(entry) => lean::Target::Entry(self.id(entry)),
            Target::AllocationIndex(index) => lean::Target::Index(u64::from(*index)),
            Target::VendorMachine(vendor) => lean::Target::Vendor(self.id(vendor)),
            Target::Inference => lean::Target::InferenceCap,
        }
    }

    fn typed(&mut self, intent: &'a OperationIntent) -> lean::Intent {
        lean::Intent {
            call: intent.call,
            target: self.target(&intent.target),
            resource: self.resource(&intent.resource),
            kind: intent.operation.kind(),
            // A recorded intent equals its approval, so no rule reads these two apart.
            session: 0,
            approval: lean::Approval {
                session: 0,
                facts: 0,
                receipt_binding: intent
                    .receipt_binding
                    .as_ref()
                    .map(|b| lean::ReceiptBinding {
                        operation: b.operation.to_lean(),
                        account: b.account,
                        signed_request: b.signed_request,
                    }),
            },
        }
    }

    /// Records an intent that is about to be applied.
    pub fn intent(&mut self, intent: &'a OperationIntent) -> &mut Self {
        let projected = self.typed(intent);
        self.records
            .push((intent.call, lean::Rec::Intent(projected)));
        self
    }

    /// Records one journaled call of either plane, once.
    pub fn call(&mut self, id: u64) -> &mut Self {
        if self.records.iter().any(|(number, _)| *number == id) {
            return self;
        }
        let dispatch = self.dispatch;
        if let Some(call) = dispatch.typed_calls.get(&id) {
            return self.intent(&call.intent);
        }
        if let Some(call) = dispatch.calls.get(&id) {
            let entry = self.id(&call.intent.machine);
            self.records.push((
                id,
                lean::Rec::Intent(lean::Intent {
                    call: id,
                    target: lean::Target::Entry(entry),
                    resource: lean::Resource::Machine(entry),
                    kind: lean::Kind::Exec,
                    session: 0,
                    approval: lean::Approval {
                        session: 0,
                        facts: 0,
                        receipt_binding: None,
                    },
                }),
            ));
        }
        self
    }

    /// The disposition standing over the resource, after the calls it disposed.
    pub fn standing(&mut self, resource: &'a Resource) -> &mut Self {
        let dispatch = self.dispatch;
        if let Some(record) = dispatch.standing_for(resource) {
            for id in &record.disposition.calls {
                self.call(*id);
            }
            let standing = lean::Disposition {
                resource: self.resource(resource),
                calls: record.disposition.calls.clone(),
                continuation: record.disposition.continuation.to_lean(),
            };
            self.records
                .push((record.number, lean::Rec::Disposition(standing)));
        }
        self
    }

    /// Everything a new operation on the resource waits behind.
    pub fn barrier(&mut self, resource: &'a Resource, except: Option<u64>) -> &mut Self {
        for id in self.dispatch.unresolved(resource) {
            if Some(id) != except {
                self.call(id);
            }
        }
        self.standing(resource)
    }

    /// Every permanent identity risk, as the withheld identity it is. An order's receipt that
    /// withheld the returned id is one; its intent stays out, because the state already holds
    /// how that call was settled.
    pub fn identity(&mut self) -> &mut Self {
        for (number, owner) in self.dispatch.identity_risks() {
            let entry = self.id(owner);
            self.records.push((
                number,
                lean::Rec::Quarantined {
                    vendor: None,
                    entry,
                },
            ));
        }
        self
    }

    /// The assignment the harness resolved this target to.
    fn assigned(&mut self, target: &'a Target, entry: &'a str) -> &mut Self {
        if let Target::AllocationIndex(_) | Target::VendorMachine(_) = target {
            let (target, entry) = (self.target(target), self.id(entry));
            self.records
                .push((0, lean::Rec::Association { target, entry }));
        }
        self
    }

    fn contacts(&mut self, target: &'a Target, vendor: &'a str) -> &mut Self {
        let (target, vendor) = (self.target(target), self.id(vendor));
        self.records
            .push((0, lean::Rec::ContactMapping { target, vendor }));
        self
    }

    /// A command's or operation's own machine, where the caller decides contact separately.
    pub fn reachable(&mut self, target: &'a Target) -> &mut Self {
        self.contacts(target, UNNAMED)
    }

    /// What the question's contact reads: for machine traffic, the machine its target reaches
    /// and that machine's own deletion. An entry with no admitted contact mapping at all names
    /// no vendor machine that a deletion could name, so its own machine is one that no record
    /// names; so does the inference target.
    pub fn contact(&mut self, question: &Question<'a>) -> &mut Self {
        let (dispatch, target) = (self.dispatch, question.target);
        let entry = dispatch.owner(target);
        self.assigned(target, entry.unwrap_or(UNNAMED));
        if !lean::machine_traffic(&self.request(question)) {
            return self;
        }
        let mappings = &dispatch.contact_mappings;
        let exact = mappings.iter().find(|m| m.target == *target);
        let vendor = match (target, exact) {
            (Target::VendorMachine(vendor), _) => Some(vendor),
            (_, Some(mapping)) => {
                self.contacts(target, &mapping.vendor);
                Some(&mapping.vendor)
            }
            _ => None,
        };
        if let Some(vendor) = vendor {
            if dispatch.deleted_machines.contains(vendor) {
                let deleted = lean::Rec::Deleted(self.id(vendor));
                self.records.push((0, deleted));
            }
        } else if entry.is_none() || !mappings.iter().any(|m| dispatch.owner(&m.target) == entry) {
            self.reachable(target);
        }
        self
    }

    /// The projected journal, newest first.
    fn journal(&mut self) -> Vec<lean::Rec> {
        self.records.sort_by_key(|(number, _)| *number);
        self.records.iter().rev().map(|(_, r)| r.clone()).collect()
    }

    fn request(&mut self, question: &Question<'a>) -> lean::Request {
        lean::Request {
            call: UNRECORDED,
            target: self.target(question.target),
            kind: question.operation.kind(),
            session: 0,
            facts: 0,
            read_route: match question.route {
                ReadRoute::Machine => lean::ReadRoute::Machine,
                ReadRoute::VendorEvidence => lean::ReadRoute::VendorEvidence,
            },
            connection: None,
        }
    }

    /// The model's refusal of the projected records.
    fn refusal(&mut self, question: &Question<'a>) -> Option<lean::Refusal> {
        let request = self.request(question);
        let approval = lean::Approval {
            session: u64::from(!question.session_bound),
            facts: u64::from(!question.facts_approved),
            receipt_binding: None,
        };
        // The model's request is a session's; only the abandonment flow destroys under one.
        let params = lean::Params {
            session_destroy_refused: question.requester != Requester::HarnessFlow,
            ..lean::current_params()
        };
        match lean::admit(params, &self.journal(), &request, &approval) {
            lean::Verdict::Dispatched(_) => None,
            lean::Verdict::Refused(refusal) => Some(refusal),
        }
    }

    /// The whole ordered dispatch decision (`STA-4`, `STA-20`, `STA-24`, `SEC-4`).
    pub fn admit(
        &mut self,
        resource: &Resource,
        question: &Question<'a>,
    ) -> Result<(), RequestRefusal> {
        let Some(mut refusal) = self.refusal(question) else {
            return Ok(());
        };
        // The model reads the entry's calls and disposition first, but `STA-24` has an excluded
        // order name its risk records whatever else holds the entry: clearing the hold would not
        // lift a permanent exclusion. So the model is asked again with the hold set aside.
        if let lean::Refusal::Barrier(_) | lean::Refusal::Continuation(_) = refusal {
            self.records
                .retain(|(_, r)| !matches!(r, lean::Rec::Intent(_) | lean::Rec::Disposition(_)));
            if let Some(excluded @ lean::Refusal::IdentityExclusion(_)) = self.refusal(question) {
                refusal = excluded;
            }
        }
        Err(match refusal {
            lean::Refusal::Unmapped => RequestRefusal::Unmapped,
            lean::Refusal::Deleted => RequestRefusal::Deleted,
            lean::Refusal::Binding | lean::Refusal::Facts => RequestRefusal::Facts,
            lean::Refusal::Barrier(mut calls) => {
                calls.reverse();
                RequestRefusal::Barrier { calls }
            }
            lean::Refusal::Continuation(_) => {
                let record = self.dispatch.standing_for(resource);
                let record = record.expect("a restriction has its standing disposition");
                RequestRefusal::Continuation {
                    in_force: DestructiveDisposition {
                        disposition: record.number,
                        continuation: record.disposition.continuation,
                    },
                }
            }
            lean::Refusal::IdentityExclusion(risks) => RequestRefusal::IdentityExclusion {
                records: self.numbers(&risks),
            },
            lean::Refusal::Append
            | lean::Refusal::ApprovalActivation
            | lean::Refusal::WithdrawnApproval { .. } => {
                unreachable!("no projected request carries an append or a reinstall approval")
            }
        })
    }

    /// The journal numbers of records the model names by position from the oldest.
    fn numbers(&self, positions: &[u64]) -> Vec<u64> {
        let at = |p: &u64| self.records[usize::try_from(*p).expect("a projected record")].0;
        positions.iter().map(at).collect()
    }

    /// The records excluding this entry's new order (`STA-24`), in journal order.
    pub fn exclusions(&mut self, entry: &'a str) -> Vec<u64> {
        let (journal, entry) = (self.journal(), self.id(entry));
        self.numbers(&lean::identity_risks(&journal, entry))
    }

    /// Whether a disposition naming these calls is recorded, against what was projected.
    pub fn accepts(
        &mut self,
        resource: &'a Resource,
        continuation: Continuation,
    ) -> impl Fn(&[u64]) -> bool + use<> {
        let (journal, resource) = (self.journal(), self.resource(resource));
        move |calls| {
            let disposition = lean::Disposition {
                resource,
                calls: calls.to_vec(),
                continuation: continuation.to_lean(),
            };
            lean::accepts(lean::current_params(), &journal, &disposition)
        }
    }

    /// Whether the projected disposition still stands over the resource.
    pub fn stands(&mut self, resource: &'a Resource) -> bool {
        let (journal, resource) = (self.journal(), self.resource(resource));
        lean::standing(lean::current_params(), &journal, resource).is_some()
    }

    /// How many installation boundaries (`STG-20`) the projected intents crossed.
    pub fn installations(&mut self, entry: &'a str) -> u64 {
        let (journal, entry) = (self.journal(), self.id(entry));
        lean::installation_of(lean::current_params(), &journal, entry)
    }

    /// The projected calls that the projected evidence leaves unresolved on the resource.
    pub fn open(&mut self, resource: &'a Resource) -> Vec<u64> {
        let (journal, resource) = (self.journal(), self.resource(resource));
        lean::unresolved(lean::current_params(), &journal, resource)
    }

    /// A status read of the operation's effect.
    pub fn observation(&mut self, number: u64, observation: &'a Observation) -> &mut Self {
        let observed = lean::Observation {
            provenance: lean::Provenance::AdapterRead,
            resource: self.resource(&observation.resource),
            kind: observation.operation.kind(),
            standing: match observation.reports {
                Reports::Confirmed => lean::Standing::Succeeded,
                Reports::Ended => lean::Standing::Ended,
                Reports::Unknown => lean::Standing::Unknown,
            },
        };
        self.records
            .push((number, lean::Rec::Observation(observed)));
        self
    }

    /// The earlier intent a receipt names, and the receipt read through its recorded relations:
    /// a protected one may have withheld the values themselves.
    fn correlated(
        &mut self,
        number: u64,
        receipt: &'a StoredReceipt,
    ) -> Option<(lean::Intent, lean::Receipt)> {
        let relations = match receipt {
            StoredReceipt::Legacy(r) => self.dispatch.receipt_relations(number, r),
            StoredReceipt::Protected(p) => p.relations.clone(),
        };
        let IntentReference::Earlier { call } = relations.intent else {
            return None;
        };
        let dispatch = self.dispatch;
        let intent = self.typed(&dispatch.typed_calls.get(&call)?.intent);
        let operation = receipt.operation().to_lean();
        let own = intent
            .approval
            .receipt_binding
            .unwrap_or(lean::ReceiptBinding {
                operation,
                account: 0,
                signed_request: 0,
            });
        let same = |relation| relation == Comparison::Same;
        let receipt = lean::Receipt {
            source: source(receipt.source()),
            call: related(relations.call, call),
            resource: match intent.resource {
                own if same(relations.resource) => own,
                lean::Resource::Inference => lean::Resource::Machine(0),
                lean::Resource::Machine(_) => lean::Resource::Inference,
            },
            target: match intent.target {
                own if same(relations.target) => own,
                lean::Target::InferenceCap => lean::Target::Entry(0),
                _ => lean::Target::InferenceCap,
            },
            binding: lean::ReceiptBinding {
                operation,
                account: related(relations.account, own.account),
                signed_request: related(relations.signed_request, own.signed_request),
            },
            validated: receipt.validated(),
            returned_vendor: receipt.returned_vendor().map(|v| self.id(v)),
            returned_withheld: relations.returned_vendor == ReturnedPresence::Withheld,
        };
        Some((intent, receipt))
    }

    /// The call a receipt correlates to exactly.
    pub fn receipt_call(&mut self, number: u64, receipt: &'a StoredReceipt) -> Option<u64> {
        let (intent, receipt) = self.correlated(number, receipt)?;
        lean::receipt_matches(&intent, &receipt).then_some(intent.call)
    }

    /// Whether a receipt, with the association of the machine an order returned, leaves its own
    /// call unresolved.
    pub fn receipt_settles(
        &mut self,
        number: u64,
        receipt: &'a StoredReceipt,
        association: Option<(u64, &'a str)>,
    ) -> bool {
        let Some((intent, receipt)) = self.correlated(number, receipt) else {
            return false;
        };
        if let (Some((number, owner)), Some(vendor)) = (association, receipt.returned_vendor) {
            let entry = self.id(owner);
            let target = lean::Target::Vendor(vendor);
            self.records
                .push((number, lean::Rec::Association { target, entry }));
        }
        self.records.push((intent.call, lean::Rec::Intent(intent)));
        self.records.push((number, lean::Rec::Receipt(receipt)));
        let journal = self.journal();
        lean::unresolved(lean::current_params(), &journal, intent.resource).is_empty()
    }

    /// What a received association of the entry records: why it is quarantined, or that it is
    /// mapped. `None` where it conflicts with retained evidence and records nothing. A `target`
    /// of `None` is one that conversion withheld.
    pub fn association(
        &mut self,
        target: Option<&'a Target>,
        entry: &'a str,
    ) -> Option<AssociationReason> {
        self.identity();
        if let Some(target) = target {
            for (number, owner, admitted) in self.dispatch.identity_evidence(target) {
                let (target, entry) = (self.target(target), self.id(owner));
                let record = match target {
                    lean::Target::Vendor(vendor) if !admitted => lean::Rec::Quarantined {
                        vendor: Some(vendor),
                        entry,
                    },
                    _ => lean::Rec::Association { target, entry },
                };
                self.records.push((number, record));
            }
        }
        let (journal, entry) = (self.journal(), self.id(entry));
        let named = match target {
            Some(target) => self.target(target),
            None => lean::Target::Vendor(self.id(UNNAMED)),
        };
        match lean::association_record(&journal, named, entry, target.is_none())? {
            lean::Rec::Association { .. } => Some(AssociationReason::None),
            lean::Rec::Quarantined { vendor: None, .. } => {
                Some(AssociationReason::IdentityWithheld)
            }
            lean::Rec::Quarantined {
                vendor: Some(_), ..
            } => Some(AssociationReason::AliasUnavailable),
            _ => unreachable!("an association records a mapping or a quarantine"),
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    const ENTRIES: [&str; 2] = ["a", "b"];
    const OPERATIONS: [Operation; 6] = [
        Operation::Create,
        Operation::Reset,
        Operation::Reinstall,
        Operation::Destroy,
        Operation::Exec,
        Operation::Read,
    ];
    const CONTINUATIONS: [Continuation; 4] = [
        Continuation::DestructiveReinstall,
        Continuation::Abandonment,
        Continuation::AsIfDone,
        Continuation::AsIfNotDone,
    ];

    /// The running state beside every record it applied, oldest first, for the model to read
    /// whole. Entry and vendor ordinals here are fixed, never a projection's own.
    struct Both {
        state: Dispatch,
        whole: Vec<(u64, lean::Rec)>,
        next: u64,
    }

    fn resource(entry: usize) -> Resource {
        Resource::Entry(ENTRIES[entry].into())
    }

    fn machine(entry: usize) -> lean::Resource {
        lean::Resource::Machine(entry as u64)
    }

    fn binding(operation: Operation) -> Option<ReceiptBinding> {
        let operation = match operation {
            Operation::Create => ReceiptOperation::Order,
            Operation::Destroy => ReceiptOperation::Stop,
            Operation::Reset => ReceiptOperation::Restart,
            _ => return None,
        };
        Some(ReceiptBinding {
            operation,
            account: 7,
            signed_request: 9,
        })
    }

    impl Both {
        fn new() -> Self {
            let mut state = Dispatch::default();
            for (index, name) in (0..).zip(ENTRIES) {
                let mut entry = fixture_setup()[0].clone();
                entry.machine = name.into();
                let identity = crate::allocation::Identity {
                    seed: "s".into(),
                    derivation_version: 1,
                    family: crate::allocation::Family::Machines,
                    index,
                };
                let approved = ApprovedEntry {
                    entry,
                    identity,
                    access: Some(Access::ad_hoc()),
                };
                state
                    .apply_restored_machine(approved, Some(ClassAnswer::No))
                    .unwrap();
            }
            state.setup_approval = Some(0);
            Self {
                state,
                whole: Vec::new(),
                next: 1,
            }
        }

        fn record(&mut self, rec: lean::Rec) -> u64 {
            let number = self.next;
            self.next += 1;
            self.whole.push((number, rec));
            number
        }

        fn journal(&self) -> Vec<lean::Rec> {
            self.whole.iter().rev().map(|(_, r)| r.clone()).collect()
        }

        fn operate(&mut self, entry: usize, operation: Operation, requester: Requester) {
            let approval = lean::Approval {
                session: 0,
                facts: 0,
                receipt_binding: binding(operation).map(|b| lean::ReceiptBinding {
                    operation: b.operation.to_lean(),
                    account: b.account,
                    signed_request: b.signed_request,
                }),
            };
            let call = self.next;
            self.record(lean::Rec::Intent(lean::Intent {
                call,
                target: lean::Target::Entry(entry as u64),
                resource: machine(entry),
                kind: operation.kind(),
                session: 0,
                approval,
            }));
            if operation == Operation::Exec {
                let intent = Intent {
                    call,
                    machine: ENTRIES[entry].into(),
                    command: "00".into(),
                    approval: Some(Approval::LegacyCommand),
                    job: None,
                    provenance: None,
                };
                return self.state.intent(call, intent).unwrap();
            }
            let facts = Facts {
                arguments: BTreeMap::new(),
                cost_bound: 0,
                bundle_commit: "c".into(),
            };
            let approved = OperationApproval {
                receipt_binding: binding(operation),
                restated_modes: vec![],
                resource: resource(entry),
                target: Target::Entry(ENTRIES[entry].into()),
                operation,
                session: "s".into(),
                requester,
                facts: facts.clone(),
            };
            let intent = OperationIntent {
                receipt_binding: approved.receipt_binding.clone(),
                restated_modes: vec![],
                call,
                resource: approved.resource.clone(),
                target: approved.target.clone(),
                operation,
                session: "s".into(),
                requester,
                facts,
                approved,
            };
            self.state.operation_intent(call, intent).unwrap();
        }

        fn observe(&mut self, entry: usize, operation: Operation, reports: Reports) {
            let job = operation == Operation::Exec;
            let open = self.state.unresolved(&resource(entry));
            let command = open.iter().find(|id| self.state.calls.contains_key(id));
            if job && command.is_none() {
                return;
            }
            let command = command.copied();
            let number = self.record(lean::Rec::Observation(lean::Observation {
                provenance: if job {
                    lean::Provenance::JobRecord
                } else {
                    lean::Provenance::AdapterRead
                },
                resource: machine(entry),
                kind: operation.kind(),
                standing: match reports {
                    _ if job => lean::Standing::Succeeded,
                    Reports::Confirmed => lean::Standing::Succeeded,
                    Reports::Ended => lean::Standing::Ended,
                    Reports::Unknown => lean::Standing::Unknown,
                },
            }));
            if let Some(call) = command.filter(|_| job) {
                let exit_status = 0;
                let terminal = Terminal { call, exit_status };
                return self.state.terminal(number, terminal).unwrap();
            }
            let observation = self.state.observation(resource(entry), operation, reports);
            self.state.observe(number, observation).unwrap();
        }

        /// Applied whether or not it is accepted: replay reads a refused one as absent.
        fn dispose(&mut self, entry: usize, calls: Vec<u64>, continuation: Continuation) {
            let number = self.record(lean::Rec::Disposition(lean::Disposition {
                resource: machine(entry),
                calls: calls.clone(),
                continuation: continuation.to_lean(),
            }));
            let disposition = Disposition {
                machine: ENTRIES[entry].into(),
                calls,
                continuation,
                uncertainty: String::new(),
            };
            self.state.disposition(number, disposition);
        }

        /// An order's receipt, returning a machine it retained or withheld.
        fn receive(&mut self, call: u64, wrong_account: bool, vendor: u64, withheld: bool) {
            let intent = self.state.typed_calls[&call].intent.clone();
            let Resource::Entry(owner) = &intent.resource else {
                unreachable!("fixture entries only")
            };
            let entry = ENTRIES.iter().position(|e| e == owner).unwrap();
            let mut bound = intent.receipt_binding.unwrap();
            bound.account += u64::from(wrong_account);
            let number = self.record(lean::Rec::Receipt(lean::Receipt {
                source: lean::ReceiptSource::BrowserVendorTls,
                call,
                resource: machine(entry),
                target: lean::Target::Entry(entry as u64),
                binding: lean::ReceiptBinding {
                    operation: bound.operation.to_lean(),
                    account: bound.account,
                    signed_request: bound.signed_request,
                },
                validated: true,
                returned_vendor: (!withheld).then_some(vendor),
                returned_withheld: withheld,
            }));
            let receipt = Receipt {
                source: ReceiptSource::BrowserVendorTls,
                call,
                resource: intent.resource,
                target: intent.target,
                binding: bound,
                validated: true,
                returned_vendor: Some(format!("v{vendor}")),
            };
            let protection = if withheld {
                EvidenceProtection::transient("name".into(), &["returned_vendor"]).unwrap()
            } else {
                EvidenceProtection::default()
            };
            let stored = self
                .state
                .protect_receipt(number, receipt, protection)
                .unwrap();
            self.state.receive_stored(number, stored).unwrap();
        }

        /// The state's association decision against the model's, then the record it makes.
        fn associate(&mut self, vendor: u64, entry: usize) -> &'static str {
            let target = Target::VendorMachine(format!("v{vendor}"));
            let expected = lean::association_record(
                &self.journal(),
                lean::Target::Vendor(vendor),
                entry as u64,
                false,
            );
            let association = Association {
                target,
                entry: ENTRIES[entry].into(),
            };
            let number = self.next;
            let made =
                self.state
                    .protect_association(number, association, EvidenceProtection::default());
            let Some(expected) = expected else {
                assert!(matches!(made, Err(_) | Ok(None)), "{made:?}");
                return "association refused";
            };
            let made = made.unwrap().expect("a new association");
            let mapped = matches!(expected, lean::Rec::Association { .. });
            assert_eq!(made.admitted(), mapped);
            self.record(expected);
            self.state.associate_stored(number, made).unwrap();
            if mapped {
                "association mapped"
            } else {
                "association quarantined"
            }
        }

        fn decides_alike(&self) {
            let whole = self.journal();
            let current = lean::current_params();
            for (entry, name) in ENTRIES.iter().enumerate() {
                let mut open = lean::unresolved(current, &whole, machine(entry));
                open.reverse();
                assert_eq!(self.state.unresolved(&resource(entry)), open);
                assert_eq!(
                    self.state
                        .current_installations
                        .get(*name)
                        .copied()
                        .unwrap_or_default(),
                    lean::installation_of(current, &whole, entry as u64)
                );
                for operation in OPERATIONS {
                    for requester in [Requester::Session, Requester::HarnessFlow] {
                        let decided =
                            self.state
                                .check_operation(&resource(entry), operation, requester);
                        assert_eq!(
                            decided.map_err(|r| match r {
                                RequestRefusal::Continuation { in_force } =>
                                    format!("{:?}", in_force.continuation.to_lean()),
                                other => format!("{other:?}"),
                            }),
                            self.decide_whole(&whole, entry, operation, requester),
                            "{name} {operation:?} {requester:?} {:?}",
                            self.whole
                        );
                    }
                }
            }
        }

        fn decide_whole(
            &self,
            whole: &[lean::Rec],
            entry: usize,
            operation: Operation,
            requester: Requester,
        ) -> Result<(), String> {
            let (target, vendor) = (lean::Target::Entry(entry as u64), 99);
            let mut journal = whole.to_vec();
            journal.push(lean::Rec::ContactMapping { target, vendor });
            let request = lean::Request {
                call: u64::MAX,
                target,
                kind: operation.kind(),
                session: 0,
                facts: 0,
                read_route: lean::ReadRoute::Machine,
                connection: None,
            };
            let approval = lean::Approval {
                session: 0,
                facts: 0,
                receipt_binding: None,
            };
            let params = lean::Params {
                session_destroy_refused: requester != Requester::HarnessFlow,
                ..lean::current_params()
            };
            // `STA-24`: an excluded order names every risk record, whatever else holds the entry.
            let risks = lean::identity_risks(&journal, entry as u64);
            let verdict = match lean::admit(params, &journal, &request, &approval) {
                lean::Verdict::Refused(_)
                    if operation == Operation::Create && !risks.is_empty() =>
                {
                    lean::Verdict::Refused(lean::Refusal::IdentityExclusion(risks))
                }
                verdict => verdict,
            };
            Err(match verdict {
                lean::Verdict::Dispatched(_) => return Ok(()),
                lean::Verdict::Refused(lean::Refusal::Barrier(mut calls)) => {
                    calls.reverse();
                    format!("{:?}", RequestRefusal::Barrier { calls })
                }
                lean::Verdict::Refused(lean::Refusal::Continuation(c)) => format!("{c:?}"),
                lean::Verdict::Refused(lean::Refusal::IdentityExclusion(risks)) => {
                    // The contact mapping is the whole journal's record 0.
                    let records = risks.iter().map(|r| self.whole[*r as usize - 1].0);
                    let records = records.collect();
                    format!("{:?}", RequestRefusal::IdentityExclusion { records })
                }
                other => format!("{other:?}"),
            })
        }
    }

    /// The trimmed projections and the whole journal decide every operation, settlement,
    /// disposition and association alike, over seeded traces that reach every refusal.
    #[test]
    fn projections_decide_as_the_whole_journal() {
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut draw = |n: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % n
        };
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..60 {
            let mut both = Both::new();
            for _ in 0..40 {
                let entry = draw(4) / 3;
                match draw(16) {
                    0..6 => {
                        let operation = OPERATIONS[draw(6)];
                        let requester = [Requester::Session, Requester::HarnessFlow][draw(2)];
                        let decided =
                            both.state
                                .check_operation(&resource(entry), operation, requester);
                        match decided {
                            Ok(()) => both.operate(entry, operation, requester),
                            Err(refusal) => {
                                let refusal = serde_json::to_value(refusal).unwrap();
                                seen.insert(refusal["reason"].as_str().unwrap().to_owned());
                            }
                        }
                    }
                    6..9 => {
                        let reports =
                            [Reports::Confirmed, Reports::Ended, Reports::Unknown][draw(3)];
                        both.observe(entry, OPERATIONS[draw(5)], reports);
                    }
                    9..12 => {
                        let mut calls = both.state.unresolved(&resource(entry));
                        if let Some(standing) = both.state.standing_for(&resource(entry))
                            && draw(3) > 0
                        {
                            calls.extend(&standing.disposition.calls);
                        }
                        if draw(6) == 0 {
                            calls.push(1 + draw(both.next as usize) as u64);
                        }
                        let disposed_elsewhere = usize::from(draw(12) == 0);
                        both.dispose(entry ^ disposed_elsewhere, calls, CONTINUATIONS[draw(4)]);
                        let report = &both.state.dispositions.last().unwrap().report;
                        let accepted = matches!(report, DispositionReport::Accepted { .. });
                        seen.insert(format!("disposition accepted: {accepted}"));
                    }
                    12..15 => {
                        let orders: Vec<_> = both.state.typed_calls.values().collect();
                        let orders: Vec<_> = orders
                            .iter()
                            .filter(|c| c.intent.receipt_binding.is_some())
                            .map(|c| c.intent.call)
                            .collect();
                        if !orders.is_empty() {
                            let call = orders[draw(orders.len())];
                            both.receive(call, draw(5) == 0, draw(3) as u64, draw(3) == 0);
                        }
                    }
                    _ => {
                        seen.insert(both.associate(draw(3) as u64, entry).to_owned());
                    }
                }
                both.decides_alike();
            }
            let states = both.state.typed_calls.values().map(|c| &c.state);
            for state in states {
                let state = serde_json::to_value(state).unwrap();
                seen.insert(state["state"].as_str().unwrap().to_owned());
            }
        }
        let reached = [
            "association mapped",
            "association quarantined",
            "association refused",
            "barrier",
            "confirmed",
            "continuation",
            "disposed",
            "disposition accepted: false",
            "disposition accepted: true",
            "identity_exclusion",
            "receipt_confirmed",
            "unresolved",
        ];
        for wanted in reached {
            assert!(seen.contains(wanted), "{wanted} not in {seen:?}");
        }
    }

    /// The history a decision reads does not grow with the dispositions already replaced.
    #[test]
    fn dispositions_already_replaced_are_never_projected() {
        let mut both = Both::new();
        both.operate(0, Operation::Create, Requester::Session);
        for n in 0..40 {
            both.dispose(0, vec![1], CONTINUATIONS[n % 4]);
            both.decides_alike();
            let entry = resource(0);
            let mut projection = Projection::new(&both.state);
            projection.barrier(&entry, None);
            assert_eq!(projection.records.len(), 2);
        }
        let accepted =
            |r: &&DispositionRecord| matches!(r.report, DispositionReport::Accepted { .. });
        assert_eq!(both.state.dispositions.iter().filter(accepted).count(), 40);
    }

    /// Contact hands over the target's own machine and deletion, for machine traffic alone, and
    /// decides as the model does with every mapping and deletion in front of it.
    #[test]
    fn unrelated_deletions_are_never_projected() {
        let mut state = Both::new().state;
        let index = Target::AllocationIndex(0);
        let gone = Target::VendorMachine("gone-7".into());
        for target in [&index, &gone] {
            state.associations.push(Association {
                target: target.clone(),
                entry: ENTRIES[0].into(),
            });
        }
        state.contact_mapping(ContactMapping {
            target: index.clone(),
            vendor: "kept".into(),
        });
        for n in 0..200 {
            state.deletion(format!("gone-{n}"));
        }
        let entries = ENTRIES.map(|entry| Target::Entry(entry.into()));
        let targets = [&index, &gone, &entries[0], &entries[1]];
        let mut refused = Vec::new();
        for deleted in [false, true] {
            if deleted {
                state.deletion("kept".into());
            }
            for (position, target) in targets.into_iter().enumerate() {
                for operation in OPERATIONS {
                    for route in [ReadRoute::Machine, ReadRoute::VendorEvidence] {
                        let question = Question {
                            route,
                            ..Question::harness(target, operation, Requester::HarnessFlow)
                        };
                        let owner = Resource::Entry(state.owner(target).unwrap().to_owned());
                        let mut projection = Projection::new(&state);
                        projection.contact(&question);
                        let traffic = operation == Operation::Exec
                            || (operation == Operation::Read && route == ReadRoute::Machine);
                        let own =
                            usize::from(traffic && (position == 1 || position == 0 && deleted));
                        let carried = |r: &&(u64, lean::Rec)| matches!(r.1, lean::Rec::Deleted(_));
                        assert_eq!(projection.records.iter().filter(carried).count(), own);
                        assert!(projection.records.len() <= 3, "{:?}", projection.records);
                        let decided = projection.admit(&owner, &question);

                        let mut whole = Projection::new(&state);
                        whole.contact(&question);
                        whole.records.retain(|(_, r)| {
                            !matches!(r, lean::Rec::Deleted(_) | lean::Rec::ContactMapping { .. })
                        });
                        for mapping in &state.contact_mappings {
                            whole.contacts(&mapping.target, &mapping.vendor);
                        }
                        if position == 3 {
                            whole.reachable(target);
                        }
                        for vendor in &state.deleted_machines {
                            let vendor = whole.id(vendor);
                            whole.records.push((0, lean::Rec::Deleted(vendor)));
                        }
                        assert_eq!(decided, whole.admit(&owner, &question));
                        refused.extend(decided.err().filter(|_| !deleted).map(|r| (position, r)));
                    }
                }
            }
        }
        // Three kinds of machine traffic: a command on either route, and a machine read.
        let expected = [(1, RequestRefusal::Deleted), (2, RequestRefusal::Unmapped)];
        assert_eq!(refused, expected.map(|r| vec![r; 3]).concat());
    }
}
