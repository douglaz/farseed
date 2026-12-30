//! Deletion contact (`STA-24` with the dispatch witnesses' schema 9): machine traffic is checked,
//! in the final send decision, against the journal's admitted deletions. A vendor machine target
//! is checked by that identity. An entry or allocation-index target is checked through the exact
//! contact mapping admitted for that target, never through the shared entry. An entry with any
//! admitted contact mapping names a vendor machine, so a target of it without its own exact
//! mapping is refused as unmapped. An entry with none, such as a paired server, has no vendor
//! machine that a deletion could name.
//!
//! A deletion is an already admitted fact, recorded once. It settles no call and adds no terminal
//! record for work sent before it.
use super::*;

/// How the harness adapter classified a read's real destination. A machine read is an outgoing
/// job-record request; it is the conservative default. Vendor evidence reads are chosen
/// explicitly and keep ordinary approval checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadRoute {
    Machine,
    VendorEvidence,
}

/// One already admitted alias-to-machine fact: an entry or allocation-index target and the
/// immutable vendor machine id it names.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactMapping {
    pub target: Target,
    pub vendor: String,
}

impl Dispatch {
    /// Whether `mapping` is already admitted; refuses one that names no approved entry, a vendor
    /// or inference target, or a target already mapped to another machine.
    pub(crate) fn check_contact_mapping(&self, mapping: &ContactMapping) -> Result<bool, String> {
        if !matches!(
            mapping.target,
            Target::Entry(_) | Target::AllocationIndex(_)
        ) || mapping.vendor.is_empty()
            || !matches!(self.resolve(&mapping.target), Some(Resource::Entry(_)))
        {
            return Err("a contact mapping names an approved entry or its index".into());
        }
        match self
            .contact_mappings
            .iter()
            .find(|m| m.target == mapping.target)
        {
            Some(existing) if existing.vendor == mapping.vendor => Ok(true),
            Some(_) => Err("the target already maps to another machine".into()),
            None => Ok(false),
        }
    }

    pub(crate) fn contact_mapping(&mut self, mapping: ContactMapping) {
        self.contact_mappings.push(mapping);
    }

    /// Keep old call records and the allocation's exact contact fence when its display name is reused.
    pub(crate) fn retire_provisiond_entry(&mut self, entry: &str) {
        self.contact_mappings
            .retain(|mapping| !matches!(&mapping.target, Target::Entry(name) if name == entry));
        self.unresolved_calls.remove(&Resource::Entry(entry.into()));
        self.standing.remove(entry);
        self.current_installations.remove(entry);
    }

    pub(crate) fn check_deletion(&self, vendor: &str) -> Result<bool, String> {
        if vendor.is_empty() {
            return Err("a deletion names a vendor machine".into());
        }
        Ok(self.deleted_machines.iter().any(|v| v == vendor))
    }

    pub(crate) fn deletion(&mut self, vendor: String) {
        self.deleted_machines.push(vendor);
    }

    /// The deletion-contact check for machine traffic to `target`.
    pub fn check_contact(&self, target: &Target) -> Result<(), RequestRefusal> {
        let resource = self.resolve(target).unwrap_or(Resource::Inference);
        let question = model::Question::harness(target, Operation::Read, Requester::HarnessFlow);
        model::Projection::new(self)
            .contact(&question)
            .admit(&resource, &question)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn dispatch() -> Dispatch {
        let mut d = Dispatch::default();
        for (index, name) in (0..).zip(["vendor-backed", "paired"]) {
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
            d.apply_restored_machine(approved, Some(ClassAnswer::No))
                .unwrap();
        }
        d
    }

    #[test]
    fn deletion_refuses_machine_traffic_by_exact_identity() {
        let mut d = dispatch();
        let index = Target::AllocationIndex(0);
        d.associations.push(Association {
            target: index.clone(),
            entry: "vendor-backed".into(),
        });
        let mapping = ContactMapping {
            target: index.clone(),
            vendor: "v1".into(),
        };
        assert_eq!(d.check_contact_mapping(&mapping), Ok(false));
        d.contact_mapping(mapping.clone());
        assert_eq!(d.check_contact_mapping(&mapping), Ok(true));
        assert!(
            d.check_contact_mapping(&ContactMapping {
                vendor: "v2".into(),
                ..mapping
            })
            .is_err()
        );
        // The entry now names a vendor machine: a target with no exact mapping is unmapped,
        // and the paired entry, which names none, is unaffected.
        let entry = Target::Entry("vendor-backed".into());
        assert_eq!(d.check_contact(&entry), Err(RequestRefusal::Unmapped));
        assert_eq!(d.check_contact(&Target::Entry("paired".into())), Ok(()));
        assert_eq!(d.check_contact(&index), Ok(()));
        assert_eq!(d.check_deletion("v1"), Ok(false));
        d.deletion("v1".into());
        assert_eq!(d.check_deletion("v1"), Ok(true));
        assert_eq!(d.check_contact(&index), Err(RequestRefusal::Deleted));
        assert_eq!(
            d.check_contact(&Target::VendorMachine("v1".into())),
            Err(RequestRefusal::Deleted)
        );
        assert_eq!(d.check_contact(&Target::VendorMachine("v3".into())), Ok(()));
        // Only a command and a machine-routed read are machine traffic; no route is a machine one.
        let asked = |operation, read_route| {
            let facts = Facts {
                arguments: BTreeMap::new(),
                cost_bound: 0,
                bundle_commit: "c".into(),
            };
            let request = Request {
                receipt_binding: None,
                target: index.clone(),
                operation,
                read_route,
                session: "s".into(),
                requester: Requester::Operator,
                facts: facts.clone(),
                approved: Some(OperationApproval {
                    receipt_binding: None,
                    restated_modes: vec![],
                    resource: Resource::Entry("vendor-backed".into()),
                    target: index.clone(),
                    operation,
                    session: "s".into(),
                    requester: Requester::Operator,
                    facts,
                }),
            };
            d.check_request(&request).map(|_| ())
        };
        let deleted = Err(RequestRefusal::Deleted);
        assert_eq!(asked(Operation::Read, None), deleted);
        assert_eq!(asked(Operation::Read, Some(ReadRoute::Machine)), deleted);
        assert_eq!(asked(Operation::Exec, None), deleted);
        assert_eq!(
            asked(Operation::Read, Some(ReadRoute::VendorEvidence)),
            Ok(())
        );
        assert_eq!(asked(Operation::Reset, None), Ok(()));
    }
}
