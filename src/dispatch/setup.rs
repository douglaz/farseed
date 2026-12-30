//! Approved setup entries, their journaled allocation identities and operator answers.
use super::*;
use crate::allocation::{self, Family, Identity, Metadata};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecurringCost {
    pub amount: u64,
    pub unit: Unit,
    pub period: Period,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Sat,
    Millisat,
    EurCent,
    UsdCent,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Period {
    Month,
    Billing {
        count: u64,
        interval: BillingInterval,
    },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BillingInterval {
    Hour,
    Day,
    Month,
    Year,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MachineEntry {
    pub machine: String,
    pub vendor: String,
    pub product: String,
    pub region: String,
    pub cost: RecurringCost,
}

/// Implementation reading: compiled fixture data, not a vendor's price.
pub fn fixture_setup() -> Vec<MachineEntry> {
    ["fixture", "fixture-other"]
        .into_iter()
        .enumerate()
        .map(|(i, machine)| MachineEntry {
            machine: machine.into(),
            vendor: "Fixture vendor".into(),
            product: "Fixture machine".into(),
            region: "Fixture region".into(),
            cost: RecurringCost {
                amount: 1000 * (i as u64 + 1),
                unit: Unit::Sat,
                period: Period::Month,
            },
        })
        .collect()
}

pub fn totals(entries: &[MachineEntry]) -> Result<(u64, u64), String> {
    let monthly = entries
        .iter()
        .try_fold(0u64, |n, e| n.checked_add(e.cost.amount))
        .ok_or("setup cost overflow")?;
    Ok((
        monthly,
        monthly.checked_mul(12).ok_or("setup cost overflow")?,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessModel {
    Maintained,
    Sealed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Access {
    pub model: AccessModel,
    pub profile: String,
    pub revision: u32,
}

pub(crate) const LEGACY_AD_HOC_REVISION: u32 = 3;

pub fn ad_hoc_revision() -> u32 {
    crate::TENANT_PROFILES
        .iter()
        .find(|(name, _)| *name == "ad-hoc")
        .expect("compiled ad-hoc profile")
        .1
        .lines()
        .find_map(|line| line.strip_prefix("Profile revision: "))
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| s.parse().ok())
        .expect("profile revision")
}
impl Access {
    pub fn ad_hoc() -> Self {
        Self {
            model: AccessModel::Maintained,
            profile: "ad-hoc".into(),
            revision: ad_hoc_revision(),
        }
    }
    fn validate(&self) -> Result<(), String> {
        if self.model != AccessModel::Maintained || self.profile != "ad-hoc" {
            return Err("unsupported ad-hoc access model or profile".into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassAnswer {
    Yes,
    No,
    NotSure,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachineClass {
    SinglePurpose,
    MultiTenant,
}
impl ClassAnswer {
    pub fn class(self) -> MachineClass {
        match self {
            Self::No => MachineClass::SinglePurpose,
            Self::Yes | Self::NotSure => MachineClass::MultiTenant,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassRecord {
    pub machine: String,
    pub answer: ClassAnswer,
    pub class: MachineClass,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccessRecord {
    pub machine: String,
    pub access: Access,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovedEntry {
    pub entry: MachineEntry,
    pub identity: Identity,
    #[serde(deserialize_with = "required_access")]
    pub access: Option<Access>,
}
fn required_access<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Access>, D::Error> {
    Option::<Access>::deserialize(deserializer)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupApproval {
    pub entries: Vec<ApprovedEntry>,
    pub monthly_sat: u64,
    pub annual_sat: u64,
    /// `ARC-36a`: every entry is admitted as multi-tenant by the harness default, journaled with
    /// the approval and so before binding. Approvals from before this rule omit it and leave the
    /// class for the operator's answer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub class_default: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SetupRecord {
    Approval(SetupApproval),
    Class(ClassRecord),
    Access(AccessRecord),
    Requirements(Box<crate::declaration::ApprovalRecord>),
}
impl ApprovedMachine {
    /// The class came from the harness's conservative default, not an operator's answer
    /// (`ARC-36a`). A default is never an answer.
    pub fn harness_default(&self) -> bool {
        self.answer.is_none() && self.class == Some(MachineClass::MultiTenant)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovedMachine {
    pub approved: ApprovedEntry,
    pub answer: Option<ClassAnswer>,
    pub class: Option<MachineClass>,
    pub declaration: Option<crate::declaration::Declaration>,
    pub requirements: Vec<crate::declaration::ApprovalRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BindingRefusal {
    NoEntry,
    ClassMissing,
    AccessMissing,
}

impl Dispatch {
    pub(crate) fn entry_setup_approval(&self, machine: &str) -> Option<u64> {
        self.poc_approvals
            .get(machine)
            .copied()
            .or(self.setup_approval)
    }
    /// PoC machines have individual approvals with their own cost terms.
    /// `answer` is the operator's explicit class answer; `None` admits the machine under the
    /// harness's conservative multi-tenant default (`ARC-36a`).
    pub(crate) fn apply_poc_machine(
        &mut self,
        allocation: &mut Metadata,
        approved: ApprovedEntry,
        answer: Option<ClassAnswer>,
    ) -> Result<(), String> {
        self.check_poc_machine(&approved)?;
        allocation
            .apply(&allocation::Event::Reserve(approved.identity.clone()))
            .map_err(|e| e.to_string())?;
        self.enter_poc_machine(approved, answer);
        Ok(())
    }
    /// A machine a restore brings back: its identity is already listed in the restored
    /// allocation metadata, so nothing is reserved (`STA-22b`).
    pub(crate) fn apply_restored_machine(
        &mut self,
        approved: ApprovedEntry,
        answer: Option<ClassAnswer>,
    ) -> Result<(), String> {
        self.check_poc_machine(&approved)?;
        self.enter_poc_machine(approved, answer);
        Ok(())
    }
    fn check_poc_machine(&self, approved: &ApprovedEntry) -> Result<(), String> {
        if self.approved_entries.contains_key(&approved.entry.machine)
            || approved.identity.family != Family::Machines
        {
            return Err("setup requires a new machine name and identity".into());
        }
        approved
            .access
            .as_ref()
            .ok_or("setup access missing")?
            .validate()
    }
    fn enter_poc_machine(&mut self, approved: ApprovedEntry, answer: Option<ClassAnswer>) {
        let name = approved.entry.machine.clone();
        self.associations.push(Association {
            target: Target::AllocationIndex(approved.identity.index),
            entry: name.clone(),
        });
        self.current_installations.entry(name.clone()).or_default();
        self.approved_entries.insert(
            name,
            ApprovedMachine {
                approved,
                answer,
                class: Some(answer.map_or(MachineClass::MultiTenant, ClassAnswer::class)),
                declaration: None,
                requirements: Vec::new(),
            },
        );
    }
    /// The entry and its index must be journaled, then its class and access model, before binding.
    /// Access at binding is an implementation reading of ARC-44's installation boundary.
    pub fn check_binding(&self, entry: &str) -> Result<(), BindingRefusal> {
        let machine = self
            .approved_entries
            .get(entry)
            .ok_or(BindingRefusal::NoEntry)?;
        if machine.class.is_none() {
            return Err(BindingRefusal::ClassMissing);
        }
        if machine.approved.access.is_none() {
            return Err(BindingRefusal::AccessMissing);
        }
        Ok(())
    }

    pub fn check_installation(&self, entry: &str) -> Result<(), String> {
        self.check_binding(entry)
            .map_err(|e| format!("installation facts: {e:?}"))?;
        let m = &self.approved_entries[entry];
        let d = m
            .declaration
            .as_ref()
            .ok_or("installation facts: approved declaration missing")?;
        d.validate(m.class.expect("checked class"))
    }

    pub fn check_proposal(&self, proposal: &crate::declaration::Proposal) -> Result<(), String> {
        use crate::declaration::Proposal;
        self.check_binding(proposal.machine())
            .map_err(|e| format!("proposal facts: {e:?}"))?;
        let m = &self.approved_entries[proposal.machine()];
        match proposal {
            Proposal::Declaration { declaration, .. } => {
                declaration.validate(m.class.expect("checked class"))?;
                declaration.validate_ad_hoc_minimum()
            }
            Proposal::TightenClass { class, .. } => {
                if m.class != Some(MachineClass::SinglePurpose)
                    || *class != MachineClass::MultiTenant
                {
                    return Err("class tightening only".into());
                }
                if let Some(d) = &m.declaration {
                    d.validate(*class)?;
                }
                Ok(())
            }
        }
    }

    pub(crate) fn check_requirements(
        &self,
        record: &crate::declaration::ApprovalRecord,
    ) -> Result<(), String> {
        self.check_proposal(&record.proposal)?;
        if self.approved_entries.values().any(|m| {
            m.requirements
                .iter()
                .any(|r| r.session == record.session && r.candidate == record.candidate)
        }) {
            return Err("repeated requirements approval".into());
        }
        let machine = &self.approved_entries[record.proposal.machine()];
        if machine.approved.access.as_ref() != Some(&record.access) || record.session.is_empty() {
            return Err("requirements profile provenance".into());
        }
        Ok(())
    }

    pub(crate) fn apply_setup(
        &mut self,
        allocation: &mut Metadata,
        event: &SetupRecord,
    ) -> Result<(), String> {
        match event {
            SetupRecord::Approval(approval) => {
                if !self.approved_entries.is_empty() || approval.entries.is_empty() {
                    return Err("setup already approved or empty".into());
                }
                let entries: Vec<_> = approval.entries.iter().map(|a| a.entry.clone()).collect();
                if totals(&entries)? != (approval.monthly_sat, approval.annual_sat) {
                    return Err("setup totals differ from approved costs".into());
                }
                for approved in &approval.entries {
                    let entry = &approved.entry;
                    let name = &entry.machine;
                    if [name, &entry.vendor, &entry.product, &entry.region]
                        .iter()
                        .any(|fact| fact.is_empty())
                    {
                        return Err("approved entry has an empty machine fact".into());
                    }
                    if self.approved_entries.contains_key(name) {
                        return Err("approved entry name reused".into());
                    }
                    if approved.identity.family != Family::Machines {
                        return Err("approved entry needs a machine-family index".into());
                    }
                    if let Some(access) = &approved.access {
                        access.validate()?;
                    }
                    allocation
                        .apply(&allocation::Event::Reserve(approved.identity.clone()))
                        .map_err(|e| e.to_string())?;
                    self.approved_entries.insert(
                        name.clone(),
                        ApprovedMachine {
                            approved: approved.clone(),
                            answer: None,
                            class: approval.class_default.then_some(MachineClass::MultiTenant),
                            declaration: None,
                            requirements: Vec::new(),
                        },
                    );
                    self.associations.push(Association {
                        target: Target::AllocationIndex(approved.identity.index),
                        entry: name.clone(),
                    });
                    self.current_installations.entry(name.clone()).or_default();
                }
            }
            SetupRecord::Class(record) => {
                let machine = self
                    .approved_entries
                    .get_mut(&record.machine)
                    .ok_or("class names no approved entry")?;
                // An explicit answer may replace the harness default during initial admission;
                // the store refuses it once the machine has been bound.
                if machine.class.is_some() && !machine.harness_default() {
                    return Err("class already answered".into());
                }
                if record.class != record.answer.class() {
                    return Err("class differs from the answer".into());
                }
                machine.answer = Some(record.answer);
                machine.class = Some(record.class);
            }
            SetupRecord::Requirements(record) => {
                self.check_requirements(record)?;
                let machine = self
                    .approved_entries
                    .get_mut(record.proposal.machine())
                    .expect("checked machine");
                match &record.proposal {
                    crate::declaration::Proposal::Declaration { declaration, .. } => {
                        machine.declaration = Some(declaration.clone())
                    }
                    crate::declaration::Proposal::TightenClass { class, .. } => {
                        machine.class = Some(*class)
                    }
                }
                machine.requirements.push(record.as_ref().clone());
            }
            SetupRecord::Access(record) => {
                record.access.validate()?;
                let machine = self
                    .approved_entries
                    .get_mut(&record.machine)
                    .ok_or("access names no approved entry")?;
                if machine.approved.access.is_some() {
                    return Err("access already recorded".into());
                }
                machine.approved.access = Some(record.access.clone());
            }
        }
        Ok(())
    }

    /// Page-safe projection: allocation family and index, never the seed identifier.
    pub fn setup_view(&self) -> serde_json::Value {
        self.setup_view_with(|m, row| row["requirements"] = serde_json::json!(m.requirements))
    }

    /// The rows of a routine report. A machine `idle` names, whose setup needs no answer, gets
    /// a short row: its name and what the server list counts. Its full row is read on demand
    /// through [`Self::setup_entry`], so a long list of machines does not grow every report.
    pub(crate) fn setup_report(
        &self,
        earlier_sessions: impl Fn(&str) -> usize,
        idle: impl Fn(&str) -> bool,
    ) -> serde_json::Value {
        self.approved_entries
            .values()
            .map(|m| {
                let machine = m.approved.entry.machine.as_str();
                if idle(machine) && m.class.is_some() && m.approved.access.is_some() {
                    return serde_json::json!({
                        "entry": {"machine": machine}, "summary": true,
                        "declared": m.declaration.is_some(),
                        "earlier_session_count": earlier_sessions(machine),
                    });
                }
                Self::report_row(m, earlier_sessions(machine))
            })
            .collect::<Vec<_>>()
            .into()
    }

    /// One machine's full report row, whatever the size of the list.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn setup_entry(&self, machine: &str, earlier: usize) -> Option<serde_json::Value> {
        self.approved_entries
            .get(machine)
            .map(|m| Self::report_row(m, earlier))
    }

    fn report_row(m: &ApprovedMachine, earlier: usize) -> serde_json::Value {
        let mut row = Self::setup_row(m);
        row["requirements_count"] = m.requirements.len().into();
        row["class_tightened"] = (m.answer == Some(ClassAnswer::No)
            && m.class == Some(MachineClass::MultiTenant))
        .into();
        row["earlier_session_count"] = earlier.into();
        row
    }

    fn setup_row(m: &ApprovedMachine) -> serde_json::Value {
        let provenance = m.class.map(|_| {
            if m.harness_default() {
                "harness_default"
            } else {
                "operator_answer"
            }
        });
        serde_json::json!({
            "entry": m.approved.entry, "family": m.approved.identity.family, "index": m.approved.identity.index,
            "answer": m.answer, "class": m.class, "class_provenance": provenance,
            "access": m.approved.access, "declaration": m.declaration,
        })
    }

    fn setup_view_with(
        &self,
        add: impl Fn(&ApprovedMachine, &mut serde_json::Value),
    ) -> serde_json::Value {
        self.approved_entries
            .values()
            .map(|m| {
                let mut row = Self::setup_row(m);
                add(m, &mut row);
                row
            })
            .collect::<Vec<_>>()
            .into()
    }
}
