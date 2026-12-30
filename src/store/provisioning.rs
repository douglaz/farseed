//! Durable procurement. Possibly-sent intents are never retried, except that an Uncertain
//! purchase is sent once more under its saved Order ID to a Honouring provider.
use super::*;
use crate::dispatch::{
    Access, ApprovedEntry, BillingInterval, ClassAnswer, MachineEntry, Period, RecurringCost, Unit,
};
use crate::pins::Hold;
use crate::poc::provisioning::{
    self as protocol, Api, BillingTerms, ProviderId, PublishedKeys, REFUSED, Selection, Vendor,
    VendorRequest, array,
};
#[cfg(all(test, not(target_arch = "wasm32")))]
use crate::poc::provisioning::{text, timestamp};
use crate::poc::targets::TargetRecord;
use std::collections::{BTreeMap, BTreeSet};

const MAX_RECOVERY_MACHINES: usize = 7;
const PAYMENT_HISTORY_LIMIT: usize = 100;

fn close_eligible(p: &Purchase, now: u64) -> bool {
    p.vm.is_some()
        && p.target.is_none()
        && p.invoice_recovery_block.is_none()
        && p.payment
            .as_ref()
            .is_none_or(|pay| p.vendor.close_payment_eligible(pay, now))
}
/// A restored rental's keys are readable only by the provider account that rented it.
pub(crate) const OTHER_ACCOUNT: &str = "This vault does not hold the provider account that rented this server, so its host keys cannot be confirmed here and Farseed does not connect to it. To keep using the server, pair it in a new vault.";
/// A purchase whose machine published two different sets before it was ever used.
const KEYS_CONFIRMED: &str =
    "The provider already confirmed this server's host keys, so there is nothing to check.";
const KEYS_CHANGED: &str = "The provider changed this machine's published host keys before it was ready, so Farseed does not connect to it. Ask the provider about it before you use it.";
const ENTERED_REFUSED: &str = "This page no longer starts purchases on a provider account you entered yourself. Your existing machines keep working here.";
const ENTERED_ISSUANCE_REFUSED: &str = "This page can't pay for this purchase, because it no longer issues invoices on a provider account you entered yourself. Leave it with Stop this purchase or Close purchase below. Your existing machines keep working here.";
const ORDER_CONFIRMATION_MISSING: &str = "The outcome of your machine order is unknown. The page asks the browser to send one request per attempt. Press “Check the order again” to see if your order went through.";
const INVOICE_CONFIRMATION_MISSING: &str = "The outcome of your invoice request is unknown. The page asks the browser to send one request per attempt. Press “Check the order again” to see if your invoice is ready.";
const INVOICE_TERMS_UNVERIFIED: &str = "The page couldn’t match the provider’s invoices to the price and terms you approved. This purchase is paused.";
const INVOICE_HISTORY_INCOMPLETE: &str =
    "The page couldn’t check all of the provider’s invoices. This purchase is paused.";
const INVOICE_DETAIL_UNVERIFIED: &str =
    "The page couldn’t verify the invoice with the provider. This purchase is paused.";
const INVOICE_ALREADY_PAID: &str =
    "The provider shows an invoice already paid for this machine. This purchase is paused.";
const INVOICES_EXPIRED: &str =
    "The provider’s invoices for this machine have expired. This purchase is paused.";
const INVOICE_EXPIRED_BEFORE_DISPLAY: &str = "An invoice expired before the page could show it. Press “Check the order again” to see if another invoice is ready.";
const INVOICE_REOPEN_TO_CHECK: &str = "The page couldn’t finish saving the invoice status. Reopen and unlock the page before checking the order again.";

fn stopped_message(p: &Purchase, stage: StopStage, entered: bool) -> String {
    match stage {
        StopStage::BeforeMachine => {
            "Stopped: order abandoned; no machine adopted. Any late order will be ignored.".into()
        }
        StopStage::PaymentConflict => {
            let vm =
                p.vm.as_ref()
                    .map(|vm| &vm["id"])
                    .expect("stopped associated purchase");
            if entered {
                format!(
                    "Stopped: this purchase's payment couldn't be confirmed here. Machine {vm} is left as it is at the provider; manage it there."
                )
            } else {
                format!(
                    "Stopped: this purchase's payment couldn't be confirmed here. Machine {vm} is left as it is at the provider. This purchase will never use, invoice or pay for it; if it is unpaid, the provider deletes it within about an hour."
                )
            }
        }
        StopStage::UnpaidOrder => {
            "Stopped: unpaid order cancelled before any server was created. Nothing was ordered or charged. You can start over.".into()
        }
        StopStage::FirstContact => {
            let vm =
                p.vm.as_ref()
                    .map(|vm| &vm["id"])
                    .expect("stopped associated purchase");
            let mut message = format!(
                "Stopped: machine {vm} never answered its first contact, so this purchase is archived on this phone. The machine stays paid for and untouched at the provider; send the provider the copied details to keep it or ask for a refund. This page will never use it."
            );
            if !p.duplicate_orders.is_empty() {
                let ids = p
                    .duplicate_orders
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>();
                message.push_str(&format!(
                    " Spare machines left with the provider: {}.",
                    ids.join(", ")
                ));
            }
            message
        }
    }
}
fn stop_prompt(p: &Purchase, stop: &Stopped, entered: bool) -> String {
    if stop.stage == StopStage::PaymentConflict {
        return stopped_message(p, stop.stage, entered)
            .trim_start_matches("Stopped: this purchase's payment couldn't be confirmed here. ")
            .into();
    }
    if stop.failing_ids.is_empty() {
        "No machine has appeared for this order. Stopping doesn't cancel anything at the provider: if an order arrived there, it stays unpaid and expires by itself within about an hour. This page will never use or invoice it. Nothing has been charged.".into()
    } else {
        let mut text = stop
            .failing_ids
            .iter()
            .map(|id| {
                format!(
                    "Machine {id} matches this order but can't be used here; it is left as it is."
                )
            })
            .collect::<Vec<_>>()
            .join(" ");
        text.push_str(" Stopping cancels nothing at the provider, and this purchase will never use or invoice any machine.");
        text
    }
}
fn closed_message(p: &Purchase, entered: bool) -> String {
    if let Some(stop) = &p.stopped {
        return stopped_message(p, stop.stage, entered);
    }
    p.vendor.closed_message(
        p.vm.as_ref().expect("closed associated purchase"),
        p.payment.as_ref(),
    )
}
fn default_purchase_user() -> String {
    Vendor::Lnvps.default_user()
}

// Only EmailEntered carries personal data, in encrypted journal custody. This projection
// publishes booleans only; historical addresses remain held against every output boundary.
#[derive(Default)]
pub(super) struct EmailState {
    required: bool,
    expected: Option<Zeroizing<String>>,
}

fn valid_email(email: &str) -> bool {
    !email.is_empty()
        && email.len() <= 254
        && email.contains('@')
        && email.contains('.')
        && !email.chars().any(|c| c.is_control() || c.is_whitespace())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Purchase {
    #[serde(
        default = "Vendor::legacy_lnvps",
        skip_serializing_if = "Vendor::is_lnvps"
    )]
    pub vendor: Vendor,
    pub origin: String,
    pub machine: String,
    pub identity: Identity,
    pub relay_identity: Identity,
    /// The operator's explicit answer; `None` is the harness's multi-tenant default, journaled
    /// with the approval before binding (`ARC-36a`).
    pub class_answer: Option<ClassAnswer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile_revision: Option<u32>,
    pub account: String,
    pub relay: String,
    pub selected: Selection,
    #[serde(default = "default_purchase_user")]
    pub user: String,
    pub approved_at: u64,
    #[serde(default)]
    pub pending_selection: Option<Selection>,
    pub registration_sent: bool,
    pub ssh_key: Option<Value>,
    pub create: Option<Create>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    order_id: Option<String>,
    /// Saved with the Order ID from the catalogue read for this send: a Honouring provider.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    honours_order_id: bool,
    /// When this Uncertain purchase was last sent again under the same Order ID.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resent_at: Option<u64>,
    /// The latest re-send's reply arrived.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    resend_answered: bool,
    /// The latest earlier re-send whose reply never arrived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lost_resent_at: Option<u64>,
    /// The machine a re-send's reply named; adopted only if it passes every association check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resend_vm: Option<ProviderId>,
    /// The machine the first send's reply named: the only machine association may adopt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    create_vm: Option<ProviderId>,
    /// Approved under the rule that, unless a reply named the machine, a machine is associated
    /// only as the sole one passing every check. Purchases approved before the rule omit it, so
    /// their recorded associations with spares still replay.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    sole_unnamed: bool,
    pub vm: Option<Value>,
    pub invoice: Option<Invoice>,
    #[serde(default)]
    pub billing: Option<Billing>,
    pub payment: Option<Value>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    invoice_history_ids: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invoice_history_at_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invoice_recovery: Option<InvoiceRecovery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invoice_recovery_block: Option<InvoiceRecoveryBlock>,
    pub paid_at: Option<u64>,
    pub publication: Option<Value>,
    pub target: Option<TargetRecord>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub duplicate_orders: Vec<ProviderId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unverified_machines: Vec<ProviderId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stopped: Option<Stopped>,
}

impl Purchase {
    /// The handed-off machine by its provider's own name for it.
    pub(super) fn vendor_machine(&self) -> Option<crate::pins::Vendor> {
        self.target.as_ref()?;
        Some(crate::pins::Vendor {
            provider: self.vendor,
            origin: self.origin.clone(),
            vm_id: self.vendor.id(self.vm.as_ref()?).ok()?,
        })
    }
    /// Whether this approval has a member 1.0 does not: its profile revision or a harness-default
    /// class.
    pub(super) fn needs_newer_journal(&self) -> bool {
        self.profile_revision.is_some() || self.class_answer.is_none()
    }

    pub(super) fn access(&self) -> Access {
        Access {
            revision: self
                .profile_revision
                .unwrap_or(crate::dispatch::LEGACY_AD_HOC_REVISION),
            ..Access::ad_hoc()
        }
    }

    fn summary(&self) -> Value {
        json!({
            "machine": self.machine,
            "origin": self.origin,
            "vm_id": self.vm.as_ref().map(|vm| self.vendor.raw_id(vm)),
            "payment_id": self.payment.as_ref().map(|pay| self.vendor.raw_id(pay)),
            "is_paid": self.payment.as_ref().is_some_and(|pay| self.vendor.paid(pay)),
            "target_saved": self.target.is_some(),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvoiceRecovery {
    observed_ids: BTreeSet<String>,
    expired_unshown_ids: BTreeSet<String>,
    wallet_amount_millisats: u64,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceRecoveryBlock {
    HistoryLimit,
    AlreadyPaid,
}
impl InvoiceRecoveryBlock {
    fn message(self) -> &'static str {
        match self {
            Self::HistoryLimit => INVOICE_HISTORY_INCOMPLETE,
            Self::AlreadyPaid => INVOICE_ALREADY_PAID,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StopStage {
    BeforeMachine,
    PaymentConflict,
    /// A paid machine whose published host key never arrived inside the wait: the operator
    /// archives the purchase so another can start. Nothing is read or changed at the provider.
    FirstContact,
    /// An approved order cancelled before any machine-creation request or invoice was ever sent.
    /// Nothing was ordered at the provider and nothing was charged.
    UnpaidOrder,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stopped {
    pub checked_at: u64,
    pub stage: StopStage,
    pub read_status: u16,
    pub failing_ids: Vec<Value>,
    pub history: Vec<Value>,
}
#[derive(Default)]
pub(super) struct Recovery {
    candidates: Vec<Value>,
    stop: Option<Stopped>,
}
struct Reconciliation {
    candidates: Vec<Value>,
    failing: Vec<ProviderId>,
    ignored: Vec<ProviderId>,
    status: u16,
    checked_at: u64,
}
// `expires` must be present and null. `deleting_on` may be absent: LNVPS added it to the VM status on 2026-07-15
// (e9e0427b), so an older deployment omits it; when present it must be null.
fn unpaid_machine(vm: &Value) -> bool {
    vm.get("expires").is_some_and(Value::is_null)
        && vm.get("deleting_on").is_none_or(Value::is_null)
}
/// A machine made for this Approval: created around its first send or its latest re-send.
fn order_matches(p: &Purchase, vm: &Value, key: &ProviderId) -> bool {
    machine_matches(p, vm, key, true)
}
/// A later reading of the associated machine: `order_matches` without the live address list,
/// which only the handoff decides once the machine is chosen.
fn observation_matches(p: &Purchase, vm: &Value, key: &ProviderId) -> bool {
    machine_matches(p, vm, key, false)
}
fn machine_matches(p: &Purchase, vm: &Value, key: &ProviderId, addresses: bool) -> bool {
    p.create.as_ref().is_some_and(|intent| {
        let latest = p.resent_at.unwrap_or(intent.started);
        p.vendor
            .matches(&p.selected, vm, key, intent.started, latest, addresses)
    })
}
/// `order_matches` as builds before the template counts checked it, for purchases those builds
/// approved (no `sole_unnamed`): their replayed Associated, Observation and Handoff records, and
/// their live Observation and Handoff records.
fn earlier_rule_order_matches(p: &Purchase, vm: &Value, key: &ProviderId) -> bool {
    p.create.as_ref().is_some_and(|intent| {
        let latest = p.resent_at.unwrap_or(intent.started);
        p.vendor
            .matches_earlier_address_rule(&p.selected, vm, key, intent.started, latest)
    })
}
/// The host a purchase's machine is handed off on: the current rule's, or, for a purchase
/// approved before `sole_unnamed` whose machine the current rule cannot hand off but the earlier
/// rule accepts, the single allocated IPv4 the earlier rule handed off on.
fn handoff_host(p: &Purchase, vm: &Value) -> Result<String, String> {
    p.vendor.handoff_host(&p.selected, vm).or_else(|current| {
        if !p.sole_unnamed
            && p.ssh_key
                .as_ref()
                .and_then(|key| p.vendor.id(key).ok())
                .as_ref()
                .is_some_and(|key| earlier_rule_order_matches(p, vm, key))
        {
            p.vendor.allocated_ipv4(vm).map_err(|_| current)
        } else {
            Err(current)
        }
    })
}
/// Whether a later status is still of the machine as it was ordered, with the addresses it was
/// ordered with.
fn still_as_bought(p: &Purchase, vm: &Value) -> bool {
    let key = p.ssh_key.as_ref().and_then(|key| p.vendor.id(key).ok());
    key.as_ref().is_some_and(|key| {
        observation_matches(p, vm, key) || !p.sole_unnamed && earlier_rule_order_matches(p, vm, key)
    }) && handoff_host(p, vm).is_ok()
}
/// Which address rules a procurement projection applies to a custom order's machine.
#[derive(Clone, Copy)]
enum AddressRules {
    /// The current rules: every record of a marked purchase, and the first try for every record.
    Current,
    /// For a purchase approved before `sole_unnamed`, once the current rules refuse a record:
    /// the rules that wrote its records (replay), or that it was open under (live Observation and
    /// Handoff only). Association and Observation use `earlier_rule_order_matches`; a Handoff
    /// requires its machine to pass it too, and its host is the single allocated IPv4.
    Earlier,
}

enum ProcurementApply {
    Live,
    Replay,
}

/// The machine a reply named: the first send's, which alone may be adopted, else the re-send's.
fn named_vm(p: &Purchase) -> Option<&ProviderId> {
    p.create_vm.as_ref().or(p.resend_vm.as_ref())
}
/// Stop's five minutes count from the latest send of this Approval whose reply has not arrived.
fn stop_after(p: &Purchase) -> Option<u64> {
    let latest = if p.resend_answered {
        p.lost_resent_at
    } else {
        p.resent_at
    };
    p.create
        .as_ref()
        .map(|intent| latest.unwrap_or(intent.started).saturating_add(300))
}
fn failing_payments(p: &Purchase, history: &[Value]) -> Result<Vec<Value>, String> {
    let vm = p.vm.as_ref().ok_or(REFUSED)?;
    let billing = p.billing.as_ref().ok_or(REFUSED)?;
    let mut failing = Vec::new();
    for row in history {
        if !p.vendor.suitable_payment(
            row,
            &p.vendor.id(vm)?,
            &billing.terms,
            p.vendor.created(vm)?,
        ) {
            failing.push(json!(p.vendor.payment_id(row)?.to_ascii_lowercase()));
        }
    }
    failing.sort_by_key(Value::to_string);
    Ok(failing)
}
fn initial_history(p: &Purchase, value: &Value) -> Result<Vec<Value>, String> {
    let rows = array(value)?;
    if rows.len() >= PAYMENT_HISTORY_LIMIT {
        return Err("Payment history incomplete; Refresh without issuing another invoice.".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    for row in rows {
        if !ids.insert(p.vendor.payment_id(row)?.to_ascii_lowercase()) {
            return Err(REFUSED.into());
        }
    }
    // Keep conflicting machine ids as evidence; suitability decides whether a row is usable.
    Ok(rows.clone())
}

const NANOS_PER_SECOND: u64 = 1_000_000_000;
const NANOS_PER_MILLI: u64 = 1_000_000;

fn payment_timestamp(payment: &Value, field: &str) -> Result<u64, String> {
    let timestamp = protocol::text(payment, field, 40)?;
    let seconds = protocol::timestamp(timestamp)?;
    let fraction = timestamp
        .split_once('.')
        .map_or("", |(_, fraction)| fraction.trim_end_matches('Z'));
    let nanos = format!("{fraction:0<9}")
        .parse::<u64>()
        .map_err(|_| REFUSED)?;
    Ok(seconds * NANOS_PER_SECOND + nanos)
}

fn recovered_payment_deadline(payment: &Value, bolt11_expires: u64) -> Result<u64, String> {
    Ok(payment_timestamp(payment, "expires")?.min(bolt11_expires.saturating_mul(NANOS_PER_SECOND)))
}

fn approved_wallet_max(terms: &BillingTerms) -> u64 {
    (terms.amount + terms.tax).div_ceil(1_000) * 1_000
}

fn invoice_history_pending(p: &Purchase) -> bool {
    (p.invoice.is_some() || p.payment.is_some()) && p.paid_at.is_none() && p.target.is_none()
}

fn known_invoice_ids(p: &Purchase) -> Result<BTreeSet<String>, String> {
    let mut known = p.invoice_history_ids.clone();
    if let Some(recovery) = &p.invoice_recovery {
        known.extend(recovery.observed_ids.iter().cloned());
    }
    if let Some(payment) = &p.payment {
        known.insert(p.vendor.payment_id(payment)?.to_ascii_lowercase());
    }
    Ok(known)
}

fn invoice_recovery_evidence(
    p: &Purchase,
    observed_ids: &BTreeSet<String>,
    expired_ids: &BTreeSet<String>,
    wallet_amount_millisats: u64,
) -> Result<InvoiceRecovery, String> {
    let terms = &p.billing.as_ref().ok_or(REFUSED)?.terms;
    let previous = p.invoice_recovery.as_ref();
    if p.invoice.is_none()
        || p.payment.is_some()
        || p.invoice_recovery_block.is_some()
        || !(2..PAYMENT_HISTORY_LIMIT).contains(&observed_ids.len())
        || observed_ids.iter().any(|id| {
            id.len() != 64
                || !id
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        })
        || !expired_ids.is_subset(observed_ids)
        || wallet_amount_millisats == 0
        || wallet_amount_millisats > approved_wallet_max(terms)
        || previous.is_some_and(|recovery| {
            recovery.wallet_amount_millisats != wallet_amount_millisats
                || !recovery.observed_ids.is_subset(observed_ids)
        })
    {
        return Err(REFUSED.into());
    }
    let mut expired_unshown_ids = previous
        .map(|r| r.expired_unshown_ids.clone())
        .unwrap_or_default();
    expired_unshown_ids.extend(expired_ids.iter().cloned());
    Ok(InvoiceRecovery {
        observed_ids: observed_ids.clone(),
        expired_unshown_ids,
        wallet_amount_millisats,
    })
}

fn recovered_payment_expired(api: &impl Api, deadline: u64) -> bool {
    api.now_millis() >= deadline.div_ceil(NANOS_PER_MILLI)
}

fn expire_unshown_recovered_payment(
    p: &mut Purchase,
    checked_at_ms: u64,
    expired_ids: &BTreeSet<String>,
) -> Result<(), String> {
    let payment = p.payment.as_ref().ok_or(REFUSED)?;
    let recovery = p.invoice_recovery.as_mut().ok_or(REFUSED)?;
    let invoice = p.vendor.lightning_invoice_terms(payment).ok_or(REFUSED)?;
    let deadline = recovered_payment_deadline(payment, invoice.expires)?;
    if p.paid_at.is_some()
        || p.vendor.paid(payment)
        || p.target.is_some()
        || checked_at_ms < deadline.div_ceil(NANOS_PER_MILLI)
    {
        return Err(REFUSED.into());
    }
    let id = p.vendor.payment_id(payment)?.to_ascii_lowercase();
    if !expired_ids.contains(&id)
        || !expired_ids.is_subset(&recovery.observed_ids)
        || recovery.expired_unshown_ids.contains(&id)
    {
        return Err(REFUSED.into());
    }
    recovery
        .expired_unshown_ids
        .extend(expired_ids.iter().cloned());
    p.payment = None;
    Ok(())
}

fn recovered_payment_changed(
    vendor: Vendor,
    history: &Value,
    detail: &Value,
) -> Result<bool, String> {
    Ok(vendor.payment_changed(history, detail)
        || payment_timestamp(history, "created")? != payment_timestamp(detail, "created")?
        || payment_timestamp(history, "expires")? != payment_timestamp(detail, "expires")?)
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Create {
    pub before: Vec<Value>,
    pub started: u64,
}

fn new_order_id() -> Result<String, String> {
    let mut bytes = [0; 16];
    getrandom::fill(&mut bytes).map_err(|_| REFUSED)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

fn valid_order_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            14 => byte == b'4',
            19 => matches!(byte, b'8' | b'9' | b'a' | b'b'),
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Billing {
    pub vm_id: ProviderId,
    pub terms: BillingTerms,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invoice {
    pub before: Vec<String>,
    pub started: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Record {
    Approved(Box<Purchase>),
    TermsChanged(Selection),
    Reapproved {
        selected: Selection,
        approved_at: u64,
    },
    Closed {
        vm_id: ProviderId,
        inventory_status: u16,
        detail_status: u16,
        history_status: u16,
        checked_at: u64,
    },
    RegistrationSent,
    Registered(Value),
    CreateSent(Create),
    CreateSentWithOrderId {
        intent: Create,
        order_id: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        honours_order_id: bool,
    },
    /// Saved before an Uncertain purchase is sent again to a Honouring provider.
    CreateResent {
        at: u64,
    },
    /// The provider refused the re-send of an Uncertain purchase, or a fresh catalogue read no
    /// longer said it honours Order IDs on the approved terms; later checks only read.
    ResendRefused,
    /// A reply to the latest re-send arrived: the machine it named, or a refusal that also ends
    /// re-sending as `ResendRefused` does, in the same record.
    ResendAnswered {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vm_id: Option<ProviderId>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        refused: bool,
    },
    /// The first send's reply arrived and named this machine; association adopts no other.
    CreateAnswered {
        vm_id: ProviderId,
    },
    EmailRequired,
    EmailEntered {
        email: String,
    },
    EmailVerified,
    CreateEmailRefused,
    MachineEvidenceObserved {
        vm_ids: Vec<ProviderId>,
    },
    Associated(Value),
    AssociatedWithSpares {
        vm: Value,
        spare_ids: Vec<ProviderId>,
    },
    DuplicateOrders {
        vm_ids: Vec<ProviderId>,
    },
    SpareOrdersObserved {
        vm_ids: Vec<ProviderId>,
    },
    PurchaseStopped(Stopped),
    BillingQuoted(Billing),
    InvoiceSent(Invoice),
    Payment {
        payment: Value,
        paid_at: Option<u64>,
    },
    RecoveredPayment {
        payment: Value,
        observed_ids: BTreeSet<String>,
        expired_ids: BTreeSet<String>,
    },
    InvoiceRecoveryObserved {
        observed_ids: BTreeSet<String>,
        expired_ids: BTreeSet<String>,
        wallet_amount_millisats: u64,
    },
    InvoiceHistoryObserved {
        ids: BTreeSet<String>,
        received_at_ms: u64,
    },
    InvoiceRecoveryBlocked(InvoiceRecoveryBlock),
    RecoveredPaymentExpiredBeforeDisplay {
        checked_at_ms: u64,
        expired_ids: BTreeSet<String>,
    },
    Observation(Value),
    Handoff {
        target: TargetRecord,
        publication: Value,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Approval {
    pub origin: String,
    pub machine: String,
    pub relay: String,
    /// Absent or null: the conservative default, with no classification question (`ARC-36a`).
    #[serde(default)]
    pub class_answer: Option<ClassAnswer>,
    pub approve_charge: bool,
    pub approve_maintained_access: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Choice {
    pub offer_id: ProviderId,
    pub image_id: ProviderId,
    pub resources: Option<Value>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct ReviewedSelection {
    provider: Vendor,
    origin: String,
    selected: Selection,
}

#[cfg(any(target_arch = "wasm32", test))]
#[derive(PartialEq)]
pub(crate) struct RecoveryPublication {
    purchase: Value,
    unverified_machines: Vec<ProviderId>,
    invoice_history_ids: BTreeSet<String>,
    invoice_recovery: Option<InvoiceRecovery>,
}

#[cfg(any(target_arch = "wasm32", test))]
impl<S: Storage + Clone, D: Kdf> Local<S, D> {
    pub(crate) fn report_after_purchase_recovery(
        &mut self,
        before: RecoveryPublication,
        outcome: Result<(), String>,
        continuation: &crate::lifecycle::Continuation,
    ) -> String {
        if continuation.check().is_err() {
            return String::new();
        }
        let error = outcome.as_ref().err().map(String::as_str);
        // The page already shows the current order or invoice confirmation on its status line.
        if error.is_none_or(|error| before.purchase["confirmation_message"].as_str() == Some(error))
            && self
                .store()
                .is_some_and(|store| store.procurement_recovery_publication() == before)
        {
            return String::new();
        }
        self.encode_report(self.report(error))
    }
}

impl<S: Storage> Store<S> {
    #[cfg(all(target_arch = "wasm32", feature = "tracer"))]
    pub(crate) fn test_purchase_history(&mut self, end: u32, renew: bool) -> Result<(), String> {
        let source = self
            .poc_target("machine-a")
            .ok_or("fixture target")?
            .clone();
        let identity = self.dispatch.approved_entries["machine-a"]
            .approved
            .identity
            .clone();
        let relay = super::poc_targets::eligible_pass(self.allocation())
            .ok_or("fixture relay")?
            .clone();
        for rank in self.completed_purchases.len() as u32..end {
            let machine = if rank == 0 {
                source.machine.clone()
            } else {
                format!("archive-{rank:02}")
            };
            let mut target = source.clone();
            target.machine.clone_from(&machine);
            let origin = if rank == 0 {
                "https://held-purchase-origin-4827.invalid"
            } else {
                "https://purchase-history.invalid"
            };
            let purchase = serde_json::from_value(json!({
                "origin": origin, "machine": machine,
                "identity": identity, "relay_identity": relay,
                "class_answer": ClassAnswer::No, "account": "fixture",
                "relay": target.relay, "approved_at": 0, "registration_sent": false,
                "selected": {"offer": {}, "image": {}, "charge": {
                    "currency": "BTC", "amount": 100, "interval_amount": 1, "interval_type": "month"
                }},
                "vm": {"id": rank + 100},
                "payment": {"id": format!("{rank:08x}"), "is_paid": true},
                "paid_at": 1, "target": target,
            }))
            .map_err(|error| error.to_string())?;
            self.completed_purchases.push(purchase);
        }
        if renew {
            self.test_session_history("start")?;
            self.poc_targets
                .get_mut("machine-a")
                .ok_or("fixture target")?
                .application_inference_keys
                .push(super::ai_keys::MachineKey {
                    name: "fixture-installed-key".into(),
                    record_id: "fixture-installed-record".into(),
                    application: "Hermes Agent".into(),
                    path: "/run/fixture-key".into(),
                    expires: None,
                });
        }
        Ok(())
    }

    pub(super) fn procurement_ready(&self) -> Result<(), String> {
        self.authority.ordinary()?;
        if self.inference.ended || self.failed.is_some() || self.allocation().seed_backup_owed() {
            return Err("Complete unlock and seed backup before procurement.".into());
        }
        if let Some(why) = &self.procurement_failed {
            return Err(why.clone());
        }
        Ok(())
    }
    pub(crate) fn procurement_account(&self, account: &str) -> Result<(), String> {
        self.procurement_ready()?;
        let (vendor, origin) = self.procurement_scope();
        if self.procurement.as_ref().is_some_and(|p| {
            (p.vendor, p.origin.as_str()) == (vendor, origin) && p.account != account
        }) {
            return Err("The recorded provider account does not match this purchase.".into());
        }
        Ok(())
    }
    pub(crate) fn procurement_vendor(&self) -> Vendor {
        self.procurement_scope().0
    }
    pub(crate) fn procurement_origin(&self) -> &str {
        self.procurement_scope().1
    }
    pub(crate) fn procurement_scope(&self) -> (Vendor, &str) {
        self.procurement
            .as_ref()
            .filter(|p| p.target.is_none() || self.provider_origin.is_empty())
            .map_or((self.provider_vendor, &self.provider_origin), |p| {
                (p.vendor, &p.origin)
            })
    }
    pub(crate) async fn procurement_configure(
        &mut self,
        _account: &protocol::Account,
        _secret: &[u8],
        _origin: &str,
    ) -> Result<(), String> {
        Err(ENTERED_REFUSED.into())
    }
    fn check_api(&self, api: &impl Api) -> Result<(), String> {
        api.current()?;
        api.check_provider(self.procurement_vendor(), self.procurement_origin())?;
        self.procurement_account(&api.account())
    }
    // One exchange, before the credential check every reply must pass.
    async fn provider_exchange(
        &mut self,
        api: &mut impl Api,
        request: VendorRequest,
    ) -> Result<Value, protocol::ReadError> {
        self.check_api(api)?;
        let url = self
            .procurement_vendor()
            .request_url(self.procurement_origin(), &request.path)?;
        self.check_api(api)?;
        let result = api.request(request.method, &url, request.body).await;
        self.check_api(api)?;
        result
    }
    async fn provider_response(
        &mut self,
        api: &mut impl Api,
        request: VendorRequest,
    ) -> Result<(u16, Value), protocol::ReadError> {
        let value = self.provider_exchange(api, request).await?;
        if !crate::poc::inference::safe(self, &value, &[]) {
            return Err(REFUSED.into());
        }
        Ok((api.response_status(), value))
    }
    // A create or a re-send. A successful reply that the credential check rejects may name the
    // machine this purchase made, so it is never treated as lost: nothing of it is kept, and
    // purchasing stops in this open store (the outer error). Every other outcome is
    // `provider_read`'s (the inner result).
    async fn provider_order(
        &mut self,
        api: &mut impl Api,
        request: VendorRequest,
    ) -> Result<Result<Value, String>, String> {
        match self.provider_exchange(api, request).await {
            Ok(value) if crate::poc::inference::safe(self, &value, &[]) => Ok(Ok(value)),
            Ok(_) if (200..300).contains(&api.response_status()) => {
                self.procurement_failed
                    .get_or_insert_with(|| REFUSED.into());
                Err(REFUSED.into())
            }
            Ok(_) => Ok(Err(REFUSED.into())),
            Err(error) => Ok(Err(error.message())),
        }
    }
    async fn provider_read(
        &mut self,
        api: &mut impl Api,
        request: VendorRequest,
    ) -> Result<Value, String> {
        let method = request.method;
        let path = request.path.clone();
        match self.provider_response(api, request).await {
            Ok((_, value)) => Ok(value),
            Err(protocol::ReadError::NotFound) => {
                let p = self.procurement.as_ref();
                if let Some(vm) = p.and_then(|p| p.vendor.id(p.vm.as_ref()?).ok()) {
                    let own = self.procurement_vendor().owns_read(
                        &path,
                        &vm,
                        p.and_then(|p| p.payment.as_ref()),
                    );
                    if method == "GET" && own {
                        return Err(self.procurement_vendor().missing_pause(&vm));
                    }
                }
                Err(protocol::READ_REFUSED.into())
            }
            Err(error) => Err(error.message()),
        }
    }
    // Account replies are private: compare email in worker memory and discard every other
    // field. The ordinary provider_read boundary would reject our own held address.
    async fn private_account(
        &mut self,
        api: &mut impl Api,
        body: Option<Value>,
    ) -> Result<Value, String> {
        self.check_api(api)?;
        let request = self.procurement_vendor().account(body);
        let url = self
            .procurement_vendor()
            .request_url(self.procurement_origin(), &request.path)?;
        let method = request.method;
        let result = api.request(method, &url, request.body).await;
        self.check_api(api)?;
        // Never forward provider errors or account fields to any publication boundary.
        let account = result.map_err(|_| if method == "PATCH" {
            "The email update could not be confirmed. Open the link if it arrived, then Check again. Sending again requires your explicit request."
        } else {
            "Could not read the provider account. Check again; no new order was sent."
        })?;
        if !(200..300).contains(&api.response_status()) || !account.is_object() {
            return Err(
                "Could not read the provider account. Check again; no new order was sent.".into(),
            );
        }
        Ok(account)
    }
    pub(crate) fn procurement_email_eligible(&self) -> bool {
        self.procurement_email.required
            && self.procurement.as_ref().is_some_and(|p| {
                p.create.is_none() && p.vm.is_none() && p.pending_selection.is_none()
            })
    }
    async fn procurement_check_email(&mut self, api: &mut impl Api) -> Result<bool, String> {
        let account = match self.private_account(api, None).await {
            Ok(account) => account,
            // A saved address remains binding after EmailVerified and across interruptions.
            Err(error) if self.procurement_email.expected.is_some() => return Err(error),
            // An optional preflight cannot establish a provider requirement on failure.
            // A previously recorded gate still needs its matching verified account.
            Err(_) => return Ok(!self.procurement_email.required),
        };
        let fields = self.procurement_vendor().account_fields();
        let verified = account[fields.verified].as_bool();
        let matches = self
            .procurement_email
            .expected
            .as_ref()
            .is_none_or(|email| account[fields.email].as_str() == Some(email.as_str()));
        if verified == Some(true) && matches {
            if self.procurement_email.required {
                self.procurement_commit(Record::EmailVerified).await?;
            }
            return Ok(true);
        }
        if self.procurement_email.expected.is_some()
            && (verified.is_none() || account[fields.email].as_str().is_none())
        {
            return Err(
                "Could not read the provider account. Check again; no new order was sent.".into(),
            );
        }
        if self.procurement_email.expected.is_none() {
            if verified != Some(false) {
                return Ok(!self.procurement_email.required);
            }
            let channels = match self
                .provider_response(api, self.procurement_vendor().notification_channels())
                .await
            {
                Ok((status, channels)) if (200..300).contains(&status) => channels,
                _ => return Ok(!self.procurement_email.required),
            };
            match channels[fields.email].as_bool() {
                Some(false) => {
                    if self.procurement_email.required {
                        self.procurement_commit(Record::EmailVerified).await?;
                    }
                    return Ok(true);
                }
                Some(true) => (),
                None => return Ok(!self.procurement_email.required),
            }
        }
        if !self.procurement_email.required {
            self.procurement_commit(Record::EmailRequired).await?;
        }
        Ok(false)
    }
    pub(crate) async fn procurement_email_send(
        &mut self,
        api: &mut impl Api,
        entered: Option<String>,
    ) -> Result<(), String> {
        self.check_api(api)?;
        if !self.procurement_email_eligible() {
            return Err("Email entry is only available before the machine order.".into());
        }
        let email = entered
            .or_else(|| {
                self.procurement_email
                    .expected
                    .as_ref()
                    .map(|email| email.to_string())
            })
            .ok_or("Enter your email address first.")?;
        if !valid_email(&email) {
            return Err("Enter a valid email address.".into());
        }
        let account = self.private_account(api, None).await?;
        let fields = self.procurement_vendor().account_fields();
        let mut body = json!({(fields.email):email});
        // This provider requires the first two flags and overwrites the other two even
        // when omitted. Preserve all four; never copy billing or read-only account fields.
        for field in fields.contact_flags {
            body[field] = json!(account[field].as_bool().ok_or(
                "Provider notification settings are unavailable; the email update was not sent."
            )?);
        }
        self.procurement_commit(Record::EmailEntered { email })
            .await?;
        // A lost PATCH response cannot verify anything and is never automatically resent.
        self.private_account(api, Some(body)).await?;
        self.procurement_resume(api, false).await
    }
    /// Fresh absence evidence is usable only by this explicit action.
    pub(crate) async fn procurement_close(&mut self, api: &mut impl Api) -> Result<(), String> {
        self.check_api(api)?;
        let p = self
            .procurement
            .clone()
            .filter(|p| close_eligible(p, api.now()))
            .ok_or(self.procurement_vendor().close_refused())?;
        let before_invoice = p.invoice.is_none() && p.payment.is_none();
        let vm_id = p.vendor.id(p
            .vm
            .as_ref()
            .ok_or(self.procurement_vendor().close_refused())?)?;
        let (inventory_status, inventory) = self.recovery_inventory(api).await?;
        if before_invoice {
            let (_, known) = self.observe_recovery_inventory(api, &inventory).await?;
            if known.len() > MAX_RECOVERY_MACHINES {
                return Err(
                    "More machines were observed for this order than the page can verify. The purchase remains paused."
                        .into(),
                );
            }
        }
        if p.vendor.unique_ids(&inventory)?.contains(&vm_id) {
            return Err(REFUSED.into());
        }
        for vm in array(&inventory)? {
            self.procurement_vendor().validate_vm(vm)?;
        }
        if !matches!(
            self.provider_response(api, p.vendor.get(&vm_id)).await,
            Err(protocol::ReadError::NotFound)
        ) {
            return Err(REFUSED.into());
        }
        match self
            .provider_response(api, p.vendor.invoice_history(&vm_id))
            .await
        {
            Err(protocol::ReadError::NotFound) => (),
            Ok((status, value)) if (200..300).contains(&status) => {
                self.check_invoice_recovery_history(&vm_id, &value, api.now_millis())
                    .await?;
                return Err(REFUSED.into());
            }
            _ => return Err(REFUSED.into()),
        }
        self.check_api(api)?;
        let checked_at = api.now();
        if self
            .procurement
            .as_ref()
            .is_none_or(|p| !close_eligible(p, checked_at))
        {
            return Err(self.procurement_vendor().close_refused().into());
        }
        self.procurement_commit(Record::Closed {
            vm_id,
            inventory_status,
            detail_status: 404,
            history_status: 404,
            checked_at,
        })
        .await
    }
    // An outstanding purchase still owns the purchase flow. Enrolled targets can coexist.
    fn procurement_can_start(&self) -> bool {
        self.procurement.as_ref().is_none_or(|p| p.target.is_some())
            && self
                .completed_purchases
                .iter()
                .chain(self.procurement.iter())
                .all(|p| {
                    // The machine's identity is durable; its address, relay and pin are not. A
                    // relay cutover and a reinstall both move them after the handover.
                    let current = self.poc_target(&p.machine);
                    p.target.is_some()
                        && current.is_some_and(|current| current.validate().is_ok())
                        && self.poc_target_matches_identity(&p.machine, &p.identity)
                })
            && self
                .dispatch
                .approved_entries
                .iter()
                .all(|(machine, entry)| {
                    self.poc_target_matches_identity(machine, &entry.approved.identity)
                })
            && self
                .poc_targets
                .keys()
                .all(|machine| self.dispatch.approved_entries.contains_key(machine))
    }
    pub(crate) fn procurement_review_selection(&self) -> Option<&Selection> {
        match &self.procurement {
            Some(purchase) if purchase.target.is_none() => purchase.pending_selection.as_ref(),
            _ => self.reviewed_selection(),
        }
    }
    fn reviewed_selection(&self) -> Option<&Selection> {
        let entry = self.procurement_selection.as_ref()?;
        ((entry.provider, entry.origin.as_str()) == self.procurement_scope())
            .then_some(&entry.selected)
    }
    fn set_reviewed_selection(&mut self, selected: Selection) {
        let (provider, origin) = self.procurement_scope();
        self.procurement_selection = Some(ReviewedSelection {
            provider,
            origin: origin.into(),
            selected,
        });
    }
    /// The current purchase's identity as the view reports it, without building the whole view.
    pub(crate) fn procurement_identity(&self) -> Value {
        self.procurement
            .as_ref()
            .map_or(Value::Null, |p| json!(p.identity))
    }
    pub(crate) fn procurement_billing(&self) -> Option<&Billing> {
        self.procurement.as_ref().and_then(|p| p.billing.as_ref())
    }
    pub(crate) fn procurement_view(&self) -> Value {
        let mut view = self.procurement_current_view();
        view["archive"] = json!(self.closed_purchases.iter().map(|p| json!({"machine":p.machine,"vm_id":p.vm.as_ref().map(|vm|p.vendor.raw_id(vm)),"message":closed_message(p, self.provider_account_entered())})).collect::<Vec<_>>());
        if !self.completed_purchases.is_empty() {
            view["completed"] = self
                .completed_purchases
                .iter()
                .map(Purchase::summary)
                .collect();
        }
        view
    }
    /// The server a finished purchase handed over to the active pass, for its registration with the
    /// relay. An order through another relay may have moved the purchase into the history since.
    /// The saved target must still be the one that purchase pinned, or where a cutover moved it.
    fn handed_to_pass(&self, purchase: &Purchase) -> Option<&TargetRecord> {
        let pinned = purchase.target.as_ref()?;
        let current = self.paid_v2_target(&purchase.machine).ok()?;
        (self.poc_target_matches_identity(&purchase.machine, &purchase.identity)
            && (current == pinned
                || self
                    .paid_pass_handover_target(&purchase.machine, pinned)
                    .is_some()))
        .then_some(current)
    }
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn paid_handover_target(&self, machine: &str) -> Result<&TargetRecord, String> {
        self.completed_purchases
            .iter()
            .chain(&self.procurement)
            .filter(|purchase| purchase.machine == machine)
            .find_map(|purchase| self.handed_to_pass(purchase))
            .ok_or_else(|| "No confirmed handover.".into())
    }
    pub(super) fn procurement_report(&self) -> Value {
        let mut view = self.procurement_current_view();
        // The vault does not hold whether the relay confirmed a registration, so the page asks again
        // after each unlock. The relay counts an address it already holds only once.
        let earlier: Vec<_> = self
            .completed_purchases
            .iter()
            .filter(|p| !self.paid_pass_cutover_recorded(&p.machine))
            .filter_map(|p| self.handed_to_pass(p))
            .map(|target| json!({"machine": target.machine, "relay": target.relay}))
            .collect();
        if !earlier.is_empty() {
            view["earlier_handovers"] = earlier.into();
        }
        if let Some(latest) = self.completed_purchases.last() {
            view["completed_count"] = self.completed_purchases.len().into();
            view["latest_completed_machine"] = latest.machine.clone().into();
        }
        if !self.closed_purchases.is_empty() {
            view["closed_count"] = self.closed_purchases.len().into();
        }
        view
    }

    #[cfg(any(target_arch = "wasm32", test))]
    fn purchase_history_window(&self) -> (u64, usize) {
        (self.authority.generation(), self.completed_purchases.len())
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(super) fn publish_purchase_history_window(&self) {
        self.purchase_history_report
            .set(Some(self.purchase_history_window()));
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn protect_purchase_history_page(
        &self,
        generation: u64,
        page: u32,
        request: &str,
    ) -> Option<Value> {
        let window = self.purchase_history_window();
        if self.purchase_history_report.get() != Some(window)
            || window.0 != generation
            || self.authority.ordinary().is_err()
        {
            return None;
        }
        // Completed records are appended in purchase order. Select a slice before projection.
        let purchases: Vec<_> = self
            .completed_purchases
            .chunks(20)
            .nth(page as usize)
            .unwrap_or_default()
            .iter()
            .map(Purchase::summary)
            .collect();
        let value = json!({"task_details":{
            "history":"purchases","page":page,"request":request,"generation":generation.to_string(),
            "count":window.1,"purchases":purchases,
        }});
        let protected = self.protect_page_publication(&value).ok()?;
        let before = &value["task_details"];
        let after = &protected["task_details"];
        let rows = after["purchases"].as_array()?;
        (["history", "page", "request", "generation", "count"]
            .into_iter()
            .all(|field| before[field] == after[field])
            && rows.len() == purchases.len()
            && rows.iter().all(Value::is_object))
        .then_some(protected)
    }

    /// State that can change during the bounded read, without projecting prior purchases.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn procurement_recovery_publication(&self) -> RecoveryPublication {
        let purchase = self.procurement.as_ref();
        let mut view = self.procurement_current_view();
        if let Some(stop) = view["stop"].as_object_mut() {
            // A repeat read refreshes the internal Stop proof without changing the offered control.
            stop.remove("checked_at");
        }
        RecoveryPublication {
            purchase: view,
            unverified_machines: purchase
                .map(|p| p.unverified_machines.clone())
                .unwrap_or_default(),
            invoice_history_ids: purchase
                .map(|p| p.invoice_history_ids.clone())
                .unwrap_or_default(),
            // The receipt time affects expiry calculations, but has no display of its own.
            invoice_recovery: purchase.and_then(|p| p.invoice_recovery.clone()),
        }
    }
    pub(crate) fn procurement_current_view(&self) -> Value {
        let Some(p) = &self.procurement else {
            return json!({"origin":self.procurement_origin(),"selection":self.reviewed_selection(),"closed":self.closed_purchases.last().map(|p| closed_message(p, self.provider_account_entered()))});
        };
        let payment = p
            .payment
            .as_ref()
            .filter(|_| p.invoice_recovery_block.is_none());
        let phase = if p.pending_selection.is_some() {
            "terms_changed"
        } else if p.target.is_some() {
            "handed_off"
        } else if payment.is_some() {
            "payment_readiness"
        } else if p.invoice.is_some() || p.invoice_recovery_block.is_some() {
            "invoice_uncertain"
        } else if p.vm.is_some() {
            "initial_invoice"
        } else if p.create.is_some() {
            "create_uncertain"
        } else if self.procurement_email.required {
            "email_verification"
        } else if p.ssh_key.is_some() {
            "registered"
        } else if p.registration_sent {
            "registration_uncertain"
        } else {
            "approved"
        };
        let selection = if p.target.is_some() {
            self.reviewed_selection()
        } else {
            Some(p.pending_selection.as_ref().unwrap_or(&p.selected))
        };
        let mut view = json!({"origin":p.origin,"phase":phase,"machine":p.machine,"account":p.account,"selection":selection,"approved_selection":p.selected,"relay":p.relay,"class_answer":p.class_answer,"identity":p.identity,"ssh_key_id":p.ssh_key.as_ref().map(|k|p.vendor.raw_id(k)),"vm_id":p.vm.as_ref().map(|vm|p.vendor.raw_id(vm)),"billing":p.billing,"payment":payment,"paid_at":p.paid_at,"readiness_poll_seconds":protocol::readiness_poll_seconds(),"readiness_wait_seconds":protocol::readiness_wait_seconds(),"readiness_state":p.vm.as_ref().map(|vm|p.vendor.readiness_state(vm)),"auto_renewal_enabled":p.vm.as_ref().and_then(|vm|p.vendor.auto_renewal_enabled(vm)),"target":p.target,"publication":p.publication,"public_keys":self.poc_identity_public_keys(&p.machine,&p.identity).ok()});
        if phase == "email_verification" {
            view["email_entered"] = json!(self.procurement_email.expected.is_some());
        }
        match phase {
            "create_uncertain" => view["confirmation_message"] = json!(ORDER_CONFIRMATION_MISSING),
            "invoice_uncertain" => {
                view["confirmation_message"] =
                    json!(if let Some(block) = p.invoice_recovery_block {
                        block.message()
                    } else {
                        match &p.invoice_recovery {
                            Some(recovery)
                                if recovery.observed_ids == recovery.expired_unshown_ids =>
                            {
                                INVOICES_EXPIRED
                            }
                            Some(recovery) if !recovery.expired_unshown_ids.is_empty() => {
                                INVOICE_EXPIRED_BEFORE_DISPLAY
                            }
                            _ => INVOICE_CONFIRMATION_MISSING,
                        }
                    });
            }
            _ => (),
        }
        view["duplicate_orders"] = json!(p.duplicate_orders);
        if p.invoice_recovery_block.is_some() {
            view["invoice_recovery_blocked"] = json!(true);
        }
        view["candidates"] = json!(self.procurement_recovery.candidates.iter().map(|vm| json!({"id":vm["id"],"created":vm["created"],"addresses":vm["ip_assignments"]})).collect::<Vec<_>>());
        view["stop"] = json!(self.procurement_recovery.stop.as_ref().map(|stop| json!({"stage":stop.stage,"checked_at":stop.checked_at,"read_status":stop.read_status,"failing_ids":stop.failing_ids,"message":stop_prompt(p, stop, self.provider_account_entered())})));
        if let (Some(payment), Some(recovery)) = (payment, &p.invoice_recovery) {
            view["payment_notice"] = json!(if recovery.observed_ids.len() == 2 {
                "The provider issued a second unpaid invoice for the same price and period. This page uses only the invoice shown here and leaves the other unpaid."
            } else {
                "The provider issued other unpaid invoices for the same price and period. This page uses only the invoice shown here and leaves the others unpaid."
            });
            let deadline = p
                .vendor
                .lightning_invoice_terms(payment)
                .and_then(|invoice| recovered_payment_deadline(payment, invoice.expires).ok());
            view["recovered_invoice_deadline_ms"] =
                json!(deadline.map_or(0, |nanos| nanos.div_ceil(NANOS_PER_MILLI)));
        }
        // A cutover moved the handed-off server to the active pass's relay: the purchase keeps
        // what it handed over, and the live handover uses the saved target and the cutover's
        // durable registration.
        if let Some(target) = &p.target {
            if let Some(current) = self.paid_pass_handover_target(&p.machine, target) {
                view["purchased_relay"] = json!(p.relay);
                view["purchased_target"] = json!(target);
                view["relay"] = json!(current.relay);
                view["target"] = json!(current);
            }
            if self.paid_pass_cutover_recorded(&p.machine) {
                view["relay_recorded"] = json!(true);
            }
        }
        view["stop_after"] = json!(stop_after(p).filter(|_| p.vm.is_none()));
        view["can_cancel_unpaid"] = json!(
            p.create.is_none()
                && p.vm.is_none()
                && p.invoice.is_none()
                && p.payment.is_none()
                && p.paid_at.is_none()
                && p.target.is_none()
                && p.invoice_recovery_block.is_none()
        );
        view
    }
    pub(crate) async fn procurement_catalogue(
        &mut self,
        api: &mut impl Api,
    ) -> Result<Value, String> {
        Ok(self.procurement_offers(api).await?.0)
    }
    /// The offers and whether this same catalogue reply says it is a Honouring provider.
    async fn procurement_offers(&mut self, api: &mut impl Api) -> Result<(Value, bool), String> {
        self.check_api(api)?;
        let catalogue = self
            .provider_read(api, self.procurement_vendor().catalogue())
            .await?;
        self.procurement_vendor().catalogue_shape(&catalogue)?;
        let honours_order_id = self.procurement_vendor().honours_order_id(&catalogue);
        // Without an offer there is nothing to choose a system for, and its list may fail.
        let offered = |list: &Value| list.as_array().is_some_and(|list| !list.is_empty());
        let images = if offered(&catalogue["templates"]) || offered(&catalogue["custom_template"]) {
            self.provider_read(api, self.procurement_vendor().images())
                .await?
        } else {
            json!([])
        };
        let (catalogue, images) = self
            .procurement_vendor()
            .catalogue_public(catalogue, images)?;
        Ok((
            json!({"offers":catalogue,"images":images}),
            honours_order_id,
        ))
    }
    pub(crate) async fn procurement_select(
        &mut self,
        api: &mut impl Api,
        choice: Choice,
    ) -> Result<(), String> {
        // Invalidate the prior candidate even when the replacement fails validation.
        self.procurement_selection = None;
        self.check_api(api)?;
        if !self.procurement_can_start()
            && self.procurement.as_ref().is_none_or(|p| p.create.is_some())
        {
            return Err("Complete the saved purchase before reviewing another machine.".into());
        }
        let (selected, _) = self.procurement_fetch_selection(api, choice).await?;
        if self
            .procurement
            .as_ref()
            .is_some_and(|p| p.target.is_none())
        {
            self.procurement_commit(Record::TermsChanged(selected))
                .await
        } else {
            self.set_reviewed_selection(selected);
            Ok(())
        }
    }
    async fn procurement_fetch_selection(
        &mut self,
        api: &mut impl Api,
        choice: Choice,
    ) -> Result<(Selection, bool), String> {
        let (catalogue, honours_order_id) = self.procurement_offers(api).await?;
        let selected = self.offered_selection(api, &catalogue, choice).await??;
        Ok((selected, honours_order_id))
    }
    /// The choice in an answered catalogue: the outer error is a price read with no answer, the
    /// inner one a choice the catalogue no longer offers on valid terms.
    async fn offered_selection(
        &mut self,
        api: &mut impl Api,
        catalogue: &Value,
        choice: Choice,
    ) -> Result<Result<Selection, String>, String> {
        let vendor = self.procurement_vendor();
        let (offer, image) = match vendor.selection_inputs(
            catalogue,
            choice.resources.as_ref(),
            &choice.offer_id,
            &choice.image_id,
        ) {
            Ok(found) => found,
            Err(why) => return Ok(Err(why)),
        };
        let charge = if let Some(r) = &choice.resources {
            if let Err(why) = vendor.validate_custom(&offer, &image, r) {
                return Ok(Err(why));
            }
            let price = self
                .provider_read(api, vendor.custom_price(r.clone()))
                .await?;
            vendor.parse_charge(&price)
        } else {
            vendor.offer_charge(&offer)
        };
        Ok(charge.and_then(|charge| {
            let selected = Selection {
                offer,
                image,
                resources: choice.resources,
                charge,
            };
            vendor.validate_selection(&selected).map(|()| selected)
        }))
    }
    /// The fresh read before a re-send: the catalogue first, then images and a custom price only
    /// after its explicit true and the approved offer. A read with no HTTP answer says no this
    /// time. Any answer that is not an explicit true or no longer offers exactly the approved
    /// terms ends re-sending, so later checks make none of these reads.
    async fn honouring_now(&mut self, api: &mut impl Api, p: &Purchase) -> Result<bool, String> {
        fn unanswered(api: &impl Api) -> bool {
            api.response_status() == 0 || api.current().is_err()
        }
        let choice = Choice {
            offer_id: p.vendor.id(&p.selected.offer)?,
            image_id: p.vendor.id(&p.selected.image)?,
            resources: p.selected.resources.clone(),
        };
        let catalogue = self.provider_read(api, p.vendor.catalogue()).await;
        if catalogue.is_err() && unanswered(api) {
            return Ok(false);
        }
        // The approved offer, its fixed price included, must still be offered exactly before
        // any image read.
        let custom = choice.resources.is_some();
        let catalogue = catalogue.ok().filter(|catalogue| {
            p.vendor.honours_order_id(catalogue)
                && p.vendor.catalogue_shape(catalogue).is_ok()
                && p.vendor
                    .catalogue_public(catalogue.clone(), json!([]))
                    .is_ok_and(|(offers, _)| {
                        p.vendor.offers_exactly(&offers, custom, &p.selected.offer)
                    })
        });
        if let Some(catalogue) = catalogue {
            let images = self.provider_read(api, p.vendor.images()).await;
            if images.is_err() && unanswered(api) {
                return Ok(false);
            }
            let offered =
                match images.and_then(|images| p.vendor.catalogue_public(catalogue, images)) {
                    Ok((offers, images)) => {
                        let catalogue = json!({"offers":offers,"images":images});
                        match self.offered_selection(api, &catalogue, choice).await {
                            Err(_) if unanswered(api) => return Ok(false),
                            Err(why) => Err(why),
                            Ok(offered) => offered,
                        }
                    }
                    Err(why) => Err(why),
                };
            if offered.is_ok_and(|fresh| p.vendor.same_terms(&fresh, &p.selected)) {
                return Ok(true);
            }
        }
        self.procurement_commit(Record::ResendRefused).await?;
        Ok(false)
    }
    pub(crate) async fn procurement_approve(
        &mut self,
        api: &mut impl Api,
        approval: Approval,
    ) -> Result<(), String> {
        self.check_api(api)?;
        if approval.origin != self.procurement_origin() {
            return Err("The displayed provider origin is stale; review the current origin and selection again.".into());
        }
        // Refuse unsafe authority before selecting identities or recording approval.
        if !crate::poc::inference::safe(
            self,
            &serde_json::to_value(&approval).map_err(|_| "approval encoding")?,
            &[],
        ) {
            return Err("Purchase authority contains protected or unscannable material.".into());
        }
        if !approval.approve_charge || !approval.approve_maintained_access {
            return Err(
                "Explicit exact charge and maintained-access approvals are required.".into(),
            );
        }
        let existing = self.procurement.clone().filter(|p| p.target.is_none());
        if existing.is_none()
            && self.procurement_vendor().is_lnvps()
            && self.provider_account_entered()
        {
            return Err(ENTERED_REFUSED.into());
        }
        if let Some(p) = &existing {
            if p.create.is_some() || p.pending_selection.is_none() {
                return Err(
                    "Saved purchase terms cannot be changed after a possible create; Refresh only."
                        .into(),
                );
            }
            if approval.machine != p.machine
                || approval.relay != p.relay
                || approval.class_answer != p.class_answer
            {
                return Err(
                    "Renewed approval must retain the saved machine, relay and class.".into(),
                );
            }
        } else if !self.procurement_can_start() {
            return Err("Complete the saved purchase before approving another machine.".into());
        }
        if existing.is_none()
            && self
                .dispatch
                .approved_entries
                .contains_key(&approval.machine)
        {
            return Err("Choose a new machine name; earlier machine records are kept.".into());
        }
        let selected = existing
            .as_ref()
            .and_then(|p| p.pending_selection.clone())
            .or_else(|| self.reviewed_selection().cloned())
            .ok_or("Fetch and choose an offer before approval.")?;
        // Approval authorizes exactly the displayed terms, never a newly fetched change.
        let (fresh, _) = self
            .procurement_fetch_selection(
                api,
                Choice {
                    offer_id: self.procurement_vendor().id(&selected.offer)?,
                    image_id: self.procurement_vendor().id(&selected.image)?,
                    resources: selected.resources.clone(),
                },
            )
            .await
            .inspect_err(|why| {
                // What is no longer sold is not reviewed any more. Other failures keep the review.
                if [protocol::OFFER_GONE, protocol::IMAGE_GONE].contains(&why.as_str()) {
                    self.procurement_selection = None;
                }
            })?;
        if !self.procurement_vendor().same_terms(&fresh, &selected) {
            if existing.is_some() {
                self.procurement_commit(Record::TermsChanged(fresh)).await?;
            } else {
                self.set_reviewed_selection(fresh);
            }
            return Err("The offer or price changed; review and approve the new terms.".into());
        }
        if existing.is_some() {
            return self
                .procurement_commit(Record::Reapproved {
                    selected,
                    approved_at: api.now(),
                })
                .await;
        }
        let record = Purchase {
            vendor: self.procurement_vendor(),
            origin: self.procurement_origin().into(),
            machine: approval.machine,
            identity: self
                .allocation()
                .issue(Family::Machines)
                .map_err(|e| e.to_string())?,
            relay_identity: match super::poc_targets::eligible_pass(self.allocation()) {
                Some(i) => i.clone(),
                None => self
                    .allocation()
                    .issue(Family::Passes)
                    .map_err(|e| e.to_string())?,
            },
            class_answer: approval.class_answer,
            profile_revision: Some(crate::dispatch::ad_hoc_revision()),
            account: api.account(),
            relay: approval.relay,
            user: self
                .procurement_vendor()
                .image_user(&selected.image)?
                .into(),
            selected,
            approved_at: api.now(),
            pending_selection: None,
            registration_sent: false,
            ssh_key: None,
            create: None,
            order_id: None,
            honours_order_id: false,
            resent_at: None,
            resend_answered: false,
            lost_resent_at: None,
            resend_vm: None,
            create_vm: None,
            sole_unnamed: true,
            vm: None,
            invoice: None,
            billing: None,
            payment: None,
            invoice_history_ids: BTreeSet::new(),
            invoice_history_at_ms: None,
            invoice_recovery: None,
            invoice_recovery_block: None,
            paid_at: None,
            publication: None,
            target: None,
            duplicate_orders: Vec::new(),
            unverified_machines: Vec::new(),
            stopped: None,
        };
        self.procurement_commit(Record::Approved(Box::new(record)))
            .await?;
        self.procurement_selection = None;
        Ok(())
    }
    fn procurement_projection(&self, record: &Record) -> Result<Purchase, String> {
        self.procurement_projection_under(record, AddressRules::Current)
    }
    fn procurement_projection_under(
        &self,
        record: &Record,
        rules: AddressRules,
    ) -> Result<Purchase, String> {
        if let Record::Approved(p) = record {
            if !self.procurement_can_start()
                || p.profile_revision.is_some_and(|revision| {
                    !(crate::dispatch::LEGACY_AD_HOC_REVISION..=crate::dispatch::ad_hoc_revision())
                        .contains(&revision)
                })
                || self.dispatch.approved_entries.contains_key(&p.machine)
                || self.poc_targets.contains_key(&p.machine)
                || self
                    .commands
                    .iter()
                    .any(|(_, entry)| entry.machine == p.machine)
                || self
                    .dispatch
                    .calls
                    .values()
                    .any(|call| call.intent.machine == p.machine)
                || self.exposure_ledger.iter().any(|exposure| {
                    exposure
                        .bound_set
                        .iter()
                        .any(|bound| bound.machine == p.machine)
                })
                || self
                    .procurement
                    .iter()
                    .chain(&self.completed_purchases)
                    .any(|old| {
                        old.vendor == p.vendor
                            && ((p.vendor.is_lnvps() && old.origin != p.origin)
                                || (old.origin == p.origin && old.account != p.account))
                    })
            {
                return Err(REFUSED.into());
            }
            p.vendor.validate_selection(&p.selected)?;
            if p.user != p.vendor.image_user(&p.selected.image)? {
                return Err(REFUSED.into());
            }
            if protocol::provider_origin(&p.origin)? != p.origin {
                return Err(REFUSED.into());
            }
            let valid_relay = if self
                .allocation()
                .paid_pass
                .as_ref()
                .is_some_and(|pass| pass.relay_locator.url == p.relay)
            {
                crate::poc::targets::paid_origin(&p.relay)
            } else {
                crate::poc::targets::valid_relay(&p.relay)
            };
            if !p.vendor.valid_account_id(&p.account)
                || !valid_relay
                || p.machine.is_empty()
                || p.machine.len() > 64
                || !p.machine.as_bytes()[0].is_ascii_alphanumeric()
                || !p
                    .machine
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                || p.pending_selection.is_some()
                || p.registration_sent
                || p.ssh_key.is_some()
                || p.create.is_some()
                || p.order_id.is_some()
                || p.honours_order_id
                || p.resent_at.is_some()
                || p.resend_answered
                || p.lost_resent_at.is_some()
                || p.resend_vm.is_some()
                || p.create_vm.is_some()
                || p.vm.is_some()
                || p.billing.is_some()
                || p.invoice.is_some()
                || p.paid_at.is_some()
                || p.payment.is_some()
                || !p.invoice_history_ids.is_empty()
                || p.invoice_history_at_ms.is_some()
                || p.invoice_recovery.is_some()
                || p.invoice_recovery_block.is_some()
                || p.target.is_some()
                || p.publication.is_some()
                || !p.duplicate_orders.is_empty()
                || !p.unverified_machines.is_empty()
                || p.stopped.is_some()
            {
                return Err(REFUSED.into());
            }
            if p.identity
                != self
                    .allocation()
                    .issue(Family::Machines)
                    .map_err(|e| e.to_string())?
            {
                return Err(REFUSED.into());
            }
            let relay = super::poc_targets::eligible_pass(self.allocation())
                .cloned()
                .map(Ok)
                .unwrap_or_else(|| {
                    self.allocation()
                        .issue(Family::Passes)
                        .map_err(|e| e.to_string())
                })?;
            if relay != p.relay_identity {
                return Err(REFUSED.into());
            }
            return Ok(*p.clone());
        }
        let mut p = self.procurement.clone().ok_or(REFUSED)?;
        if p.stopped.is_some() {
            return Err(REFUSED.into());
        }
        // Archived VM and payment identities remain consumed.
        let mut archived = self
            .closed_purchases
            .iter()
            .chain(&self.completed_purchases)
            .filter(|closed| (closed.vendor, &closed.origin) == (p.vendor, &p.origin));
        let reused = match record {
            Record::Associated(vm) | Record::AssociatedWithSpares { vm, .. } => {
                archived.any(|closed| {
                    closed
                        .vm
                        .as_ref()
                        .is_some_and(|old| p.vendor.same_vm_id(old, vm))
                        || p.vendor
                            .id(vm)
                            .is_ok_and(|id| closed.duplicate_orders.contains(&id))
                })
            }
            Record::Payment { payment, .. } | Record::RecoveredPayment { payment, .. } => archived
                .any(|closed| {
                    closed
                        .payment
                        .as_ref()
                        .and_then(|old| p.vendor.payment_id(old).ok())
                        .zip(p.vendor.payment_id(payment).ok())
                        .is_some_and(|(old, new)| old.eq_ignore_ascii_case(new))
                }),
            _ => false,
        };
        if reused {
            return Err(REFUSED.into());
        }
        match record {
            Record::Approved(_) => unreachable!(),
            Record::EmailRequired | Record::EmailEntered { .. } | Record::EmailVerified => {
                if p.create.is_some() || p.vm.is_some() || p.target.is_some() {
                    return Err(REFUSED.into());
                }
                match record {
                    Record::EmailEntered { email } if !valid_email(email) => {
                        return Err("Enter a valid email address.".into());
                    }
                    Record::EmailVerified if !self.procurement_email.required => {
                        return Err(REFUSED.into());
                    }
                    _ => (),
                }
            }
            Record::CreateEmailRefused => {
                if p.create.is_none()
                    || p.vm.is_some()
                    || p.target.is_some()
                    || !p.unverified_machines.is_empty()
                {
                    return Err(REFUSED.into());
                }
                // Only the exact decoded order-time refusal establishes no creation.
                p.create = None;
            }
            Record::Closed {
                vm_id,
                inventory_status,
                detail_status,
                history_status,
                checked_at,
            } => {
                if !close_eligible(&p, *checked_at)
                    || !p.unverified_machines.is_empty()
                        && p.unverified_machines.len() + p.duplicate_orders.len()
                            > MAX_RECOVERY_MACHINES
                    || p.vm.as_ref().and_then(|vm| p.vendor.id(vm).ok()) != Some(vm_id.clone())
                    || !(200..300).contains(inventory_status)
                    || *detail_status != 404
                    || *history_status != 404
                {
                    return Err(REFUSED.into());
                }
            }
            Record::PurchaseStopped(stop) => {
                if p.target.is_some()
                    || p.invoice_recovery_block.is_some()
                    || (!matches!(stop.stage, StopStage::FirstContact | StopStage::UnpaidOrder)
                        && !(200..300).contains(&stop.read_status))
                {
                    return Err(REFUSED.into());
                }
                match stop.stage {
                    StopStage::UnpaidOrder => {
                        // Strict refusal if any server creation, VM, invoice, payment, or handoff exists.
                        if stop.read_status != 0
                            || !stop.failing_ids.is_empty()
                            || !stop.history.is_empty()
                            || p.create.is_some()
                            || p.vm.is_some()
                            || p.invoice.is_some()
                            || p.payment.is_some()
                            || p.paid_at.is_some()
                            || p.target.is_some()
                        {
                            return Err(REFUSED.into());
                        }
                    }
                    StopStage::FirstContact => {
                        // No provider read backs this stop: the wait is the page's own clock.
                        if stop.read_status != 0
                            || !stop.failing_ids.is_empty()
                            || !stop.history.is_empty()
                            || p.vm.is_none()
                            || p.paid_at.is_none_or(|paid| {
                                stop.checked_at
                                    < paid.saturating_add(protocol::readiness_wait_seconds())
                            })
                        {
                            return Err(REFUSED.into());
                        }
                    }
                    StopStage::BeforeMachine => {
                        // The first send's bound, so earlier stores replay; both writers wait for
                        // `stop_after`, which is never earlier.
                        if p.create
                            .as_ref()
                            .is_none_or(|c| stop.checked_at < c.started.saturating_add(300))
                            || p.vm.is_some()
                            || p.invoice.is_some()
                            || p.payment.is_some()
                            || !stop.history.is_empty()
                            || stop.failing_ids.len() > 128
                            || stop
                                .failing_ids
                                .iter()
                                .any(|v| p.vendor.id(&json!({"id":v})).is_err())
                        {
                            return Err(REFUSED.into());
                        }
                    }
                    StopStage::PaymentConflict => {
                        if p.payment.is_some()
                            || p.invoice
                                .as_ref()
                                .is_none_or(|i| stop.checked_at < i.started)
                        {
                            return Err(REFUSED.into());
                        }
                        let vm = p.vm.as_ref().ok_or(REFUSED)?;
                        p.vendor.id(vm)?;
                        let history = initial_history(&p, &json!(stop.history))?;
                        let failing = failing_payments(&p, &history)?;
                        if failing.is_empty() || failing != stop.failing_ids {
                            return Err(REFUSED.into());
                        }
                    }
                }
                if stop
                    .failing_ids
                    .iter()
                    .map(Value::to_string)
                    .collect::<std::collections::BTreeSet<_>>()
                    .len()
                    != stop.failing_ids.len()
                {
                    return Err(REFUSED.into());
                }
                p.stopped = Some(stop.clone());
            }
            Record::TermsChanged(selected) => {
                if p.create.is_some() || p.vm.is_some() || p.target.is_some() {
                    return Err(REFUSED.into());
                }
                p.vendor.validate_selection(selected)?;
                p.pending_selection = Some(selected.clone());
            }
            Record::Reapproved {
                selected,
                approved_at,
            } => {
                if p.create.is_some()
                    || p.vm.is_some()
                    || p.target.is_some()
                    || p.pending_selection.as_ref() != Some(selected)
                    || *approved_at < p.approved_at
                {
                    return Err(REFUSED.into());
                }
                p.vendor.validate_selection(selected)?;
                p.user = p.vendor.image_user(&selected.image)?.into();
                p.selected = selected.clone();
                p.approved_at = *approved_at;
                p.pending_selection = None;
                p.order_id = None;
                p.honours_order_id = false;
            }
            Record::RegistrationSent => {
                if p.registration_sent {
                    return Err(REFUSED.into());
                }
                p.registration_sent = true;
            }
            Record::Registered(key) => {
                if !p.registration_sent || p.ssh_key.is_some() {
                    return Err(REFUSED.into());
                }
                p.vendor.validate_registered(key)?;
                p.ssh_key = Some(key.clone());
            }
            Record::CreateSent(intent) | Record::CreateSentWithOrderId { intent, .. } => {
                if p.pending_selection.is_some()
                    || self.procurement_email.required
                    || p.ssh_key.is_none()
                    || p.create.is_some()
                    || p.vm.is_some()
                    || intent.started < p.approved_at
                    || intent.before.len() > 128
                    || p.vendor.unique_ids(&json!(intent.before)).is_err()
                {
                    return Err(REFUSED.into());
                }
                for vm in &intent.before {
                    self.procurement_vendor().validate_vm(vm)?;
                }
                if let Record::CreateSentWithOrderId {
                    order_id,
                    honours_order_id,
                    ..
                } = record
                {
                    if !valid_order_id(order_id)
                        || p.order_id.as_ref().is_some_and(|saved| saved != order_id)
                    {
                        return Err(REFUSED.into());
                    }
                    p.order_id = Some(order_id.clone());
                    p.honours_order_id = *honours_order_id;
                } else if p.order_id.is_some() {
                    return Err(REFUSED.into());
                } else {
                    p.honours_order_id = false;
                }
                p.resent_at = None;
                p.resend_answered = false;
                p.lost_resent_at = None;
                p.resend_vm = None;
                p.create_vm = None;
                p.create = Some(intent.clone());
            }
            Record::CreateResent { at } => {
                let intent = p.create.as_ref().ok_or(REFUSED)?;
                // A reply named the machine: nothing is ever sent again. A re-send's named reply
                // binds purchases approved under the sole-candidate rule; older journals replay.
                if p.vm.is_some()
                    || p.create_vm.is_some()
                    || p.sole_unnamed && p.resend_vm.is_some()
                    || p.order_id.is_none()
                    || !p.honours_order_id
                    || *at < intent.started
                    || p.resent_at.is_some_and(|saved| *at < saved)
                {
                    return Err(REFUSED.into());
                }
                if !p.resend_answered && p.resent_at.is_some() {
                    p.lost_resent_at = p.resent_at;
                }
                p.resend_answered = false;
                p.resent_at = Some(*at);
            }
            Record::ResendAnswered { vm_id, refused } => {
                if p.create.is_none()
                    || p.vm.is_some()
                    || p.resent_at.is_none()
                    || p.resend_answered
                    || vm_id.as_ref().is_some_and(|id| !p.vendor.valid_id(id))
                    || *refused && (vm_id.is_some() || p.order_id.is_none() || !p.honours_order_id)
                {
                    return Err(REFUSED.into());
                }
                p.resend_answered = true;
                if *refused {
                    p.honours_order_id = false;
                }
                // The latest reply that names a machine is the provider's current answer.
                if vm_id.is_some() {
                    p.resend_vm = vm_id.clone();
                }
            }
            Record::CreateAnswered { vm_id } => {
                // Saved once, straight after the first send and before any re-send or association.
                if p.create.is_none()
                    || p.vm.is_some()
                    || p.resent_at.is_some()
                    || p.create_vm.is_some()
                    || !p.vendor.valid_id(vm_id)
                {
                    return Err(REFUSED.into());
                }
                p.create_vm = Some(vm_id.clone());
            }
            Record::ResendRefused => {
                if p.create.is_none()
                    || p.vm.is_some()
                    || p.order_id.is_none()
                    || !p.honours_order_id
                {
                    return Err(REFUSED.into());
                }
                // The Order ID stays bound to this Approval; only the re-send stops.
                p.honours_order_id = false;
            }
            Record::MachineEvidenceObserved { vm_ids } => {
                let intent = p.create.as_ref().ok_or(REFUSED)?;
                let chosen = p.vm.as_ref().map(|row| p.vendor.id(row)).transpose()?;
                if p.invoice.is_some()
                    || p.payment.is_some()
                    || p.target.is_some()
                    || vm_ids.is_empty()
                    || vm_ids.windows(2).any(|ids| ids[0] >= ids[1])
                    || p.unverified_machines.len() + p.duplicate_orders.len() + vm_ids.len()
                        > MAX_RECOVERY_MACHINES + 1
                    || vm_ids.iter().any(|vm| {
                        !p.vendor.valid_id(vm)
                            || chosen.as_ref() == Some(vm)
                            || p.unverified_machines.contains(vm)
                            || p.duplicate_orders.contains(vm)
                            || intent
                                .before
                                .iter()
                                .any(|old| p.vendor.id(old).as_ref() == Ok(vm))
                    })
                {
                    return Err(REFUSED.into());
                }
                p.unverified_machines.extend(vm_ids.iter().cloned());
            }
            Record::Associated(vm) | Record::AssociatedWithSpares { vm, .. } => {
                let intent = p.create.as_ref().ok_or(REFUSED)?;
                let vm_id = p.vendor.id(vm)?;
                let spare_ids = if let Record::AssociatedWithSpares { spare_ids, .. } = record {
                    spare_ids.as_slice()
                } else {
                    &[]
                };
                // Only the machine a reply named may be chosen over a lower-id spare, and once a
                // reply named one, no other machine may be chosen (a re-send's reply, for purchases
                // approved under the sole-candidate rule).
                let returned = named_vm(&p) == Some(&vm_id);
                // Without a reply naming it, a machine is associated only as the sole one: no spare
                // may be recorded with it or before it.
                let ambiguous =
                    !returned && (!spare_ids.is_empty() || !p.duplicate_orders.is_empty());
                if p.vm.is_some()
                    || p.sole_unnamed && ambiguous
                    || p.create_vm.as_ref().is_some_and(|named| *named != vm_id)
                    || p.sole_unnamed && p.resend_vm.as_ref().is_some_and(|named| *named != vm_id)
                    || p.unverified_machines
                        .iter()
                        .any(|vm| *vm != vm_id && !spare_ids.contains(vm))
                    || p.duplicate_orders
                        .first()
                        .is_some_and(|spare| vm_id >= *spare && !returned)
                    || p.duplicate_orders.contains(&vm_id)
                    || intent.before.iter().any(|old| p.vendor.same_vm_id(old, vm))
                    || !match rules {
                        AddressRules::Current => order_matches,
                        AddressRules::Earlier => earlier_rule_order_matches,
                    }(
                        &p, vm, &p.vendor.id(p.ssh_key.as_ref().ok_or(REFUSED)?)?
                    )
                {
                    return Err(REFUSED.into());
                }
                if matches!(record, Record::AssociatedWithSpares { .. }) {
                    if !unpaid_machine(vm)
                        || spare_ids.is_empty()
                        || p.duplicate_orders.len() + spare_ids.len() > MAX_RECOVERY_MACHINES
                        || spare_ids.windows(2).any(|ids| ids[0] >= ids[1])
                        || spare_ids.iter().any(|spare| {
                            *spare == vm_id
                                || *spare < vm_id && !returned
                                || p.duplicate_orders.contains(spare)
                                || intent
                                    .before
                                    .iter()
                                    .any(|old| p.vendor.id(old).as_ref() == Ok(spare))
                        })
                    {
                        return Err(REFUSED.into());
                    }
                    p.duplicate_orders.extend(spare_ids.iter().cloned());
                    p.duplicate_orders.sort_unstable();
                    p.duplicate_orders.dedup();
                }
                p.unverified_machines.clear();
                p.vm = Some(vm.clone());
            }
            Record::DuplicateOrders { vm_ids } | Record::SpareOrdersObserved { vm_ids } => {
                let intent = p.create.as_ref().ok_or(REFUSED)?;
                let legacy = matches!(record, Record::DuplicateOrders { .. });
                if legacy && self.provider_account_entered()
                    || vm_ids.is_empty()
                    || vm_ids.len() > MAX_RECOVERY_MACHINES
                    || !legacy && p.duplicate_orders.len() + vm_ids.len() > MAX_RECOVERY_MACHINES
                    || p.invoice.is_some()
                    || p.payment.is_some()
                    || p.target.is_some()
                    || vm_ids.windows(2).any(|ids| ids[0] >= ids[1])
                    || vm_ids.iter().any(|vm| {
                        !p.vendor.valid_id(vm)
                            || !legacy && p.duplicate_orders.contains(vm)
                            || intent
                                .before
                                .iter()
                                .any(|old| p.vendor.id(old).as_ref() == Ok(vm))
                            || p.vm.as_ref().is_some_and(|own| {
                                p.vendor
                                    .id(own)
                                    .is_ok_and(|own| *vm == own || legacy && *vm < own)
                            })
                    })
                {
                    return Err(REFUSED.into());
                }
                p.duplicate_orders.extend(vm_ids.iter().cloned());
                p.duplicate_orders.sort_unstable();
                p.duplicate_orders.dedup();
                p.unverified_machines.retain(|vm| !vm_ids.contains(vm));
            }
            Record::BillingQuoted(billing) => {
                let vm = p.vm.as_ref().ok_or(REFUSED)?;
                if billing.vm_id != p.vendor.id(vm)? || p.invoice.is_some() || p.payment.is_some() {
                    return Err(REFUSED.into());
                }
                p.vendor.validate_billing(&billing.terms)?;
                p.billing = Some(billing.clone());
            }
            Record::InvoiceSent(intent) => {
                if p.billing.as_ref().is_none_or(|b| {
                    p.vm.as_ref()
                        .is_none_or(|vm| p.vendor.id(vm).ok() != Some(b.vm_id.clone()))
                }) || p.vm.is_none()
                    || p.invoice.is_some()
                    || p.payment.is_some()
                    || !p.unverified_machines.is_empty()
                    || !intent.before.is_empty()
                {
                    return Err(REFUSED.into());
                }
                p.invoice = Some(intent.clone());
            }
            Record::Payment { payment, .. } | Record::RecoveredPayment { payment, .. } => {
                if p.invoice_recovery_block.is_some() {
                    return Err(REFUSED.into());
                }
                let vm = p.vm.as_ref().ok_or(REFUSED)?;
                let terms = &p
                    .billing
                    .as_ref()
                    .filter(|b| p.vendor.id(vm).ok() == Some(b.vm_id.clone()))
                    .ok_or(REFUSED)?
                    .terms;
                let paid_at = match record {
                    Record::Payment { paid_at, .. } => {
                        if p.invoice_recovery.is_some() && p.payment.is_none() {
                            return Err(REFUSED.into());
                        }
                        *paid_at
                    }
                    Record::RecoveredPayment {
                        observed_ids,
                        expired_ids,
                        ..
                    } => {
                        let invoice = p.vendor.lightning_invoice_terms(payment).ok_or(REFUSED)?;
                        let payment_id = p.vendor.payment_id(payment)?.to_ascii_lowercase();
                        let recovery = invoice_recovery_evidence(
                            &p,
                            observed_ids,
                            expired_ids,
                            invoice.amount_millisats,
                        )?;
                        if !recovery.observed_ids.contains(&payment_id)
                            || recovery.expired_unshown_ids.contains(&payment_id)
                        {
                            return Err(REFUSED.into());
                        }
                        p.invoice_recovery = Some(recovery);
                        None
                    }
                    _ => unreachable!(),
                };
                if !p.vendor.suitable_payment(
                    payment,
                    &p.vendor.id(vm)?,
                    terms,
                    p.vendor.created(vm)?,
                ) {
                    return Err(REFUSED.into());
                }
                if let Some(old) = &p.payment {
                    let changed = if p.invoice_recovery.is_some() {
                        recovered_payment_changed(p.vendor, old, payment)?
                    } else {
                        p.vendor.payment_changed(old, payment)
                    };
                    if changed {
                        return Err(REFUSED.into());
                    }
                }
                if p.vendor.paid(payment) != paid_at.is_some()
                    || p.paid_at.is_some_and(|saved| Some(saved) != paid_at)
                {
                    return Err(REFUSED.into());
                }
                p.paid_at = paid_at;
                p.payment = Some(payment.clone());
            }
            Record::InvoiceRecoveryObserved {
                observed_ids,
                expired_ids,
                wallet_amount_millisats,
            } => {
                p.invoice_recovery = Some(invoice_recovery_evidence(
                    &p,
                    observed_ids,
                    expired_ids,
                    *wallet_amount_millisats,
                )?);
            }
            Record::InvoiceHistoryObserved {
                ids,
                received_at_ms,
            } => {
                let known = known_invoice_ids(&p)?;
                if !invoice_history_pending(&p)
                    || p.invoice_recovery_block.is_some()
                    || (ids.is_empty()
                        && p.invoice_history_at_ms
                            .is_some_and(|saved| *received_at_ms <= saved))
                    || !known.is_disjoint(ids)
                    || known.len() + ids.len() >= PAYMENT_HISTORY_LIMIT
                    || ids.iter().any(|id| {
                        id.bytes().any(|byte| byte.is_ascii_uppercase())
                            || p.vendor.payment_id(&json!({"id": id})).is_err()
                    })
                {
                    return Err(REFUSED.into());
                }
                p.invoice_history_ids.extend(ids.iter().cloned());
                p.invoice_history_at_ms = Some(
                    p.invoice_history_at_ms
                        .unwrap_or_default()
                        .max(*received_at_ms),
                );
            }
            Record::InvoiceRecoveryBlocked(block) => {
                if !invoice_history_pending(&p) || p.invoice_recovery_block.is_some() {
                    return Err(REFUSED.into());
                }
                p.invoice_recovery_block = Some(*block);
            }
            Record::RecoveredPaymentExpiredBeforeDisplay {
                checked_at_ms,
                expired_ids,
            } => {
                expire_unshown_recovered_payment(&mut p, *checked_at_ms, expired_ids)?;
            }
            Record::Observation(vm) => {
                let old = p.vm.as_ref().ok_or(REFUSED)?;
                if !p.vendor.same_vm_identity(old, vm)
                    || !match rules {
                        AddressRules::Current => observation_matches,
                        AddressRules::Earlier => earlier_rule_order_matches,
                    }(
                        &p, vm, &p.vendor.id(p.ssh_key.as_ref().ok_or(REFUSED)?)?
                    )
                {
                    return Err(REFUSED.into());
                }
                if let Some(target) = &p.target {
                    let (_, pin) = p.vendor.published_pin(vm)?;
                    if target.pin != pin || target.host != p.vendor.allocated_ipv4(vm)? {
                        return Err(
                            "Published identity conflicts with the immutable target.".into()
                        );
                    }
                }
                p.vm = Some(vm.clone());
            }
            Record::Handoff {
                target,
                publication,
            } => {
                let vm = p.vm.as_ref().ok_or(REFUSED)?;
                // The earlier rules handed off only a machine their own check accepted, so the
                // machine must still satisfy it: a custom order's exact address counts included.
                if let AddressRules::Earlier = rules
                    && !earlier_rule_order_matches(
                        &p,
                        vm,
                        &p.vendor.id(p.ssh_key.as_ref().ok_or(REFUSED)?)?,
                    )
                {
                    return Err(REFUSED.into());
                }
                let (key, pin) = p.vendor.published_pin(vm)?;
                let expected = TargetRecord {
                    machine: p.machine.clone(),
                    relay: p.relay.clone(),
                    profile: if self
                        .allocation()
                        .paid_pass
                        .as_ref()
                        .is_some_and(|pass| pass.relay_locator.url == p.relay)
                    {
                        "paid-v2"
                    } else {
                        "v1"
                    }
                    .into(),
                    host: match rules {
                        AddressRules::Current => p.vendor.handoff_host(&p.selected, vm)?,
                        AddressRules::Earlier => p.vendor.allocated_ipv4(vm)?,
                    },
                    port: 22,
                    user: p.user.clone(),
                    elevation: crate::jobs::Elevation::SudoNoninteractive,
                    pin,
                };
                if p.target.is_some()
                    || p.payment.as_ref().is_none_or(|pay| !p.vendor.paid(pay))
                    || p.vendor.readiness_state(vm) != "running"
                    || target != &expected
                    || publication
                        != &p
                            .vendor
                            .publication(&p.origin, p.vendor.raw_id(vm), vm, key)
                {
                    return Err(REFUSED.into());
                }
                target.validate()?;
                p.target = Some(target.clone());
                p.publication = Some(publication.clone());
            }
        }
        Ok(p)
    }
    fn apply_procurement(
        &mut self,
        number: u64,
        record: &Record,
        p: Purchase,
        mode: ProcurementApply,
    ) -> Result<(), String> {
        if matches!(record, Record::Closed { .. } | Record::PurchaseStopped(_)) {
            self.procurement_recovery = Default::default();
            self.procurement_email = Default::default();
            self.dispatch.approved_entries.remove(&p.machine);
            self.dispatch.associations.retain(|a| a.entry != p.machine);
            self.dispatch.current_installations.remove(&p.machine);
            self.dispatch.setup_approval = None;
            self.dispatch.poc_approvals.remove(&p.machine);
            self.provider_vendor = p.vendor;
            self.provider_origin = p.origin.clone();
            self.procurement = None;
            self.procurement_selection = None;
            self.closed_purchases.push(p);
            return Ok(());
        }
        match record {
            Record::Approved(_) => {
                self.procurement_email = Default::default();
                self.procurement_recovery = Default::default();
            }
            Record::EmailRequired | Record::CreateEmailRefused => {
                self.procurement_email.required = true;
            }
            Record::EmailEntered { email } => {
                self.procurement_email.required = true;
                self.procurement_email.expected = Some(Zeroizing::new(email.clone()));
                if !self.provider_emails.iter().any(|old| old.as_str() == email) {
                    self.provider_emails.push(Zeroizing::new(email.clone()));
                }
            }
            Record::EmailVerified => self.procurement_email.required = false,
            // A re-send moves Stop's five minutes, so an earlier offer no longer holds.
            Record::InvoiceRecoveryBlocked(_) | Record::CreateResent { .. } => {
                self.procurement_recovery.stop = None
            }
            // `CHN-R7`: every reading of the machine is remembered, before its handoff and after.
            Record::Associated(vm)
            | Record::AssociatedWithSpares { vm, .. }
            | Record::Observation(vm) => {
                let keys = p.vendor.published_keys(vm).reading(true);
                let book = self.pins.published(&p.machine, &p.identity, &keys);
                self.hold_to(&p.machine, book);
            }
            // An earlier build handed off on whatever its last reading showed. Unless that was the
            // whole pinned set, an earlier reading's pin does not stand in for it.
            Record::Handoff { .. } => {
                let published = p.vendor.published_keys(p.vm.as_ref().ok_or(REFUSED)?);
                if !self.holds_exactly(&p.machine, &published) {
                    self.pins = self.pins.withheld(&p.machine, &p.identity);
                }
            }
            _ => (),
        }
        if matches!(record, Record::Approved(_) | Record::Reapproved { .. }) {
            let charge = &p.selected.charge;
            let approved = ApprovedEntry {
                entry: MachineEntry {
                    machine: p.machine.clone(),
                    vendor: p.vendor.name().into(),
                    product: p.vendor.product(&p.selected)?.into(),
                    region: p.vendor.region(&p.selected)?.into(),
                    cost: RecurringCost {
                        amount: charge.amount,
                        unit: match charge.currency.as_str() {
                            "BTC" => Unit::Millisat,
                            "EUR" => Unit::EurCent,
                            _ => Unit::UsdCent,
                        },
                        period: Period::Billing {
                            count: charge.interval_amount,
                            interval: match charge.interval_type.as_str() {
                                "day" => BillingInterval::Day,
                                "month" => BillingInterval::Month,
                                _ => BillingInterval::Year,
                            },
                        },
                    },
                },
                identity: p.identity.clone(),
                access: Some(p.access()),
            };
            match mode {
                ProcurementApply::Live => {
                    let mut dispatch = self.measured_dispatch_copy();
                    let mut allocation = self.allocation().clone();
                    Self::apply_purchase_approval(
                        &mut dispatch,
                        &mut allocation,
                        number,
                        record,
                        &p,
                        approved,
                    )?;
                    self.dispatch = dispatch;
                    self.allocation = Some(allocation);
                }
                ProcurementApply::Replay => {
                    // Unlock discards its candidate store if any replay record is refused.
                    Self::apply_purchase_approval(
                        &mut self.dispatch,
                        self.allocation.as_mut().expect("seed first"),
                        number,
                        record,
                        &p,
                        approved,
                    )?;
                }
            }
        }
        if matches!(record, Record::Approved(_))
            && let Some(previous) = self.procurement.take()
        {
            self.completed_purchases.push(previous);
        }
        self.procurement = Some(p.clone());
        if let Record::Handoff { target, .. } = record {
            let access = p.access();
            let record = Self::purchase_target_record(
                target.clone(),
                p.identity,
                p.relay_identity,
                p.class_answer,
                access,
            );
            self.replay_poc_target(number, &record)?;
        }
        Ok(())
    }

    fn apply_purchase_approval(
        dispatch: &mut Dispatch,
        allocation: &mut Metadata,
        number: u64,
        record: &Record,
        purchase: &Purchase,
        approved: ApprovedEntry,
    ) -> Result<(), String> {
        if matches!(record, Record::Approved(_)) {
            dispatch.apply_poc_machine(allocation, approved, purchase.class_answer)?;
        } else {
            let old = dispatch
                .approved_entries
                .get_mut(&purchase.machine)
                .ok_or(REFUSED)?;
            if old.approved.identity != purchase.identity
                || old.answer != purchase.class_answer
                || old.approved.access != approved.access
            {
                return Err(REFUSED.into());
            }
            old.approved = approved;
        }
        if let Some(pass) = super::poc_targets::eligible_pass(allocation) {
            if pass != &purchase.relay_identity {
                return Err(REFUSED.into());
            }
        } else {
            allocation
                .apply(&allocation::Event::Reserve(purchase.relay_identity.clone()))
                .map_err(|e| e.to_string())?;
        }
        dispatch.setup_approval = Some(number);
        dispatch
            .poc_approvals
            .insert(purchase.machine.clone(), number);
        Ok(())
    }

    pub(super) fn replay_procurement(
        &mut self,
        number: u64,
        record: &Record,
    ) -> Result<(), String> {
        // A purchase approved before `sole_unnamed` replays a record that passes either the
        // address rules that wrote it or the current ones; a marked purchase, only the current.
        let next =
            self.procurement_projection_or_earlier(record, !matches!(record, Record::Approved(_)))?;
        self.apply_procurement(number, record, next, ProcurementApply::Replay)
    }
    /// The current projection of `record`; when it refuses, a purchase approved before
    /// `sole_unnamed` may take the earlier address rules instead, if `earlier` allows the record.
    fn procurement_projection_or_earlier(
        &self,
        record: &Record,
        earlier: bool,
    ) -> Result<Purchase, String> {
        self.procurement_projection(record).or_else(|current| {
            if earlier && self.procurement.as_ref().is_some_and(|p| !p.sole_unnamed) {
                self.procurement_projection_under(record, AddressRules::Earlier)
                    .map_err(|_| current)
            } else {
                Err(current)
            }
        })
    }
    /// A live record's projection: replay's fallback, for Observation and Handoff records only,
    /// so a purchase open across the upgrade keeps going; association stays under the current rule.
    fn procurement_projection_live(&self, record: &Record) -> Result<Purchase, String> {
        self.procurement_projection_or_earlier(
            record,
            matches!(record, Record::Observation(_) | Record::Handoff { .. }),
        )
    }
    async fn procurement_commit(&mut self, record: Record) -> Result<(), String> {
        self.procurement_ready()?;
        let next = match self.procurement_projection_live(&record) {
            Ok(next) => next,
            Err(refused) => {
                self.observe_refused_keys(&record).await?;
                return Err(refused);
            }
        };
        let number = self.commit(&Event::Procurement(record.clone())).await?;
        self.apply_procurement(number, &record, next, ProcurementApply::Live)
    }
    /// A reading of the purchased machine that no longer fits its order or its target is refused
    /// as a purchase record. The host keys it showed are remembered all the same, and none of them
    /// is pinned.
    async fn observe_refused_keys(&mut self, record: &Record) -> Result<(), String> {
        let (Record::Observation(vm), Some(p)) = (record, &self.procurement) else {
            return Ok(());
        };
        let same = |old| p.vendor.same_vm_identity(old, vm);
        if !p.vm.as_ref().is_some_and(same) {
            return Ok(());
        }
        let (machine, keys) = (
            p.machine.clone(),
            p.vendor.published_keys(vm).reading(false),
        );
        self.observe_published(machine, keys).await
    }
    /// Records one status of a rental, all it showed in one append: a verification while its pin is
    /// withheld (`STA-16`), and otherwise another publication (`CHN-R7`).
    async fn observe_published(
        &mut self,
        machine: String,
        keys: Vec<String>,
    ) -> Result<(), String> {
        let event = if self.pins.unverified(&machine) {
            crate::pins::Event::Verify {
                machine,
                keys: Some(keys),
                authorized: true,
            }
        } else {
            crate::pins::Event::Published {
                machine,
                per: crate::pins::Per::Machine,
                keys,
            }
        };
        self.observe_host_pin(event).await
    }
    /// Whether a status published exactly the complete set `machine` is held to, and none before it
    /// showed another key.
    fn holds_exactly(&self, machine: &str, published: &PublishedKeys) -> bool {
        let set = published.complete.as_ref();
        set.is_some_and(|set| self.pins.retrieved(machine, set))
    }
    /// Why a saved rental is not contacted now.
    fn rental_hold(&self, machine: &str) -> Option<Hold> {
        self.pins.hold(machine, &self.poc_target(machine)?.pin)
    }
    /// Reads a held rental's published host keys from its provider, which is what lets it be
    /// contacted: a restored one only on exactly its saved keys (`STA-16`), and one whose set was
    /// never complete on its first complete one that nothing contradicts (`CHN-R7`).
    pub(crate) async fn procurement_verify_host_keys<A: Api>(
        &mut self,
        api: &mut A,
        machine: String,
    ) -> Result<(), String> {
        self.procurement_ready()?;
        let saved = self.rented_from(&machine).ok_or(REFUSED)?;
        // Nothing is read for a hold no reading can end, or one that has ended.
        match self.rental_hold(&machine) {
            Some(Hold::Unverified | Hold::Unpublished) => (),
            Some(hold) => return Err(crate::poc::targets::held(hold).into()),
            None => return Err(KEYS_CONFIRMED.into()),
        }
        let vendor = saved.provider;
        let request = vendor.get(&saved.vm_id);
        let check = |api: &A| -> Result<(), String> {
            api.current()?;
            api.check_provider(vendor, &saved.origin)?;
            let account = self.provider_account_for(vendor, &saved.origin);
            if account.is_none() && (vendor, saved.origin.as_str()) != self.procurement_scope()
                || account.is_some_and(|account| account.public() != api.account())
            {
                return Err(OTHER_ACCOUNT.into());
            }
            Ok(())
        };
        check(api)?;
        let url = vendor.request_url(&saved.origin, &request.path)?;
        let result = api.request(request.method, &url, request.body).await;
        check(api)?;
        let vm = match result {
            Ok(vm) if crate::poc::inference::safe(self, &vm, &[]) => vm,
            Ok(_) => return Err(REFUSED.into()),
            Err(protocol::ReadError::NotFound) => return Err(OTHER_ACCOUNT.into()),
            Err(error) => return Err(error.message()),
        };
        let bought = self.purchased(&machine);
        let other = |old| !vendor.same_vm_identity(old, &vm);
        if vendor.id(&vm)? != saved.vm_id || bought.and_then(|p| p.vm.as_ref()).is_some_and(other) {
            return Err(REFUSED.into());
        }
        let published = vendor.published_keys(&vm);
        // A machine that no longer is what was ordered, or is not where the saved server is reached,
        // releases nothing. What it showed is kept. A restored vault has only the address to compare.
        let reached = &self.poc_target(&machine).ok_or(REFUSED)?.host;
        let fits = if vendor.allocated_ipv4(&vm).as_ref() != Ok(reached)
            || bought.is_some_and(|p| !still_as_bought(p, &vm))
        {
            Err(REFUSED.into())
        } else {
            vendor.validate_vm(&vm)
        };
        let keys = published.reading(fits.is_ok());
        self.observe_published(machine.clone(), keys).await?;
        fits?;
        match self.rental_hold(&machine) {
            None => Ok(()),
            Some(Hold::Unpublished) if published.complete.is_some() => Err(KEYS_CHANGED.into()),
            Some(Hold::Unverified | Hold::Unpublished) => Err(protocol::KEY_WAIT.into()),
            Some(hold) => Err(crate::poc::targets::held(hold).into()),
        }
    }
    async fn empty_spare_history(&mut self, api: &mut impl Api, vm: &ProviderId) -> bool {
        let vendor = self.procurement_vendor();
        self.provider_response(api, vendor.invoice_history(vm))
            .await
            .is_ok_and(|(status, result)| {
                (200..300).contains(&status)
                    && vendor
                        .parse_history(&result, vm)
                        .is_ok_and(|history| history.is_empty())
            })
    }
    async fn recovery_inventory(&mut self, api: &mut impl Api) -> Result<(u16, Value), String> {
        let (status, inventory) = self
            .provider_response(api, self.procurement_vendor().list())
            .await
            .map_err(protocol::ReadError::message)?;
        if !(200..300).contains(&status) {
            return Err(REFUSED.into());
        }
        Ok((status, inventory))
    }
    async fn observe_recovery_inventory<'a>(
        &mut self,
        api: &impl Api,
        inventory: &'a Value,
    ) -> Result<(Vec<&'a Value>, BTreeSet<ProviderId>), String> {
        self.check_api(api)?;
        let p = self.procurement.as_ref().ok_or(REFUSED)?;
        let intent = p.create.as_ref().ok_or(REFUSED)?;
        let key = p.vendor.id(p.ssh_key.as_ref().ok_or(REFUSED)?)?;
        let chosen = p.vm.as_ref().map(|row| p.vendor.id(row)).transpose()?;
        let mut known: BTreeSet<_> = p
            .duplicate_orders
            .iter()
            .chain(&p.unverified_machines)
            .cloned()
            .collect();
        // Other keys and the before-list never consume the detail/history budget.
        let rows: Vec<_> = inventory
            .as_array()
            .ok_or(REFUSED)?
            .iter()
            .filter(|vm| {
                let vm_id = p.vendor.id(vm).ok();
                !(chosen.is_some() && chosen == vm_id)
                    && (p.vendor.uses_key(vm, &key) || vm_id.is_some_and(|id| known.contains(&id)))
                    && !intent.before.iter().any(|old| p.vendor.same_vm_id(old, vm))
            })
            .collect();
        // Save evidence before validating the whole list. The eighth distinct ID keeps a
        // purchase over the verification bound paused even if the oversized list shrinks.
        let mut vm_ids = Vec::new();
        for vm in &rows {
            if known.len() > MAX_RECOVERY_MACHINES {
                break;
            }
            if let Ok(vm_id) = p.vendor.id(vm)
                && known.insert(vm_id.clone())
            {
                vm_ids.push(vm_id);
            }
        }
        if !vm_ids.is_empty() {
            vm_ids.sort_unstable();
            // Unsaved evidence of a machine could let a later reconciliation adopt another one.
            // If it cannot be saved, for any reason, purchasing stops in this open store: no
            // create, re-send or association follows until it is reopened.
            if let Err(why) = self
                .procurement_commit(Record::MachineEvidenceObserved { vm_ids })
                .await
            {
                self.procurement_failed.get_or_insert_with(|| why.clone());
                return Err(why);
            }
        }
        Ok((rows, known))
    }
    async fn reconcile_create(&mut self, api: &mut impl Api) -> Result<Reconciliation, String> {
        self.procurement_recovery = Default::default();
        let p = self.procurement.clone().ok_or(REFUSED)?;
        p.create.as_ref().ok_or(REFUSED)?;
        let key = p.vendor.id(p.ssh_key.as_ref().ok_or(REFUSED)?)?;
        let chosen = p.vm.as_ref().map(|row| p.vendor.id(row)).transpose()?;
        let checked_at = api.now();
        let (status, inventory) = self.recovery_inventory(api).await?;
        let (rows, known) = self.observe_recovery_inventory(api, &inventory).await?;
        let mut result = Reconciliation {
            candidates: Vec::new(),
            failing: Vec::new(),
            ignored: Vec::new(),
            status,
            checked_at,
        };
        // Seven machines can use two reads each between the two inventory reads.
        if known.len() > MAX_RECOVERY_MACHINES {
            result.failing.extend(known);
            return Ok(result);
        }
        let ids = p.vendor.unique_ids(&json!(rows))?;
        result
            .failing
            .extend(known.iter().cloned().filter(|id| !ids.contains(id)));
        if !result.failing.is_empty() {
            // A missing VM may have lost its billing evidence in a purge.
            return Ok(result);
        }
        // An inventory row of a spare recorded beside the machine a purchase approved before
        // `sole_unnamed` already uses may also pass the address rule that recorded it. Association,
        // other machines and marked purchases stay on the current rule; a recorded spare is only
        // ever ignored, never chosen.
        let row_matches = |vm: &Value, vm_id: &ProviderId| {
            order_matches(&p, vm, &key)
                || chosen.is_some()
                    && !p.sole_unnamed
                    && p.duplicate_orders.contains(vm_id)
                    && earlier_rule_order_matches(&p, vm, &key)
        };
        for &vm in &rows {
            let vm_id = p.vendor.id(vm)?;
            if !row_matches(vm, &vm_id) || !unpaid_machine(vm) {
                result.failing.push(vm_id);
                continue;
            }
            let recorded_spare = p.duplicate_orders.contains(&vm_id);
            let evidence = if chosen.is_some() && recorded_spare {
                // Inventory carries the same status as detail for a spare checked earlier.
                vm.clone()
            } else {
                let Ok(detail) = self.provider_read(api, p.vendor.get(&vm_id)).await else {
                    result.failing.push(vm_id);
                    continue;
                };
                if !order_matches(&p, &detail, &key)
                    || !p.vendor.same_vm_identity(vm, &detail)
                    || !unpaid_machine(&detail)
                {
                    result.failing.push(vm_id);
                    continue;
                }
                detail
            };
            if !self.empty_spare_history(api, &vm_id).await {
                result.failing.push(vm_id);
            } else if recorded_spare {
                result.ignored.push(vm_id);
            } else {
                result.candidates.push(evidence);
            }
        }
        if result.failing.is_empty() && !rows.is_empty() {
            // A purge between the provider's ownership and history queries can return an empty
            // history. Require the checked machines to still be visible and unpaid afterwards.
            let (_, inventory) = self.recovery_inventory(api).await?;
            let (current, known) = self.observe_recovery_inventory(api, &inventory).await?;
            if known.len() > MAX_RECOVERY_MACHINES {
                result.failing.extend(known);
                return Ok(result);
            }
            let current_ids = p.vendor.unique_ids(&json!(current))?;
            for (vm, vm_id) in rows.into_iter().zip(&ids) {
                if current_ids
                    .iter()
                    .position(|id| id == vm_id)
                    .is_none_or(|index| {
                        let latest = current[index];
                        !p.vendor.same_vm_identity(vm, latest)
                            || !row_matches(latest, vm_id)
                            || !unpaid_machine(latest)
                    })
                {
                    result.failing.push(vm_id.clone());
                }
            }
            result
                .failing
                .extend(current_ids.into_iter().filter(|id| !ids.contains(id)));
        }
        self.check_api(api)?;
        result
            .candidates
            .sort_by_key(|vm| p.vendor.id(vm).expect("validated candidate"));
        // The machine a reply named may be adopted over a lower-id spare.
        let returned = named_vm(&p).is_some_and(|returned| {
            result
                .candidates
                .iter()
                .any(|vm| p.vendor.id(vm).as_ref() == Ok(returned))
        });
        if chosen.is_none() && named_vm(&p).is_some() && !returned {
            // A reply, to the first send or to a re-send, named a machine that did not pass here;
            // no other machine stands in for it.
            for vm in &result.candidates {
                result.failing.push(p.vendor.id(vm)?);
            }
        } else if chosen.is_none()
            && !returned
            && result.candidates.len() + result.ignored.len() > 1
        {
            // No reply named a machine and more than one passed every check, counting a spare
            // recorded earlier: nothing tells which one this purchase's create made, so none is
            // adopted.
            for vm in &result.candidates {
                result.failing.push(p.vendor.id(vm)?);
            }
        } else if chosen.is_none()
            && !returned
            && let (Some(vm), Some(spare)) = (result.candidates.first(), p.duplicate_orders.first())
            && p.vendor.id(vm)? >= *spare
        {
            // A legacy spare record without its association cannot promote a later VM.
            for vm in &result.candidates {
                result.failing.push(p.vendor.id(vm)?);
            }
        }
        // A machine can fail more than one check; a Stop record names each machine once.
        result.failing.sort_unstable();
        result.failing.dedup();
        Ok(result)
    }
    async fn check_attached_spares(&mut self, api: &mut impl Api) -> Result<bool, String> {
        let result = self.reconcile_create(api).await?;
        if !result.failing.is_empty() {
            return Err("The page could not verify the other machines for this order are unpaid. Invoice issuance is paused.".into());
        }
        let vm_ids = result
            .candidates
            .iter()
            .map(|row| self.procurement_vendor().id(row))
            .collect::<Result<Vec<_>, _>>()?;
        if vm_ids.is_empty() {
            return Ok(false);
        }
        self.procurement_commit(Record::SpareOrdersObserved { vm_ids })
            .await?;
        Ok(true)
    }
    fn offer_create_stop(&mut self, result: &Reconciliation) {
        let Some(p) = &self.procurement else {
            return;
        };
        if p.vm.is_none()
            && p.invoice.is_none()
            && p.target.is_none()
            && stop_after(p).is_some_and(|after| result.checked_at >= after)
            && (result.candidates.is_empty() || !result.failing.is_empty())
        {
            self.procurement_recovery.stop = Some(Stopped {
                checked_at: result.checked_at,
                stage: StopStage::BeforeMachine,
                read_status: result.status,
                // A recorded spare can pass and then be missing from the closing read.
                failing_ids: result
                    .failing
                    .iter()
                    .chain(
                        result
                            .ignored
                            .iter()
                            .filter(|id| !result.failing.contains(id)),
                    )
                    .map(|id| json!(id))
                    .collect(),
                history: Vec::new(),
            });
        }
    }
    async fn associate_create(
        &mut self,
        api: &mut impl Api,
        choice: Option<ProviderId>,
    ) -> Result<(), String> {
        let result = self.reconcile_create(api).await?;
        self.offer_create_stop(&result);
        if !result.failing.is_empty() {
            return Err("Create evidence incomplete or conflicting; no order is retried.".into());
        }
        let mut candidates = result.candidates;
        // The machine a reply named goes first if it passed every check here; `reconcile_create`
        // already refused every other machine when a reply named one, and every
        // machine when none was named and more than one passed. Other candidates here are spares
        // beside a named machine.
        let p = self.procurement.as_ref().ok_or(REFUSED)?;
        let returned = named_vm(p);
        if let Some(index) = returned.and_then(|returned| {
            candidates
                .iter()
                .position(|vm| p.vendor.id(vm).as_ref() == Ok(returned))
        }) {
            let vm = candidates.remove(index);
            candidates.insert(0, vm);
        }
        let mut candidates = candidates.into_iter();
        let Some(vm) = candidates.next() else {
            return Err(ORDER_CONFIRMATION_MISSING.into());
        };
        let spare_ids = candidates
            .map(|vm| p.vendor.id(&vm))
            .collect::<Result<Vec<_>, _>>()?;
        if self.provider_account_entered() && choice.is_none() {
            if !spare_ids.is_empty() {
                self.procurement_commit(Record::SpareOrdersObserved { vm_ids: spare_ids })
                    .await?;
            }
            self.procurement_recovery.candidates.push(vm);
            return Err("Confirm the machine this purchase uses.".into());
        }
        if choice.is_some_and(|choice| p.vendor.id(&vm).ok() != Some(choice)) {
            return Err("The matching machine changed. Check the order again.".into());
        }
        let record = if spare_ids.is_empty() {
            Record::Associated(vm)
        } else {
            // Save the choice and every spare together before billing can use the VM.
            Record::AssociatedWithSpares { vm, spare_ids }
        };
        self.procurement_commit(record).await?;
        self.procurement_recovery = Default::default();
        Ok(())
    }
    pub(crate) async fn procurement_choose(
        &mut self,
        api: &mut impl Api,
        vm_id: ProviderId,
    ) -> Result<(), String> {
        self.check_api(api)?;
        if !self.provider_account_entered()
            || self.procurement.as_ref().is_none_or(|p| p.vm.is_some())
        {
            return Err(REFUSED.into());
        }
        self.associate_create(api, Some(vm_id)).await
    }
    pub(crate) async fn procurement_stop(
        &mut self,
        api: &mut impl Api,
        stage: StopStage,
    ) -> Result<(), String> {
        self.check_api(api)?;
        self.procurement_recovery.stop = None;
        match stage {
            StopStage::BeforeMachine => {
                let p = self.procurement.as_ref().ok_or(REFUSED)?;
                if p.vm.is_some()
                    || p.invoice.is_some()
                    || p.target.is_some()
                    || stop_after(p).is_none_or(|after| api.now() < after)
                {
                    return Err(REFUSED.into());
                }
                let result = self.reconcile_create(api).await?;
                self.offer_create_stop(&result);
            }
            StopStage::PaymentConflict => {
                let p = self.procurement.clone().ok_or(REFUSED)?;
                if p.invoice.is_none() || p.payment.is_some() || p.target.is_some() {
                    return Err(REFUSED.into());
                }
                if let Some(block) = p.invoice_recovery_block {
                    return Err(block.message().into());
                }
                let vm = p.vendor.id(p.vm.as_ref().ok_or(REFUSED)?)?;
                let checked_at = api.now();
                let (status, value) = self
                    .provider_response(api, self.procurement_vendor().invoice_history(&vm))
                    .await
                    .map_err(protocol::ReadError::message)?;
                if !(200..300).contains(&status) {
                    return Err(REFUSED.into());
                }
                self.check_invoice_recovery_history(&vm, &value, api.now_millis())
                    .await?;
                let history = initial_history(&p, &value)?;
                self.offer_payment_stop(history, status, checked_at)?;
            }
            StopStage::UnpaidOrder => {
                return self
                    .procurement_commit(Record::PurchaseStopped(Stopped {
                        checked_at: api.now(),
                        stage: StopStage::UnpaidOrder,
                        read_status: 0,
                        failing_ids: Vec::new(),
                        history: Vec::new(),
                    }))
                    .await;
            }
            StopStage::FirstContact => {
                return self
                    .procurement_commit(Record::PurchaseStopped(Stopped {
                        checked_at: api.now(),
                        stage: StopStage::FirstContact,
                        read_status: 0,
                        failing_ids: Vec::new(),
                        history: Vec::new(),
                    }))
                    .await;
            }
        }
        self.check_api(api)?;
        let stop = self.procurement_recovery.stop.clone().ok_or(REFUSED)?;
        self.procurement_commit(Record::PurchaseStopped(stop)).await
    }
    fn offer_payment_stop(
        &mut self,
        history: Vec<Value>,
        read_status: u16,
        checked_at: u64,
    ) -> Result<(), String> {
        let p = self.procurement.as_ref().ok_or(REFUSED)?;
        let failing_ids = failing_payments(p, &history)?;
        if (200..300).contains(&read_status)
            && p.invoice.is_some()
            && p.payment.is_none()
            && !failing_ids.is_empty()
        {
            self.procurement_recovery.stop = Some(Stopped {
                checked_at,
                stage: StopStage::PaymentConflict,
                read_status,
                failing_ids,
                history,
            });
        }
        Ok(())
    }
    async fn initial_billing_quote(&mut self, api: &mut impl Api) -> Result<Billing, String> {
        let p = self.procurement.clone().ok_or(REFUSED)?;
        let vm_id = p.vendor.id(p.vm.as_ref().ok_or(REFUSED)?)?;
        // The quote is for this same approved machine, not an unverified current configuration.
        let vm = self
            .provider_read(api, self.procurement_vendor().get(&vm_id))
            .await?;
        self.procurement_commit(Record::Observation(vm)).await?;
        let value = self
            .provider_read(api, p.vendor.invoice_quote(&vm_id))
            .await?;
        Ok(Billing {
            vm_id,
            terms: p.vendor.parse_billing(&value)?,
        })
    }
    /// Returns true when recovery already checked the selected unpaid invoice by ID.
    async fn associate_payment(&mut self, api: &mut impl Api, issue: bool) -> Result<bool, String> {
        let p = self.procurement.clone().ok_or(REFUSED)?;
        if let Some(block) = p.invoice_recovery_block {
            return Err(block.message().into());
        }
        let vm = p.vm.as_ref().ok_or(REFUSED)?;
        let vm_id = p.vendor.id(vm)?;
        self.procurement_recovery.stop = None;
        let checked_at = api.now();
        let value = self
            .provider_read(api, p.vendor.invoice_history(&vm_id))
            .await?;
        let history_received_at_ms = api.now_millis();
        let history_status = api.response_status();
        if !(200..300).contains(&history_status) {
            return Err(REFUSED.into());
        }
        self.check_invoice_recovery_history(&vm_id, &value, history_received_at_ms)
            .await?;
        let history = initial_history(&p, &value).map_err(|_| INVOICE_HISTORY_INCOMPLETE)?;
        if !history.is_empty() {
            if p.invoice.is_none() && history.len() != 1 {
                return Err("The provider shows more than one invoice for this machine. This purchase is paused.".into());
            }
            if p.billing.is_none() {
                let billing = self.initial_billing_quote(api).await?;
                self.procurement_commit(Record::BillingQuoted(billing))
                    .await?;
            }
            let saved = self.procurement.as_ref().ok_or(REFUSED)?;
            if p.invoice.is_some() {
                let present = history
                    .iter()
                    .map(|row| Ok(p.vendor.payment_id(row)?.to_ascii_lowercase()))
                    .collect::<Result<BTreeSet<_>, String>>()?;
                if saved.invoice_history_ids.iter().any(|id| {
                    !present.contains(id)
                        && !saved
                            .invoice_recovery
                            .as_ref()
                            .is_some_and(|recovery| recovery.observed_ids.contains(id))
                }) {
                    return Err(INVOICE_TERMS_UNVERIFIED.into());
                }
            }
            if !failing_payments(saved, &history)?.is_empty() {
                self.offer_payment_stop(history, history_status, checked_at)?;
                return Err(INVOICE_TERMS_UNVERIFIED.into());
            }
            let observed_at_ms =
                history_received_at_ms.max(saved.invoice_history_at_ms.unwrap_or_default());
            let now = api.now().max(observed_at_ms / 1_000);
            if let [payment] = history.as_slice()
                && p.invoice_recovery.is_none()
            {
                if p.invoice.is_some() && p.vendor.payment_expires(payment)? <= now {
                    return Err(INVOICES_EXPIRED.into());
                }
                self.procurement_commit(self.payment_record(payment.clone(), now))
                    .await?;
                return Ok(false);
            }
            let terms = &p.billing.as_ref().ok_or(REFUSED)?.terms;
            let approved_max = approved_wallet_max(terms);
            let previous = p.invoice_recovery.as_ref();
            let mut observed_ids = previous.map(|r| r.observed_ids.clone()).unwrap_or_default();
            let mut expired_ids = BTreeSet::new();
            let mut wallet_amount = previous.map(|r| r.wallet_amount_millisats);
            let mut ranked = Vec::new();
            let now_millis = api.now_millis().max(observed_at_ms);
            for row in &history {
                let lightning = p
                    .vendor
                    .lightning_invoice_terms(row)
                    .ok_or(INVOICE_TERMS_UNVERIFIED)?;
                if lightning.amount_millisats > approved_max
                    || wallet_amount.is_some_and(|amount| amount != lightning.amount_millisats)
                {
                    return Err(INVOICE_TERMS_UNVERIFIED.into());
                }
                wallet_amount = Some(lightning.amount_millisats);
                let expires = recovered_payment_deadline(row, lightning.expires)?;
                let payment_id = p.vendor.payment_id(row)?.to_ascii_lowercase();
                observed_ids.insert(payment_id.clone());
                if now_millis >= expires.div_ceil(NANOS_PER_MILLI) {
                    expired_ids.insert(payment_id);
                    continue;
                }
                if previous.is_some_and(|r| r.expired_unshown_ids.contains(&payment_id)) {
                    continue;
                }
                ranked.push((
                    (payment_timestamp(row, "created")?, payment_id),
                    row,
                    expires,
                ));
            }
            if observed_ids.len() >= PAYMENT_HISTORY_LIMIT {
                return self
                    .block_invoice_recovery(InvoiceRecoveryBlock::HistoryLimit)
                    .await;
            }
            let wallet_amount_millisats = wallet_amount.ok_or(REFUSED)?;
            ranked.sort_by(|left, right| left.0.cmp(&right.0));
            let remember_expired = |expired_ids: &mut BTreeSet<String>, checked_at_ms: u64| {
                expired_ids.extend(
                    ranked
                        .iter()
                        .filter(|(_, _, deadline)| {
                            checked_at_ms >= deadline.div_ceil(NANOS_PER_MILLI)
                        })
                        .map(|((_, id), _, _)| id.clone()),
                );
            };
            self.remember_invoice_recovery(
                api,
                &observed_ids,
                &mut expired_ids,
                wallet_amount_millisats,
                &remember_expired,
            )
            .await?;
            let Some(((_, selected_id), payment, expires)) = ranked
                .iter()
                .find(|((_, id), _, _)| !expired_ids.contains(id))
            else {
                return Err(INVOICES_EXPIRED.into());
            };
            let created = p.vendor.created(vm)?;
            let request = p.vendor.payment(p.vendor.payment_id(payment)?);
            let detail = self.provider_read(api, request).await;
            let detail_checked_at_ms = api.now_millis();
            let detail_ok = (200..300).contains(&api.response_status());
            if detail_ok
                && detail.as_ref().is_ok_and(|value| {
                    p.vendor.paid(value)
                        && p.vendor.is_machine_payment(value, &vm_id)
                        && p.vendor
                            .payment_id(value)
                            .is_ok_and(|id| id.eq_ignore_ascii_case(selected_id))
                })
            {
                return self
                    .block_invoice_recovery(InvoiceRecoveryBlock::AlreadyPaid)
                    .await;
            }
            remember_expired(&mut expired_ids, detail_checked_at_ms);
            self.remember_invoice_recovery(
                api,
                &observed_ids,
                &mut expired_ids,
                wallet_amount_millisats,
                &remember_expired,
            )
            .await?;
            let detail = detail.map_err(|_| INVOICE_DETAIL_UNVERIFIED)?;
            if !detail_ok
                || !p.vendor.suitable_payment(&detail, &vm_id, terms, created)
                || recovered_payment_changed(p.vendor, payment, &detail)?
            {
                return Err(INVOICE_DETAIL_UNVERIFIED.into());
            }
            // A sibling can settle while the selected invoice is being checked.
            let latest = self
                .provider_read(api, p.vendor.invoice_history(&vm_id))
                .await;
            let latest_received_at_ms = api.now_millis();
            let history_ok = (200..300).contains(&api.response_status());
            if history_ok && let Ok(value) = &latest {
                self.check_invoice_recovery_history(&vm_id, value, latest_received_at_ms)
                    .await?;
            }
            remember_expired(
                &mut expired_ids,
                latest_received_at_ms.max(detail_checked_at_ms),
            );
            self.remember_invoice_recovery(
                api,
                &observed_ids,
                &mut expired_ids,
                wallet_amount_millisats,
                &remember_expired,
            )
            .await?;
            let latest = latest.map_err(|_| INVOICE_TERMS_UNVERIFIED)?;
            let latest = initial_history(&p, &latest).map_err(|_| INVOICE_TERMS_UNVERIFIED)?;
            if !history_ok || latest.len() != history.len() {
                return Err(INVOICE_TERMS_UNVERIFIED.into());
            }
            let earlier = history
                .iter()
                .map(|row| Ok((p.vendor.payment_id(row)?.to_ascii_lowercase(), row)))
                .collect::<Result<BTreeMap<_, _>, String>>()?;
            for row in &latest {
                let id = p.vendor.payment_id(row)?.to_ascii_lowercase();
                let previous = earlier.get(&id).ok_or(INVOICE_TERMS_UNVERIFIED)?;
                if !p.vendor.suitable_payment(row, &vm_id, terms, created)
                    || recovered_payment_changed(p.vendor, previous, row)?
                {
                    return Err(INVOICE_TERMS_UNVERIFIED.into());
                }
            }
            remember_expired(&mut expired_ids, api.now_millis().max(detail_checked_at_ms));
            if expired_ids.contains(selected_id) {
                self.remember_invoice_recovery(
                    api,
                    &observed_ids,
                    &mut expired_ids,
                    wallet_amount_millisats,
                    &remember_expired,
                )
                .await?;
                return Err(INVOICE_EXPIRED_BEFORE_DISPLAY.into());
            }
            let record = Record::RecoveredPayment {
                payment: detail,
                observed_ids: observed_ids.clone(),
                expired_ids: expired_ids.clone(),
            };
            self.procurement_ready()?;
            let mut next = self.procurement_projection(&record)?;
            let number = self.commit(&Event::Procurement(record.clone())).await?;
            // This action still owns the store lock. No report has carried the selected
            // invoice. Keep it out of the view even if the second append fails.
            let checked_at_ms = api.now_millis();
            if checked_at_ms >= expires.div_ceil(NANOS_PER_MILLI) {
                remember_expired(&mut expired_ids, checked_at_ms);
                let result = async {
                    expire_unshown_recovered_payment(&mut next, checked_at_ms, &expired_ids)?;
                    let expired = Record::RecoveredPaymentExpiredBeforeDisplay {
                        checked_at_ms,
                        expired_ids: expired_ids.clone(),
                    };
                    let number = self.commit(&Event::Procurement(expired.clone())).await?;
                    self.apply_procurement(number, &expired, next, ProcurementApply::Live)
                }
                .await;
                if let Err(why) = result {
                    self.failed = Some(why);
                    return Err(INVOICE_REOPEN_TO_CHECK.into());
                }
                self.remember_invoice_recovery(
                    api,
                    &observed_ids,
                    &mut expired_ids,
                    wallet_amount_millisats,
                    &remember_expired,
                )
                .await?;
                return Err(INVOICE_EXPIRED_BEFORE_DISPLAY.into());
            }
            self.apply_procurement(number, &record, next, ProcurementApply::Live)?;
            return Ok(true);
        }
        if p.invoice_recovery.is_some() {
            return Err(INVOICE_TERMS_UNVERIFIED.into());
        }
        if p.invoice.is_some() {
            return Err(INVOICE_CONFIRMATION_MISSING.into());
        }
        if p.vendor.is_lnvps() && self.provider_account_entered() {
            return Err(ENTERED_ISSUANCE_REFUSED.into());
        }
        let fresh = self.initial_billing_quote(api).await?;
        if p.billing.as_ref() != Some(&fresh) {
            self.procurement_commit(Record::BillingQuoted(fresh))
                .await?;
            return Err("Review the current initial Lightning quote and explicitly approve issuance for the first approved billing period.".into());
        }
        if !issue {
            return Err("Approve issuance of the initial Lightning invoice for the first approved billing period.".into());
        }
        let current = self
            .procurement
            .as_ref()
            .and_then(|p| p.vm.as_ref())
            .ok_or(REFUSED)?;
        if p.vendor.has_billing_evidence(current) {
            return Err("Existing billing evidence prevents initial invoice issuance.".into());
        }
        self.procurement_commit(Record::InvoiceSent(Invoice {
            before: Vec::new(),
            started: api.now(),
        }))
        .await?;
        let payment = self
            .provider_read(api, p.vendor.invoice(&vm_id))
            .await
            .map_err(|_| INVOICE_CONFIRMATION_MISSING)?;
        self.procurement_commit(self.payment_record(payment, api.now()))
            .await?;
        Ok(false)
    }

    async fn check_invoice_recovery_history(
        &mut self,
        vm_id: &ProviderId,
        value: &Value,
        received_at_ms: u64,
    ) -> Result<(), String> {
        let p = self.procurement.as_ref().ok_or(REFUSED)?;
        if !invoice_history_pending(p) {
            return Ok(());
        }
        if let Some(block) = p.invoice_recovery_block {
            return Err(block.message().into());
        }
        let Some(rows) = value.as_array() else {
            return Ok(());
        };
        if rows
            .iter()
            .any(|row| p.vendor.paid(row) && p.vendor.is_machine_payment(row, vm_id))
        {
            return self
                .block_invoice_recovery(InvoiceRecoveryBlock::AlreadyPaid)
                .await;
        }
        if rows.len() >= PAYMENT_HISTORY_LIMIT {
            return self
                .block_invoice_recovery(InvoiceRecoveryBlock::HistoryLimit)
                .await;
        }
        let current = rows
            .iter()
            .filter_map(|row| p.vendor.payment_id(row).ok())
            .map(str::to_ascii_lowercase)
            .collect::<BTreeSet<_>>();
        let known = known_invoice_ids(p)?;
        let new_ids = current.difference(&known).cloned().collect::<BTreeSet<_>>();
        if known.len() + new_ids.len() >= PAYMENT_HISTORY_LIMIT {
            return self
                .block_invoice_recovery(InvoiceRecoveryBlock::HistoryLimit)
                .await;
        }
        if !new_ids.is_empty()
            || p.invoice_history_at_ms
                .is_none_or(|saved| received_at_ms > saved)
        {
            self.record_invoice_recovery(Record::InvoiceHistoryObserved {
                ids: new_ids,
                received_at_ms,
            })
            .await?;
        }
        Ok(())
    }

    async fn remember_invoice_recovery(
        &mut self,
        api: &impl Api,
        observed_ids: &BTreeSet<String>,
        expired_ids: &mut BTreeSet<String>,
        wallet_amount_millisats: u64,
        remember_expired: impl Fn(&mut BTreeSet<String>, u64),
    ) -> Result<(), String> {
        loop {
            remember_expired(expired_ids, api.now_millis());
            if self
                .procurement
                .as_ref()
                .and_then(|p| p.invoice_recovery.as_ref())
                .is_some_and(|saved| {
                    saved.observed_ids == *observed_ids
                        && expired_ids.is_subset(&saved.expired_unshown_ids)
                })
            {
                return Ok(());
            }
            // After the first record, each iteration must add a newly expired ID
            // from the bounded, verified history. No provider read happens here.
            self.record_invoice_recovery(Record::InvoiceRecoveryObserved {
                observed_ids: observed_ids.clone(),
                expired_ids: expired_ids.clone(),
                wallet_amount_millisats,
            })
            .await?;
        }
    }

    async fn block_invoice_recovery<T>(
        &mut self,
        block: InvoiceRecoveryBlock,
    ) -> Result<T, String> {
        self.record_invoice_recovery(Record::InvoiceRecoveryBlocked(block))
            .await?;
        Err(block.message().into())
    }

    async fn record_invoice_recovery(&mut self, record: Record) -> Result<(), String> {
        if let Err(why) = self.procurement_commit(record).await {
            self.failed = Some(why);
            return Err(INVOICE_REOPEN_TO_CHECK.into());
        }
        Ok(())
    }
    /// Explicit bounded progress. Refresh never sends a create or invoice whose intent exists.
    /// Automatic observation can only read the saved payment, never issue an invoice.
    pub(crate) async fn procurement_payment_check(
        &mut self,
        api: &mut impl Api,
    ) -> Result<(), String> {
        self.check_api(api)?;
        let purchase = self.procurement.as_ref().ok_or(REFUSED)?;
        if purchase.target.is_some() {
            return Ok(());
        }
        if let Some(block) = purchase.invoice_recovery_block {
            return Err(block.message().into());
        }
        let payment = purchase
            .payment
            .as_ref()
            .ok_or("No saved machine invoice to check.")?;
        if purchase.vendor.paid(payment) {
            return Ok(());
        }
        let request = purchase
            .vendor
            .payment(self.procurement_vendor().payment_id(payment)?);
        let updated = self.provider_read(api, request).await?;
        self.procurement_commit(self.payment_record(updated, api.now()))
            .await
    }

    /// After unlock the page starts "Check the order again" by itself only where that press only
    /// reads: a sent create with no reply and no re-send possible, an invoice request with no
    /// saved invoice, or a key registration with no saved key.
    pub(crate) fn procurement_recovery_eligible(&self) -> bool {
        self.procurement_ready().is_ok()
            && !self.procurement_email.required
            && self.procurement.as_ref().is_some_and(|p| {
                p.target.is_none()
                    && p.pending_selection.is_none()
                    && p.invoice_recovery_block.is_none()
                    && p.payment.is_none()
                    && p.stopped.is_none()
                    && match (&p.create, &p.vm) {
                        (Some(_), None) => !p.honours_order_id,
                        (Some(_), Some(_)) => p.invoice.is_some(),
                        (None, None) => p.registration_sent && p.ssh_key.is_none(),
                        (None, Some(_)) => false,
                    }
            })
    }
    /// The press's own bounded check, without invoice issuance, in a state where it only reads.
    pub(crate) async fn procurement_recovery_check(
        &mut self,
        api: &mut impl Api,
    ) -> Result<(), String> {
        if !self.procurement_recovery_eligible() {
            return Ok(());
        }
        self.procurement_resume(api, false).await
    }

    pub(crate) async fn procurement_resume(
        &mut self,
        api: &mut impl Api,
        issue_invoice: bool,
    ) -> Result<(), String> {
        self.check_api(api)?;
        let mut p = self
            .procurement
            .clone()
            .ok_or("Approve a fetched selection first.")?;
        if p.target.is_some() {
            return Ok(());
        }
        if let Some(block) = p.invoice_recovery_block {
            return Err(block.message().into());
        }
        if p.pending_selection.is_some() {
            return Err(
                "The offer or price changed; review and approve the new terms before creating."
                    .into(),
            );
        }
        if p.create.is_none() && p.vm.is_none() && !self.procurement_check_email(api).await? {
            return Ok(());
        }
        if p.paid_at.is_some() {
            self.readiness_current(api, &p)?;
        }
        if p.registration_sent && p.ssh_key.is_none() {
            self.provider_read(api, p.vendor.keys()).await?;
            return Err("SSH registration outcome unknown. The provider list has no public-key material to prove a match; no insertion or order is retried.".into());
        }
        if p.ssh_key.is_none() {
            let public = self.poc_identity_public_keys(&p.machine, &p.identity)?;
            self.procurement_commit(Record::RegistrationSent).await?;
            let key = self
                .provider_read(api, p.vendor.register_key(&public, p.identity.index))
                .await?;
            self.procurement_commit(Record::Registered(key)).await?;
            p = self.procurement.clone().ok_or(REFUSED)?;
        }
        if p.vm.is_none() {
            if p.create.is_none() {
                let (fresh, honours_order_id) = self
                    .procurement_fetch_selection(
                        api,
                        Choice {
                            offer_id: p.vendor.id(&p.selected.offer)?,
                            image_id: p.vendor.id(&p.selected.image)?,
                            resources: p.selected.resources.clone(),
                        },
                    )
                    .await?;
                if !p.vendor.same_terms(&fresh, &p.selected) {
                    self.procurement_commit(Record::TermsChanged(fresh)).await?;
                    return Err("The offer or price changed; review and approve the new terms before creating.".into());
                }
                let before = self.provider_read(api, p.vendor.list()).await?;
                p.vendor.unique_ids(&before)?;
                for vm in array(&before)? {
                    self.procurement_vendor().validate_vm(vm)?;
                }
                let before = array(&before)?.clone();
                let started = api.now();
                let order_id = match p.order_id.take() {
                    Some(saved) => saved,
                    None => new_order_id()?,
                };
                self.procurement_commit(Record::CreateSentWithOrderId {
                    intent: Create { before, started },
                    order_id,
                    honours_order_id,
                })
                .await?;
                #[cfg(all(feature = "tracer", target_arch = "wasm32"))]
                crate::testonly::session_point("procurement_create_intent").await;
                self.check_api(api)?;
                let order_id = self
                    .procurement
                    .as_ref()
                    .and_then(|purchase| purchase.order_id.as_deref())
                    .ok_or(REFUSED)?;
                let request = p.vendor.create(
                    &p.selected,
                    &p.vendor.id(p.ssh_key.as_ref().ok_or(REFUSED)?)?,
                    order_id,
                );
                match self.provider_order(api, request).await? {
                    Err(why) if why == protocol::EMAIL_REQUIRED => {
                        self.procurement_commit(Record::CreateEmailRefused).await?;
                        return Ok(());
                    }
                    Err(_) => return Err(ORDER_CONFIRMATION_MISSING.into()),
                    // Tie the purchase to the machine the reply names. A reply without a readable
                    // machine id is treated as lost: the inventory alone decides, as without one.
                    // If the named machine cannot be saved, for any reason (the journal's
                    // output guard included), purchasing stops in this open store: no create,
                    // re-send or association follows until it is reopened.
                    Ok(reply) => {
                        if let Ok(vm_id) = p.vendor.id(&reply)
                            && let Err(why) = self
                                .procurement_commit(Record::CreateAnswered { vm_id })
                                .await
                        {
                            self.procurement_failed.get_or_insert_with(|| why.clone());
                            return Err(why);
                        }
                    }
                }
            } else if named_vm(&p).is_none()
                && p.honours_order_id
                && self.honouring_now(api, &p).await?
            {
                // A Honouring provider said so with the Order ID and again just now, on the
                // approved terms: send the Uncertain purchase once more, byte for byte. Once a
                // reply, to the first send or to a re-send, named a machine, nothing is sent
                // again: only reconciliation.
                self.procurement_commit(Record::CreateResent { at: api.now() })
                    .await?;
                self.check_api(api)?;
                let request = p.vendor.create(
                    &p.selected,
                    &p.vendor.id(p.ssh_key.as_ref().ok_or(REFUSED)?)?,
                    p.order_id.as_deref().ok_or(REFUSED)?,
                );
                match self.provider_order(api, request).await? {
                    // Keep the machine the reply names; association adopts it only if it passes.
                    // If the answer cannot be saved, for any reason, purchasing stops in this
                    // open store, as for the first reply above.
                    Ok(reply) => {
                        if let Err(why) = self
                            .procurement_commit(Record::ResendAnswered {
                                vm_id: p.vendor.id(&reply).ok(),
                                refused: false,
                            })
                            .await
                        {
                            self.procurement_failed.get_or_insert_with(|| why.clone());
                            return Err(why);
                        }
                    }
                    // A lost reply stays uncertain; a refusal stops every later re-send.
                    Err(_) => {
                        // The answer and the refusal in one record.
                        if (400..500).contains(&api.response_status())
                            && let Err(why) = self
                                .procurement_commit(Record::ResendAnswered {
                                    vm_id: None,
                                    refused: true,
                                })
                                .await
                        {
                            self.procurement_failed.get_or_insert_with(|| why.clone());
                            return Err(why);
                        }
                        return Err(ORDER_CONFIRMATION_MISSING.into());
                    }
                }
            }
            self.associate_create(api, None).await?;
            #[cfg(all(feature = "tracer", target_arch = "wasm32"))]
            crate::testonly::session_point("procurement_associated").await;
            p = self.procurement.clone().ok_or(REFUSED)?;
        } else if p.payment.is_none()
            && p.invoice.is_none()
            && self.check_attached_spares(api).await?
        {
            return Err("The provider created additional unpaid machines. Review the notice before continuing with the chosen machine.".into());
        }
        if p.payment.is_none() {
            if self.associate_payment(api, issue_invoice).await? {
                return Ok(());
            }
            p = self.procurement.clone().ok_or(REFUSED)?;
        }
        let payment = p.payment.as_ref().ok_or(REFUSED)?;
        let updated = self
            .provider_read(api, p.vendor.payment(p.vendor.payment_id(payment)?))
            .await?;
        self.procurement_commit(self.payment_record(updated.clone(), api.now()))
            .await?;
        if !p.vendor.paid(&updated) {
            if p.invoice_recovery.is_some() {
                let lightning = p.vendor.lightning_invoice_terms(&updated).ok_or(REFUSED)?;
                if recovered_payment_expired(
                    api,
                    recovered_payment_deadline(&updated, lightning.expires)?,
                ) {
                    return Err(
                        "This invoice has expired. Press “Check now” if you already paid.".into(),
                    );
                }
            } else if p.vendor.payment_expires(&updated)? <= api.now() {
                return Err("Initial invoice expired; this purchase remains paused with the same VM/payment. Reissue is unsupported.".into());
            }
            return Err(
                "Waiting for external payment of the displayed initial invoice; Refresh later."
                    .into(),
            );
        }
        self.procurement_readiness(api, false).await
    }

    fn payment_record(&self, payment: Value, now: u64) -> Record {
        let paid_at = self.procurement_vendor().paid(&payment).then(|| {
            self.procurement
                .as_ref()
                .and_then(|p| p.paid_at)
                .unwrap_or(now)
        });
        Record::Payment { payment, paid_at }
    }

    pub(crate) fn procurement_readiness_eligible(&self) -> bool {
        self.procurement.as_ref().is_some_and(|p| {
            p.payment.as_ref().is_some_and(|pay| p.vendor.paid(pay))
                && p.paid_at.is_some()
                && p.target.is_none()
                && p.pending_selection.is_none()
        })
    }

    fn readiness_current(&self, api: &impl Api, purchase: &Purchase) -> Result<(), String> {
        self.check_api(api)?;
        if !self.procurement_readiness_eligible()
            || self
                .procurement
                .as_ref()
                .is_none_or(|p| p.identity != purchase.identity)
        {
            return Err(REFUSED.into());
        }
        if api.now()
            >= purchase
                .paid_at
                .ok_or(REFUSED)?
                .saturating_add(protocol::readiness_wait_seconds())
        {
            return Err(protocol::READINESS_STOP.into());
        }
        Ok(())
    }

    /// Automatic observation has no route to registration, ordering, billing or payment reads.
    pub(crate) async fn procurement_readiness_check(
        &mut self,
        api: &mut impl Api,
    ) -> Result<(), String> {
        if !self.procurement_readiness_eligible() {
            return Ok(());
        }
        self.procurement_readiness(api, true).await
    }

    async fn procurement_readiness(
        &mut self,
        api: &mut impl Api,
        automatic: bool,
    ) -> Result<(), String> {
        let p = self.procurement.clone().ok_or(REFUSED)?;
        self.readiness_current(api, &p)?;
        let vm_id = p.vendor.id(p.vm.as_ref().ok_or(REFUSED)?)?;
        let fresh = self
            .provider_read(api, self.procurement_vendor().get(&vm_id))
            .await?;
        self.readiness_current(api, &p)?;
        let observation = Record::Observation(fresh.clone());
        // Validate the complete fresh response before considering suppression, as the commit would.
        if let Err(refused) = self.procurement_projection_live(&observation) {
            self.observe_refused_keys(&observation).await?;
            return Err(refused);
        }
        let old = p.vm.as_ref().ok_or(REFUSED)?;
        // A custom order's handoff also waits on the ordered address counts, so a change there is
        // recorded too; for a fixed offer this is the IPv4 comparison `same_readiness` makes.
        if !automatic
            || !p.vendor.same_readiness(old, &fresh)?
            || handoff_host(&p, old) != handoff_host(&p, &fresh)
        {
            self.procurement_commit(observation).await?;
            self.readiness_current(api, &p)?;
        }
        #[cfg(all(feature = "tracer", target_arch = "wasm32"))]
        crate::testonly::session_point("procurement_readiness_observed").await;
        self.readiness_current(api, &p)?;
        // Publication must agree exactly with the recorded VM, even after a reordered key set.
        let saved = self.procurement.clone().ok_or(REFUSED)?;
        let vm = saved.vm.as_ref().ok_or(REFUSED)?;
        if p.vendor.readiness_state(vm) != "running" {
            return Err(p.vendor.boot_wait().into());
        }
        let published = p.vendor.published_keys(vm);
        if !self.holds_exactly(&p.machine, &published) {
            // Two keys of one family, or a complete set that is not the pin: no later reading
            // takes the contradiction back.
            return Err(if published.complete.is_some() || published.conflicting {
                KEYS_CHANGED
            } else {
                protocol::KEY_WAIT
            }
            .into());
        }
        let (key, pin) = p.vendor.published_pin(vm)?;
        let target = TargetRecord {
            machine: p.machine.clone(),
            relay: p.relay.clone(),
            profile: if self
                .allocation()
                .paid_pass
                .as_ref()
                .is_some_and(|pass| pass.relay_locator.url == p.relay)
            {
                "paid-v2"
            } else {
                "v1"
            }
            .into(),
            host: handoff_host(&saved, vm)?,
            port: 22,
            user: p.user.clone(),
            elevation: crate::jobs::Elevation::SudoNoninteractive,
            pin,
        };
        self.readiness_current(api, &p)?;
        self.procurement_commit(Record::Handoff {
            target,
            publication: p.vendor.publication(&p.origin, &json!(vm_id), vm, key),
        })
        .await
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
