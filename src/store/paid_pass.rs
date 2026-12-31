//! Durable staged renewal and domain rollover for paid relay passes.
//!
//! A replacement pass is reserved under a fresh `Family::Passes` identity while the active pass,
//! its relay key, and all saved `paid-v2` targets stay intact. The holder approves the operator,
//! origin and affected servers before the replacement is bought. The relay's invoice for it is
//! journaled before the page can show it, and from then on the renewal can be cancelled only once
//! the relay itself reports a terminal state: the local clock never decides that. Each
//! registration is bound to the replacement identity and to the server's destination at that time.
//! `Activate` cuts over only on fresh relay evidence that the replacement is active, and only
//! while every affected server still matches the destination it was registered with. The relay
//! never frees a destination slot, so a paid replacement that is full and cannot take a server's
//! current address can be discarded on the holder's word.
//!
//! The functions that decide a step return the record to append, and `commit_paid_pass` checks and
//! appends it. Live steps and replay share that check.
use super::*;
use crate::poc::targets::TargetRecord;
use serde_json::{Value, json};

/// How a pass was chosen: the relay address compiled into the build, or one the holder entered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "&'static str", try_from = "String")]
pub enum Route {
    Publisher,
    Direct,
}

const ROUTES: [(Route, &str); 2] = [(Route::Publisher, "publisher"), (Route::Direct, "direct")];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "&'static str", try_from = "String")]
pub enum Kind {
    /// The `route` the active pass was bought through.
    Route,
    /// A replacement `pass`, its `route` and the `machines` the holder approved registering on it.
    Stage,
    /// Further `machines` approved for registration on the replacement pass.
    Approve,
    /// The relay reported an open invoice for the replacement pass, expiring at `expires`. It
    /// supersedes an earlier `InvoiceLapsed`.
    InvoiceIssued,
    /// The relay reported a terminal state: it has no invoice for the replacement, or the
    /// replacement expired or was revoked.
    InvoiceLapsed,
    /// The relay recorded `target` for the replacement pass's key.
    HostRecorded,
    Activate,
    Cancel,
    /// The holder gave up a paid replacement that has no destination slot left for `target`.
    Discard,
}

const KINDS: [(Kind, &str); 9] = [
    (Kind::Route, "route"),
    (Kind::Stage, "stage"),
    (Kind::Approve, "approve"),
    (Kind::InvoiceIssued, "invoice_issued"),
    (Kind::InvoiceLapsed, "invoice_lapsed"),
    (Kind::HostRecorded, "host_recorded"),
    (Kind::Activate, "activate"),
    (Kind::Cancel, "cancel"),
    (Kind::Discard, "discard"),
];

/// Reads and writes a name through its table: derived code for this is several times larger in
/// the served bundle.
macro_rules! named {
    ($type:ty, $names:ident) => {
        impl From<$type> for &'static str {
            fn from(value: $type) -> &'static str {
                $names[value as usize].1
            }
        }
        impl TryFrom<String> for $type {
            type Error = &'static str;
            fn try_from(name: String) -> Result<$type, &'static str> {
                let found = $names.iter().find(|(_, known)| *known == name);
                found.map(|(value, _)| *value).ok_or("Unknown name.")
            }
        }
    };
}
named!(Route, ROUTES);
named!(Kind, KINDS);

/// One renewal record about the pass `identity`. A kind that needs a field refuses without it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub kind: Kind,
    pub identity: Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pass: Option<Box<allocation::PaidPass>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route: Option<Route>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machines: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<TargetRecord>,
}

impl Record {
    fn new(kind: Kind, identity: &Identity) -> Record {
        Record {
            kind,
            identity: identity.clone(),
            pass: None,
            route: None,
            machines: Vec::new(),
            expires: None,
            target: None,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) pending: Option<Pending>,
    route: Option<(Identity, Route)>,
    /// The registrations of the pass a cutover activated.
    cutover: Option<(Identity, Vec<TargetRecord>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub(crate) pass: allocation::PaidPass,
    pub(crate) route: Route,
    pub(crate) approved: Vec<String>,
    pub(crate) invoice_expires: Option<u64>,
    pub(crate) lapsed: bool,
    /// Every registration the relay acknowledged. Each address keeps its slot for good.
    recorded: Vec<TargetRecord>,
    /// Relay answers since unlock, never journaled: the replacement is paid with no free slot,
    /// and the addresses it refused. Neither can improve, since the relay only adds addresses.
    full: bool,
    refused: Vec<String>,
}

impl Pending {
    /// Cancelling discards the replacement identity, which is safe only while no invoice the
    /// holder could pay exists for it.
    pub(crate) fn cancellable(&self) -> bool {
        self.invoice_expires.is_none() || self.lapsed
    }
}

/// Whether `machine` was registered where `current` says it is reached: the relay records the
/// address, and the port and server fingerprint pin the rest.
fn registered(recorded: &[TargetRecord], current: &TargetRecord) -> bool {
    recorded.iter().any(|t| {
        t.machine == current.machine
            && t.host == current.host
            && t.port == current.port
            && t.pin == current.pin
    })
}

fn holds(recorded: &[TargetRecord], address: &str) -> bool {
    recorded.iter().any(|t| t.host == address)
}

const UNSTAGED: &str = "No matching pending relay pass renewal.";
const UNPAID: &str = "Server does not use the active paid relay pass.";
const INCOMPLETE: &str = "Incomplete relay pass record.";
const ORDERED: &str = "Finish or close the open server purchase before switching relay pass.";
const MOVED: &str = "The server's destination changed. Register it again.";
pub(crate) const UNAPPROVED: &str =
    "Approve every affected server for the replacement relay pass first.";

impl<S: Storage> Store<S> {
    pub(crate) fn pending_paid_pass(&self) -> Option<&Pending> {
        self.paid_pass.pending.as_ref()
    }

    pub(crate) fn active_paid_pass(&self) -> Option<&allocation::PaidPass> {
        self.allocation().paid_pass.as_deref()
    }

    /// How the active pass was chosen, when this vault recorded it.
    pub(crate) fn paid_pass_route(&self) -> Option<Route> {
        let pass = self.active_paid_pass()?;
        let (identity, route) = self.paid_pass.route.as_ref()?;
        (identity == &pass.identity).then_some(*route)
    }

    /// The saved servers, split into those on the active pass and those that use the vault's
    /// relay key without it, such as a manually enrolled relay: a cutover would change their key.
    /// A server that its provider deleted needs neither.
    fn paid_pass_targets(&self) -> (Vec<&TargetRecord>, Vec<&TargetRecord>) {
        let Some(pass) = self.active_paid_pass() else {
            return Default::default();
        };
        self.poc_targets
            .values()
            .map(|record| record.listed().0)
            .filter(|t| !self.provisiond_target_gone(&t.machine))
            .partition(|t| t.profile == "paid-v2" && t.relay == pass.relay_locator.url)
    }

    pub(crate) fn paid_v2_machines(&self) -> Vec<String> {
        names(&self.paid_pass_targets().0)
    }

    pub(crate) fn paid_pass_renewal_blockers(&self) -> Vec<String> {
        names(&self.paid_pass_targets().1)
    }

    /// The relay slots the active pass's servers take: servers at one address share a slot.
    pub(crate) fn paid_v2_destination_count(&self) -> usize {
        let (paid, _) = self.paid_pass_targets();
        (0..paid.len())
            .filter(|&n| paid[..n].iter().all(|t| t.host != paid[n].host))
            .count()
    }

    /// The servers registered on the replacement pass at their current destination.
    pub(crate) fn pending_paid_pass_recorded(&self) -> Vec<String> {
        let Some(pending) = &self.paid_pass.pending else {
            return Vec::new();
        };
        let (mut paid, _) = self.paid_pass_targets();
        paid.retain(|t| registered(&pending.recorded, t));
        names(&paid)
    }

    /// A server the paid replacement can never carry: the relay reported it settled with no free
    /// slot, refused the server's current address, and never acknowledged that address before.
    pub(crate) fn pending_paid_pass_unfit(&self) -> Option<&TargetRecord> {
        let pending = self.paid_pass.pending.as_ref().filter(|p| p.full)?;
        self.paid_pass_targets()
            .0
            .into_iter()
            .find(|t| pending.refused.contains(&t.host) && !holds(&pending.recorded, &t.host))
    }

    /// Whether the cutover to the active pass registered `machine` at its current destination.
    pub(crate) fn paid_pass_cutover_recorded(&self, machine: &str) -> bool {
        self.active_paid_pass()
            .zip(self.paid_pass.cutover.as_ref())
            .zip(self.poc_target(machine))
            .is_some_and(|((pass, (identity, recorded)), current)| {
                identity == &pass.identity && registered(recorded, current)
            })
    }

    /// The saved target a handed-off purchase uses now, when a cutover moved only its relay to
    /// the active pass's origin. The purchase keeps its own record of the original target.
    pub(crate) fn paid_pass_handover_target(
        &self,
        machine: &str,
        purchased: &TargetRecord,
    ) -> Option<&TargetRecord> {
        let pass = self.active_paid_pass()?;
        let current = self.poc_target(machine)?;
        let mut moved = purchased.clone();
        moved.relay.clone_from(&current.relay);
        (purchased.profile == "paid-v2"
            && current != purchased
            && current.relay == pass.relay_locator.url
            && &moved == current)
            .then_some(current)
    }

    fn paid_pass_key(&self, id: &Identity) -> Result<crate::credential::RelayKey, String> {
        self.seed()
            .ok_or("Unlock first.")?
            .relay_key(id.derivation_version, id.index)
            .map_err(|_| "Relay key unavailable.".into())
    }

    /// A pass for `url` under the next unused identity.
    pub(crate) fn next_paid_pass(
        &self,
        url: &str,
        terms: &allocation::PaidTerms,
    ) -> Result<allocation::PaidPass, String> {
        let identity = self
            .allocation()
            .issue(Family::Passes)
            .map_err(|e| e.to_string())?;
        let public_key = hex::encode(self.paid_pass_key(&identity)?.public_key());
        Ok(allocation::PaidPass {
            identity,
            relay_locator: allocation::DirectLocator { url: url.into() },
            public_key,
            approved_terms: Some(terms.clone()),
        })
    }

    pub(crate) fn pending_paid_pass_key(&self) -> Option<crate::credential::RelayKey> {
        let pass = &self.paid_pass.pending.as_ref()?.pass;
        let key = self.paid_pass_key(&pass.identity).ok()?;
        (hex::encode(key.public_key()) == pass.public_key).then_some(key)
    }

    /// The staged replacement at `url`.
    pub(crate) fn pending_for(&self, url: &str) -> Result<&Pending, String> {
        self.paid_pass
            .pending
            .as_ref()
            .filter(|p| p.pass.relay_locator.url == url)
            .ok_or_else(|| UNSTAGED.into())
    }

    /// The saved target of a server on the active pass.
    pub(crate) fn paid_v2_target(&self, machine: &str) -> Result<&TargetRecord, String> {
        self.paid_pass_targets()
            .0
            .into_iter()
            .find(|t| t.machine == machine)
            .ok_or_else(|| UNPAID.into())
    }

    /// The route a newly bought pass was chosen through, once per pass.
    pub(crate) fn record_paid_pass_route(
        &self,
        url: &str,
        route: Route,
    ) -> Result<Option<Record>, String> {
        Ok(self
            .active_paid_pass()
            .filter(|pass| pass.relay_locator.url == url && self.paid_pass_route().is_none())
            .map(|pass| Record {
                route: Some(route),
                ..Record::new(Kind::Route, &pass.identity)
            }))
    }

    pub(crate) fn stage_paid_pass_renewal(
        &self,
        url: &str,
        terms: &allocation::PaidTerms,
        route: Route,
        mut approved: Vec<String>,
    ) -> Result<Option<Record>, String> {
        approved.retain(|machine| self.paid_v2_target(machine).is_ok());
        // A renewal at the saved pass's own relay keeps how that pass was chosen. A pass from a
        // build that did not record it counts as direct, so no later build moves it.
        let route = match self.active_paid_pass() {
            Some(active) if active.relay_locator.url == url => {
                self.paid_pass_route().unwrap_or(Route::Direct)
            }
            _ => route,
        };
        if let Some(pending) = &self.paid_pass.pending {
            if pending.pass.relay_locator.url == url
                && pending.pass.approved_terms.as_ref() == Some(terms)
                && pending.route == route
            {
                return self.approve_pending_pass_hosts(url, approved);
            }
            return Err(
                "Cancel or finish the pending relay pass renewal before starting another.".into(),
            );
        }
        let pass = self.next_paid_pass(url, terms)?;
        Ok(Some(Record {
            pass: Some(Box::new(pass.clone())),
            route: Some(route),
            machines: approved,
            ..Record::new(Kind::Stage, &pass.identity)
        }))
    }

    /// Approves registering further servers on the replacement pass, such as one handed over
    /// after the replacement was bought.
    pub(crate) fn approve_pending_pass_hosts(
        &self,
        url: &str,
        mut machines: Vec<String>,
    ) -> Result<Option<Record>, String> {
        let pending = self.pending_for(url)?;
        machines.retain(|machine| !pending.approved.contains(machine));
        Ok((!machines.is_empty()).then(|| Record {
            machines,
            ..Record::new(Kind::Approve, &pending.pass.identity)
        }))
    }

    /// What a validated relay status proves about the replacement, before the page can act on it.
    /// `asked` is the invoice expiry the vault knew when it signed the request: a "none" that
    /// answers an older request says nothing about an invoice issued since.
    pub(crate) fn record_pending_pass_status(
        &mut self,
        url: &str,
        reply: &Value,
        asked: Option<u64>,
    ) -> Result<Option<Record>, String> {
        let full = reply["status"] == "active" && reply["remaining"] == 0;
        self.pending_for(url)?;
        if let Some(pending) = &mut self.paid_pass.pending {
            // Only the latest status counts: a replacement that ended is cancelled, not discarded.
            pending.full = full;
            if !full {
                pending.refused.clear();
            }
        }
        let pending = self.pending_for(url)?;
        let known = pending.invoice_expires;
        let ended = match reply["status"].as_str() {
            Some("pending") => {
                let expires = reply["invoice_expires"].as_u64().ok_or(INCOMPLETE)?;
                return Ok((pending.lapsed || known < Some(expires)).then(|| Record {
                    expires: Some(expires),
                    ..Record::new(Kind::InvoiceIssued, &pending.pass.identity)
                }));
            }
            Some("none") => known.is_some() && known == asked,
            Some("expired" | "revoked") => true,
            _ => false,
        };
        Ok((ended && !pending.lapsed)
            .then(|| Record::new(Kind::InvoiceLapsed, &pending.pass.identity)))
    }

    /// A relay registration of `machine` for the replacement key. `signed` is the address the
    /// signed request named; a server re-paired since then is not recorded.
    pub(crate) fn record_pending_pass_host(
        &self,
        url: &str,
        machine: &str,
        signed: &str,
    ) -> Result<Option<Record>, String> {
        let pending = self.pending_for(url)?;
        let target = self.paid_v2_target(machine)?;
        if target.host != signed {
            return Err(MOVED.into());
        }
        Ok((!registered(&pending.recorded, target)).then(|| Record {
            target: Some(target.clone()),
            ..Record::new(Kind::HostRecorded, &pending.pass.identity)
        }))
    }

    /// Keeps, until the vault locks, that the relay refused to register `address`.
    pub(crate) fn refused_pending_pass_host(&mut self, address: &str) {
        if let Some(pending) = &mut self.paid_pass.pending {
            pending.refused.push(address.into());
        }
    }

    /// Cuts over to the replacement pass. `fresh_expires` comes from a relay status reply for the
    /// replacement key that the caller has just validated.
    pub(crate) fn activate_paid_pass_renewal(
        &self,
        url: &str,
        fresh_expires: u64,
        now: u64,
    ) -> Result<Option<Record>, String> {
        let pending = self.pending_for(url)?;
        if fresh_expires <= now {
            return Err("The replacement relay pass is not active.".into());
        }
        Ok(Some(Record::new(Kind::Activate, &pending.pass.identity)))
    }

    pub(crate) fn cancel_paid_pass_renewal(&self, url: &str) -> Result<Option<Record>, String> {
        let pending = self.pending_for(url)?;
        Ok(Some(Record::new(Kind::Cancel, &pending.pass.identity)))
    }

    /// Gives up a paid replacement the relay has shown it cannot finish with.
    pub(crate) fn discard_full_replacement(&self, url: &str) -> Result<Option<Record>, String> {
        let pending = self.pending_for(url)?;
        let target = self
            .pending_paid_pass_unfit()
            .ok_or("The relay has not shown that this replacement pass is paid and full.")?;
        Ok(Some(Record {
            target: Some(target.clone()),
            ..Record::new(Kind::Discard, &pending.pass.identity)
        }))
    }

    /// The renewal part of the page's report.
    pub(crate) fn report_paid_pass(&self, report: &mut Value) {
        let active = self.active_paid_pass();
        let pending = self.pending_paid_pass();
        let unfit = self.pending_paid_pass_unfit();
        for (key, value) in [
            ("paid_relay", json!(active.map(|p| &p.relay_locator.url))),
            ("paid_relay_servers", json!(self.paid_v2_machines())),
            ("paid_relay_index", json!(active.map(|p| p.identity.index))),
            ("paid_relay_route", json!(self.paid_pass_route())),
            (
                "paid_relay_operator",
                json!(
                    active
                        .and_then(|p| p.approved_terms.as_ref())
                        .map(|t| &t.operator)
                ),
            ),
            (
                "paid_relay_destinations",
                json!(self.paid_v2_destination_count()),
            ),
            (
                "paid_relay_blocked",
                json!(self.paid_pass_renewal_blockers()),
            ),
            (
                "pending_paid_relay",
                json!(pending.map(|p| &p.pass.relay_locator.url)),
            ),
        ] {
            report[key] = value;
        }
        let Some(pending) = pending else { return };
        for (key, value) in [
            ("index", json!(pending.pass.identity.index)),
            ("route", json!(pending.route)),
            ("approved", json!(pending.approved)),
            ("recorded", json!(self.pending_paid_pass_recorded())),
            ("cancellable", json!(pending.cancellable())),
            ("unfit", json!(unfit.map(|t| &t.machine))),
        ] {
            report[format!("pending_paid_relay_{key}")] = value;
        }
    }

    pub(crate) async fn commit_paid_pass(&mut self, record: Option<Record>) -> Result<(), String> {
        let Some(record) = record else {
            return Ok(());
        };
        let next = self.validate_paid_pass(&record)?;
        self.commit(&Event::PaidPass(record)).await?;
        self.apply_paid_pass(next);
        Ok(())
    }

    pub(super) fn replay_paid_pass(&mut self, record: &Record) -> Result<(), String> {
        let mut next = self.validate_paid_pass(record);
        if next.is_err() {
            // An earlier build wrote it for a server it had paired again to another address or key.
            self.swap_repaired();
            next = self.validate_paid_pass(record);
            self.swap_repaired();
        }
        self.apply_paid_pass(next?);
        Ok(())
    }

    #[inline(never)]
    fn validate_paid_pass(&self, record: &Record) -> Result<NextPaidPass, String> {
        let mut allocation = self.allocation().clone();
        let mut state = self.paid_pass.clone();
        let mut activated = None;
        let active = self.active_paid_pass().ok_or("No saved relay pass.")?;
        let id = &record.identity;
        let blockers = || {
            let blockers = self.paid_pass_renewal_blockers();
            if blockers.is_empty() {
                return Ok(());
            }
            Err(format!(
                "Renewal would disconnect {}, which uses the relay key without the paid pass.",
                blockers.join(", ")
            ))
        };
        let mut events = Vec::new();
        if record.kind == Kind::Route {
            if &active.identity != id || self.paid_pass_route().is_some() {
                return Err("Relay pass route could not be recorded.".into());
            }
            state.route = Some((id.clone(), record.route.ok_or(INCOMPLETE)?));
        } else if record.kind == Kind::Stage {
            let pass = record.pass.as_deref().ok_or(INCOMPLETE)?;
            let terms = pass.approved_terms.as_ref().ok_or(INCOMPLETE)?;
            if self.deployment_relay.is_some()
                || state.pending.is_some()
                || id.family != Family::Passes
                || &pass.identity != id
                || !crate::poc::targets::paid_origin(&pass.relay_locator.url)
                || !terms.valid()
                || hex::encode(self.paid_pass_key(id)?.public_key()) != pass.public_key
            {
                return Err("Relay pass renewal could not be staged.".into());
            }
            blockers()?;
            if self.provisiond_needs_other_relay(&pass.relay_locator.url) {
                return Err(ORDERED.into());
            }
            if self
                .paid_v2_machines()
                .iter()
                .any(|machine| !record.machines.contains(machine))
            {
                return Err(UNAPPROVED.into());
            }
            if self.paid_v2_destination_count() > terms.max_destinations as usize {
                return Err(
                    "This replacement pass has too few destination slots for the saved servers."
                        .into(),
                );
            }
            events.push(allocation::Event::Reserve(id.clone()));
            state.pending = Some(Pending {
                pass: pass.clone(),
                route: record.route.ok_or(INCOMPLETE)?,
                approved: record.machines.clone(),
                invoice_expires: None,
                lapsed: false,
                recorded: Vec::new(),
                full: false,
                refused: Vec::new(),
            });
        } else {
            let pending = state
                .pending
                .as_mut()
                .filter(|p| &p.pass.identity == id)
                .ok_or(UNSTAGED)?;
            // The saved target the record names, unchanged since.
            let target = || {
                let target = record.target.as_ref().ok_or(INCOMPLETE)?;
                if self.paid_v2_target(&target.machine)? != target {
                    return Err(MOVED.to_string());
                }
                Ok(target)
            };
            match record.kind {
                Kind::Route | Kind::Stage => unreachable!("handled above"),
                Kind::Approve => {
                    for machine in &record.machines {
                        self.paid_v2_target(machine)?;
                    }
                    pending.approved.extend(record.machines.iter().cloned());
                }
                Kind::InvoiceIssued => {
                    let expires = record.expires.ok_or(INCOMPLETE)?;
                    pending.invoice_expires = pending.invoice_expires.max(Some(expires));
                    pending.lapsed = false;
                }
                Kind::InvoiceLapsed => pending.lapsed = true,
                Kind::HostRecorded => {
                    let target = target()?;
                    if !pending.approved.contains(&target.machine) {
                        return Err(UNAPPROVED.into());
                    }
                    pending.recorded.push(target.clone());
                }
                Kind::Activate => {
                    if self
                        .procurement
                        .as_ref()
                        .is_some_and(|p| p.target.is_none())
                    {
                        return Err(ORDERED.into());
                    }
                    // An order given up as lost may have turned up since the pass was staged.
                    if self.provisiond_needs_other_relay(&pending.pass.relay_locator.url) {
                        return Err(ORDERED.into());
                    }
                    blockers()?;
                    if pending.lapsed {
                        return Err("The replacement relay pass can no longer be used.".into());
                    }
                    if let Some(missing) = self
                        .paid_pass_targets()
                        .0
                        .iter()
                        .find(|t| !registered(&pending.recorded, t))
                    {
                        return Err(format!(
                            "Register {} at its current address before switching.",
                            missing.machine
                        ));
                    }
                    let old = &active.identity;
                    if allocation
                        .entries()
                        .iter()
                        .any(|e| &e.identity == old && e.status == allocation::Status::Reserved)
                    {
                        events.push(allocation::Event::Created(old.clone()));
                    }
                    events.push(allocation::Event::Destroyed(old.clone()));
                    events.push(allocation::Event::Created(id.clone()));
                    activated = Some(Box::new(pending.pass.clone()));
                    state.route = Some((id.clone(), pending.route));
                    state.cutover = Some((id.clone(), std::mem::take(&mut pending.recorded)));
                    state.pending = None;
                }
                Kind::Cancel | Kind::Discard => {
                    if record.kind == Kind::Discard {
                        if holds(&pending.recorded, &target()?.host) {
                            return Err("The replacement relay pass holds this server.".into());
                        }
                    } else if !pending.cancellable() {
                        return Err(
                            "The replacement invoice may still be paid. Cancel once the relay reports it expired unpaid."
                                .into(),
                        );
                    }
                    events.push(allocation::Event::Failed(id.clone()));
                    state.pending = None;
                }
            }
        }
        for event in &events {
            allocation.apply(event).map_err(|e| e.to_string())?;
        }
        let migrated = activated.is_some();
        if migrated {
            allocation.paid_pass = activated;
        }
        Ok(NextPaidPass {
            allocation,
            state,
            migrated,
        })
    }

    fn apply_paid_pass(&mut self, next: NextPaidPass) {
        let old = self.allocation.replace(next.allocation);
        self.paid_pass = next.state;
        let (Some(old), Some(new)) = (
            old.and_then(|a| a.paid_pass).filter(|_| next.migrated),
            self.allocation().paid_pass.clone(),
        ) else {
            return;
        };
        // The targets as they are, and as an earlier build left them.
        for _ in 0..2 {
            for record in self.poc_targets.values_mut() {
                let target = record.listed().0;
                let moves = target.profile == "paid-v2" && target.relay == old.relay_locator.url;
                if moves || record.uses_relay_identity(&old.identity) {
                    record.migrate_relay(
                        moves.then(|| new.relay_locator.url.clone()),
                        new.identity.clone(),
                    );
                }
            }
            self.swap_repaired();
        }
    }
}

fn names(targets: &[&TargetRecord]) -> Vec<String> {
    targets.iter().map(|t| t.machine.clone()).collect()
}

struct NextPaidPass {
    allocation: Metadata,
    state: State,
    /// The saved servers move to the pass this record activated.
    migrated: bool,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) mod tests;
