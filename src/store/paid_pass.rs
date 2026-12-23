//! Durable staged renewal and domain rollover for paid relay passes.
//!
//! A replacement pass is reserved under a fresh `Family::Passes` identity while the active pass,
//! its relay key, and all saved `paid-v2` targets stay intact. The holder approves the operator,
//! origin and affected servers before the replacement is bought. The relay's invoice for it is
//! journaled before the page can show it, and from then on the renewal can be cancelled only once
//! the relay itself reports a terminal state: the local clock never decides that. Each
//! registration is bound to the replacement identity and to the server's destination at that time.
//! `Activate` cuts over only on fresh relay evidence that the replacement is active, and only
//! while every affected server still matches the destination it was registered with.
use super::*;
use crate::poc::targets::TargetRecord;
use std::collections::{BTreeMap, BTreeSet};

/// How a pass was chosen: the relay address compiled into the build, or one the holder entered.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Route {
    Publisher,
    Direct,
}

impl Route {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Route::Publisher => "publisher",
            Route::Direct => "direct",
        }
    }
}

/// Where a registered server is reached: the relay records the address, and the port and server
/// fingerprint pin the rest of the destination the registration was made for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Destination {
    pub host: String,
    pub port: u16,
    pub pin: String,
}

impl Destination {
    fn of(target: &TargetRecord) -> Destination {
        Destination {
            host: target.host.clone(),
            port: target.port,
            pin: target.pin.clone(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Record {
    /// The route the active pass was bought through.
    Route {
        identity: Identity,
        route: Route,
    },
    /// A replacement pass, its route and the servers the holder approved registering on it.
    Stage {
        pass: allocation::PaidPass,
        route: Route,
        approved: BTreeSet<String>,
    },
    /// Further servers approved for registration on the replacement pass.
    Approve {
        identity: Identity,
        machines: BTreeSet<String>,
    },
    /// The relay reported an open invoice for the replacement pass, expiring at `expires`. It
    /// supersedes an earlier `InvoiceLapsed`.
    InvoiceIssued {
        identity: Identity,
        expires: u64,
    },
    /// The relay reported a terminal state: it has no invoice for the replacement, or the
    /// replacement expired or was revoked.
    InvoiceLapsed {
        identity: Identity,
    },
    /// The relay recorded `machine` at `destination` for the replacement pass's key.
    HostRecorded {
        identity: Identity,
        machine: String,
        destination: Destination,
    },
    Activate {
        identity: Identity,
    },
    Cancel {
        identity: Identity,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) pending: Option<Pending>,
    route: Option<(Identity, Route)>,
    /// The servers a cutover registered on the pass it activated, with their destinations.
    cutover: Option<(Identity, BTreeMap<String, Destination>)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub(crate) pass: allocation::PaidPass,
    pub(crate) route: Route,
    pub(crate) approved: BTreeSet<String>,
    pub(crate) invoice_expires: Option<u64>,
    pub(crate) lapsed: bool,
    pub(crate) recorded: BTreeMap<String, Destination>,
}

impl Pending {
    /// Cancelling discards the replacement identity, which is safe only while no invoice the
    /// holder could pay exists for it.
    pub(crate) fn cancellable(&self) -> bool {
        self.invoice_expires.is_none() || self.lapsed
    }
}

fn staged<'a>(state: &'a mut State, identity: &Identity) -> Result<&'a mut Pending, String> {
    state
        .pending
        .as_mut()
        .filter(|p| &p.pass.identity == identity)
        .ok_or_else(|| "No matching pending relay pass renewal.".into())
}

fn blocked(machines: &[String]) -> String {
    let (it, uses) = if machines.len() == 1 {
        ("it", "uses")
    } else {
        ("them", "use")
    };
    format!(
        "Renewal would disconnect {}, which {uses} the current relay key without the paid relay \
         pass. Remove or re-pair {it} before renewing.",
        machines.join(", ")
    )
}

impl<S: Storage> Store<S> {
    pub(crate) fn pending_paid_pass(&self) -> Option<&Pending> {
        self.paid_pass.pending.as_ref()
    }

    fn active_paid_pass(&self) -> Option<&allocation::PaidPass> {
        self.allocation().paid_pass.as_deref()
    }

    /// How the active pass was chosen, when this vault recorded it.
    pub(crate) fn paid_pass_route(&self) -> Option<Route> {
        let pass = self.active_paid_pass()?;
        self.paid_pass
            .route
            .as_ref()
            .filter(|(identity, _)| identity == &pass.identity)
            .map(|(_, route)| *route)
    }

    pub(crate) fn paid_v2_machines(&self) -> Vec<String> {
        let Some(pass) = self.active_paid_pass() else {
            return Vec::new();
        };
        let url = &pass.relay_locator.url;
        self.poc_targets
            .values()
            .filter(|record| {
                let (target, _, _) = record.listed();
                target.profile == "paid-v2" && &target.relay == url
            })
            .map(|record| record.listed().0.machine.clone())
            .collect()
    }

    /// The relay slots the active pass's servers take: servers at one address share a slot.
    pub(crate) fn paid_v2_destination_count(&self) -> usize {
        self.paid_v2_machines()
            .iter()
            .filter_map(|machine| self.poc_target(machine))
            .map(|target| target.host.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    }

    /// Saved servers that reach their relay with the vault's relay key but are not registered on
    /// the paid pass, such as a manually enrolled relay: a cutover would change their key.
    pub(crate) fn paid_pass_renewal_blockers(&self) -> Vec<String> {
        let Some(pass) = self.active_paid_pass() else {
            return Vec::new();
        };
        self.poc_targets
            .values()
            .filter_map(|record| {
                let (target, _, _) = record.listed();
                (target.profile != "paid-v2" || target.relay != pass.relay_locator.url)
                    .then(|| target.machine.clone())
            })
            .collect()
    }

    fn current_destination(&self, machine: &str) -> Option<Destination> {
        self.poc_target(machine).map(Destination::of)
    }

    /// The registrations on the replacement pass that still match their server's destination.
    pub(crate) fn pending_paid_pass_recorded(&self) -> Vec<String> {
        let Some(pending) = &self.paid_pass.pending else {
            return Vec::new();
        };
        pending
            .recorded
            .iter()
            .filter(|(machine, destination)| {
                self.current_destination(machine).as_ref() == Some(*destination)
            })
            .map(|(machine, _)| machine.clone())
            .collect()
    }

    /// Whether the cutover to the active pass registered `machine` at its current destination.
    pub(crate) fn paid_pass_cutover_recorded(&self, machine: &str) -> bool {
        let Some(pass) = self.active_paid_pass() else {
            return false;
        };
        self.paid_pass
            .cutover
            .as_ref()
            .filter(|(identity, _)| identity == &pass.identity)
            .and_then(|(_, machines)| machines.get(machine))
            .is_some_and(|destination| {
                self.current_destination(machine).as_ref() == Some(destination)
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
        let moved = TargetRecord {
            relay: current.relay.clone(),
            ..purchased.clone()
        };
        (purchased.profile == "paid-v2"
            && current != purchased
            && current.relay == pass.relay_locator.url
            && &moved == current)
            .then_some(current)
    }

    pub(crate) fn pending_paid_pass_key(&self) -> Option<crate::credential::RelayKey> {
        let pending = self.paid_pass.pending.as_ref()?;
        let id = &pending.pass.identity;
        let key = self
            .seed()?
            .relay_key(id.derivation_version, id.index)
            .ok()?;
        (hex::encode(key.public_key()) == pending.pass.public_key).then_some(key)
    }

    fn pending_for(&self, url: &str) -> Result<&Pending, String> {
        self.paid_pass
            .pending
            .as_ref()
            .filter(|p| p.pass.relay_locator.url == url)
            .ok_or_else(|| "No pending relay pass renewal for this relay.".into())
    }

    /// Records the route a newly bought pass was chosen through, once per pass.
    pub(crate) async fn record_paid_pass_route(
        &mut self,
        url: &str,
        route: Route,
    ) -> Result<(), String> {
        let Some(pass) = self
            .active_paid_pass()
            .filter(|pass| pass.relay_locator.url == url)
        else {
            return Ok(());
        };
        if self
            .paid_pass
            .route
            .as_ref()
            .is_some_and(|(identity, _)| identity == &pass.identity)
        {
            return Ok(());
        }
        let identity = pass.identity.clone();
        self.commit_paid_pass(Record::Route { identity, route })
            .await
    }

    pub(crate) async fn stage_paid_pass_renewal(
        &mut self,
        url: &str,
        terms: &allocation::PaidTerms,
        route: Route,
        approved: BTreeSet<String>,
    ) -> Result<(), String> {
        if !terms.valid() {
            return Err("Invalid relay terms.".into());
        }
        if self.deployment_relay.is_some() || !crate::poc::targets::paid_origin(url) {
            return Err("A paid relay needs its own key and a secure origin.".into());
        }
        let active = self
            .active_paid_pass()
            .ok_or("No saved relay pass to renew.")?;
        // A renewal at the saved pass's own relay keeps how that pass was chosen. A pass from a
        // build that did not record it counts as direct, so no later build moves it.
        let route = if active.relay_locator.url == url {
            self.paid_pass_route().unwrap_or(Route::Direct)
        } else {
            route
        };
        let blockers = self.paid_pass_renewal_blockers();
        if !blockers.is_empty() {
            return Err(blocked(&blockers));
        }
        let affected = self.paid_v2_machines();
        if affected.iter().any(|machine| !approved.contains(machine)) {
            return Err(
                "Approve every affected server for the replacement relay pass first.".into(),
            );
        }
        if self.paid_v2_destination_count() > terms.max_destinations as usize {
            return Err(
                "This replacement pass has too few destination slots for the saved servers.".into(),
            );
        }
        let approved: BTreeSet<String> = approved
            .into_iter()
            .filter(|machine| affected.contains(machine))
            .collect();
        if let Some(pending) = &self.paid_pass.pending {
            if pending.pass.relay_locator.url == url
                && pending.pass.approved_terms.as_ref() == Some(terms)
                && pending.route == route
            {
                let machines: BTreeSet<String> =
                    approved.difference(&pending.approved).cloned().collect();
                if machines.is_empty() {
                    return Ok(());
                }
                let identity = pending.pass.identity.clone();
                return self
                    .commit_paid_pass(Record::Approve { identity, machines })
                    .await;
            }
            return Err(
                "Cancel or finish the pending relay pass renewal before starting another.".into(),
            );
        }
        let identity = self
            .allocation()
            .issue(Family::Passes)
            .map_err(|e| e.to_string())?;
        let public_key = hex::encode(
            self.seed()
                .ok_or("Unlock first.")?
                .relay_key(identity.derivation_version, identity.index)
                .map_err(|_| "Relay key unavailable.")?
                .public_key(),
        );
        let record = Record::Stage {
            pass: allocation::PaidPass {
                identity,
                relay_locator: allocation::DirectLocator { url: url.into() },
                public_key,
                approved_terms: Some(terms.clone()),
            },
            route,
            approved,
        };
        self.commit_paid_pass(record).await
    }

    /// Approves registering further servers on the replacement pass, such as one handed over
    /// after the replacement was bought.
    pub(crate) async fn approve_pending_pass_hosts(
        &mut self,
        url: &str,
        machines: BTreeSet<String>,
    ) -> Result<(), String> {
        let pending = self.pending_for(url)?;
        let affected = self.paid_v2_machines();
        if machines.iter().any(|machine| !affected.contains(machine)) {
            return Err("Only servers on the current relay pass can be approved.".into());
        }
        let machines: BTreeSet<String> = machines.difference(&pending.approved).cloned().collect();
        if machines.is_empty() {
            return Ok(());
        }
        let identity = pending.pass.identity.clone();
        self.commit_paid_pass(Record::Approve { identity, machines })
            .await
    }

    /// Journals what a validated relay status proves about the replacement, before the page can
    /// act on it. `asked` is the invoice expiry the vault knew when it signed the request: a
    /// "none" that answers an older request says nothing about an invoice issued since.
    pub(crate) async fn record_pending_pass_status(
        &mut self,
        url: &str,
        reply: &serde_json::Value,
        asked: Option<u64>,
    ) -> Result<(), String> {
        let known = self.pending_for(url)?.invoice_expires;
        match reply["status"].as_str() {
            Some("pending") => {
                let expires = reply["invoice_expires"]
                    .as_u64()
                    .ok_or("The relay response could not be verified.")?;
                self.record_pending_pass_invoice(url, expires).await
            }
            Some("none") if known.is_some() && known == asked => {
                self.record_pending_pass_lapsed(url).await
            }
            Some("expired" | "revoked") => self.record_pending_pass_lapsed(url).await,
            _ => Ok(()),
        }
    }

    async fn record_pending_pass_invoice(&mut self, url: &str, expires: u64) -> Result<(), String> {
        let pending = self.pending_for(url)?;
        if !pending.lapsed
            && pending
                .invoice_expires
                .is_some_and(|known| known >= expires)
        {
            return Ok(());
        }
        let identity = pending.pass.identity.clone();
        self.commit_paid_pass(Record::InvoiceIssued { identity, expires })
            .await
    }

    async fn record_pending_pass_lapsed(&mut self, url: &str) -> Result<(), String> {
        let pending = self.pending_for(url)?;
        if pending.lapsed {
            return Ok(());
        }
        let identity = pending.pass.identity.clone();
        self.commit_paid_pass(Record::InvoiceLapsed { identity })
            .await
    }

    /// Journals a relay registration of `machine` for the replacement key. `signed_host` is the
    /// address the signed request named; a server re-paired since then is not recorded.
    pub(crate) async fn record_pending_pass_host(
        &mut self,
        url: &str,
        machine: &str,
        signed_host: &str,
    ) -> Result<(), String> {
        let pending = self.pending_for(url)?;
        let identity = pending.pass.identity.clone();
        let known = pending.recorded.get(machine).cloned();
        let destination = self
            .current_destination(machine)
            .ok_or("Server does not use the active paid relay pass.")?;
        if destination.host != signed_host {
            return Err(
                "The server's address changed after it was sent to the relay. Register it again."
                    .into(),
            );
        }
        if known.as_ref() == Some(&destination) {
            return Ok(());
        }
        self.commit_paid_pass(Record::HostRecorded {
            identity,
            machine: machine.into(),
            destination,
        })
        .await
    }

    /// Cuts over to the replacement pass. `fresh_expires` comes from a relay status reply for the
    /// replacement key that the caller has just validated.
    pub(crate) async fn activate_paid_pass_renewal(
        &mut self,
        url: &str,
        fresh_expires: u64,
        now: u64,
    ) -> Result<(), String> {
        let identity = self.pending_for(url)?.pass.identity.clone();
        if fresh_expires <= now {
            return Err("The replacement relay pass is not active.".into());
        }
        self.commit_paid_pass(Record::Activate { identity }).await
    }

    pub(crate) async fn cancel_paid_pass_renewal(&mut self) -> Result<(), String> {
        let pending = self
            .paid_pass
            .pending
            .as_ref()
            .ok_or("No pending relay pass renewal to cancel.")?;
        let identity = pending.pass.identity.clone();
        self.commit_paid_pass(Record::Cancel { identity }).await
    }

    async fn commit_paid_pass(&mut self, record: Record) -> Result<(), String> {
        let next = self.validate_paid_pass(&record)?;
        self.commit(&Event::PaidPass(record)).await?;
        self.apply_paid_pass(next);
        Ok(())
    }

    pub(super) fn replay_paid_pass(&mut self, record: &Record) -> Result<(), String> {
        let next = self.validate_paid_pass(record)?;
        self.apply_paid_pass(next);
        Ok(())
    }

    fn validate_paid_pass(&self, record: &Record) -> Result<NextPaidPass, String> {
        let mut allocation = self.allocation().clone();
        let mut state = self.paid_pass.clone();
        let mut migrate = None;
        match record {
            Record::Route { identity, route } => {
                if allocation
                    .paid_pass
                    .as_ref()
                    .is_none_or(|pass| &pass.identity != identity)
                    || state.route.as_ref().is_some_and(|(id, _)| id == identity)
                {
                    return Err("Relay pass route could not be recorded.".into());
                }
                state.route = Some((identity.clone(), *route));
            }
            Record::Stage {
                pass,
                route,
                approved,
            } => {
                if self.deployment_relay.is_some()
                    || allocation.paid_pass.is_none()
                    || state.pending.is_some()
                    || pass.identity.family != Family::Passes
                    || !crate::poc::targets::paid_origin(&pass.relay_locator.url)
                    || !pass
                        .approved_terms
                        .as_ref()
                        .is_some_and(allocation::PaidTerms::valid)
                {
                    return Err("Relay pass renewal could not be staged.".into());
                }
                let derived = hex::encode(
                    self.seed()
                        .ok_or("Unlock first.")?
                        .relay_key(pass.identity.derivation_version, pass.identity.index)
                        .map_err(|_| "Relay key unavailable.")?
                        .public_key(),
                );
                if derived != pass.public_key {
                    return Err("Unexpected relay pass key.".into());
                }
                allocation
                    .apply(&allocation::Event::Reserve(pass.identity.clone()))
                    .map_err(|e| e.to_string())?;
                state.pending = Some(Pending {
                    pass: pass.clone(),
                    route: *route,
                    approved: approved.clone(),
                    invoice_expires: None,
                    lapsed: false,
                    recorded: BTreeMap::new(),
                });
            }
            Record::Approve { identity, machines } => {
                staged(&mut state, identity)?
                    .approved
                    .extend(machines.iter().cloned());
            }
            Record::InvoiceIssued { identity, expires } => {
                let pending = staged(&mut state, identity)?;
                pending.invoice_expires = pending.invoice_expires.max(Some(*expires));
                pending.lapsed = false;
            }
            Record::InvoiceLapsed { identity } => {
                staged(&mut state, identity)?.lapsed = true;
            }
            Record::HostRecorded {
                identity,
                machine,
                destination,
            } => {
                let active_url = allocation
                    .paid_pass
                    .as_ref()
                    .map(|p| p.relay_locator.url.as_str())
                    .ok_or("No saved relay pass.")?;
                let target = self
                    .poc_target(machine)
                    .filter(|t| t.profile == "paid-v2" && t.relay == active_url)
                    .ok_or("Server does not use the active paid relay pass.")?;
                if &Destination::of(target) != destination {
                    return Err("The server's destination changed. Register it again.".into());
                }
                let pending = staged(&mut state, identity)?;
                if !pending.approved.contains(machine) {
                    return Err("Approve this server for the replacement relay pass first.".into());
                }
                pending
                    .recorded
                    .insert(machine.clone(), destination.clone());
            }
            Record::Activate { identity } => {
                if self
                    .procurement
                    .as_ref()
                    .is_some_and(|p| p.target.is_none())
                {
                    return Err(
                        "Finish or close the open server purchase before switching to the renewed relay pass."
                            .into(),
                    );
                }
                let blockers = self.paid_pass_renewal_blockers();
                if !blockers.is_empty() {
                    return Err(blocked(&blockers));
                }
                let old_pass = allocation
                    .paid_pass
                    .as_ref()
                    .cloned()
                    .ok_or("No saved relay pass.")?;
                let replacement = state
                    .pending
                    .take()
                    .filter(|p| &p.pass.identity == identity)
                    .ok_or("No matching pending relay pass renewal.")?;
                if replacement.lapsed {
                    return Err("The replacement relay pass can no longer be used.".into());
                }
                let mut registered = BTreeMap::new();
                for machine in self.paid_v2_machines() {
                    let current = self.current_destination(&machine);
                    match replacement.recorded.get(&machine) {
                        Some(destination) if current.as_ref() == Some(destination) => {
                            registered.insert(machine, destination.clone());
                        }
                        _ => {
                            return Err(format!(
                                "Register {machine} at its current address on the replacement relay pass before switching."
                            ));
                        }
                    }
                }
                let old_status = allocation
                    .entries()
                    .iter()
                    .find(|e| e.identity == old_pass.identity)
                    .map(|e| e.status);
                match old_status {
                    Some(allocation::Status::Reserved) => {
                        allocation
                            .apply(&allocation::Event::Created(old_pass.identity.clone()))
                            .map_err(|e| e.to_string())?;
                        allocation
                            .apply(&allocation::Event::Destroyed(old_pass.identity.clone()))
                            .map_err(|e| e.to_string())?;
                    }
                    Some(allocation::Status::Created) => {
                        allocation
                            .apply(&allocation::Event::Destroyed(old_pass.identity.clone()))
                            .map_err(|e| e.to_string())?;
                    }
                    _ => return Err("Saved relay pass identity cannot be retired.".into()),
                }
                allocation
                    .apply(&allocation::Event::Created(
                        replacement.pass.identity.clone(),
                    ))
                    .map_err(|e| e.to_string())?;
                allocation.paid_pass = Some(Box::new(replacement.pass.clone()));
                state.route = Some((replacement.pass.identity.clone(), replacement.route));
                state.cutover = Some((replacement.pass.identity.clone(), registered));
                migrate = Some(Migration {
                    old_url: old_pass.relay_locator.url.clone(),
                    old_identity: old_pass.identity.clone(),
                    new_url: replacement.pass.relay_locator.url,
                    new_identity: replacement.pass.identity,
                });
            }
            Record::Cancel { identity } => {
                let replacement = state
                    .pending
                    .take()
                    .filter(|p| &p.pass.identity == identity)
                    .ok_or("No matching pending relay pass renewal.")?;
                if !replacement.cancellable() {
                    return Err(
                        "The replacement invoice may still be paid. Cancel becomes available once the relay reports it expired unpaid; until then the renewal stays saved so a payment is not lost."
                            .into(),
                    );
                }
                allocation
                    .apply(&allocation::Event::Failed(replacement.pass.identity))
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(NextPaidPass {
            allocation,
            state,
            migrate,
        })
    }

    fn apply_paid_pass(&mut self, next: NextPaidPass) {
        self.allocation = Some(next.allocation);
        self.paid_pass = next.state;
        if let Some(m) = next.migrate {
            for record in self.poc_targets.values_mut() {
                let (target, _, _) = record.listed();
                let new_relay = (target.profile == "paid-v2" && target.relay == m.old_url)
                    .then(|| m.new_url.clone());
                if new_relay.is_some() || record.uses_relay_identity(&m.old_identity) {
                    record.migrate_relay(new_relay, m.new_identity.clone());
                }
            }
        }
    }
}

struct NextPaidPass {
    allocation: Metadata,
    state: State,
    migrate: Option<Migration>,
}

struct Migration {
    old_url: String,
    old_identity: Identity,
    new_url: String,
    new_identity: Identity,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
