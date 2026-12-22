//! Durable staged renewal and domain rollover for paid relay passes.
//!
//! A replacement pass is reserved under a fresh `Family::Passes` identity while the active pass,
//! its relay key, and all saved `paid-v2` targets stay intact. Only after every affected server is
//! recorded on the replacement pass does `Activate` atomically cut over the active pass and update
//! `paid-v2` target relay locators. Abandoning or failing a renewal leaves the active pass untouched.
use super::*;
use std::collections::BTreeSet;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum Record {
    Stage { pass: allocation::PaidPass },
    HostRecorded { identity: Identity, machine: String },
    Activate { identity: Identity },
    Cancel { identity: Identity },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct State {
    pub(crate) pending: Option<Pending>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pending {
    pub(crate) pass: allocation::PaidPass,
    pub(crate) recorded_machines: BTreeSet<String>,
}

impl<S: Storage> Store<S> {
    pub(crate) fn pending_paid_pass(&self) -> Option<&Pending> {
        self.paid_pass.pending.as_ref()
    }

    pub(crate) fn paid_v2_machines(&self) -> Vec<String> {
        let Some(pass) = self.allocation().paid_pass.as_ref() else {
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

    pub(crate) fn pending_paid_pass_key(&self) -> Option<crate::credential::RelayKey> {
        let pending = self.paid_pass.pending.as_ref()?;
        let id = &pending.pass.identity;
        let key = self
            .seed()?
            .relay_key(id.derivation_version, id.index)
            .ok()?;
        (hex::encode(key.public_key()) == pending.pass.public_key).then_some(key)
    }

    pub(crate) async fn stage_paid_pass_renewal(
        &mut self,
        url: &str,
        terms: &allocation::PaidTerms,
    ) -> Result<(), String> {
        if !terms.valid() {
            return Err("Invalid relay terms.".into());
        }
        if self.deployment_relay.is_some() || !crate::poc::targets::paid_origin(url) {
            return Err("A paid relay needs its own key and a secure origin.".into());
        }
        if self.allocation().paid_pass.is_none() {
            return Err("No saved relay pass to renew.".into());
        }
        if let Some(pending) = &self.paid_pass.pending {
            if pending.pass.relay_locator.url == url
                && pending.pass.approved_terms.as_ref() == Some(terms)
            {
                return Ok(());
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
        };
        self.commit_paid_pass(record).await
    }

    pub(crate) async fn record_pending_pass_host(
        &mut self,
        url: &str,
        machine: &str,
    ) -> Result<(), String> {
        let pending = self
            .paid_pass
            .pending
            .as_ref()
            .filter(|p| p.pass.relay_locator.url == url)
            .ok_or("No pending relay pass renewal for this relay.")?;
        if pending.recorded_machines.contains(machine) {
            return Ok(());
        }
        let identity = pending.pass.identity.clone();
        self.commit_paid_pass(Record::HostRecorded {
            identity,
            machine: machine.into(),
        })
        .await
    }

    pub(crate) async fn activate_paid_pass_renewal(&mut self, url: &str) -> Result<(), String> {
        let pending = self
            .paid_pass
            .pending
            .as_ref()
            .filter(|p| p.pass.relay_locator.url == url)
            .ok_or("No pending relay pass renewal for this relay.")?;
        let identity = pending.pass.identity.clone();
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
        let mut pending = self.paid_pass.pending.clone();
        let mut migrate = None;
        match record {
            Record::Stage { pass } => {
                if self.deployment_relay.is_some()
                    || allocation.paid_pass.is_none()
                    || pending.is_some()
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
                pending = Some(Pending {
                    pass: pass.clone(),
                    recorded_machines: BTreeSet::new(),
                });
            }
            Record::HostRecorded { identity, machine } => {
                let active_url = allocation
                    .paid_pass
                    .as_ref()
                    .map(|p| p.relay_locator.url.as_str())
                    .ok_or("No saved relay pass.")?;
                let target = self
                    .poc_target(machine)
                    .filter(|t| t.profile == "paid-v2" && t.relay == active_url)
                    .ok_or("Server does not use the active paid relay pass.")?;
                let _ = target;
                let staged = pending
                    .as_mut()
                    .filter(|p| &p.pass.identity == identity)
                    .ok_or("No matching pending relay pass renewal.")?;
                staged.recorded_machines.insert(machine.clone());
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
                let old_pass = allocation
                    .paid_pass
                    .as_ref()
                    .cloned()
                    .ok_or("No saved relay pass.")?;
                let staged = pending
                    .take()
                    .filter(|p| &p.pass.identity == identity)
                    .ok_or("No matching pending relay pass renewal.")?;
                let affected = self.paid_v2_machines();
                if affected
                    .iter()
                    .any(|machine| !staged.recorded_machines.contains(machine))
                {
                    return Err(
                        "Register every affected server on the replacement relay pass before switching."
                            .into(),
                    );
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
                    .apply(&allocation::Event::Created(staged.pass.identity.clone()))
                    .map_err(|e| e.to_string())?;
                allocation.paid_pass = Some(Box::new(staged.pass.clone()));
                migrate = Some(Migration {
                    old_url: old_pass.relay_locator.url.clone(),
                    old_identity: old_pass.identity.clone(),
                    new_url: staged.pass.relay_locator.url,
                    new_identity: staged.pass.identity,
                });
            }
            Record::Cancel { identity } => {
                let staged = pending
                    .take()
                    .filter(|p| &p.pass.identity == identity)
                    .ok_or("No matching pending relay pass renewal.")?;
                allocation
                    .apply(&allocation::Event::Failed(staged.pass.identity))
                    .map_err(|e| e.to_string())?;
            }
        }
        Ok(NextPaidPass {
            allocation,
            pending,
            migrate,
        })
    }

    fn apply_paid_pass(&mut self, next: NextPaidPass) {
        self.allocation = Some(next.allocation);
        self.paid_pass.pending = next.pending;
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
    pending: Option<Pending>,
    migrate: Option<Migration>,
}

struct Migration {
    old_url: String,
    old_identity: Identity,
    new_url: String,
    new_identity: Identity,
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::dispatch::ClassAnswer;
    use crate::jobs::Elevation;
    use crate::poc::targets::TargetRecord;

    struct Fixed;
    impl Kdf for Fixed {
        async fn derive(&self, _: LocalPassphrase, _: &Salt) -> Result<WrappingKey, String> {
            Ok(WrappingKey([7; 32]))
        }
    }

    fn pass() -> LocalPassphrase {
        LocalPassphrase::new(b"paid-pass renewal fixture".to_vec())
    }

    fn ready() -> Store<MemoryStorage> {
        let mut s = block_on(create(MemoryStorage::default(), &Fixed, pass())).unwrap();
        block_on(s.seed_backup(allocation::Completion::Skipped)).unwrap();
        s
    }

    fn reopen(s: &Store<MemoryStorage>) -> Store<MemoryStorage> {
        block_on(unlock(
            MemoryStorage::with_files(s.storage.files()),
            &Fixed,
            pass(),
        ))
        .unwrap()
    }

    fn terms(operator: &str, price_sat: u64, max_destinations: u32) -> allocation::PaidTerms {
        allocation::PaidTerms {
            operator: operator.into(),
            price_sat,
            length_secs: 30 * 86400,
            max_destinations,
        }
    }

    fn enroll_paid_server(
        store: &mut Store<MemoryStorage>,
        machine: &str,
        relay: &str,
        host: &str,
    ) {
        let target = TargetRecord {
            machine: machine.into(),
            relay: relay.into(),
            profile: "paid-v2".into(),
            host: host.into(),
            port: 22,
            user: "admin".into(),
            elevation: Elevation::SudoNoninteractive,
            pin: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
        };
        block_on(store.poc_enroll(poc_targets::Enrollment {
            target,
            approve_existing: true,
            class_answer: ClassAnswer::No,
            approve_maintained_access: true,
            key_index: None,
        }))
        .unwrap();
    }

    #[test]
    fn same_relay_in_place_renewal_preserves_active_pass_until_recorded_and_activated() {
        let url = "wss://relay-a.example/";
        let mut store = ready();
        let initial_terms = terms("Operator A", 1000, 4);
        block_on(store.reserve_paid_pass(url, &initial_terms)).unwrap();
        enroll_paid_server(&mut store, "srv-1", url, "203.0.113.10");

        let old_key = store.relay_key().unwrap().public_key();
        let old_id = store
            .allocation()
            .paid_pass
            .as_ref()
            .unwrap()
            .identity
            .clone();
        let old_target = store.poc_target("srv-1").unwrap().clone();

        let renewal_terms = terms("Operator A", 1200, 6);
        block_on(store.stage_paid_pass_renewal(url, &renewal_terms)).unwrap();
        // Idempotent stage for identical URL and terms does not reallocate.
        block_on(store.stage_paid_pass_renewal(url, &renewal_terms)).unwrap();
        assert_eq!(store.allocation().next_unused().passes, 2);

        // Active pass, relay key, and server resolution stay completely untouched before activation.
        assert_eq!(store.relay_key().unwrap().public_key(), old_key);
        assert_eq!(
            store.allocation().paid_pass.as_ref().unwrap().identity,
            old_id
        );
        assert_eq!(
            crate::poc::targets::resolve(&store, "srv-1")
                .unwrap()
                .0
                .relay,
            url
        );

        // Negative control: activation before recording affected servers is refused and leaves old pass active.
        assert!(block_on(store.activate_paid_pass_renewal(url)).is_err());
        assert_eq!(store.relay_key().unwrap().public_key(), old_key);
        assert_eq!(
            store.allocation().paid_pass.as_ref().unwrap().identity,
            old_id
        );

        let pending_key = store.pending_paid_pass_key().unwrap().public_key();
        assert_ne!(pending_key, old_key);

        block_on(store.record_pending_pass_host(url, "srv-1")).unwrap();
        // Reload mid-renewal retains both active pass and recorded progress.
        let mut reloaded = reopen(&store);
        assert_eq!(reloaded.relay_key().unwrap().public_key(), old_key);
        assert!(
            reloaded
                .pending_paid_pass()
                .unwrap()
                .recorded_machines
                .contains("srv-1")
        );

        block_on(reloaded.activate_paid_pass_renewal(url)).unwrap();
        assert!(reloaded.pending_paid_pass().is_none());
        assert_eq!(reloaded.relay_key().unwrap().public_key(), pending_key);
        assert_eq!(reloaded.poc_target("srv-1").unwrap(), &old_target);
        assert!(reloaded.poc_public_keys("srv-1").is_ok());

        // Reopen after activation and export/restore server list cleanly.
        let after = reopen(&reloaded);
        assert_eq!(after.relay_key().unwrap().public_key(), pending_key);
        let export = after.server_list().unwrap();
        let words = after.seed().unwrap().phrase();
        let restored = block_on(crate::store::restore::restore(
            MemoryStorage::default(),
            &Fixed,
            pass(),
            zeroize::Zeroizing::new(words.as_bytes().to_vec()),
            export["code"].as_str().unwrap(),
        ))
        .unwrap();
        assert_eq!(restored.relay_key().unwrap().public_key(), pending_key);
        assert_eq!(restored.poc_target("srv-1").unwrap(), &old_target);
    }

    #[test]
    fn domain_rollover_migrates_paid_servers_atomically_and_keeps_old_pass_until_complete() {
        let old_url = "wss://old-project.example/";
        let new_url = "wss://new-project.example/";
        let mut store = ready();
        block_on(store.reserve_paid_pass(old_url, &terms("Project Relay", 1000, 4))).unwrap();
        enroll_paid_server(&mut store, "srv-1", old_url, "203.0.113.11");
        enroll_paid_server(&mut store, "srv-2", old_url, "203.0.113.12");

        let old_key = store.relay_key().unwrap().public_key();
        let pin_1 = store.poc_target("srv-1").unwrap().pin.clone();
        let pin_2 = store.poc_target("srv-2").unwrap().pin.clone();

        block_on(store.stage_paid_pass_renewal(new_url, &terms("Project Relay", 1000, 4))).unwrap();
        let new_key = store.pending_paid_pass_key().unwrap().public_key();

        // Only recording one of two servers still refuses cutover and keeps old relay active.
        block_on(store.record_pending_pass_host(new_url, "srv-1")).unwrap();
        assert!(block_on(store.activate_paid_pass_renewal(new_url)).is_err());
        assert_eq!(store.relay_key().unwrap().public_key(), old_key);
        assert_eq!(store.poc_target("srv-1").unwrap().relay, old_url);
        assert_eq!(store.poc_target("srv-2").unwrap().relay, old_url);

        block_on(store.record_pending_pass_host(new_url, "srv-2")).unwrap();
        block_on(store.activate_paid_pass_renewal(new_url)).unwrap();

        for s in [&store, &reopen(&store)] {
            assert_eq!(
                s.allocation().paid_pass.as_ref().unwrap().relay_locator.url,
                new_url
            );
            assert_eq!(s.relay_key().unwrap().public_key(), new_key);
            assert_eq!(s.poc_target("srv-1").unwrap().relay, new_url);
            assert_eq!(s.poc_target("srv-1").unwrap().pin, pin_1);
            assert_eq!(s.poc_target("srv-2").unwrap().relay, new_url);
            assert_eq!(s.poc_target("srv-2").unwrap().pin, pin_2);
            assert_eq!(
                crate::poc::targets::resolve(s, "srv-1").unwrap().0.relay,
                new_url
            );
            assert_eq!(
                crate::poc::targets::resolve(s, "srv-2").unwrap().0.relay,
                new_url
            );
        }
    }

    #[test]
    fn cancelled_or_unpaid_renewal_never_clobbers_active_pass() {
        let old_url = "wss://relay-a.example/";
        let new_url = "wss://relay-b.example/";
        let mut store = ready();
        block_on(store.reserve_paid_pass(old_url, &terms("Operator A", 1000, 4))).unwrap();
        enroll_paid_server(&mut store, "srv-1", old_url, "203.0.113.15");
        let old_key = store.relay_key().unwrap().public_key();
        let old_id = store
            .allocation()
            .paid_pass
            .as_ref()
            .unwrap()
            .identity
            .clone();

        block_on(store.stage_paid_pass_renewal(new_url, &terms("Operator B", 1500, 4))).unwrap();
        // Attempting to stage a different renewal while one is pending is refused.
        assert!(
            block_on(
                store.stage_paid_pass_renewal(
                    "wss://relay-c.example/",
                    &terms("Operator C", 1500, 4)
                )
            )
            .is_err()
        );

        block_on(store.cancel_paid_pass_renewal()).unwrap();
        let reloaded = reopen(&store);
        assert!(reloaded.pending_paid_pass().is_none());
        assert_eq!(
            reloaded.allocation().paid_pass.as_ref().unwrap().identity,
            old_id
        );
        assert_eq!(
            reloaded
                .allocation()
                .paid_pass
                .as_ref()
                .unwrap()
                .relay_locator
                .url,
            old_url
        );
        assert_eq!(reloaded.relay_key().unwrap().public_key(), old_key);
        assert_eq!(
            crate::poc::targets::resolve(&reloaded, "srv-1")
                .unwrap()
                .0
                .relay,
            old_url
        );

        // Cancelled pass index remains consumed (tombstone) and next renewal takes index 2.
        let mut next_store = reloaded;
        block_on(next_store.stage_paid_pass_renewal(new_url, &terms("Operator B", 1500, 4)))
            .unwrap();
        assert_eq!(
            next_store.pending_paid_pass().unwrap().pass.identity.index,
            2
        );
    }
}
