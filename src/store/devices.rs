//! A server's connection and this vault's key on it: re-pairing a reinstalled server, rotating
//! this device's key on one server, and revocations waiting for an unreachable server.
use super::*;
use crate::poc::devices::{Access, PublicKey};
use crate::poc::targets::TargetRecord;
use crate::store::utility::Plan;
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Record {
    /// A fresh pairing code replaced the server's pin, and its address, port or relay, after the
    /// operator compared the old and new fingerprints side by side. `previous` is the old pin.
    Repair {
        machine: String,
        previous: String,
        target: TargetRecord,
    },
    /// A new client key for one server, reserved before its line is sent (`STA-22b`).
    RotateBegin { machine: String, to: Identity },
    /// The new key signed in: from here on it is this vault's key for the server.
    RotateSwitch { machine: String },
    /// The old key's tagged line is gone, read back.
    RotateEnd { machine: String },
    /// Given up before the switch: the old key stays in use.
    RotateAbandon { machine: String },
    /// A device's lines wait for this server to be reachable again. `keys` are the fingerprints
    /// the operator saw under the label there when approving; a record without them (1.0.0, or
    /// a server not shown then) removes nothing on its own, since a line under the label may
    /// belong to a device enrolled later.
    RevokePending {
        machine: String,
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keys: Option<Vec<String>>,
    },
    /// The device's lines are gone from the server, read back.
    RevokeDone { machine: String, label: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rotating {
    from: Identity,
    to: Identity,
    switched: bool,
}

#[derive(Default)]
pub(super) struct State {
    rotations: BTreeMap<String, Rotating>,
    /// A server's client key once a rotation switched it; absent, the enrolled machine identity.
    active: BTreeMap<String, Identity>,
    revocations: BTreeMap<(String, String), Option<Vec<String>>>,
}

pub const BUSY: &str = "End the work session on this server, and let its open step finish, first.";
const ROTATING: &str = "A key rotation is under way on this server. Finish it first.";
pub const RESTORED: &str = "A vault restored from its recovery phrase cannot make new keys yet.";

impl<S: Storage> Store<S> {
    /// This vault's name on the servers' tagged lines, from its seed: the same words restore the
    /// same name. Not from the relay key, which a deployment shares between every vault.
    pub fn device_label(&self) -> Result<String, String> {
        let seed = self.seed().ok_or("vault seed unavailable")?;
        Ok(format!("device-{}", &seed.id()[..6]))
    }

    /// The identity this vault signs in to `machine` with.
    pub(crate) fn active_identity(&self, machine: &str) -> Option<Identity> {
        self.devices.active.get(machine).cloned().or_else(|| {
            self.dispatch
                .approved_entries
                .get(machine)
                .map(|entry| entry.approved.identity.clone())
        })
    }

    pub(super) fn devices_active(&self, machine: &str) -> Option<Identity> {
        self.devices.active.get(machine).cloned()
    }

    pub(crate) fn client_public_key(&self, identity: &Identity) -> Result<PublicKey, String> {
        let key = self
            .seed()
            .ok_or("seed unavailable")?
            .ssh_client_key(identity.derivation_version, identity.index)
            .map_err(|_| "client public key unavailable")?;
        Ok(PublicKey::from_bytes(&key.public_key()))
    }

    /// Nothing may change how a server is reached while work on it is open.
    fn server_idle(&self, machine: &str) -> Result<(), String> {
        if self.machine_bound(machine) || self.step_holds(machine) || self.utility_live(machine) {
            return Err(BUSY.into());
        }
        Ok(())
    }

    /// Replaces a reinstalled server's pin, and its address, port or relay, from a fresh pairing
    /// code. The name, login and elevation stay, and so does every earlier record of the server.
    pub async fn repair(&mut self, target: TargetRecord) -> Result<(), String> {
        self.authority.ordinary()?;
        target.validate()?;
        let machine = target.machine.clone();
        let current = self
            .poc_target(&machine)
            .ok_or("machine has no stored target or pin")?
            .clone();
        if target.user != current.user
            || target.elevation != current.elevation
            || target.profile != current.profile
        {
            return Err("This pairing code is for another login. Pair it as a new server.".into());
        }
        if target == current {
            return Err(
                "This pairing code matches the saved server, so there is nothing to re-pair."
                    .into(),
            );
        }
        if !crate::poc::inference::safe(
            self,
            &serde_json::to_value(&target).map_err(|_| "target encoding")?,
            &[],
        ) {
            return Err(
                "existing-machine target contains protected or unscannable material".into(),
            );
        }
        self.server_idle(&machine)?;
        if self.devices.rotations.contains_key(&machine) {
            return Err(ROTATING.into());
        }
        let record = Record::Repair {
            machine,
            previous: current.pin,
            target,
        };
        self.commit(&Event::Devices(record.clone())).await?;
        self.apply_devices(&record)
    }

    /// Reserves a new client key for `machine` and returns its line and this vault's label.
    pub async fn rotate_begin(&mut self, machine: &str) -> Result<(String, PublicKey), String> {
        self.authority.ordinary()?;
        crate::poc::targets::resolve(self, machine)?;
        self.server_idle(machine)?;
        if self.devices.rotations.contains_key(machine) {
            return Err(ROTATING.into());
        }
        let to = match self.allocation().issue(Family::Machines) {
            Ok(to) => to,
            Err(allocation::Refusal::Restored) => return Err(RESTORED.into()),
            Err(refusal) => return Err(refusal.to_string()),
        };
        let label = self.device_label()?;
        let key = self.client_public_key(&to)?;
        let record = Record::RotateBegin {
            machine: machine.into(),
            to,
        };
        self.commit(&Event::Devices(record.clone())).await?;
        self.apply_devices(&record)?;
        Ok((label, key))
    }

    /// The rotation under way on `machine`: the old and new keys and whether it switched.
    pub fn rotation(&self, machine: &str) -> Option<(PublicKey, PublicKey, bool)> {
        let rotating = self.devices.rotations.get(machine)?;
        Some((
            self.client_public_key(&rotating.from).ok()?,
            self.client_public_key(&rotating.to).ok()?,
            rotating.switched,
        ))
    }

    pub(crate) fn rotation_key(&self, machine: &str) -> Option<Identity> {
        self.devices
            .rotations
            .get(machine)
            .map(|rotating| rotating.to.clone())
    }

    pub async fn rotate_settle(&mut self, machine: &str, record: Record) -> Result<(), String> {
        self.authority.ordinary()?;
        match &record {
            Record::RotateSwitch { machine: named }
            | Record::RotateEnd { machine: named }
            | Record::RotateAbandon { machine: named }
                if named == machine => {}
            _ => return Err("not a rotation step for this server".into()),
        }
        self.check_devices(&record)?;
        self.commit(&Event::Devices(record.clone())).await?;
        self.apply_devices(&record)
    }

    /// Records that a device's lines are to be removed from `machine`, or that they are gone.
    pub async fn revocation(&mut self, record: Record) -> Result<(), String> {
        self.authority.ordinary()?;
        if !matches!(
            record,
            Record::RevokePending { .. } | Record::RevokeDone { .. }
        ) {
            return Err("not a revocation".into());
        }
        if let Record::RevokePending { label, .. } = &record
            && *label == self.device_label()?
        {
            return Err("This is this device's own key. Revoke it from another device.".into());
        }
        if let Record::RevokeDone { machine, label } = &record
            && !self
                .devices
                .revocations
                .contains_key(&(machine.clone(), label.clone()))
        {
            // Done at once: nothing was waiting, so nothing is written.
            return Ok(());
        }
        self.check_devices(&record)?;
        self.commit(&Event::Devices(record.clone())).await?;
        self.apply_devices(&record)
    }

    /// Records, before anything is sent, that `label` is to be removed from `machine`, bound to
    /// `keys`. A later approval replaces an earlier one's keys.
    pub async fn revocation_queue(
        &mut self,
        machine: &str,
        label: &str,
        keys: Option<Vec<String>>,
    ) -> Result<(), String> {
        let named = (machine.to_string(), label.to_string());
        match self.devices.revocations.get(&named) {
            Some(bound) if *bound == keys => return Ok(()),
            Some(_) => {
                self.revocation(Record::RevokeDone {
                    machine: named.0.clone(),
                    label: named.1.clone(),
                })
                .await?
            }
            None => {}
        }
        self.revocation(Record::RevokePending {
            machine: named.0,
            label: named.1,
            keys,
        })
        .await
    }

    /// Saves the servers another vault's list names, each under a new key of this vault's own,
    /// after the operator compared their fingerprints. A name already saved here is skipped.
    /// Returns the names saved.
    pub async fn adopt_servers(&mut self, list: &str) -> Result<Vec<String>, String> {
        let servers = super::restore::listed_servers(list)?;
        let mut saved = Vec::new();
        for server in servers {
            if self.poc_targets.contains_key(&server.machine) {
                continue;
            }
            self.poc_enroll(super::poc_targets::Enrollment {
                target: server.target(),
                approve_existing: true,
                class_answer: server.audience,
                approve_maintained_access: true,
                key_index: None,
            })
            .await?;
            saved.push(server.machine);
        }
        Ok(saved)
    }

    /// The access request a device that reaches these servers can approve: `label`, this
    /// vault's key for each saved server and its relay AUTH public key. Nothing secret.
    pub fn access_request(&self, label: &str) -> Result<String, String> {
        use crate::poc::devices::request::{Request, Server, encode};
        self.authority.ordinary()?;
        let relay = self.relay_key().ok_or("relay public key unavailable")?;
        let servers = self
            .poc_targets
            .keys()
            .map(|machine| {
                let target = self.poc_target(machine).expect("saved");
                let identity = self.active_identity(machine).ok_or("no approved machine")?;
                self.check_bindable_identity(&identity, "public client key")?;
                Ok(Server {
                    machine: machine.clone(),
                    host: target.host.clone(),
                    port: target.port,
                    key: self.client_public_key(&identity)?,
                })
            })
            .collect::<Result<Vec<_>, String>>()?;
        let request = Request {
            version: 1,
            label: label.into(),
            relay_pubkey: hex::encode(relay.public_key()),
            servers,
        };
        request.validate()?;
        Ok(encode(&request))
    }

    /// What another vault's list would save here, for the operator to compare first.
    pub fn list_preview(&self, list: &str) -> Result<Value, String> {
        let servers = super::restore::listed_servers(list)?;
        Ok(json!(
            servers
                .iter()
                .map(|server| json!({
                    "machine": server.machine, "host": server.host, "port": server.port,
                    "user": server.user, "pin": server.pin,
                    "saved": self.poc_targets.contains_key(&server.machine),
                }))
                .collect::<Vec<_>>()
        ))
    }

    pub fn saved_machines(&self) -> Vec<String> {
        self.poc_targets.keys().cloned().collect()
    }

    /// Every server with revocations waiting, and their labels.
    pub fn revocations_view(&self) -> BTreeMap<String, Vec<String>> {
        let mut view: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (machine, label) in self.devices.revocations.keys() {
            view.entry(machine.clone()).or_default().push(label.clone());
        }
        view
    }

    /// The device labels still to be removed from `machine`, each with the keys it is bound to.
    pub fn pending_revocations(&self, machine: &str) -> Vec<(String, Option<Vec<String>>)> {
        self.devices
            .revocations
            .iter()
            .filter(|((named, _), _)| named == machine)
            .map(|((_, label), keys)| (label.clone(), keys.clone()))
            .collect()
    }

    /// Opens a closed session for one key step. `rotating` signs in with the key a rotation
    /// reserved instead of the active one, which proves it works before anything switches.
    pub async fn access_open(
        &mut self,
        machine: &str,
        step: Access,
        rotating: bool,
    ) -> Result<String, String> {
        let step = match step {
            Access::Revoke { label, keys, .. } => {
                if label == self.device_label()? {
                    return Err(
                        "This is this device's own key. Revoke it from another device.".into(),
                    );
                }
                let active = self
                    .active_identity(machine)
                    .ok_or("machine has no stored target or pin")?;
                Access::Revoke {
                    label,
                    keep: self.client_public_key(&active)?,
                    keys,
                }
            }
            step => step,
        };
        step.validate()?;
        if rotating && !self.devices.rotations.contains_key(machine) {
            return Err("no key rotation is under way on this server".into());
        }
        self.utility_open_access(machine, Plan::Access { step, rotating })
            .await
    }

    pub(super) fn replay_devices(&mut self, record: &Record) -> Result<(), String> {
        self.check_devices(record)?;
        self.apply_devices(record)
    }

    fn check_devices(&self, record: &Record) -> Result<(), String> {
        let saved = |machine: &str| {
            if self.poc_targets.contains_key(machine) {
                Ok(())
            } else {
                Err("a device record names no saved server".to_string())
            }
        };
        match record {
            Record::Repair {
                machine,
                previous,
                target,
            } => {
                saved(machine)?;
                target.validate()?;
                let current = self.poc_target(machine).expect("saved");
                if &target.machine != machine || &current.pin != previous {
                    return Err("a re-pair does not follow the saved pin".into());
                }
            }
            Record::RotateBegin { machine, to } => {
                saved(machine)?;
                if self.devices.rotations.contains_key(machine) || to.family != Family::Machines {
                    return Err("a key rotation began twice".into());
                }
            }
            Record::RotateSwitch { machine } => {
                if self
                    .devices
                    .rotations
                    .get(machine)
                    .is_none_or(|rotating| rotating.switched)
                {
                    return Err("a key rotation switched outside its rotation".into());
                }
            }
            Record::RotateEnd { machine } => {
                if self
                    .devices
                    .rotations
                    .get(machine)
                    .is_none_or(|rotating| !rotating.switched)
                {
                    return Err("a key rotation ended before it switched".into());
                }
            }
            Record::RotateAbandon { machine } => {
                if self
                    .devices
                    .rotations
                    .get(machine)
                    .is_none_or(|rotating| rotating.switched)
                {
                    return Err("a switched key rotation cannot be given up".into());
                }
            }
            Record::RevokePending { machine, label, .. }
            | Record::RevokeDone { machine, label } => {
                saved(machine)?;
                if !crate::poc::devices::valid_label(label) {
                    return Err("a revocation names no device label".into());
                }
                if let Record::RevokePending {
                    keys: Some(keys), ..
                } = record
                    && !keys
                        .iter()
                        .all(|key| crate::poc::devices::valid_fingerprint(key))
                {
                    return Err("a revocation names no key fingerprint".into());
                }
                let waiting = self
                    .devices
                    .revocations
                    .contains_key(&(machine.clone(), label.clone()));
                if waiting == matches!(record, Record::RevokePending { .. }) {
                    return Err("a revocation was recorded out of order".into());
                }
            }
        }
        Ok(())
    }

    fn apply_devices(&mut self, record: &Record) -> Result<(), String> {
        match record {
            Record::Repair {
                machine, target, ..
            } => {
                self.poc_targets
                    .get_mut(machine)
                    .expect("checked")
                    .replace_target(target.clone());
            }
            Record::RotateBegin { machine, to } => {
                let mut allocation = self.allocation().clone();
                allocation
                    .apply(&allocation::Event::Reserve(to.clone()))
                    .map_err(|e| e.to_string())?;
                self.allocation = Some(allocation);
                let from = self.active_identity(machine).ok_or("no approved machine")?;
                self.devices.rotations.insert(
                    machine.clone(),
                    Rotating {
                        from,
                        to: to.clone(),
                        switched: false,
                    },
                );
            }
            Record::RotateSwitch { machine } => {
                let rotating = self.devices.rotations.get_mut(machine).expect("checked");
                rotating.switched = true;
                self.devices
                    .active
                    .insert(machine.clone(), rotating.to.clone());
            }
            Record::RotateEnd { machine } | Record::RotateAbandon { machine } => {
                self.devices.rotations.remove(machine);
            }
            Record::RevokePending {
                machine,
                label,
                keys,
            } => {
                self.devices
                    .revocations
                    .insert((machine.clone(), label.clone()), keys.clone());
            }
            Record::RevokeDone { machine, label } => {
                self.devices
                    .revocations
                    .remove(&(machine.clone(), label.clone()));
            }
        }
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
