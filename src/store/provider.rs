//! Provider custody and memory-only deployment material.
use super::*;
use crate::poc::provisioning::{Account, AccountRecord, AccountSource, Vendor, provider_origin};

pub(super) struct HeldAccount {
    pub(super) account: Account,
    pub(super) source: AccountSource,
}

impl<S: Storage> Store<S> {
    pub(crate) fn deployment_relay_present(&self) -> bool {
        self.deployment_relay.is_some()
    }

    fn held_provider_account(&self, vendor: Vendor, origin: &str) -> Option<&HeldAccount> {
        self.provider_accounts.get(&vendor)?.get(origin)
    }

    pub(crate) fn provider_account_for(&self, vendor: Vendor, origin: &str) -> Option<&Account> {
        self.held_provider_account(vendor, origin)
            .map(|held| &held.account)
    }

    pub(crate) fn provider_account(&self) -> Option<&Account> {
        let (vendor, origin) = self.procurement_scope();
        self.provider_account_for(vendor, origin)
    }

    pub(crate) fn provider_account_entered(&self) -> bool {
        let (vendor, origin) = self.procurement_scope();
        self.held_provider_account(vendor, origin)
            .is_some_and(|held| matches!(held.source, AccountSource::Entered))
    }

    fn provider_entry_ready(&self, vendor: Vendor, origin: &str) -> Result<(), String> {
        // LNVPS account custody still binds one account and origin for all its purchases.
        let same_scope = |saved: &str| vendor.is_lnvps() || saved == origin;
        if self
            .provider_accounts
            .get(&vendor)
            .is_some_and(|accounts| accounts.keys().any(|saved| same_scope(saved)))
        {
            return Err("Provider account already recorded".into());
        }
        if self
            .procurement
            .iter()
            .chain(&self.closed_purchases)
            .chain(&self.completed_purchases)
            .any(|purchase| purchase.vendor == vendor && same_scope(&purchase.origin))
        {
            return Err("A purchase prevents provider account entry.".into());
        }
        Ok(())
    }

    pub(crate) async fn provider_generate(&mut self) -> Result<(), String> {
        if self.provider_account().is_some() {
            return Ok(());
        }
        let origin = self.deployment_origin.clone().ok_or(
            "Load valid deployment defaults before creating a provider account, or use an existing account.",
        )?;
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(bytes.as_mut()).map_err(|_| "Provider account entropy unavailable.")?;
        let secret = Zeroizing::new(hex::encode(*bytes));
        let account = Account::parse(secret.as_bytes())?;
        self.provider_install(
            &account,
            secret.as_bytes(),
            &origin,
            AccountSource::Generated,
        )
        .await
    }

    pub(crate) async fn provider_install(
        &mut self,
        account: &Account,
        input: &[u8],
        origin: &str,
        source: AccountSource,
    ) -> Result<(), String> {
        self.provider_entry_ready(account.vendor(), origin)?;
        self.procurement_ready()?;
        #[cfg(target_arch = "wasm32")]
        if crate::poc::inference::response_pending() {
            return Err("Provider account entry refused: command response pending; retry after it completes.".into());
        }
        let normalized = provider_origin(origin)?;
        if !crate::poc::inference::safe(self, &json!([origin, normalized]), &[input]) {
            return Err("Provider origin contains protected or unscannable material.".into());
        }
        let record = account.record(source, normalized.clone());
        self.commit(&Event::PocProviderAccount(record)).await?;
        self.hold_provider_account(account.copy(), normalized, source);
        self.procurement_selection = None;
        Ok(())
    }

    pub(super) fn check_provider_record(&self, record: &AccountRecord) -> Result<Account, String> {
        self.provider_entry_ready(record.vendor, &record.origin)?;
        record.account()
    }

    fn hold_provider_account(&mut self, account: Account, origin: String, source: AccountSource) {
        let vendor = account.vendor();
        self.provider_vendor = vendor;
        self.provider_origin = origin.clone();
        self.provider_accounts
            .entry(vendor)
            .or_default()
            .insert(origin, HeldAccount { account, source });
    }

    pub(super) fn replay_provider_account(&mut self, record: &AccountRecord) -> Result<(), String> {
        let account = self.check_provider_record(record)?;
        self.hold_provider_account(account, record.origin.clone(), record.source);
        Ok(())
    }
}

impl<S: Storage + Clone, K: Kdf> Local<S, K> {
    pub(crate) fn deployment_relay_present(&self) -> bool {
        self.deployment_relay.is_some()
    }

    pub(crate) fn deployment_configure(
        &mut self,
        origin: Option<String>,
        input: &[u8],
        public_fields: &str,
    ) -> Result<bool, String> {
        if !matches!(self.state, State::Unopened) {
            return Err("Deployment material must arrive before opening the store.".into());
        }
        let relay = crate::credential::RelayKey::from_deployment(input);
        if let Some(key) = &relay {
            let text_key = Zeroizing::new(hex::encode(key.0));
            // Refuse the whole defaults object before public fields can reach page sinks.
            // Scan the origin independently too: it becomes worker configuration below.
            for text in [public_fields, origin.as_deref().unwrap_or("")] {
                if crate::redaction::contains(text.as_bytes(), text_key.as_bytes()) {
                    self.deployment_origin = None;
                    self.deployment_relay = None;
                    return Ok(false);
                }
            }
        }
        self.deployment_origin = origin.map(|s| provider_origin(&s)).transpose()?;
        self.deployment_relay = relay;
        Ok(true)
    }

    pub(super) fn restore_deployment(&self, store: &mut Store<S>) {
        store.deployment_origin = self.deployment_origin.clone();
        store.deployment_relay = self
            .deployment_relay
            .as_ref()
            .map(|key| crate::credential::RelayKey(key.0));
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
