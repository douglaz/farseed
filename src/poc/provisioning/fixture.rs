//! A second identity namespace for mixed-vault tests.
pub(super) use super::lnvps::*;
use super::{ProviderId, REFUSED};
use serde_json::Value;
use zeroize::Zeroizing;

pub(super) const NAME: &str = "Fixture";

pub(super) fn valid_account_id(account: &str) -> bool {
    account == "fixture-account"
}

pub(super) struct FixtureAccount;
impl FixtureAccount {
    const TOKEN: &str = "fixture-only-token";

    pub(super) fn parse(input: &[u8]) -> Result<Self, String> {
        if input != Self::TOKEN.as_bytes() {
            return Err(REFUSED.into());
        }
        Ok(Self)
    }

    pub(super) fn copy(&self) -> Self {
        Self
    }

    pub(super) fn public(&self) -> String {
        "fixture-account".into()
    }

    pub(super) fn held_text(&self) -> Zeroizing<String> {
        Zeroizing::new(Self::TOKEN.into())
    }

    pub(super) fn authorization(
        &self, _url: &str, _method: &str, _body: Option<&[u8]>, _now: u64, _nonce: &[u8; 32],
    ) -> Result<Zeroizing<String>, String> {
        Err(REFUSED.into())
    }
}

pub(super) fn read_id(value: &Value) -> Result<ProviderId, String> {
    if let Some(id) = value["id"].as_str() {
        let id = ProviderId::Text(id.into());
        return valid_id(&id).then_some(id).ok_or_else(|| REFUSED.into());
    }
    super::lnvps::read_id(value)
}

pub(super) fn valid_id(id: &ProviderId) -> bool {
    match id {
        ProviderId::Text(text) => !text.is_empty() && text.len() <= 128 && !text.chars().any(char::is_control),
        ProviderId::Number(_) => super::lnvps::valid_id(id),
    }
}

pub(super) fn balance_evidence(machine: &Value) -> Option<ProviderId> {
    (machine["status"]["balance_receipt"] == true)
        .then(|| read_id(machine).ok())
        .flatten()
}

pub(super) fn funding_confirmed(payment: Option<&Value>, balance: Option<&ProviderId>) -> bool {
    (payment.is_none() && balance.is_some()) || super::lnvps::funding_confirmed(payment, balance)
}
