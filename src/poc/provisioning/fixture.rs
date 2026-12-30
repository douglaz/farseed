//! A second identity namespace for mixed-vault tests.
pub(super) use super::lnvps::*;
use super::REFUSED;
use zeroize::Zeroizing;

pub(super) const NAME: &str = "Fixture";

pub(super) fn valid_account_id(account: &str) -> bool {
    account == "fixture-account"
}

pub(super) struct Account;
impl Account {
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
