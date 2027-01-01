//! The journal boundary for provisiond side effects.
use super::*;
use crate::poc::provisioning::{REFUSED, provider_origin, provisiond};
use sha2::{Digest, Sha256};

mod journey;
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) use journey::DeleteApproval;
pub(crate) use journey::Journey;
pub(super) use journey::Purchase;
#[cfg(target_arch = "wasm32")]
pub(crate) use journey::{Approval, CertificateIntroduction, RelayStep};

#[cfg(target_arch = "wasm32")]
pub(crate) use journey::extension::ExtendApproval;
pub(super) use journey::extension::Extension;
use journey::extension::ExtensionRecord;

pub(super) type BalanceKey = (String, String);

/// Identifies one POST before transmission. The digest binds the exact request without
/// journaling its body, which can contain one-time first-boot authority.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisiondIntent {
    key: String,
    origin: String,
    tenant: String,
    mutation: provisiond::Mutation,
    request_digest: [u8; 32],
}

impl ProvisiondIntent {
    pub fn new(
        key: &str,
        origin: &str,
        tenant: &str,
        mutation: provisiond::Mutation,
        path: &str,
        body: &[u8],
    ) -> Result<Self, String> {
        let mut hash = Sha256::new();
        hash.update(path.as_bytes());
        hash.update([0]);
        hash.update(body);
        let intent = Self {
            key: key.into(),
            origin: provider_origin(origin)?,
            tenant: tenant.into(),
            mutation,
            request_digest: hash.finalize().into(),
        };
        let valid_path = match mutation {
            provisiond::Mutation::Deposit => path == "/v1/deposits",
            provisiond::Mutation::Create => path == "/v1/machines",
            provisiond::Mutation::Extend | provisiond::Mutation::Delete => {
                let action = if mutation == provisiond::Mutation::Extend {
                    "/actions/extend-runway"
                } else {
                    "/actions/delete"
                };
                path.strip_prefix("/v1/machines/")
                    .and_then(|path| path.strip_suffix(action))
                    .is_some_and(provisioning::valid_order_id)
            }
        };
        if !intent.valid() || !valid_path {
            return Err(REFUSED.into());
        }
        Ok(intent)
    }

    fn valid(&self) -> bool {
        provisioning::valid_order_id(&self.key)
            && provider_origin(&self.origin).as_ref() == Ok(&self.origin)
            && provisioning::valid_order_id(&self.tenant)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvisiondRefusal {
    pub reason: provisiond::Refusal,
    pub observed_at_ms: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Record {
    Sent(ProvisiondIntent),
    Extension(ExtensionRecord),
    DepositRequested {
        intent: ProvisiondIntent,
        extension: Option<ExtensionFunding>,
    },
    #[serde(rename = "create_unanswered")]
    MachineUnanswered {
        key: String,
        transmission: u64,
        observed_at_ms: u64,
    },
    BalanceObserved(BalanceObserved),
    Accepted {
        key: String,
        evidence: Value,
    },
    InvoiceCancelled {
        key: String,
        id: String,
    },
    DepositCredited {
        key: String,
        id: String,
        credited_sats: u64,
    },
    DelayedDeposit {
        key: String,
        transmission: u64,
        retry_at_ms: u64,
    },
    Refused {
        key: String,
        transmission: u64,
        receipt: ProvisiondRefusal,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ExtensionFunding {
    approval_key: String,
    deadline_ms: Option<u64>,
}

impl ExtensionFunding {
    fn expired(&self, now_ms: u64) -> bool {
        self.deadline_ms.is_some_and(|deadline| now_ms >= deadline)
    }
}

#[derive(Clone)]
pub(super) struct Attempt {
    intent: ProvisiondIntent,
    transmission: u64,
    credential_generation: Option<u64>,
    retry_at_ms: Option<u64>,
    unanswered_at_ms: Option<u64>,
    extension_funding: Option<ExtensionFunding>,
    earlier_unanswered: bool,
    refusal: Option<ProvisiondRefusal>,
    accepted: Option<Value>,
}

impl Attempt {
    fn mask_extension_invoice(
        &self,
        deposit: &mut Value,
        proof: Option<&ExtensionFunding>,
        now_ms: u64,
    ) {
        if self
            .extension_funding
            .as_ref()
            .is_some_and(|funding| funding.expired(now_ms))
            || proof.is_some_and(|proof| proof.expired(now_ms))
        {
            deposit["lightning"]["invoice"] = Value::Null;
            deposit["funding_window_ended"] = json!(true);
        } else if self.extension_funding.as_ref().is_some_and(|funding| {
            proof.is_none_or(|proof| proof.approval_key != funding.approval_key)
        }) {
            deposit["lightning"]["invoice"] = Value::Null;
            deposit["extension_approval_required"] = json!(true);
        }
    }
}

impl<S: Storage> Store<S> {
    fn provisiond_projection(&self, record: &Record) -> Result<Attempt, String> {
        let attempt = match record {
            Record::BalanceObserved(_) | Record::Extension(_) => return Err(REFUSED.into()),
            Record::Sent(intent) | Record::DepositRequested { intent, .. } => {
                use provisiond::Mutation::{Create, Delete, Deposit};
                let extension_funding = match record {
                    Record::Sent(_) if matches!(intent.mutation, Create | Delete) => None,
                    Record::DepositRequested { extension, .. }
                        if intent.mutation == Deposit
                            && extension.as_ref().is_none_or(|funding| {
                                self.funding_approval_matches(intent, &funding.approval_key)
                            }) =>
                    {
                        extension.clone()
                    }
                    _ => return Err(REFUSED.into()),
                };
                if !intent.valid() {
                    return Err(REFUSED.into());
                }
                let prior = self.provisiond_attempts.get(&intent.key);
                if prior.is_some_and(|prior| {
                    intent.mutation == Deposit
                        || &prior.intent != intent
                        || prior.accepted.is_some()
                }) {
                    return Err(REFUSED.into());
                }
                Attempt {
                    intent: intent.clone(),
                    transmission: prior
                        .map_or(0, |prior| prior.transmission)
                        .checked_add(1)
                        .ok_or(REFUSED)?,
                    credential_generation: self
                        .balance_account(&intent.origin)
                        .filter(|account| account.scope == intent.tenant)
                        .map(|account| account.generation),
                    retry_at_ms: None,
                    unanswered_at_ms: None,
                    extension_funding,
                    earlier_unanswered: prior
                        .is_some_and(|prior| prior.earlier_unanswered || prior.refusal.is_none()),
                    refusal: None,
                    accepted: None,
                }
            }
            Record::MachineUnanswered {
                key,
                transmission,
                observed_at_ms,
            } => {
                let prior = self.provisiond_attempts.get(key).ok_or(REFUSED)?;
                if !matches!(
                    prior.intent.mutation,
                    provisiond::Mutation::Create | provisiond::Mutation::Delete
                ) || prior.transmission != *transmission
                    || prior.accepted.is_some()
                    || prior.refusal.is_some()
                    || prior.unanswered_at_ms.is_some()
                {
                    return Err(REFUSED.into());
                }
                Attempt {
                    unanswered_at_ms: Some(*observed_at_ms),
                    ..prior.clone()
                }
            }
            Record::Accepted { key, evidence } => {
                let prior = self.provisiond_attempts.get(key).ok_or(REFUSED)?;
                if prior.accepted.is_some()
                    || prior.refusal.is_some()
                    || provisiond::id(&evidence["id"]).is_none()
                {
                    return Err(REFUSED.into());
                }
                Attempt {
                    retry_at_ms: None,
                    unanswered_at_ms: None,
                    earlier_unanswered: false,
                    accepted: Some(evidence.clone()),
                    ..prior.clone()
                }
            }
            Record::InvoiceCancelled { key, id } => {
                let mut prior = self.provisiond_attempts.get(key).cloned().ok_or(REFUSED)?;
                let deposit = prior
                    .accepted
                    .as_mut()
                    .filter(|deposit| {
                        prior.intent.mutation == provisiond::Mutation::Deposit
                            && deposit["id"] == *id
                            && deposit["lightning"]["invoice"].is_string()
                            && deposit["lightning"]["cancelled"] != true
                    })
                    .ok_or(REFUSED)?;
                deposit["lightning"]["cancelled"] = Value::Bool(true);
                prior
            }
            Record::DepositCredited {
                key,
                id,
                credited_sats,
            } => {
                let mut prior = self.provisiond_attempts.get(key).cloned().ok_or(REFUSED)?;
                let deposit = prior
                    .accepted
                    .as_mut()
                    .filter(|deposit| {
                        prior.intent.mutation == provisiond::Mutation::Deposit
                            && deposit["id"] == *id
                            && provisiond::number(&json!(credited_sats)).is_some()
                            && provisiond::number(&deposit["credited_sats"])
                                .is_some_and(|old| old < *credited_sats)
                    })
                    .ok_or(REFUSED)?;
                deposit["credited_sats"] = json!(credited_sats);
                prior
            }
            Record::DelayedDeposit {
                key,
                transmission,
                retry_at_ms,
            } => {
                let prior = self.provisiond_attempts.get(key).ok_or(REFUSED)?;
                if prior.intent.mutation != provisiond::Mutation::Deposit
                    || prior.transmission != *transmission
                    || prior.accepted.is_some()
                    || prior.refusal.is_some()
                    || prior.retry_at_ms.is_some()
                    || *retry_at_ms == 0
                {
                    return Err(REFUSED.into());
                }
                Attempt {
                    retry_at_ms: Some(*retry_at_ms),
                    ..prior.clone()
                }
            }
            Record::Refused {
                key,
                transmission,
                receipt,
            } => {
                let prior = self.provisiond_attempts.get(key).ok_or(REFUSED)?;
                if prior.accepted.is_some()
                    || prior.refusal.is_some()
                    || prior.transmission != *transmission
                    || receipt.observed_at_ms == 0
                    || !receipt.reason.valid_for(prior.intent.mutation)
                {
                    return Err(REFUSED.into());
                }
                Attempt {
                    retry_at_ms: None,
                    unanswered_at_ms: None,
                    refusal: Some(*receipt),
                    ..prior.clone()
                }
            }
        };
        Ok(attempt)
    }

    pub(super) fn replay_provisiond(&mut self, record: &Record) -> Result<(), String> {
        match record {
            Record::BalanceObserved(observation) => {
                return self.replay_provisiond_balance(observation);
            }
            Record::Extension(extension) => return self.replay_extension(extension),
            _ => {}
        }
        let attempt = self.provisiond_projection(record)?;
        self.apply_provisiond(record, attempt);
        Ok(())
    }

    fn apply_provisiond(&mut self, record: &Record, attempt: Attempt) {
        if let Record::DepositRequested { intent, .. } = record {
            self.provisiond_latest_deposits.insert(
                (intent.origin.clone(), intent.tenant.clone()),
                intent.key.clone(),
            );
        }
        if matches!(record, Record::Refused { .. })
            && attempt.intent.mutation == provisiond::Mutation::Delete
            && !attempt.earlier_unanswered
            && let Some(call) = self.provisiond_delete_call(
                (attempt.intent.origin.clone(), attempt.intent.tenant.clone()),
                &attempt.intent.key,
            )
        {
            self.dispatch.refuse_provisiond_delete(call);
        }
        self.provisiond_attempts
            .insert(attempt.intent.key.clone(), attempt);
    }

    async fn commit_provisiond(&mut self, record: Record) -> Result<(), String> {
        self.procurement_ready()?;
        let attempt = self.provisiond_projection(&record)?;
        let event = Event::Provisiond(record);
        self.commit(&event).await?;
        let Event::Provisiond(ref record) = event else {
            unreachable!()
        };
        self.apply_provisiond(record, attempt);
        Ok(())
    }

    /// Save a provisiond POST before it can be sent. Repetition must retain the exact intent.
    /// The caller still needs authority for each transmission, including any retry.
    pub async fn journal_provisiond_send(
        &mut self,
        intent: ProvisiondIntent,
    ) -> Result<u64, String> {
        let key = intent.key.clone();
        if intent.mutation == provisiond::Mutation::Deposit
            && self.provisiond_attempts.contains_key(&key)
        {
            return Err(REFUSED.into());
        }
        self.commit_provisiond(Record::Sent(intent)).await?;
        Ok(self.provisiond_attempts[&key].transmission)
    }

    /// Save a decoded refusal of the current transmission. An absent or unfamiliar answer
    /// leaves the send unresolved.
    pub async fn journal_provisiond_refusal(
        &mut self,
        intent: &ProvisiondIntent,
        transmission: u64,
        status: u16,
        retry_after: Option<&str>,
        body: &[u8],
        observed_at_ms: u64,
    ) -> Result<Option<ProvisiondRefusal>, String> {
        let attempt = self
            .provisiond_attempts
            .get(&intent.key)
            .filter(|attempt| &attempt.intent == intent)
            .ok_or(REFUSED)?;
        if attempt.transmission != transmission {
            return Ok(None);
        }
        let Some(reason) = provisiond::read_refusal(intent.mutation, status, retry_after, body)
        else {
            return Ok(None);
        };
        let receipt = ProvisiondRefusal {
            reason,
            observed_at_ms,
        };
        self.commit_provisiond(Record::Refused {
            key: intent.key.clone(),
            transmission,
            receipt,
        })
        .await?;
        Ok(self.provisiond_refusal(intent))
    }

    /// A refusal of a later transmission cannot resolve an earlier unanswered send.
    pub fn provisiond_refusal(&self, intent: &ProvisiondIntent) -> Option<ProvisiondRefusal> {
        let attempt = self.provisiond_attempts.get(&intent.key)?;
        (&attempt.intent == intent && !attempt.earlier_unanswered)
            .then_some(attempt.refusal)
            .flatten()
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BalanceAccount {
    pub origin: String,
    scope: String,
    tenant: Option<String>,
    generation: u64,
    recovery_binding: String,
    recovery_saved: bool,
    pub spending_token: provisiond::SpendingToken,
}

impl BalanceAccount {
    fn key(&self) -> BalanceKey {
        (self.origin.clone(), self.scope.clone())
    }

    /// Only the enrolment's own answer names the tenant, so a balance without one was opened with
    /// its recovery credential.
    fn opened_by_recovery(&self) -> bool {
        self.tenant.is_none()
    }
}

/// The caller shows the recovery value once, then commits the spending credential on confirmation.
pub(crate) struct Enrollment {
    id: String,
    account: BalanceAccount,
    recovery: Option<provisiond::RecoveryToken>,
}

impl Enrollment {
    pub(crate) fn id(&self) -> &str {
        &self.id
    }

    pub(crate) fn take_confirmed(
        pending: &mut Option<Rc<Self>>,
        origin: &str,
        id: &str,
    ) -> Result<Self, String> {
        if pending
            .as_ref()
            .is_none_or(|p| p.id != id || p.account.origin != origin || p.recovery.is_some())
        {
            return Err(REFUSED.into());
        }
        pending
            .take()
            .and_then(Rc::into_inner)
            .ok_or_else(|| REFUSED.into())
    }

    pub(crate) fn for_request(&self, origin: &str, id: &str) -> bool {
        self.id == id && self.account.origin == origin
    }

    pub(crate) async fn offers(
        &self,
        transport: &mut impl provisiond::Transport,
        provider: String,
        now_ms: u64,
    ) -> Result<Value, String> {
        read_account(transport, &self.account, &Read::Offers { provider }, now_ms).await
    }

    pub(crate) fn show_recovery(&mut self) -> Option<Zeroizing<String>> {
        self.recovery
            .take()
            .map(|token| Zeroizing::new(token.text().into()))
    }
}

#[derive(Clone, serde::Deserialize)]
#[serde(tag = "read", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Read {
    Balance,
    Offers { provider: String },
    Deposit { id: String },
    Operation { id: String },
    Machine { id: String },
}

impl Read {
    fn path(&self) -> Option<String> {
        let valid_id = provisiond::safe_id;
        Some(match self {
            Self::Balance => "/v1/balance".into(),
            Self::Offers { provider } if provisiond::label(provider) => {
                // An older provider ignores the parameter, and lists no dedicated server.
                format!("/v1/providers/{provider}/offers?include_kinds=bare_metal")
            }
            Self::Deposit { id } if valid_id(id) => format!("/v1/deposits/{id}"),
            Self::Operation { id } if valid_id(id) => format!("/v1/operations/{id}"),
            Self::Machine { id } if valid_id(id) => format!("/v1/machines/{id}"),
            _ => return None,
        })
    }

    fn view(&self, value: &Value) -> Option<Value> {
        match self {
            Self::Balance => provisiond::balance_view(value),
            Self::Offers { provider } => provisiond::offers_view(value, provider),
            Self::Deposit { id } => provisiond::deposit_view(value, Some(id)),
            Self::Operation { id } => provisiond::operation_view(value, Some(id), true),
            Self::Machine { id } => provisiond::machine_view(value, id, true),
        }
    }
}

// Bind replacement to the account without storing the bearer recovery secret.
fn recovery_binding(recovery: &str) -> String {
    hex::encode(Sha256::digest(recovery.as_bytes()))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Mint {
    origin: String,
    binding: String,
    key: String,
    already_replaced: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    rejected: bool,
}

fn valid_binding(binding: &str) -> bool {
    binding.len() == 64
        && binding
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum BalanceState {
    Credited,
    Closed,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BalanceObserved {
    origin: String,
    scope: String,
    state: BalanceState,
}

pub(crate) const INVITATION_REFUSED: &str = "invitation_refused";
pub(crate) const ENROLMENT_UNKNOWN: &str = "enrolment_unknown";
pub(crate) const RECOVERY_REJECTED: &str = "recovery_rejected";
/// The answer to a replacement was lost: the same recovery credential asks about it again.
pub(crate) const RECOVERY_UNANSWERED: &str = "recovery_unanswered";
/// The old credential is replaced: the same recovery credential issues a new one.
pub(crate) const RECOVERY_REPLACED: &str = "recovery_replaced";
pub(crate) const RECOVERY_OTHER_BALANCE: &str = "recovery_other_balance";

impl<S: Storage> Store<S> {
    fn check_balance_account(&self, account: &BalanceAccount) -> Result<(), String> {
        let origin = &account.origin;
        let mint = self.provisiond_mints.get(origin);
        let current = self.balance_account(origin);
        let prior = self
            .balance_accounts
            .iter()
            .rev()
            .find(|prior| prior.origin == *origin && prior.scope == account.scope);
        if provider_origin(origin).as_ref() != Ok(origin)
            || !provisiond::safe_id(&account.scope)
            || account
                .tenant
                .as_deref()
                .is_some_and(|id| !provisiond::safe_id(id))
            || !valid_binding(&account.recovery_binding)
            || provisiond::SpendingToken::parse(account.spending_token.text()).is_none()
            || mint.is_some_and(|mint| {
                mint.already_replaced || mint.binding != account.recovery_binding
            })
        {
            return Err(REFUSED.into());
        }
        let valid = match prior {
            Some(prior) => {
                prior.tenant == account.tenant
                    && prior.recovery_binding == account.recovery_binding
                    && prior.recovery_saved == account.recovery_saved
                    && prior.generation < account.generation
                    && (mint.is_some()
                        || current.is_some_and(|current| current.scope == account.scope))
            }
            None => {
                current.is_none_or(|current| self.is_closed(current) && account.generation == 0)
            }
        };
        if !valid {
            return Err(REFUSED.into());
        }
        Ok(())
    }

    pub(super) fn replay_balance_account(
        &mut self,
        account: &BalanceAccount,
    ) -> Result<(), String> {
        self.check_balance_account(account)?;
        self.provisiond_mints.remove(&account.origin);
        let scope = (account.origin.clone(), account.scope.clone());
        if self.provisiond_balance_states.get(&scope) == Some(&BalanceState::Closed) {
            self.provisiond_balance_states.remove(&scope);
        }
        self.balance_accounts.push(BalanceAccount {
            origin: account.origin.clone(),
            scope: account.scope.clone(),
            tenant: account.tenant.clone(),
            generation: account.generation,
            recovery_binding: account.recovery_binding.clone(),
            recovery_saved: account.recovery_saved,
            spending_token: provisiond::SpendingToken::parse(account.spending_token.text())
                .ok_or(REFUSED)?,
        });
        Ok(())
    }

    fn balance_account(&self, origin: &str) -> Option<&BalanceAccount> {
        self.balance_accounts
            .iter()
            .rev()
            .find(|account| account.origin == origin)
    }

    fn retained_recovery(&self, origin: &str, binding: &str) -> Option<&BalanceAccount> {
        self.balance_accounts
            .iter()
            .rev()
            .find(|account| account.origin == origin && account.recovery_binding == binding)
    }

    fn admits_recovery(&self, origin: &str, binding: &str) -> bool {
        self.balance_account(origin).is_none() || self.retained_recovery(origin, binding).is_some()
    }

    fn latest_deposit(&self, account: &BalanceAccount) -> Option<&String> {
        self.provisiond_latest_deposits.get(&account.key())
    }

    fn is_closed(&self, account: &BalanceAccount) -> bool {
        self.provisiond_balance_states
            .get(&(account.origin.clone(), account.scope.clone()))
            == Some(&BalanceState::Closed)
    }

    fn account_has_order(&self, account: &BalanceAccount) -> bool {
        self.provisiond_attempts.values().any(|a| {
            a.intent.origin == account.origin
                && a.intent.tenant == account.scope
                && a.intent.mutation == provisiond::Mutation::Create
                && a.accepted.is_some()
        }) || self.provisiond_has_machine(account)
    }

    fn invoice_issued(&self, account: &BalanceAccount) -> Option<bool> {
        let mut complete = true;
        for attempt in self.provisiond_attempts.values().filter(|a| {
            a.intent.origin == account.origin
                && a.intent.tenant == account.scope
                && a.intent.mutation == provisiond::Mutation::Deposit
        }) {
            if attempt.accepted.is_some() {
                return Some(true);
            }
            complete &= attempt.refusal.is_some() && !attempt.earlier_unanswered;
        }
        complete.then_some(false)
    }

    fn known_credit(&self, account: &BalanceAccount) -> bool {
        self.provisiond_balance_states
            .get(&(account.origin.clone(), account.scope.clone()))
            == Some(&BalanceState::Credited)
    }

    fn closed_view(&self, account: &BalanceAccount) -> Value {
        json!({"phase":"closed","invoice_issued":self.invoice_issued(account)})
    }

    pub(super) fn replay_provisiond_balance(
        &mut self,
        observation: &BalanceObserved,
    ) -> Result<(), String> {
        let account = self
            .balance_account(&observation.origin)
            .filter(|account| account.scope == observation.scope)
            .ok_or(REFUSED)?;
        if observation.state == BalanceState::Closed
            && (self.known_credit(account) || self.account_has_order(account))
        {
            return Err(REFUSED.into());
        }
        self.provisiond_balance_states.insert(
            (observation.origin.clone(), observation.scope.clone()),
            observation.state,
        );
        Ok(())
    }

    async fn provisiond_credential_rejected(
        &mut self,
        origin: &str,
        scope: &str,
        generation: Option<u64>,
    ) -> Result<Value, String> {
        if let Some(account) = self.balance_account(origin)
            && account.scope == scope
            && Some(account.generation) == generation
            && !self.known_credit(account)
            && !self.account_has_order(account)
        {
            let view = self.closed_view(account);
            if !self.is_closed(account) {
                self.observe_balance(origin, scope.into(), BalanceState::Closed)
                    .await?;
            }
            return Ok(view);
        }
        Ok(json!({"phase":"credential_rejected"}))
    }

    async fn observe_balance(
        &mut self,
        origin: &str,
        scope: String,
        state: BalanceState,
    ) -> Result<(), String> {
        let event = Event::Provisiond(Record::BalanceObserved(BalanceObserved {
            origin: origin.into(),
            scope,
            state,
        }));
        self.commit(&event).await?;
        let Event::Provisiond(ref record) = event else {
            unreachable!()
        };
        self.replay_provisiond(record)
    }

    fn spending_account(&self, origin: &str) -> Result<&BalanceAccount, String> {
        if let Some(mint) = self.provisiond_mints.get(origin) {
            return Err(if mint.already_replaced {
                RECOVERY_REPLACED
            } else {
                RECOVERY_UNANSWERED
            }
            .into());
        }
        self.balance_account(origin).ok_or_else(|| REFUSED.into())
    }

    fn check_mint(&self, mint: &Mint) -> Result<(), String> {
        if provider_origin(&mint.origin).as_ref() != Ok(&mint.origin)
            || !valid_binding(&mint.binding)
            || !provisioning::valid_order_id(&mint.key)
            || !self.admits_recovery(&mint.origin, &mint.binding)
        {
            return Err(REFUSED.into());
        }
        if mint.rejected {
            return self
                .provisiond_mints
                .get(&mint.origin)
                .filter(|prior| {
                    !mint.already_replaced
                        && !prior.already_replaced
                        && prior.binding == mint.binding
                        && prior.key == mint.key
                })
                .map(|_| ())
                .ok_or_else(|| REFUSED.into());
        }
        match self.provisiond_mints.get(&mint.origin) {
            Some(prior)
                if prior.binding == mint.binding
                    && ((prior.already_replaced
                        && !mint.already_replaced
                        && prior.key != mint.key)
                        || (!prior.already_replaced
                            && mint.already_replaced
                            && prior.key == mint.key)) =>
            {
                Ok(())
            }
            None if !mint.already_replaced => Ok(()),
            _ => Err(REFUSED.into()),
        }
    }

    pub(super) fn replay_provisiond_mint(&mut self, mint: &Mint) -> Result<(), String> {
        self.check_mint(mint)?;
        if mint.rejected {
            self.provisiond_mints.remove(&mint.origin);
        } else {
            self.provisiond_mints
                .insert(mint.origin.clone(), mint.clone());
        }
        Ok(())
    }

    async fn save_mint(&mut self, mint: Mint) -> Result<(), String> {
        self.check_mint(&mint)?;
        let event = Event::ProvisiondMint(mint.clone());
        self.commit(&event).await?;
        self.replay_provisiond_mint(&mint)
    }

    async fn save_balance_account(&mut self, account: BalanceAccount) -> Result<(), String> {
        self.procurement_ready()?;
        self.check_balance_account(&account)?;
        let event = Event::ProvisiondAccount(account);
        self.commit(&event).await?;
        let Event::ProvisiondAccount(ref account) = event else {
            unreachable!()
        };
        self.replay_balance_account(account)
    }

    pub(crate) async fn provisiond_enrol(
        &self,
        transport: &mut impl provisiond::Transport,
        origin: &str,
        invitation: &str,
        replace_closed: bool,
    ) -> Result<Enrollment, String> {
        self.procurement_ready()?;
        let origin = provider_origin(origin)?;
        if self
            .balance_account(&origin)
            .is_some_and(|account| !replace_closed || !self.is_closed(account))
            || self.provisiond_mints.contains_key(&origin)
            || invitation.is_empty()
            || invitation.len() > 256
        {
            return Err(REFUSED.into());
        }
        let admission = transport
            .exchange(&origin, "/v1/enrol/token", Some("{}"), None, None)
            .await
            .ok_or(REFUSED)?;
        let admission: Admission = secret_reply(&admission).ok_or(REFUSED)?;
        if !admission.admission_token.0.starts_with("pvd_a_") {
            return Err(REFUSED.into());
        }
        // Format the two string values directly into a buffer that is cleared on drop.
        let invite = Zeroizing::new(serde_json::to_string(invitation).map_err(|_| REFUSED)?);
        let admission = Zeroizing::new(
            serde_json::to_string(&admission.admission_token.0.as_str()).map_err(|_| REFUSED)?,
        );
        let body = Zeroizing::new(format!(
            r#"{{"admission_token":{},"invitation_code":{}}}"#,
            *admission, *invite
        ));
        let reply = transport
            .exchange(&origin, "/v1/enrol", Some(&body), None, None)
            .await
            .ok_or(ENROLMENT_UNKNOWN)?;
        if reply.status == 400
            && provisiond::read_reply(&reply.body).is_some_and(|value| {
                value["error"]["kind"] == "invalid_request"
                    && matches!(
                        value["error"]["details"]["reason"].as_str(),
                        Some("invitation_required" | "invitation_not_valid")
                    )
            })
        {
            return Err(INVITATION_REFUSED.into());
        }
        let enrolled: Enrolled = secret_reply(&reply).ok_or(ENROLMENT_UNKNOWN)?;
        if !provisiond::safe_id(&enrolled.tenant_id) {
            return Err(REFUSED.into());
        }
        Ok(Enrollment {
            id: provisioning::new_order_id()?,
            account: BalanceAccount {
                origin,
                scope: enrolled.tenant_id.clone(),
                tenant: Some(enrolled.tenant_id),
                generation: 0,
                recovery_binding: recovery_binding(enrolled.recovery_credential.0.as_str()),
                recovery_saved: true,
                spending_token: provisiond::SpendingToken::parse(&enrolled.spending_token.0)
                    .ok_or(REFUSED)?,
            },
            recovery: Some(
                provisiond::RecoveryToken::parse(&enrolled.recovery_credential.0).ok_or(REFUSED)?,
            ),
        })
    }

    pub(crate) async fn provisiond_confirm(
        &mut self,
        enrollment: Enrollment,
    ) -> Result<(), String> {
        if enrollment.recovery.is_some() {
            return Err(REFUSED.into());
        }
        self.save_balance_account(enrollment.account).await
    }

    pub(super) fn replay_provisiond_recovery_saved(&mut self, origin: &str) -> Result<(), String> {
        let account = self
            .balance_accounts
            .iter_mut()
            .rev()
            .find(|a| a.origin == origin)
            .ok_or(REFUSED)?;
        account.recovery_saved = true;
        Ok(())
    }

    pub(crate) async fn provisiond_confirm_restored(&mut self, origin: &str) -> Result<(), String> {
        self.procurement_ready()?;
        if !self.spending_account(origin)?.recovery_saved {
            self.commit(&Event::ProvisiondRecoverySaved(origin.into()))
                .await?;
            self.replay_provisiond_recovery_saved(origin)?;
        }
        Ok(())
    }

    pub(crate) async fn provisiond_restore(
        &mut self,
        transport: &mut impl provisiond::Transport,
        origin: &str,
        recovery: &str,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        let origin = provider_origin(origin)?;
        let recovery = provisiond::RecoveryToken::parse(recovery).ok_or(RECOVERY_REJECTED)?;
        let binding = recovery_binding(recovery.text());
        if !self.admits_recovery(&origin, &binding)
            || self
                .provisiond_mints
                .get(&origin)
                .is_some_and(|mint| mint.binding != binding)
            || self
                .balance_accounts
                .iter()
                .any(|account| account.origin != origin && account.recovery_binding == binding)
            || self
                .provisiond_mints
                .values()
                .any(|mint| mint.origin != origin && mint.binding == binding)
        {
            return Err(RECOVERY_OTHER_BALANCE.into());
        }
        let first_send = self
            .provisiond_mints
            .get(&origin)
            .is_none_or(|prior| prior.already_replaced);
        let mut mint = if let Some(prior) = self
            .provisiond_mints
            .get(&origin)
            .filter(|prior| !prior.already_replaced)
        {
            prior.clone()
        } else {
            let mint = Mint {
                origin: origin.clone(),
                binding: binding.clone(),
                key: provisioning::new_order_id()?,
                already_replaced: false,
                rejected: false,
            };
            self.save_mint(mint.clone()).await?;
            mint
        };
        let reply = transport
            .exchange(
                &origin,
                "/v1/recovery/revoke",
                Some("{}"),
                Some(recovery.text()),
                Some(&mint.key),
            )
            .await
            .ok_or(RECOVERY_UNANSWERED)?;
        let refusal = provisiond::recovery_refusal(&reply);
        if refusal == Some(provisiond::RecoveryRefusal::AlreadyReplaced) {
            mint.already_replaced = true;
            self.save_mint(mint).await?;
            return Err(RECOVERY_REPLACED.into());
        }
        if refusal == Some(provisiond::RecoveryRefusal::Token) {
            mint.rejected = true;
            self.save_mint(mint).await?;
            if first_send
                && let Some(account) = self.balance_account(&origin)
                && account.recovery_binding == binding
            {
                let view = self
                    .provisiond_credential_rejected(
                        &origin,
                        &account.scope.clone(),
                        Some(account.generation),
                    )
                    .await?;
                if view["phase"] == "closed" {
                    return Ok(view);
                }
            }
            return Err(RECOVERY_REJECTED.into());
        }
        let restored: Restored = secret_reply(&reply).ok_or(REFUSED)?;
        let spending_token =
            provisiond::SpendingToken::parse(&restored.spending_token.0).ok_or(REFUSED)?;
        let (scope, tenant, recovery_saved) =
            self.retained_recovery(&origin, &binding)
                .map_or((mint.key, None, false), |account| {
                    (
                        account.scope.clone(),
                        account.tenant.clone(),
                        account.recovery_saved,
                    )
                });
        self.save_balance_account(BalanceAccount {
            origin: origin.clone(),
            scope,
            tenant,
            spending_token,
            generation: restored.credential_generation,
            recovery_binding: binding,
            recovery_saved,
        })
        .await?;
        Ok(json!({"restored":true}))
    }

    pub(crate) async fn provisiond_read(
        &mut self,
        transport: &mut impl provisiond::Transport,
        origin: &str,
        read: Read,
    ) -> Result<Value, String> {
        self.provisiond_read_at(transport, origin, read, 0).await
    }

    pub(crate) async fn provisiond_read_at(
        &mut self,
        transport: &mut impl provisiond::Transport,
        origin: &str,
        read: Read,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.provisiond_read_with_funding(transport, origin, read, now_ms, None)
            .await
    }

    async fn provisiond_read_with_funding(
        &mut self,
        transport: &mut impl provisiond::Transport,
        origin: &str,
        read: Read,
        now_ms: u64,
        proof: Option<&ExtensionFunding>,
    ) -> Result<Value, String> {
        self.procurement_ready()?;
        if let Read::Machine { id } = &read
            && let Some(gone) = self.provisiond_saved_gone(origin, id)
        {
            return Ok(gone);
        }
        let account = self.spending_account(origin)?;
        if self.is_closed(account) {
            return Ok(self.closed_view(account));
        }
        let mut value = read_account(transport, account, &read, now_ms).await?;
        if value["phase"] == "credential_rejected" {
            return self
                .provisiond_credential_rejected(
                    origin,
                    &account.scope.clone(),
                    Some(account.generation),
                )
                .await;
        }
        let credited = match read {
            Read::Balance => provisiond::number(&value["balance_sats"]),
            Read::Deposit { .. } => provisiond::number(&value["credited_sats"]),
            _ => None,
        };
        if credited.is_some_and(|sats| sats > 0) && !self.known_credit(account) {
            self.observe_balance(origin, account.scope.clone(), BalanceState::Credited)
                .await?;
        }
        let account = self.spending_account(origin)?;
        if let Read::Deposit { id } = read {
            let recorded = self.latest_deposit(account).and_then(|key| {
                let attempt = self.provisiond_attempts.get(key)?;
                let deposit = attempt.accepted.as_ref()?;
                (account.recovery_saved
                    && attempt.intent.tenant == account.scope
                    && deposit["id"] == id
                    && deposit["requested_sats"] == value["requested_sats"]
                    && deposit["expires_at"] == value["expires_at"]
                    && deposit["lightning"]["invoice"] == value["lightning"]["invoice"])
                    .then(|| {
                        (
                            key.clone(),
                            deposit["lightning"]["cancelled"] == true,
                            provisiond::number(&deposit["credited_sats"]).unwrap_or(0),
                        )
                    })
            });
            if let Some((key, cancelled, saved_credit)) = recorded {
                let credit = provisiond::number(&value["credited_sats"]).unwrap_or(0);
                if credit > saved_credit {
                    self.commit_provisiond(Record::DepositCredited {
                        key: key.clone(),
                        id: id.clone(),
                        credited_sats: credit,
                    })
                    .await?;
                } else {
                    value["credited_sats"] = json!(saved_credit);
                }
                if cancelled {
                    value["lightning"]["cancelled"] = Value::Bool(true);
                } else if value["lightning"]["cancelled"] == true {
                    self.commit_provisiond(Record::InvoiceCancelled {
                        key: key.clone(),
                        id,
                    })
                    .await?;
                }
                self.provisiond_attempts[&key].mask_extension_invoice(
                    &mut value,
                    proof,
                    observed_now(now_ms),
                );
                value = journey::payment_view(value)["deposit"].take();
            } else if value.get("lightning").is_some() {
                value["lightning"]["invoice"] = Value::Null;
            }
        }
        if !safe_view(self, &value) {
            return Err(REFUSED.into());
        }
        Ok(value)
    }

    pub(crate) async fn provisiond_pending_offers(
        &self,
        transport: &mut impl provisiond::Transport,
        pending: &Enrollment,
        provider: String,
        now_ms: u64,
    ) -> Result<Value, String> {
        let offers = pending.offers(transport, provider, now_ms).await?;
        safe_view(self, &offers)
            .then_some(offers)
            .ok_or_else(|| REFUSED.into())
    }

    pub(crate) fn provisiond_status(&self, origin: &str) -> Value {
        let account = self.balance_account(origin);
        let closed = account.is_some_and(|account| self.is_closed(account));
        let latest = account.and_then(|account| {
            let attempt = self
                .provisiond_attempts
                .get(self.latest_deposit(account)?)?;
            (attempt.intent.tenant == account.scope).then_some(attempt)
        });
        let invoice = latest.and_then(|attempt| attempt.accepted.as_ref()).map(|deposit| {
            json!({"id":deposit["id"],"expires_at":deposit["expires_at"],
                "requested_sats":deposit["requested_sats"],"credited_sats":deposit["credited_sats"]})
        });
        let mut view = self.provisiond_purchase_status(origin);
        if closed {
            view["phase"] = json!("closed");
        } else if latest.is_some()
            && matches!(view["phase"].as_str(), Some("enrolled" | "approved"))
        {
            view["phase"] = json!("funding");
        }
        view["account"] = json!(account.is_some());
        view["gone"] = json!(account.map(|account| self.gone_machines(account)));
        view["closed"] = json!(closed);
        view["invoice_issued"] = json!(account.map_or(Some(false), |a| self.invoice_issued(a)));
        view["recovery_confirmed"] = json!(account.is_some_and(|a| a.recovery_saved));
        view["last_invoice"] = json!(invoice);
        view
    }

    async fn deposit_progress(
        &mut self,
        api: &mut impl provisiond::Transport,
        origin: &str,
        press: bool,
        now_ms: u64,
        proof: Option<&ExtensionFunding>,
    ) -> Result<Option<Value>, String> {
        let account = self.spending_account(origin)?;
        if self.is_closed(account) {
            return Ok(Some(self.closed_view(account)));
        }
        let Some(prior) = self
            .latest_deposit(account)
            .and_then(|key| self.provisiond_attempts.get(key))
            .filter(|attempt| attempt.intent.tenant == account.scope)
        else {
            return Ok(None);
        };
        if let Some(accepted) = &prior.accepted {
            let id = provisiond::id(&accepted["id"]).ok_or(REFUSED)?.into();
            let fresh = self
                .provisiond_read_with_funding(api, origin, Read::Deposit { id }, now_ms, proof)
                .await?;
            if fresh.get("phase").is_some() || fresh.get("refused").is_some() {
                return Ok(Some(fresh));
            }
            if press
                && (fresh["expired"] == true
                    || fresh["lightning"]["cancelled"] == true
                    || fresh["funding_window_ended"] == true
                    || fresh["extension_approval_required"] == true)
                && fresh["credited_sats"] == 0
            {
                return Ok(None);
            }
            return Ok(Some(journey::payment_view(fresh)));
        }
        let pause = prior
            .retry_at_ms
            .or_else(|| {
                use provisiond::Refusal::*;
                let refusal = prior.refusal?;
                match refusal.reason {
                    RateLimited { retry_after_ms } | CeilingExceeded { retry_after_ms } => {
                        Some(refusal.observed_at_ms.saturating_add(retry_after_ms))
                    }
                    _ => None,
                }
            })
            .filter(|at| now_ms < *at);
        if let Some(at) = pause {
            return Ok(Some(
                json!({"unknown":prior.refusal.is_none(), "retry_at_ms":at}),
            ));
        }
        if press {
            return Ok(None);
        }
        Ok(Some(match prior.refusal {
            Some(receipt) => json!({"refused":receipt}),
            None => json!({"unknown":true}),
        }))
    }

    async fn submit_deposit(
        &mut self,
        api: &mut impl provisiond::Transport,
        origin: &str,
        amount: u64,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.submit_deposit_for(api, origin, amount, now_ms, None)
            .await
    }

    async fn submit_deposit_for(
        &mut self,
        api: &mut impl provisiond::Transport,
        origin: &str,
        amount: u64,
        now_ms: u64,
        extension_funding: Option<&ExtensionFunding>,
    ) -> Result<Value, String> {
        let key = provisioning::new_order_id()?;
        let body = json!({"amount_sats":amount}).to_string();
        let result = self
            .provisiond_write(
                api,
                Write {
                    origin,
                    key: &key,
                    path: "/v1/deposits",
                    mutation: provisiond::Mutation::Deposit,
                    body: &body,
                    machine: None,
                    cap: Some(amount),
                    now_ms,
                    extension_funding,
                },
            )
            .await?;
        Ok(match result.get("accepted") {
            Some(deposit) => journey::payment_view(deposit.clone()),
            None => result,
        })
    }

    /// Record the response against the original request even after a later press supersedes it.
    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) async fn provisiond_deposit_answer(
        &mut self,
        origin: &str,
        key: &str,
        reply: provisiond::WireReply,
        now_ms: u64,
    ) -> Result<Value, String> {
        self.record_deposit_answer(origin, key, reply, now_ms, None)
            .await
    }

    async fn record_deposit_answer(
        &mut self,
        origin: &str,
        key: &str,
        reply: provisiond::WireReply,
        now_ms: u64,
        proof: Option<&ExtensionFunding>,
    ) -> Result<Value, String> {
        use provisiond::Mutation::Deposit;
        let attempt = self
            .provisiond_attempts
            .get(key)
            .filter(|a| a.intent.mutation == Deposit && a.intent.origin == origin)
            .ok_or(REFUSED)?;
        let intent = attempt.intent.clone();
        let transmission = attempt.transmission;
        if reply.status == 401 {
            return self
                .provisiond_credential_rejected(
                    origin,
                    &intent.tenant,
                    attempt.credential_generation,
                )
                .await;
        }
        if reply.status == 200
            && let Some(mut deposit) = provisiond::read_reply(&reply.body)
                .and_then(|value| provisiond::deposit_view(&value, None))
            && ProvisiondIntent::new(
                key,
                origin,
                &intent.tenant,
                Deposit,
                "/v1/deposits",
                json!({"amount_sats":deposit["requested_sats"]})
                    .to_string()
                    .as_bytes(),
            )? == intent
            && safe_view(self, &deposit)
        {
            let latest = self
                .provisiond_latest_deposits
                .get(&(intent.origin.clone(), intent.tenant.clone()))
                .is_some_and(|latest| latest == key);
            if !latest {
                deposit["lightning"]["invoice"] = Value::Null;
            }
            self.commit_provisiond(Record::Accepted {
                key: key.into(),
                evidence: deposit.clone(),
            })
            .await?;
            let show = latest
                && self.balance_account(origin).is_some_and(|account| {
                    account.scope == intent.tenant && !self.is_closed(account)
                });
            return Ok(if show {
                self.provisiond_attempts[key].mask_extension_invoice(
                    &mut deposit,
                    proof,
                    observed_now(now_ms),
                );
                json!({"accepted":deposit})
            } else {
                json!({"superseded":true})
            });
        }
        if let Some(delay) =
            provisiond::deposit_mint_delay(reply.status, reply.retry_after.as_deref(), &reply.body)
        {
            let retry_at_ms = now_ms.saturating_add(delay);
            self.commit_provisiond(Record::DelayedDeposit {
                key: key.into(),
                transmission,
                retry_at_ms,
            })
            .await?;
            return Ok(json!({"unknown":true,"retry_at_ms":retry_at_ms}));
        }
        self.provisiond_refusal_view(&intent, transmission, reply, now_ms)
            .await
    }

    /// The authority for the typed request is established by the purchase or machine flow.
    async fn provisiond_write(
        &mut self,
        transport: &mut impl provisiond::Transport,
        write: Write<'_>,
    ) -> Result<Value, String> {
        let Write {
            origin,
            key,
            path,
            mutation,
            body,
            machine,
            cap,
            now_ms,
            extension_funding,
        } = write;
        if mutation == provisiond::Mutation::Extend {
            return Err(REFUSED.into());
        }
        let account = self.spending_account(origin)?;
        if self.is_closed(account) {
            return Ok(self.closed_view(account));
        }
        if mutation == provisiond::Mutation::Deposit && !account.recovery_saved {
            return Err(
                "Confirm that you saved the recovery credential before opening a deposit.".into(),
            );
        }
        let intent =
            ProvisiondIntent::new(key, origin, &account.scope, mutation, path, body.as_bytes())?;
        if let Some(paused) = self.provisiond_attempts.get(key) {
            // After an update the same order can have another text. If it was refused, a new approval may replace it.
            let changed = paused.intent != intent;
            if changed
                && (mutation != provisiond::Mutation::Create
                    || paused.accepted.is_some()
                    || paused.refusal.is_none()
                    || paused.earlier_unanswered)
            {
                return Err(REFUSED.into());
            }
            if mutation == provisiond::Mutation::Deposit {
                return Err(REFUSED.into());
            }
            if let Some(accepted) = &paused.accepted {
                return Ok(json!({"accepted":accepted}));
            }
            if let Some(retry_at_ms) = paused.retry_at_ms.filter(|at| now_ms < *at) {
                return Ok(json!({"unknown":true,"retry_at_ms":retry_at_ms}));
            }
            if paused.earlier_unanswered || paused.refusal.is_none() {
                return Ok(json!({"unknown":true}));
            }
            if let Some(receipt) = paused.refusal {
                use provisiond::Refusal::*;
                let delay = match receipt.reason {
                    RateLimited { retry_after_ms } | CeilingExceeded { retry_after_ms } => {
                        retry_after_ms
                    }
                    _ => 0,
                };
                if now_ms < receipt.observed_at_ms.saturating_add(delay) {
                    return Ok(json!({"retry_at_ms":receipt.observed_at_ms.saturating_add(delay)}));
                }
            }
            if changed {
                return Ok(json!({"phase":"order_changed"}));
            }
        }
        let transmission = if mutation == provisiond::Mutation::Deposit {
            if extension_funding.is_some_and(|funding| funding.expired(observed_now(now_ms))) {
                return Ok(json!({"phase":"extension_unavailable"}));
            }
            self.commit_provisiond(Record::DepositRequested {
                intent: intent.clone(),
                extension: extension_funding.cloned(),
            })
            .await?;
            if extension_funding.is_some_and(|funding| funding.expired(observed_now(now_ms))) {
                return Ok(json!({"phase":"extension_unavailable"}));
            }
            self.provisiond_attempts[key].transmission
        } else {
            self.journal_provisiond_send(intent.clone()).await?
        };
        let account = self.spending_account(origin)?;
        let Some(reply) = transport
            .exchange(
                origin,
                path,
                Some(body),
                Some(account.spending_token.text()),
                Some(key),
            )
            .await
        else {
            self.record_unanswered_machine(&intent, transmission, observed_now(now_ms))
                .await?;
            return Ok(json!({"unknown":true}));
        };
        let now_ms = reply.received_at_ms.max(now_ms);
        if reply.status == 401 {
            return self
                .provisiond_credential_rejected(origin, &intent.tenant, Some(account.generation))
                .await;
        }
        if mutation == provisiond::Mutation::Deposit {
            return self
                .record_deposit_answer(origin, key, reply, now_ms, extension_funding)
                .await;
        }
        let accepted =
            provisiond::read_reply(&reply.body).and_then(|value| match (mutation, reply.status) {
                (provisiond::Mutation::Create | provisiond::Mutation::Delete, 202) => {
                    let op = provisiond::operation_view(&value, None, false)?;
                    let matches_kind = match mutation {
                        provisiond::Mutation::Create => {
                            op["kind"] == "create_machine"
                                && op["committed_sats"]
                                    .as_u64()
                                    .zip(cap)
                                    .is_some_and(|(actual, cap)| actual <= cap)
                        }
                        _ => op["kind"] == "delete_machine" && op["machine_id"].as_str() == machine,
                    };
                    (matches_kind
                        && op["idempotency_key"] == key
                        && account
                            .tenant
                            .as_ref()
                            .is_none_or(|tenant| op["tenant"] == *tenant))
                    .then_some(op)
                }
                _ => None,
            });
        if let Some(accepted) = accepted.filter(|value| safe_view(self, value)) {
            self.commit_provisiond(Record::Accepted {
                key: key.into(),
                evidence: accepted.clone(),
            })
            .await?;
            return Ok(json!({"accepted":accepted}));
        }
        let view = self
            .provisiond_refusal_view(&intent, transmission, reply, now_ms)
            .await?;
        if view["unknown"] == true {
            self.record_unanswered_machine(&intent, transmission, now_ms)
                .await?;
        }
        Ok(view)
    }

    async fn record_unanswered_machine(
        &mut self,
        intent: &ProvisiondIntent,
        transmission: u64,
        observed_at_ms: u64,
    ) -> Result<(), String> {
        if matches!(
            intent.mutation,
            provisiond::Mutation::Create | provisiond::Mutation::Delete
        ) {
            self.commit_provisiond(Record::MachineUnanswered {
                key: intent.key.clone(),
                transmission,
                observed_at_ms,
            })
            .await?;
        }
        Ok(())
    }

    async fn provisiond_refusal_view(
        &mut self,
        intent: &ProvisiondIntent,
        transmission: u64,
        reply: provisiond::WireReply,
        now_ms: u64,
    ) -> Result<Value, String> {
        let refusal = self
            .journal_provisiond_refusal(
                intent,
                transmission,
                reply.status,
                reply.retry_after.as_deref(),
                &reply.body,
                now_ms,
            )
            .await?;
        Ok(refusal.map_or_else(
            || json!({"unknown":true}),
            |receipt| json!({"refused":receipt}),
        ))
    }
}

fn observed_now(now_ms: u64) -> u64 {
    #[cfg(target_arch = "wasm32")]
    return (js_sys::Date::now() as u64).max(now_ms);
    #[cfg(not(target_arch = "wasm32"))]
    now_ms
}

/// What a credential that is no longer valid, or a wait that the provider asks for, answers to any question.
fn turned_away(reply: &provisiond::WireReply, now_ms: u64) -> Option<Value> {
    if reply.status == 401 {
        return Some(json!({"phase":"credential_rejected"}));
    }
    if reply.status != 429 {
        return None;
    }
    let delay = reply
        .retry_after
        .as_deref()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .and_then(|seconds| seconds.checked_mul(1000))
        .filter(|ms| provisiond::number(&json!(ms)).is_some())
        .or_else(|| {
            provisiond::number(
                &provisiond::read_reply(&reply.body)?["error"]["details"]["retry_after_ms"],
            )
        });
    Some(json!({"phase":"rate_limited","retry_after_ms":delay,
                "retry_at_ms":delay.map(|delay| reply.received_at_ms.max(now_ms).saturating_add(delay))}))
}

async fn read_account(
    transport: &mut impl provisiond::Transport,
    account: &BalanceAccount,
    read: &Read,
    now_ms: u64,
) -> Result<Value, String> {
    let Some(reply) = transport
        .exchange(
            &account.origin,
            &read.path().ok_or(REFUSED)?,
            None,
            Some(account.spending_token.text()),
            None,
        )
        .await
    else {
        return Ok(json!({"phase":"no_network"}));
    };
    if let Some(view) = turned_away(&reply, now_ms) {
        return Ok(view);
    }
    let body = provisiond::read_reply(&reply.body).ok_or(REFUSED)?;
    match reply.status {
        200 => return read.view(&body).ok_or_else(|| REFUSED.into()),
        403 if body["error"]["kind"] == "not_activated" => {
            return Ok(json!({"phase":"not_activated","activation_minimum_sats":
                provisiond::number(&body["error"]["details"]["activation_minimum_sats"])}));
        }
        404 if matches!(read, Read::Machine { .. }) && body["error"]["kind"] == "not_found" => {
            return Ok(json!({"phase":"unknown"}));
        }
        404 | 410
            if matches!(read, Read::Operation { .. })
                && matches!(
                    (reply.status, body["error"]["kind"].as_str()),
                    (404, Some("not_found")) | (410, Some("gone"))
                ) =>
        {
            return Ok(json!({"gone":true}));
        }
        _ => {}
    }
    if let Some(reason @ (provisiond::Refusal::Suspended | provisiond::Refusal::Halted(_))) =
        provisiond::read_refusal(
            provisiond::Mutation::Create,
            reply.status,
            reply.retry_after.as_deref(),
            &reply.body,
        )
    {
        return Ok(json!({"refused":reason}));
    }
    Err(REFUSED.into())
}

struct Write<'a> {
    origin: &'a str,
    key: &'a str,
    path: &'a str,
    mutation: provisiond::Mutation,
    body: &'a str,
    machine: Option<&'a str>,
    cap: Option<u64>,
    now_ms: u64,
    extension_funding: Option<&'a ExtensionFunding>,
}

#[derive(Deserialize)]
struct Admission {
    admission_token: crate::poc::credit::SecretText,
}
#[derive(Deserialize)]
struct Enrolled {
    spending_token: crate::poc::credit::SecretText,
    recovery_credential: crate::poc::credit::SecretText,
    tenant_id: String,
}
#[derive(Deserialize)]
struct Restored {
    spending_token: crate::poc::credit::SecretText,
    credential_generation: u64,
}

fn secret_reply<T: serde::de::DeserializeOwned>(reply: &provisiond::WireReply) -> Option<T> {
    if reply.status != 200 || reply.body.len() > 16 * 1024 {
        return None;
    }
    crate::store::check_unique_json(&reply.body)?;
    serde_json::from_slice(&reply.body).ok()
}

fn safe_view<S: Storage>(store: &Store<S>, value: &Value) -> bool {
    // Recovery and admission are not journaled, so also reject their wire prefixes
    // in any value the provider tries to return through an ordinary view.
    !value.to_string().contains("pvd_") && crate::poc::inference::safe(store, value, &[])
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(in crate::store) mod tests;

impl<S: Storage> Store<S> {
    /// A separate press opens an activation deposit when the provider gates its catalogue.
    pub(crate) async fn provisiond_activate(
        &mut self,
        api: &mut impl provisiond::Transport,
        origin: &str,
        amount: u64,
        another_deposit: bool,
        now_ms: u64,
    ) -> Result<Value, String> {
        let progress = self
            .deposit_progress(api, origin, another_deposit, now_ms, None)
            .await?;
        let credited = progress.as_ref().is_some_and(journey::deposit_credited);
        if let Some(view) = progress
            && !credited
        {
            return Ok(view);
        }
        let balance = self
            .provisiond_read_at(api, origin, Read::Balance, now_ms)
            .await?;
        if credited && !another_deposit {
            return Ok(balance);
        }
        let Some(minimum) = provisiond::number(&balance["activation_minimum_sats"]) else {
            return Ok(balance);
        };
        let amount = if amount == 0 { minimum } else { amount };
        if provisiond::number(&json!(amount)).is_none_or(|n| n == 0 || n < minimum) {
            return Ok(balance);
        }
        self.submit_deposit(api, origin, amount, now_ms).await
    }
}
