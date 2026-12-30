//! The journal boundary for provisiond side effects.
use super::*;
use crate::poc::provisioning::{REFUSED, provider_origin, provisiond};
use sha2::{Digest, Sha256};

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
    Refused {
        key: String,
        receipt: ProvisiondRefusal,
    },
}

pub(super) struct Attempt {
    intent: ProvisiondIntent,
    earlier_unanswered: bool,
    refusal: Option<ProvisiondRefusal>,
}

impl<S: Storage> Store<S> {
    fn provisiond_projection(&self, record: &Record) -> Result<Attempt, String> {
        let attempt = match record {
            Record::Sent(intent) => {
                if !intent.valid() {
                    return Err(REFUSED.into());
                }
                let prior = self.provisiond_attempts.get(&intent.key);
                if prior.is_some_and(|prior| &prior.intent != intent) {
                    return Err(REFUSED.into());
                }
                Attempt {
                    intent: intent.clone(),
                    earlier_unanswered: prior
                        .is_some_and(|prior| prior.earlier_unanswered || prior.refusal.is_none()),
                    refusal: None,
                }
            }
            Record::Refused { key, receipt } => {
                let prior = self.provisiond_attempts.get(key).ok_or(REFUSED)?;
                if prior.refusal.is_some()
                    || receipt.observed_at_ms == 0
                    || !receipt.reason.valid_for(prior.intent.mutation)
                {
                    return Err(REFUSED.into());
                }
                Attempt {
                    intent: prior.intent.clone(),
                    earlier_unanswered: prior.earlier_unanswered,
                    refusal: Some(*receipt),
                }
            }
        };
        Ok(attempt)
    }

    pub(super) fn replay_provisiond(&mut self, record: &Record) -> Result<(), String> {
        let attempt = self.provisiond_projection(record)?;
        self.provisiond_attempts
            .insert(attempt.intent.key.clone(), attempt);
        Ok(())
    }

    async fn commit_provisiond(&mut self, record: Record) -> Result<(), String> {
        self.procurement_ready()?;
        let attempt = self.provisiond_projection(&record)?;
        self.commit(&Event::Provisiond(record)).await?;
        self.provisiond_attempts
            .insert(attempt.intent.key.clone(), attempt);
        Ok(())
    }

    /// Save a provisiond POST before it can be sent. Repetition must retain the exact intent.
    /// The caller still needs authority for each transmission, including any retry.
    pub async fn journal_provisiond_send(
        &mut self,
        intent: ProvisiondIntent,
    ) -> Result<(), String> {
        self.commit_provisiond(Record::Sent(intent)).await
    }

    /// Save a decoded refusal of the current transmission. An absent or unfamiliar answer
    /// leaves the send unresolved.
    pub async fn journal_provisiond_refusal(
        &mut self,
        intent: &ProvisiondIntent,
        status: u16,
        retry_after: Option<&str>,
        body: &[u8],
        observed_at_ms: u64,
    ) -> Result<Option<ProvisiondRefusal>, String> {
        if self
            .provisiond_attempts
            .get(&intent.key)
            .is_none_or(|attempt| &attempt.intent != intent)
        {
            return Err(REFUSED.into());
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
