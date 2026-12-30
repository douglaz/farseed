//! Provisiond's customer mutation outcomes.
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mutation {
    Deposit,
    Create,
    Extend,
    Delete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Refusal {
    SoldOut,
    Suspended,
    Halted(HaltGate),
    InsufficientBalance {
        available_sats: u64,
        required_sats: u64,
    },
    CapTooLow {
        required_sats: u64,
    },
    InvalidRequest,
    CancellationCommitted,
    MachineState,
    RateLimited {
        retry_after_ms: u64,
    },
    CeilingExceeded {
        retry_after_ms: u64,
    },
    DepositMintInProgress {
        retry_after_ms: u64,
    },
    OpenDepositLimit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HaltGate {
    Solvency,
    SolvencyCheckStale,
    RateUnavailable,
}

const SAFE_INTEGER: u64 = 9_007_199_254_740_991;
const RESPONSE_LIMIT: usize = 256 * 1024;

#[derive(Deserialize)]
struct ErrorResponse<'a> {
    #[serde(borrow)]
    error: WireError<'a>,
}

#[derive(Deserialize)]
struct WireError<'a> {
    kind: &'a str,
    #[serde(rename = "message")]
    _message: std::borrow::Cow<'a, str>,
    #[serde(rename = "retryable")]
    _retryable: bool,
    #[serde(borrow)]
    details: Details<'a>,
}

#[derive(Deserialize)]
struct Details<'a> {
    reason: Option<&'a str>,
    field: Option<&'a str>,
    sold_out: Option<bool>,
    gate: Option<&'a str>,
    retry_after_ms: Option<u64>,
    available_sats: Option<u64>,
    required_sats: Option<u64>,
}

fn bounded(amount: u64) -> bool {
    amount <= SAFE_INTEGER
}

/// Returns a refusal only for a recognized customer response to this mutation.
/// The reply's free text and unrecognized details never enter the result.
pub fn read_refusal(
    mutation: Mutation,
    status: u16,
    retry_after: Option<&str>,
    body: &[u8],
) -> Option<Refusal> {
    if body.len() > RESPONSE_LIMIT {
        return None;
    }
    let WireError { kind, details, .. } = serde_json::from_slice::<ErrorResponse<'_>>(body)
        .ok()?
        .error;
    let delay = || {
        retry_after
            .and_then(|value| value.trim().parse::<u64>().ok())
            .and_then(|seconds| seconds.checked_mul(1000))
            .filter(|ms| bounded(*ms) && *ms != 0)
            .or_else(|| details.retry_after_ms.filter(|ms| bounded(*ms) && *ms != 0))
    };
    let refusal = match (status, kind, details.reason) {
        (400, "invalid_request", _) if details.sold_out == Some(true) => Refusal::SoldOut,
        (400, "invalid_request", _) if details.required_sats.is_some() => Refusal::CapTooLow {
            required_sats: details.required_sats.filter(|&sats| bounded(sats))?,
        },
        (400, "invalid_request", _) if details.field.is_some_and(|field| !field.is_empty()) => {
            Refusal::InvalidRequest
        }
        (402, "insufficient_balance", _) => Refusal::InsufficientBalance {
            available_sats: details.available_sats?,
            required_sats: details.required_sats?,
        },
        (403, "suspended", _) => Refusal::Suspended,
        (409, "conflict", Some("cancellation_committed")) => Refusal::CancellationCommitted,
        (409, "conflict", Some("state")) => Refusal::MachineState,
        (429, "rate_limited", None) => Refusal::RateLimited {
            retry_after_ms: delay()?,
        },
        (429, "rate_limited", Some("deposit_mint_in_progress")) => Refusal::DepositMintInProgress {
            retry_after_ms: delay()?,
        },
        (429, "rate_limited", Some("open_deposit_limit")) => Refusal::OpenDepositLimit,
        (429, "ceiling_exceeded", _) => Refusal::CeilingExceeded {
            retry_after_ms: delay()?,
        },
        (503, "halted", _) => Refusal::Halted(match details.gate? {
            "solvency" => HaltGate::Solvency,
            "solvency_check_stale" => HaltGate::SolvencyCheckStale,
            "rate_unavailable" => HaltGate::RateUnavailable,
            _ => return None,
        }),
        _ => return None,
    };
    refusal.valid_for(mutation).then_some(refusal)
}

impl Refusal {
    pub(crate) fn valid_for(self, mutation: Mutation) -> bool {
        let spending = matches!(mutation, Mutation::Create | Mutation::Extend);
        match self {
            Self::SoldOut => mutation == Mutation::Create,
            Self::Halted(_) => mutation != Mutation::Delete,
            Self::InsufficientBalance {
                available_sats,
                required_sats,
            } => spending && available_sats < required_sats && bounded(required_sats),
            Self::CapTooLow { required_sats } => {
                spending && required_sats != 0 && bounded(required_sats)
            }
            Self::CancellationCommitted | Self::MachineState => mutation == Mutation::Extend,
            Self::DepositMintInProgress { retry_after_ms } => {
                mutation == Mutation::Deposit && retry_after_ms != 0 && bounded(retry_after_ms)
            }
            Self::OpenDepositLimit => mutation == Mutation::Deposit,
            Self::RateLimited { retry_after_ms } | Self::CeilingExceeded { retry_after_ms } => {
                retry_after_ms != 0 && bounded(retry_after_ms)
            }
            Self::InvalidRequest | Self::Suspended => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOLD_OUT: &[u8] = br#"{"error":{"kind":"invalid_request","message":"sold out","retryable":true,"details":{"reason":"offer_not_sellable","sold_out":true}}}"#;

    #[test]
    fn provisiond_distinguishes_a_refusal_from_an_unrecognized_answer() {
        assert_eq!(
            read_refusal(Mutation::Create, 400, None, SOLD_OUT),
            Some(Refusal::SoldOut)
        );
        assert_eq!(read_refusal(Mutation::Create, 202, None, SOLD_OUT), None);
        assert_eq!(read_refusal(Mutation::Delete, 400, None, SOLD_OUT), None);
        assert_eq!(read_refusal(Mutation::Create, 400, None, b"{}"), None);
        let ambiguous = br#"{"error":{"kind":"invalid_request","message":"sold out","retryable":true,"details":{"sold_out":false,"sold_out":true}}}"#;
        assert_eq!(read_refusal(Mutation::Create, 400, None, ambiguous), None);
    }

    #[test]
    fn provisiond_binds_suspension_and_halt_to_the_wire_status() {
        let suspended = br#"{"error":{"kind":"suspended","message":"tenant suspended","retryable":false,"details":{}}}"#;
        assert_eq!(
            read_refusal(Mutation::Extend, 403, None, suspended),
            Some(Refusal::Suspended)
        );
        assert_eq!(read_refusal(Mutation::Extend, 503, None, suspended), None);
        let halted = br#"{"error":{"kind":"halted","message":"purchase gate closed","retryable":true,"details":{"gate":"solvency_check_stale","retry_after_ms":1000,"future_detail":true}}}"#;
        assert_eq!(
            read_refusal(Mutation::Deposit, 503, None, halted),
            Some(Refusal::Halted(HaltGate::SolvencyCheckStale))
        );
    }

    #[test]
    fn provisiond_rate_limit_uses_the_reply_delay() {
        let reply = br#"{"error":{"kind":"rate_limited","message":"request pacing","retryable":true,"details":{"retry_after_ms":1200}}}"#;
        let read = |header| read_refusal(Mutation::Create, 429, header, reply);
        assert_eq!(
            read(Some("2")),
            Some(Refusal::RateLimited {
                retry_after_ms: 2000
            })
        );
        assert_eq!(
            read(None),
            Some(Refusal::RateLimited {
                retry_after_ms: 1200
            })
        );
        let limit = br#"{"error":{"kind":"rate_limited","message":"deposit limit","retryable":true,"details":{"reason":"open_deposit_limit","retry_after_ms":1000}}}"#;
        assert_eq!(
            read_refusal(Mutation::Deposit, 429, Some("1"), limit),
            Some(Refusal::OpenDepositLimit)
        );
    }
}
