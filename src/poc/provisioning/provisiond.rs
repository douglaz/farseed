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
    AccountUnavailable,
    OfferUnavailable,
    OrderingUnsupported,
    ExtensionUnsupported,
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

#[derive(PartialEq, Eq)]
pub(crate) enum RecoveryRefusal {
    Token,
    AlreadyReplaced,
}

pub(crate) fn recovery_refusal(reply: &WireReply) -> Option<RecoveryRefusal> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Envelope {
        error: RecoveryError,
        #[serde(rename = "correlation_id")]
        _correlation_id: Option<String>,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoveryError {
        kind: String,
        #[serde(rename = "message")]
        _message: String,
        retryable: bool,
        details: RecoveryDetails,
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RecoveryDetails {
        reason: String,
    }

    if !matches!(reply.status, 401 | 409) {
        return None;
    }
    let value = read_reply(&reply.body)?;
    let error = serde_json::from_value::<Envelope>(value).ok()?.error;
    match (
        reply.status,
        error.kind.as_str(),
        error.details.reason.as_str(),
        error.retryable,
    ) {
        (401, "authentication", "token", false) => Some(RecoveryRefusal::Token),
        (409, "conflict", "credential_already_replaced", false) => {
            Some(RecoveryRefusal::AlreadyReplaced)
        }
        _ => None,
    }
}

fn bounded(amount: u64) -> bool {
    amount <= SAFE_INTEGER
}

fn delay(retry_after: Option<&str>, details: &Details<'_>) -> Option<u64> {
    retry_after
        .and_then(|value| value.trim().parse::<u64>().ok())
        .and_then(|seconds| seconds.checked_mul(1000))
        .filter(|ms| bounded(*ms) && *ms != 0)
        .or_else(|| details.retry_after_ms.filter(|ms| bounded(*ms) && *ms != 0))
}

pub(crate) fn deposit_mint_delay(
    status: u16,
    retry_after: Option<&str>,
    body: &[u8],
) -> Option<u64> {
    if status != 429 || body.len() > RESPONSE_LIMIT {
        return None;
    }
    let error = serde_json::from_slice::<ErrorResponse<'_>>(body)
        .ok()?
        .error;
    if error.kind != "rate_limited" || error.details.reason != Some("deposit_mint_in_progress") {
        return None;
    }
    delay(retry_after, &error.details)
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
    let refusal = match (status, kind, details.reason) {
        (400, "invalid_request", _) if details.sold_out == Some(true) => Refusal::SoldOut,
        (400, "invalid_request", _) if details.required_sats.is_some() => Refusal::CapTooLow {
            required_sats: details.required_sats.filter(|&sats| bounded(sats))?,
        },
        (400, "invalid_request", _)
            if details.field.is_some_and(|field| {
                !field.is_empty() && !(mutation == Mutation::Create && field == "/runway_seconds")
            }) =>
        {
            Refusal::InvalidRequest
        }
        (402, "insufficient_balance", _) => Refusal::InsufficientBalance {
            available_sats: details.available_sats?,
            required_sats: details.required_sats?,
        },
        (403, "suspended", _) => Refusal::Suspended,
        (409, "conflict", Some("cancellation_committed")) => Refusal::CancellationCommitted,
        (409, "conflict", Some("state")) if mutation == Mutation::Create => {
            Refusal::AccountUnavailable
        }
        (409, "conflict", Some("state")) => Refusal::MachineState,
        (400, "invalid_request", Some("offer_not_sellable")) => Refusal::OfferUnavailable,
        (501, "unsupported", _) if mutation == Mutation::Create => Refusal::OrderingUnsupported,
        (501, "unsupported", _) if mutation == Mutation::Extend => Refusal::ExtensionUnsupported,
        (429, "rate_limited", None) => Refusal::RateLimited {
            retry_after_ms: delay(retry_after, &details)?,
        },
        (429, "rate_limited", Some("open_deposit_limit")) => Refusal::OpenDepositLimit,
        (429, "ceiling_exceeded", _) => Refusal::CeilingExceeded {
            retry_after_ms: delay(retry_after, &details)?,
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
            Self::CancellationCommitted | Self::MachineState => {
                matches!(mutation, Mutation::Extend | Mutation::Delete)
            }
            Self::AccountUnavailable | Self::OfferUnavailable | Self::OrderingUnsupported => {
                mutation == Mutation::Create
            }
            Self::ExtensionUnsupported => mutation == Mutation::Extend,
            Self::OpenDepositLimit => mutation == Mutation::Deposit,
            Self::RateLimited { retry_after_ms } | Self::CeilingExceeded { retry_after_ms } => {
                retry_after_ms != 0 && bounded(retry_after_ms)
            }
            Self::InvalidRequest | Self::Suspended => true,
        }
    }
}

use serde_json::{Value, json};
use zeroize::Zeroizing;

pub(crate) fn safe_id(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => byte == b'-',
            _ => matches!(byte, b'0'..=b'9' | b'a'..=b'f'),
        })
}

pub(crate) fn label(value: &str) -> bool {
    !matches!(value, "." | "..")
        && (1..=128).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
}

fn token(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|tail| {
        tail.len() == 64 && tail.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

#[derive(Serialize, Deserialize)]
#[serde(transparent)]
pub(crate) struct SpendingToken(pub(crate) crate::poc::credit::SecretText);

pub(crate) struct RecoveryToken(Zeroizing<String>);

impl SpendingToken {
    pub(crate) fn parse(input: &str) -> Option<Self> {
        token(input, "pvd_s_")
            .then(|| Self(crate::poc::credit::SecretText(Zeroizing::new(input.into()))))
    }

    pub(crate) fn text(&self) -> &str {
        &self.0.0
    }
}

impl RecoveryToken {
    pub(crate) fn parse(input: &str) -> Option<Self> {
        token(input, "pvd_r_").then(|| Self(Zeroizing::new(input.into())))
    }

    pub(crate) fn text(&self) -> &str {
        &self.0
    }
}

pub(crate) struct WireReply {
    pub status: u16,
    pub retry_after: Option<String>,
    pub received_at_ms: u64,
    pub body: Zeroizing<Vec<u8>>,
}

#[allow(async_fn_in_trait)]
pub(crate) trait Transport {
    /// Exactly one exchange. Paths and methods are selected by the adapter.
    async fn exchange(
        &mut self,
        origin: &str,
        path: &str,
        body: Option<&str>,
        bearer: Option<&str>,
        key: Option<&str>,
    ) -> Option<WireReply>;
}

pub(crate) fn read_reply(body: &[u8]) -> Option<Value> {
    if body.len() > RESPONSE_LIMIT {
        return None;
    }
    crate::store::check_unique_json(body)?;
    serde_json::from_slice(body).ok()
}

pub(crate) fn number(value: &Value) -> Option<u64> {
    value.as_u64().filter(|&value| bounded(value))
}

fn string(value: &Value, maximum: usize) -> Option<&str> {
    value.as_str().filter(|text| {
        !text.is_empty() && text.len() <= maximum && !text.chars().any(char::is_control)
    })
}

pub(crate) fn id(value: &Value) -> Option<&str> {
    value.as_str().filter(|value| safe_id(value))
}

fn time(value: &Value) -> Option<&str> {
    let value = value.as_str()?;
    super::timestamp(value).ok()?;
    Some(value)
}

fn optional<'a, T>(
    value: &'a Value,
    read: impl FnOnce(&'a Value) -> Option<T>,
) -> Option<Option<T>> {
    if value.is_null() {
        Some(None)
    } else {
        read(value).map(Some)
    }
}

pub(crate) fn deposit_view(value: &Value, expected: Option<&str>) -> Option<Value> {
    let deposit = id(&value["id"])?;
    if expected.is_some_and(|expected| deposit != expected) || value.get("onchain")? != &Value::Null
    {
        return None;
    }
    let ln = &value["lightning"];
    let invoice = string(&ln["invoice"], 4096)?;
    let requested = number(&value["requested_sats"])?;
    let credited = if expected.is_some() {
        number(&value["credited_sats"])?
    } else {
        0
    };
    Some(json!({
        "id": deposit, "expires_at": time(&value["expires_at"])?,
        "requested_sats": requested, "credited_sats": credited,
        "activation_minimum_sats": number(&value["activation_minimum_sats"])?,
        "expired": expected.is_some() && value["expired"].as_bool()?,
        "gate": if value["gate"] == "solvency" { Some("solvency") } else { None },
        "lightning": {"invoice": invoice, "floor_sats": number(&ln["floor_sats"])?,
            "enforced": ln["enforced"].as_bool()?, "cancelled": ln["cancelled"] == true},
        "onchain": null, "test_only": value["test_only"] == true
            || value["disclosures"].as_array().is_some_and(|list| list.iter().any(|item| item["code"] == "test_only"))
    }))
}

pub(crate) fn balance_view(value: &Value) -> Option<Value> {
    let available = number(&value["available_sats"])?;
    let balance = number(&value["balance_sats"])?;
    let committed = number(&value["committed_sats"])?;
    if balance.checked_sub(committed)? != available {
        return None;
    }
    Some(json!({"available_sats": available, "balance_sats": balance, "committed_sats": committed}))
}

/// How far this device's clock may be from the provider's when a server is ordered.
const CLOCK_LIMIT_SECONDS: u64 = 120;

pub(crate) fn offers_view(value: &Value, provider: &str) -> Option<Value> {
    let offers = value["offers"].as_array()?;
    if offers.len() > 128 {
        return None;
    }
    let mut out = Vec::with_capacity(offers.len());
    for offer in offers {
        let name = string(&offer["name"], 160)?;
        let offer_id = offer["id"].as_str().filter(|s| label(s))?;
        if offer["provider_account"] != provider {
            return None;
        }
        let regions = offer["regions"].as_array()?;
        if regions.is_empty()
            || regions.len() > 32
            || regions.iter().any(|r| !r.as_str().is_some_and(label))
        {
            return None;
        }
        let price = &offer["recurring_price"];
        let period = price["period"]
            .as_str()
            .filter(|p| matches!(*p, "hour" | "month"))?;
        let currency = optional(&offer["currency"], |v| v.as_str().filter(|s| label(s)))?;
        let architecture = match offer["architecture"].as_str() {
            Some(a @ ("x86_64" | "aarch64")) => Some(a),
            _ => None,
        };
        let mut view = json!({"id":offer_id,"name":name,"regions":regions,"provider_account":provider,
            "image":optional(&offer["image"], |v| v.as_str().filter(|s| label(s)))?,
            "architecture":architecture,"currency":currency,
            "recurring_price":{"amount_sats":number(&price["amount_sats"])?,"period":period},
            "setup_fee_sats":number(&offer["setup_fee_sats"])?,
            "first_unit_sats":number(&offer["first_unit_sats"])?,
            "billing_unit_seconds":number(&offer["billing_unit_seconds"])?,
            "min_runway_seconds":number(&offer["min_runway_seconds"])?,
            "traffic_bound":traffic_bound(&offer["traffic_bound"]),
            "sold_out":offer["sold_out"] == true});
        // Only a dedicated server carries the mark: an approval saved without it stays comparable.
        // An approval passes here a second time, as the view made before: that one has no kind.
        if offer["kind"] == "bare_metal" || offer["kind"].is_null() && offer["dedicated"] == true {
            // Without this time, or with too long a one, its server could not be used in the end.
            let ready = number(&offer["min_ready_seconds"]).filter(|seconds| {
                crate::store::host_certificate::longest_ready().is_some_and(|most| *seconds <= most)
            });
            let Some(ready) = ready else { continue };
            view["dedicated"] = json!(true);
            view["min_ready_seconds"] = json!(ready);
        }
        if let Some(size) = offer["size"].as_object() {
            view["size"] = json!({
                "cpus": number(&size["cpus"]), "cpus_shared": size.get("cpus_shared").and_then(Value::as_bool),
                "memory_gb": number(&size["memory_gb"]), "disk_gb": number(&size["disk_gb"])
            });
        } else if offer.get("size") == Some(&Value::Null) {
            view["size"] = Value::Null;
        }
        out.push(view);
    }
    let mut view = json!({"offers":out});
    // The provider's clock, which older ones do not say. The time for the first connection runs on this
    // device's clock and the server's on the provider's, so nothing is ordered when they are far apart.
    if let Some(at) = optional(&value["now"], time)? {
        let there = super::timestamp(at).ok()?;
        let here = crate::store::host_certificate::now().ok()?;
        if there.abs_diff(here) > CLOCK_LIMIT_SECONDS {
            view["clock_wrong"] = json!(at);
        }
    }
    Some(view)
}

fn traffic_bound(value: &Value) -> Value {
    if value.is_null() || value == "unlimited" {
        return value.clone();
    }
    if let Some(fields) = value.as_object()
        && fields.len() == 1
    {
        for key in ["limit_bytes", "throttled_no_overage_gb"] {
            if let Some(limit) = number(&value[key]) {
                return json!({key:limit});
            }
        }
    }
    json!("unknown")
}

/// Catalogue prices are estimates. The provider enforces the order's explicit cap.
pub(crate) fn quote(offer: &Value, seconds: u64, headroom_sats: u64) -> Option<Value> {
    if number(&json!(seconds))? < number(&offer["min_runway_seconds"])? {
        return None;
    }
    let unit = match offer["recurring_price"]["period"].as_str()? {
        "hour" => 3600,
        "month" => number(&offer["billing_unit_seconds"])?,
        _ => return None,
    };
    let duration = seconds.checked_add(number(&offer["min_runway_seconds"])?)?;
    let rate = number(&offer["recurring_price"]["amount_sats"])?;
    if unit == 0 {
        return None;
    }
    let usage =
        u64::try_from((u128::from(duration) * u128::from(rate)).div_ceil(u128::from(unit))).ok()?;
    let expected = usage
        .checked_add(number(&offer["setup_fee_sats"])?)?
        .checked_add(number(&offer["first_unit_sats"])?)?;
    let maximum = expected.checked_add(headroom_sats)?;
    (bounded(maximum) && maximum > 0)
        .then(|| json!({"expected_sats":expected,"maximum_sats":maximum}))
}

pub(crate) fn operation_view(
    value: &Value,
    expected: Option<&str>,
    allow_unknown: bool,
) -> Option<Value> {
    let operation = id(&value["id"])?;
    if expected.is_some_and(|expected| operation != expected) {
        return None;
    }
    let kind = value["kind"]
        .as_str()
        .filter(|kind| matches!(*kind, "create_machine" | "delete_machine"))?;
    let state = match value["status"].as_str()? {
        status @ ("queued" | "running" | "needs_reconciliation" | "succeeded" | "failed") => status,
        _ if allow_unknown => "unknown",
        _ => return None,
    };
    if state != "unknown" && value["terminal"].as_bool()? != matches!(state, "succeeded" | "failed")
    {
        return None;
    }
    if state == "failed" && value.get("machine_id").is_none() {
        return None;
    }
    let machine = optional(&value["machine_id"], id)?;
    // The provider still removes what it ordered, but it charges nothing and never names a machine for it.
    let late = kind == "create_machine"
        && value.get("machine_id") == Some(&Value::Null)
        && state != "succeeded"
        && value["error"]["details"]["reason"] == "not_ready_in_time";
    let state = if late { "failed" } else { state };
    if kind == "create_machine"
        && state == "succeeded"
        && (machine.is_none() || machine != id(&value["result"]["machine_id"]))
    {
        return None;
    }
    let error = &value["error"];
    let failure = if state != "failed" {
        None
    } else if late {
        Some("not_ready_in_time")
    } else if error["kind"] == "invalid_request" && error["details"]["sold_out"] == true {
        Some("sold_out")
    } else if error["kind"] == "conflict" && error["details"]["reason"] == "tenant_suspended" {
        Some("tenant_suspended")
    } else {
        Some("other")
    };
    Some(
        json!({"id":operation,"kind":kind,"status":state,"machine_id":machine,
        "tenant":id(&value["tenant"])?,"idempotency_key":id(&value["idempotency_key"])?,
        "committed_sats":optional(&value["committed_sats"], number)?,
        "poll_after_ms":number(&value["poll_after_ms"]),"failure":failure}),
    )
}

pub(crate) fn machine_view(value: &Value, expected: &str, allow_unknown: bool) -> Option<Value> {
    if id(&value["id"])? != expected {
        return None;
    }
    let state = match value["state"].as_str() {
        Some(
            s @ ("running"
            | "stopped"
            | "creating"
            | "cancellation_scheduled"
            | "deleted"
            | "failed"),
        ) => s,
        _ if allow_unknown => "unknown",
        _ => return None,
    };
    let provider = value["provider_account"].as_str().filter(|v| label(v));
    let region = value["region"].as_str().filter(|v| label(v));
    let committed = number(&value["committed_sats"]);
    if !allow_unknown && (provider.is_none() || region.is_none() || committed.is_none()) {
        return None;
    }
    let grace = if matches!(state, "running" | "stopped" | "unknown") && !value["grace"].is_null() {
        Some(json!({"ends_at":time(&value["grace"]["ends_at"])}))
    } else {
        None
    };
    let reason = match value["end_reason"].as_str() {
        Some(r @ ("customer" | "runway_over" | "rate_outage" | "traffic_limit" | "other")) => {
            Some(r)
        }
        _ if value.get("end_reason") == Some(&Value::Null) => None,
        _ => Some("unknown"),
    };
    let ips = value["public_ips"]
        .as_array()
        .filter(|addresses| addresses.len() <= 16)
        .map(|addresses| {
            addresses
                .iter()
                .filter_map(|addr| addr.as_str()?.parse::<std::net::IpAddr>().ok())
                .filter(|ip| !ip.is_unspecified() && !ip.is_multicast())
                .map(|ip| ip.to_string())
                .collect::<Vec<_>>()
        });
    let traffic = value["traffic"].is_object().then(|| {
        let traffic = &value["traffic"];
        json!({"limit_bytes":number(&traffic["limit_bytes"]),"used_bytes":number(&traffic["used_bytes"]),
            "observed_at":time(&traffic["observed_at"])})
    });
    let mut view = json!({"id":expected,"name":string(&value["name"],253),"state":state,"public_ips":ips,
        "provider_account":provider,"region":region,"committed_sats":committed,
        "runway_until":time(&value["runway_until"]),"grace":grace,"end_reason":reason,"traffic":traffic,
        "state_observed_at":time(&value["state_observed_at"])});
    // A deletion that takes effect later: until then the server is billed.
    if state == "cancellation_scheduled" {
        view["ends_at"] = json!(time(&value["effective_cancellation_date"]));
    }
    Some(view)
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
    fn provisiond_recognizes_account_offer_and_capability_refusals() {
        for (mutation, status, kind, details, expected) in [
            (
                Mutation::Create,
                409,
                "conflict",
                json!({"reason":"state"}),
                Refusal::AccountUnavailable,
            ),
            (
                Mutation::Create,
                400,
                "invalid_request",
                json!({"reason":"offer_not_sellable"}),
                Refusal::OfferUnavailable,
            ),
            (
                Mutation::Create,
                501,
                "unsupported",
                json!({"provider_account":"lab","capability":"create_virtual"}),
                Refusal::OrderingUnsupported,
            ),
            (
                Mutation::Extend,
                501,
                "unsupported",
                json!({"provider_account":null,"capability":"local_subset"}),
                Refusal::ExtensionUnsupported,
            ),
        ] {
            let reply =
                json!({"error":{"kind":kind,"message":"","retryable":false,"details":details}});
            assert_eq!(
                read_refusal(mutation, status, None, reply.to_string().as_bytes()),
                Some(expected)
            );
        }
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

#[cfg(test)]
#[test]
fn provisiond_reads_a_late_credit_and_ignores_extra_fields() {
    let id = "00000000-0000-4000-8000-000000000001";
    let body = format!(
        r#"{{"id":"{id}","onchain":null,"expires_at":"2027-01-01T00:00:00Z","expired":true,
        "lightning":{{"invoice":"lnbcrt1fixture","floor_sats":200,"enforced":true,"cancelled":false}},
        "credited_sats":200,"requested_sats":200,"activation_minimum_sats":200,"credits":[{{"amount_sats":200,"rail":"lightning","credited_at":"2027-01-01T00:00:01Z"}}],
        "new_field":"ignored"}}"#
    );
    let reply = read_reply(body.as_bytes()).unwrap();
    assert!(
        deposit_view(&reply, Some(id))
            .unwrap()
            .get("new_field")
            .is_none()
    );
    assert_eq!(
        deposit_view(&reply, Some(id)).unwrap()["credited_sats"],
        200
    );
    assert!(read_reply(br#"{"id":"one","id":"two"}"#).is_none());
}

#[cfg(test)]
#[test]
fn provisiond_in_progress_deposit_is_unresolved() {
    let reply = br#"{"error":{"kind":"rate_limited","message":"","retryable":true,"details":{"reason":"deposit_mint_in_progress","retry_after_ms":1000}}}"#;
    assert_eq!(read_refusal(Mutation::Deposit, 429, None, reply), None);
    assert_eq!(deposit_mint_delay(429, Some("2"), reply), Some(2000));
}

#[test]
fn provisiond_unknown_lifecycle_fields_preserve_the_rest_of_the_read() {
    let id = "00000000-0000-4000-8000-000000000008";
    let value = json!({
        "id":id, "provider_account":"lab", "region":"test", "state":"new_state",
        "public_ips":null, "committed_sats":null, "runway_until":null, "end_reason":42,
        "grace":{"ends_at":"2027-01-01T00:00:00Z"},
        "traffic":{"limit_bytes":4096,"used_bytes":null,"observed_at":null}
    });
    let view = machine_view(&value, id, true).unwrap();
    assert_eq!(view["state"], "unknown");
    assert_eq!(view["end_reason"], "unknown");
    assert_eq!(view["grace"]["ends_at"], "2027-01-01T00:00:00Z");
    assert_eq!(view["traffic"]["limit_bytes"], 4096);
    assert!(view["traffic"]["used_bytes"].is_null());
}
