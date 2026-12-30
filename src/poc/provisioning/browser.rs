//! Actual browser fetch of the exact absolute URL supplied by Purchase authority.
mod provisiond;
use super::*;
use crate::store::paid_pass::Route;
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use tokio::sync::Notify;
use wasm_bindgen::{JsCast, JsValue, closure::Closure, prelude::wasm_bindgen};
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroize;

/// What a relay pass action may carry. `route` is how the holder chose the relay, and `machines`
/// are the servers approved for registration on a replacement pass.
const PASS_FIELDS: [&str; 7] = [
    "url", "op", "terms", "machine", "renewal", "route", "machines",
];

/// Control messages never accept a caller-supplied destination. Registration reads
/// the address and origin of a completed, pinned handover from the unlocked vault.
#[wasm_bindgen]
pub async fn relay_pass_request(input: String) -> Result<String, JsValue> {
    let bad = "Invalid relay action.";
    let mut request: Value = serde_json::from_str(&input).map_err(|_| bad)?;
    let fields = request.as_object().ok_or(bad)?;
    if !fields.keys().all(|k| PASS_FIELDS.contains(&k.as_str())) {
        return Err(bad.into());
    }
    let terms = request["terms"].take();
    let text = |field: &str| request[field].as_str().map(String::from);
    let url = text("url").ok_or(bad)?;
    let op = text("op").ok_or(bad)?;
    let route = text("route").map(Route::try_from).transpose()?;
    let renewal = request["renewal"] == true;
    let mut machines = Vec::new();
    for machine in request["machines"].as_array().into_iter().flatten() {
        machines.push(machine.as_str().ok_or(bad)?.to_owned());
    }
    if !crate::poc::targets::paid_origin(&url) {
        return Err("Use a secure relay origin ending in a slash.".into());
    }
    let owner = crate::lifecycle::owner();
    let continuation = owner.continuation()?;
    let local = crate::worker::local();
    let mut local = local.lock().await;
    continuation.check()?;
    if local.dispatch_refusal().is_some() {
        return Err("Unlock before using a relay pass.".into());
    }
    let store = local.store().ok_or("Unlock before using a relay pass.")?;
    // Only the holder's own decisions are local. Relay evidence is journaled solely by
    // `relay_pass_settle`, from a reply it validates itself.
    let mut decided = None;
    let record = match (renewal, op.as_str()) {
        (true, "approve") => {
            decided = Some("approved");
            store.approve_pending_pass_hosts(&url, machines)?
        }
        (true, "cancel_renewal") => {
            decided = Some("cancelled");
            store.cancel_paid_pass_renewal(&url)?
        }
        (true, "discard_renewal") => {
            decided = Some("discarded");
            store.discard_full_replacement(&url)?
        }
        (_, "buy") => {
            let terms =
                serde_json::from_value(terms).map_err(|_| "Review the relay terms first.")?;
            if renewal {
                let route = route.ok_or("Choose the replacement relay route first.")?;
                store.stage_paid_pass_renewal(&url, &terms, route, machines)?
            } else {
                store.reserve_paid_pass(&url, &terms).await?;
                match route {
                    Some(route) => store.record_paid_pass_route(&url, route)?,
                    None => None,
                }
            }
        }
        _ => None,
    };
    store.commit_paid_pass(record).await?;
    if let Some(decided) = decided {
        return Ok(json!({"local": decided}).to_string());
    }
    let pass = if renewal {
        store.pending_for(&url).ok().map(|p| &p.pass)
    } else {
        store
            .active_paid_pass()
            .filter(|p| p.relay_locator.url == url)
    };
    if op == "status" && pass.is_none() {
        return Ok("{}".into());
    }
    let pass = pass.ok_or("No pass for this relay.")?;
    let mut named = None;
    let tag = match (renewal, op.as_str()) {
        (_, "buy") => json!(["pass", "buy", json!(pass.approved_terms).to_string()]),
        // A cutover needs the replacement's own status, fetched just now.
        (_, "status") | (true, "activate") => json!(["pass", "status"]),
        (false, "revoke") => json!(["pass", "revoke"]),
        (_, "record") => {
            let machine = text("machine").ok_or("No machine selected.")?;
            let target = if renewal {
                if !store.pending_for(&url)?.approved.contains(&machine) {
                    return Err(crate::store::paid_pass::UNAPPROVED.into());
                }
                store.paid_v2_target(&machine)?
            } else {
                store.paid_handover_target(&machine)?
            };
            let tag = json!(["pass", "record", target.host]);
            named = Some((machine, target.host.clone()));
            tag
        }
        _ => return Err("Unknown relay action.".into()),
    };
    continuation.check()?;
    let key = if renewal {
        store.pending_paid_pass_key()
    } else {
        store.relay_key()
    }
    .ok_or("Relay key unavailable.")?;
    let mut aux = [0u8; 32];
    getrandom::fill(&mut aux).map_err(|_| "Randomness unavailable.")?;
    let tags = json!([["relay", url], ["challenge", "pass-control-v1"], tag]);
    let event =
        crate::relay_auth::sign_event(&key.0, tags, (js_sys::Date::now() / 1000.0) as u64, &aux)?;
    if event["pubkey"] != pass.public_key {
        return Err("Unexpected relay identity.".into());
    }
    let body = event.to_string();
    let prepared = json!({"body":body,"terms":pass.approved_terms}).to_string();
    if renewal {
        ASKED.set(Some(Asked {
            body,
            op,
            target: named,
            identity: pass.identity.clone(),
            invoice: store.pending_for(&url)?.invoice_expires,
            url,
        }));
    }
    Ok(prepared)
}

#[wasm_bindgen]
pub fn relay_pass_reply(op: String, status: u16, input: String) -> Result<String, JsValue> {
    let result =
        parse_relay_pass_reply(&op, status, &input, (js_sys::Date::now() / 1000.0) as u64)?;
    Ok(result.to_string())
}

/// The last signed request about a replacement pass, which its reply is read against.
struct Asked {
    body: String,
    op: String,
    url: String,
    identity: crate::allocation::Identity,
    /// The server and address a registration named.
    target: Option<(String, String)>,
    /// The invoice expiry the vault knew.
    invoice: Option<u64>,
}

thread_local! {
    static ASKED: RefCell<Option<Asked>> = const {RefCell::new(None)};
}

/// Validates a relay reply for a replacement pass and journals what it proves before the page
/// sees it: an issued invoice, a replacement the relay has ended, a registration bound to the
/// replacement key and the server's address, or the fresh active status a cutover needs. A
/// refused registration is only remembered: it may show that a paid replacement is full.
/// `body` is the signed request the reply answers. Only the last one signed counts, so a late
/// reply to an earlier request proves nothing.
#[wasm_bindgen]
pub async fn relay_pass_settle(
    op: String,
    body: String,
    status: u16,
    reply: String,
) -> Result<String, JsValue> {
    let bad = "The relay response could not be verified.";
    let now = (js_sys::Date::now() / 1000.0) as u64;
    let expected = if op == "activate" { "status" } else { &op };
    let mut result = parse_relay_pass_reply(expected, status, &reply, now)?;
    // An unsigned terms answer is a quote, and an unavailable relay gives only its reason: neither
    // proves anything about the replacement.
    if body.is_empty() || result["status"] == "unavailable" {
        return Ok(result.to_string());
    }
    let asked = ASKED
        .take()
        .filter(|asked| asked.body == body && asked.op == op)
        .ok_or(bad)?;
    let owner = crate::lifecycle::owner();
    let continuation = owner.continuation()?;
    let local = crate::worker::local();
    let mut local = local.lock().await;
    continuation.check()?;
    if local.dispatch_refusal().is_some() {
        return Err("Unlock before using a relay pass.".into());
    }
    let store = local.store().ok_or("Unlock before using a relay pass.")?;
    let pass = &store.pending_for(&asked.url)?.pass;
    if pass.identity != asked.identity
        || (result["status"] == "pending" && result["terms"] != json!(pass.approved_terms))
    {
        return Err(bad.into());
    }
    let record = match (&asked.target, result["status"].as_str()) {
        (Some((_, address)), Some("refused")) => {
            store.refused_pending_pass_host(address);
            None
        }
        (Some((machine, address)), _) => {
            store.record_pending_pass_host(&asked.url, machine, address)?
        }
        (None, Some("active")) if op == "activate" => {
            let expires = result["expires"].as_u64().ok_or(bad)?;
            result = json!({"status": "activated"});
            store.activate_paid_pass_renewal(&asked.url, expires, now)?
        }
        _ => store.record_pending_pass_status(&asked.url, &result, asked.invoice)?,
    };
    store.commit_paid_pass(record).await?;
    Ok(result.to_string())
}

const UNKNOWN_MUTATION: &str = "Provider mutation outcome unknown or browser access unavailable; the saved intent is retained. Use read-only Refresh/Resume to reconcile or remain paused; never retry the mutation.";

thread_local! {
    static ACCOUNT: RefCell<Option<Account>> = const {RefCell::new(None)};
    static ACTIVE: Cell<bool> = const {Cell::new(false)};
    static PENDING: RefCell<Option<Rc<Pending>>> = const {RefCell::new(None)};
    static READINESS_CHECKED: RefCell<Option<(Value, u64, &'static str)>> = const {RefCell::new(None)};
    static VISIBLE: Cell<bool> = const {Cell::new(true)};
    static VISIBILITY: Cell<u64> = const {Cell::new(0)};
    static LAST: Cell<Option<f64>> = const {Cell::new(None)};
}
pub(crate) fn freeze() {
    PENDING.with_borrow(|p| {
        if let Some(p) = p {
            p.stop();
        }
    });
}
pub(crate) fn end() {
    freeze();
    provisiond::clear();
    ACCOUNT.with_borrow_mut(|a| *a = None);
}
pub(crate) fn restore(account: Option<&Account>) {
    ACCOUNT.with_borrow_mut(|a| *a = account.map(Account::copy));
}
pub(crate) fn key_is_set() -> bool {
    ACCOUNT.with_borrow(Option::is_some)
}
#[wasm_bindgen]
pub fn provider_key_is_set() -> bool {
    key_is_set()
}

#[wasm_bindgen]
pub fn provider_visibility(visible: bool) {
    if !visible {
        provisiond::clear();
    }
    if VISIBLE.replace(visible) != visible {
        VISIBILITY.set(VISIBILITY.get().wrapping_add(1));
    }
}

#[wasm_bindgen]
pub fn provider_action_delay() -> u32 {
    let Ok(now) = monotonic_ms() else {
        return 0;
    };
    LAST.get().map_or(0, |last| {
        if now < last {
            1000
        } else {
            (1000.0 - (now - last)).clamp(0.0, 1000.0).ceil() as u32
        }
    })
}

pub(crate) fn readiness_report(purchase: &Value) -> Value {
    let inactive = if !VISIBLE.get() {
        Some("the page is hidden")
    } else if !key_is_set() {
        Some("the provider key is missing")
    } else if crate::poc::inference::response_pending() {
        Some("a command response is pending")
    } else if crate::lifecycle::owner().ordinary().is_err() {
        Some("local lifecycle authority is unavailable")
    } else {
        None
    };
    let checked = READINESS_CHECKED.with_borrow(|saved| {
        saved
            .as_ref()
            .filter(|(identity, _, _)| identity == &purchase["identity"])
            .map(|(_, at, kind)| (at * 1000, *kind))
    });
    let now = (js_sys::Date::now() / 1000.0) as u64;
    json!({"checked_at":checked.map(|(at,_)|at),"kind":checked.map(|(_,kind)|kind).unwrap_or("checking"),"inactive":inactive,"expired":purchase["paid_at"].as_u64().is_some_and(|paid|now >= paid.saturating_add(readiness_wait_seconds()))})
}

#[cfg(feature = "tracer")]
#[wasm_bindgen]
pub fn test_provider_clear() {
    end();
}

struct Active;
impl Active {
    fn acquire() -> Result<Self, String> {
        if ACTIVE.replace(true) {
            return Err("Provisioning is already working; wait for its report.".into());
        }
        Ok(Self)
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        ACTIVE.set(false);
    }
}

#[wasm_bindgen]
pub async fn provider_configure(bytes: js_sys::Uint8Array, origin: String) -> String {
    if !cfg!(feature = "tracer") {
        bytes.fill(0, 0, bytes.length());
        return crate::worker::local()
            .lock()
            .await
            .report(Some(
                "Entering an existing provider account is unavailable.",
            ))
            .to_string();
    }
    let mut secret = Zeroizing::new(bytes.to_vec());
    bytes.fill(0, 0, bytes.length());
    let result = async {
        let _active = Active::acquire()?;
        if crate::poc::inference::response_pending() {return Err("Provider account entry refused: command response pending; retry after it completes.".into());}
        let continuation = crate::lifecycle::owner().continuation()?;
        let account = Account::parse(&secret)?;
        let local = crate::worker::local();
        let mut local = local.lock().await;
        continuation.check()?;
        if crate::poc::inference::response_pending() {return Err("Provider account entry refused: command response pending; retry after it completes.".into());}
        if local.dispatch_refusal().is_some() {
            return Err("Unlock before setting the provider account.".into());
        }
        let store = local
            .store()
            .ok_or("Unlock before setting the provider account.")?;
        store.procurement_configure(&account, &secret, &origin).await?;
        continuation.check()?;
        ACCOUNT.with_borrow_mut(|a| *a = Some(account));
        Ok::<(), String>(())
    }
    .await;
    secret.zeroize();
    crate::worker::local()
        .lock()
        .await
        .report(result.as_ref().err().map(String::as_str))
        .to_string()
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Catalogue,
    Select {
        choice: crate::store::provisioning::Choice,
    },
    Approve {
        approval: crate::store::provisioning::Approval,
        selection: Selection,
    },
    Resume,
    RecoveryCheck,
    PaymentCheck,
    ReadinessCheck,
    EmailCheck,
    EmailSend {
        email: String,
    },
    EmailReissue,
    Close,
    Stop {
        stage: crate::store::provisioning::StopStage,
    },
    Choose {
        vm_id: super::ProviderId,
    },
    InitialInvoice {
        billing: crate::store::provisioning::Billing,
    },
    /// Reads a restored rental's host keys again (`STA-16`).
    VerifyHostKeys {
        machine: String,
    },
}

#[wasm_bindgen]
pub async fn provider_request(request: String) -> String {
    let request = Zeroizing::new(request);
    provider_request_inner(&request, None).await
}

enum ProviderReply {
    Report(Option<Value>),
    Recovery(String),
}

async fn provider_request_inner(request: &str, recovery_generation: Option<u64>) -> String {
    let owner = crate::lifecycle::owner();
    let current = || recovery_generation.is_none_or(|generation| owner.generation() == generation);
    if !current() {
        return String::new();
    }
    let result = async {
        let _active = Active::acquire()?;
        if crate::poc::inference::response_pending() {
            return Err(
                "Provider reads refused: command response pending; retry after it completes."
                    .into(),
            );
        }
        // Each action remains bounded and paced.
        let now = monotonic_ms()?;
        if LAST.get().is_some_and(|last| now < last || now - last < 1000.0) {
            return Err("Provider reads paused briefly; Refresh after one second.".into());
        }
        LAST.set(Some(now));
        let continuation = owner.continuation()?;
        let action: Action =
            serde_json::from_str(request).map_err(|_| "Invalid provisioning request.")?;
        let local = crate::worker::local();
        let mut local = local.lock().await;
        if !current() {
            return Ok(ProviderReply::Recovery(String::new()));
        }
        continuation.check()?;
        if crate::poc::inference::response_pending() {
            return Err(
                "Provider reads refused: command response pending; retry after it completes."
                    .into(),
            );
        }
        if local.dispatch_refusal().is_some() {
            return Err("Unlock before provisioning.".into());
        }
        let store = local.store().ok_or("Unlock before provisioning.")?;
        if let Action::Approve { approval, .. } = &action {
            store.check_approval_scope(approval)?;
        }
        let automatic = matches!(action, Action::ReadinessCheck | Action::EmailCheck | Action::RecoveryCheck);
        let read_only = matches!(action, Action::RecoveryCheck);
        let eligible = if matches!(action, Action::EmailCheck) {
            store.procurement_email_eligible()
        } else if read_only {
            store.procurement_recovery_eligible()
        } else {
            store.procurement_readiness_eligible()
        };
        if automatic && (!VISIBLE.get() || !key_is_set() || !eligible) {
            return Ok(if recovery_generation.is_some() {
                ProviderReply::Recovery(String::new())
            } else {
                ProviderReply::Report(None)
            });
        }
        let rental = if let Action::VerifyHostKeys { machine } = &action {
            // A new account never rented a restored server.
            Some(store.rented_from(machine).ok_or(REFUSED)?)
        } else {
            if !automatic { store.provider_generate().await?; }
            None
        };
        continuation.check()?;
        let (vendor, origin) = rental.as_ref().map_or_else(
            || store.procurement_scope(),
            |saved| (saved.provider, saved.origin.as_str()),
        );
        let account = store.provider_account_for(vendor, origin).ok_or(
            if rental.is_some() { crate::store::provisioning::OTHER_ACCOUNT }
            else { "Provider account unavailable." },
        )?;
        restore(Some(account));
        let mut api = Browser {
            vendor,
            origin: origin.into(),
            account: account.copy(),
            continuation,
            automatic_visibility: automatic.then(|| VISIBILITY.get()),
            read_only,
            started: now,
            requests: 0,
            response_status: 0,
        };
        api.current()?;
        let observe_readiness = matches!(action, Action::ReadinessCheck | Action::Resume | Action::RecoveryCheck | Action::InitialInvoice { .. });
        let identity = store.procurement_identity();
        let before = recovery_generation.map(|_| store.procurement_recovery_publication());
        let result = match action {
            Action::Catalogue => store.procurement_catalogue(&mut api).await.map(Some),
            Action::Select { choice } => store
                .procurement_select(&mut api, choice)
                .await
                .map(|_| None),
            Action::Approve { approval, selection } => {
                if !store.procurement_review_selection().is_some_and(|current| api.vendor.same_terms(current, &selection)) {
                    return Err("The displayed configuration is stale or missing; review the current selection and approve it again.".into());
                }
                let fresh = matches!(store.procurement_current_view()["phase"].as_str(), None | Some("handed_off"));
                store.procurement_approve(&mut api, approval).await?;
                if fresh {
                    // Give ordering its own budget without renewing lifecycle authority.
                    api.started = monotonic_ms()?;
                    api.requests = 0;
                    api.response_status = 0;
                    store.procurement_resume(&mut api, false).await.map(|_| None)
                } else {
                    Ok(None)
                }
            }
            Action::ReadinessCheck => store.procurement_readiness_check(&mut api).await.map(|_| None),
            Action::EmailCheck => store.procurement_resume(&mut api, false).await.map(|_| None),
            Action::EmailSend { email } => store.procurement_email_send(&mut api, Some(email)).await.map(|_| None),
            Action::EmailReissue => store.procurement_email_send(&mut api, None).await.map(|_| None),
            Action::PaymentCheck => store.procurement_payment_check(&mut api).await.map(|_| None),
            Action::Close => store.procurement_close(&mut api).await.map(|_| None),
            Action::Stop { stage } => store.procurement_stop(&mut api, stage).await.map(|_| None),
            Action::Choose { vm_id } => store.procurement_choose(&mut api, vm_id).await.map(|_| None),
            Action::Resume => store
                .procurement_resume(&mut api, false)
                .await
                .map(|_| None),
            Action::RecoveryCheck => store.procurement_recovery_check(&mut api).await.map(|_| None),
            Action::InitialInvoice { billing } => {
                if store.procurement_billing() != Some(&billing) {
                    return Err("The displayed initial quote is stale or missing; review the saved quote and approve it again.".into());
                }
                store.procurement_resume(&mut api, true).await.map(|_| None)
            }
            Action::VerifyHostKeys { machine } => {
                store.procurement_verify_host_keys(&mut api, machine).await.map(|_| None)
            }
        };
        if observe_readiness && api.requests > 0 && api.current().is_ok() && store.procurement_readiness_eligible() && store.procurement_identity() == identity {
            let outcome = result.as_ref().map(|_| ()).map_err(Clone::clone);
            READINESS_CHECKED.with_borrow_mut(|saved| *saved = Some((identity, api.now(), api.vendor.readiness_kind(&outcome))));
        }
        if let Some(before) = before {
            let outcome = result.map(|_| ());
            return Ok(ProviderReply::Recovery(local.report_after_purchase_recovery(before, outcome, &api.continuation)));
        }
        result.map(ProviderReply::Report)
    }
    .await;
    let result = match result {
        Ok(ProviderReply::Recovery(encoded)) => return encoded,
        Ok(ProviderReply::Report(catalogue)) => Ok(catalogue),
        Err(error) => Err(error),
    };
    let local = crate::worker::local();
    let local = local.lock().await;
    if !current() {
        return String::new();
    }
    let mut report = local.report(result.as_ref().err().map(String::as_str));
    if let Ok(Some(catalogue)) = result {
        report["provider_catalogue"] = catalogue;
    }
    local.encode_report(report)
}

/// After unlock, "Check the order again" started by the page where that press only reads.
/// An empty answer means no report is owed. The read may have run and started the action floor.
#[wasm_bindgen]
pub async fn provider_recovery_check(generation: u64) -> String {
    if crate::lifecycle::owner().generation() != generation
        || !VISIBLE.get()
        || !key_is_set()
        || ACTIVE.get()
        || crate::poc::inference::response_pending()
        || provider_action_delay() > 0
    {
        return String::new();
    }
    let eligible = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        local.dispatch_refusal().is_none()
            && local
                .store()
                .is_some_and(|store| store.procurement_recovery_eligible())
    };
    if !eligible {
        return String::new();
    }
    provider_request_inner(r#"{"action":"recovery_check"}"#, Some(generation)).await
}

struct Pending {
    controller: web_sys::AbortController,
    stopped: Cell<bool>,
    notify: Notify,
}
impl Pending {
    fn stop(&self) {
        self.stopped.set(true);
        self.controller.abort();
        self.notify.notify_waiters();
    }
}
struct Wait {
    pending: Rc<Pending>,
    worker: web_sys::WorkerGlobalScope,
    timer: i32,
    _callback: Closure<dyn FnMut()>,
}
impl Drop for Wait {
    fn drop(&mut self) {
        self.pending.stop();
        self.worker.clear_timeout_with_handle(self.timer);
        PENDING.with_borrow_mut(|p| {
            if p.as_ref()
                .is_some_and(|active| Rc::ptr_eq(active, &self.pending))
            {
                *p = None;
            }
        });
    }
}

struct Browser {
    vendor: Vendor,
    origin: String,
    automatic_visibility: Option<u64>,
    /// The check started after unlock: any provider write is refused before it is sent.
    read_only: bool,
    account: Account,
    continuation: crate::lifecycle::Continuation,
    started: f64,
    requests: u8,
    response_status: u16,
}
impl Browser {
    fn remaining_ms(&self) -> Result<f64, String> {
        let elapsed = monotonic_ms()? - self.started;
        if elapsed < 0.0 {
            return Err(INCOMPLETE.into());
        }
        if elapsed >= 60000.0 {
            return Err(
                "Provider work paused at the local time bound; Refresh the saved purchase.".into(),
            );
        }
        Ok(60000.0 - elapsed)
    }
}
impl Api for Browser {
    fn check_provider(&self, vendor: Vendor, origin: &str) -> Result<(), String> {
        if self.vendor != vendor || self.origin != origin {
            return Err(REFUSED.into());
        }
        Ok(())
    }
    fn response_status(&self) -> u16 {
        self.response_status
    }
    fn account(&self) -> String {
        self.account.public()
    }
    fn now(&self) -> u64 {
        (js_sys::Date::now() / 1000.0) as u64
    }
    fn now_millis(&self) -> u64 {
        js_sys::Date::now() as u64
    }
    fn current(&self) -> Result<(), String> {
        self.continuation.check()?;
        if self
            .automatic_visibility
            .is_some_and(|epoch| !VISIBLE.get() || VISIBILITY.get() != epoch)
        {
            return Err("Readiness reads are not running while the page is hidden.".into());
        }
        self.remaining_ms()?;
        if ACCOUNT.with_borrow(|a| {
            a.as_ref()
                .is_none_or(|a| a.vendor() != self.vendor || a.public() != self.account.public())
        }) {
            return Err(INCOMPLETE.into());
        }
        Ok(())
    }
    async fn request(
        &mut self,
        method: &str,
        url: &str,
        body: Option<Value>,
    ) -> Result<Value, ReadError> {
        // A request that never starts carries no answer.
        self.response_status = 0;
        #[cfg(feature = "tracer")]
        crate::local_network::check(url)?;
        self.current()?;
        if self.read_only && method != "GET" {
            return Err(REFUSED.into());
        }
        self.requests += 1;
        if self.requests > 16 {
            return Err("Provider work paused at the local read bound; Refresh later.".into());
        }
        if !self
            .vendor
            .request_method_allowed(&self.origin, method, url)
        {
            return Err(REFUSED.into());
        }
        let pending = Rc::new(Pending {
            controller: web_sys::AbortController::new().map_err(|_| INCOMPLETE)?,
            stopped: Cell::new(false),
            notify: Notify::new(),
        });
        let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let weak = Rc::downgrade(&pending);
        let callback = Closure::<dyn FnMut()>::new(move || {
            if let Some(p) = weak.upgrade() {
                p.stop();
            }
        });
        let timer = worker
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                callback.as_ref().unchecked_ref(),
                // The same timer cancels pending headers and body reads before the
                // explicit action can consume another full exchange budget.
                self.remaining_ms()?.min(15000.0).ceil() as i32,
            )
            .map_err(|_| INCOMPLETE)?;
        PENDING.with_borrow_mut(|p| *p = Some(pending.clone()));
        let registration = Wait {
            pending: pending.clone(),
            worker: worker.clone(),
            timer,
            _callback: callback,
        };
        let cancelled = pending.notify.notified();
        let body = body.map(|b| Zeroizing::new(b.to_string()));
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| REFUSED)?;
        let auth = self.vendor.authorization(
            &self.account,
            url,
            method,
            body.as_ref().map(|b| b.as_bytes()),
            self.now(),
            &nonce,
        )?;
        let init = web_sys::RequestInit::new();
        init.set_method(method);
        init.set_mode(web_sys::RequestMode::Cors);
        init.set_credentials(web_sys::RequestCredentials::Omit);
        init.set_cache(web_sys::RequestCache::NoStore);
        init.set_redirect(web_sys::RequestRedirect::Error);
        init.set_signal(Some(&pending.controller.signal()));
        let headers = web_sys::Headers::new().map_err(|_| INCOMPLETE)?;
        headers
            .set("Authorization", &auth)
            .map_err(|_| INCOMPLETE)?;
        if body.is_some() {
            headers
                .set("Content-Type", "application/json")
                .map_err(|_| INCOMPLETE)?;
        }
        init.set_headers(&headers);
        if let Some(body) = &body {
            init.set_body(&JsValue::from_str(body));
        }
        let request =
            web_sys::Request::new_with_str_and_init(url, &init).map_err(|_| INCOMPLETE)?;
        let _ = headers.delete("Authorization");
        self.current()?;
        let policy = self.vendor.request_policy(method, url);
        let mutation = policy.mutation;
        let email_refusal = policy.email_refusal;
        let exchange = async {
            let response: web_sys::Response = JsFuture::from(worker.fetch_with_request(&request))
                .await
                .map_err(|_| INCOMPLETE)?
                .dyn_into()
                .map_err(|_| INCOMPLETE)?;
            self.current()?;
            let status = response.status();
            self.response_status = status;
            let refused = || {
                ReadError::from(if mutation {
                    UNKNOWN_MUTATION
                } else {
                    READ_REFUSED
                })
            };
            if !(200..300).contains(&status)
                && !(status == 404 && policy.missing_read && !mutation)
                && !(status == 403 && email_refusal)
            {
                return Err(refused());
            }
            let stream = js_sys::Reflect::get(&response, &"body".into()).map_err(|_| INCOMPLETE)?;
            let reader = function(&stream, "getReader")?
                .call0(&stream)
                .map_err(|_| INCOMPLETE)?;
            let read = function(&reader, "read")?;
            let mut output = Zeroizing::new(Vec::new());
            loop {
                let promise: js_sys::Promise = read
                    .call0(&reader)
                    .map_err(|_| INCOMPLETE)?
                    .dyn_into()
                    .map_err(|_| INCOMPLETE)?;
                let chunk = JsFuture::from(promise).await.map_err(|_| INCOMPLETE)?;
                self.current()?;
                if pending.stopped.get() {
                    return Err(INCOMPLETE.into());
                }
                if js_sys::Reflect::get(&chunk, &"done".into())
                    .map_err(|_| INCOMPLETE)?
                    .as_bool()
                    == Some(true)
                {
                    break;
                }
                let bytes = js_sys::Uint8Array::new(
                    &js_sys::Reflect::get(&chunk, &"value".into()).map_err(|_| INCOMPLETE)?,
                );
                let size = bytes.length() as usize;
                if output.len().saturating_add(size) > BODY_LIMIT {
                    bytes.fill(0, 0, bytes.length());
                    return Err(if status == 404 {
                        refused()
                    } else {
                        "Provider response exceeded the local body bound.".into()
                    });
                }
                output.extend_from_slice(&bytes.to_vec());
                bytes.fill(0, 0, bytes.length());
            }
            if status == 404 {
                return Err(
                    if self.vendor.decoded_missing(method, url, status, &output) {
                        ReadError::NotFound
                    } else {
                        refused()
                    },
                );
            }
            if status == 403 {
                return Err(
                    if self
                        .vendor
                        .decoded_email_required(method, url, status, &output)
                    {
                        ReadError::EmailRequired
                    } else {
                        refused()
                    },
                );
            }
            let data = self.vendor.decode_response(&output)?;
            self.current()?;
            Ok(data)
        };
        let result: Result<Value, ReadError> =
            match futures_util::future::select(Box::pin(exchange), Box::pin(cancelled)).await {
                futures_util::future::Either::Left((result, _)) => result,
                _ => Err(INCOMPLETE.into()),
            };
        drop(registration);
        result.map_err(|error| {
            if mutation && error != ReadError::EmailRequired {
                UNKNOWN_MUTATION.into()
            } else if self.response_status == 404
                && policy.missing_read
                && error != ReadError::NotFound
            {
                READ_REFUSED.into()
            } else {
                error
            }
        })
    }
}
fn monotonic_ms() -> Result<f64, String> {
    let performance =
        js_sys::Reflect::get(&js_sys::global(), &"performance".into()).map_err(|_| INCOMPLETE)?;
    function(&performance, "now")?
        .call0(&performance)
        .ok()
        .and_then(|v| v.as_f64())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .ok_or_else(|| INCOMPLETE.into())
}
fn function(value: &JsValue, name: &str) -> Result<js_sys::Function, String> {
    js_sys::Reflect::get(value, &name.into())
        .ok()
        .and_then(|v| v.dyn_into().ok())
        .ok_or_else(|| INCOMPLETE.into())
}
