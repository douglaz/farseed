//! Actual browser fetch of the exact absolute URL supplied by Purchase authority.
use super::*;
use serde_json::json;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use tokio::sync::Notify;
use wasm_bindgen::{JsCast, JsValue, closure::Closure, prelude::wasm_bindgen};
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PassRequest {
    url: String,
    op: String,
    terms: Option<crate::allocation::PaidTerms>,
    machine: Option<String>,
    #[serde(default)]
    renewal: bool,
    /// How the holder chose the relay: recorded with a new pass, and with a replacement.
    #[serde(default)]
    route: Option<crate::store::paid_pass::Route>,
    /// The servers the holder approved registering on a replacement pass.
    #[serde(default)]
    machines: Option<std::collections::BTreeSet<String>>,
}

/// Control messages never accept a caller-supplied destination. Registration reads
/// the address and origin of a completed, pinned handover from the unlocked vault.
#[wasm_bindgen]
pub async fn relay_pass_request(input: String) -> Result<String, JsValue> {
    let request: PassRequest = serde_json::from_str(&input).map_err(|_| "Invalid relay action.")?;
    let url = request.url;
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
    if request.renewal {
        match request.op.as_str() {
            "approve" => {
                let machines = request.machines.ok_or("No servers approved.")?;
                store.approve_pending_pass_hosts(&url, machines).await?;
                return Ok(json!({"local": "approved"}).to_string());
            }
            "cancel_renewal" => {
                store.cancel_paid_pass_renewal().await?;
                return Ok(json!({"local": "cancelled"}).to_string());
            }
            _ => {}
        }
    }
    let tag = match (request.renewal, request.op.as_str()) {
        (false, "buy") => {
            let terms = request.terms.ok_or("Review the relay terms first.")?;
            store.reserve_paid_pass(&url, &terms).await?;
            if let Some(route) = request.route {
                store.record_paid_pass_route(&url, route).await?;
            }
            json!(["pass", "buy", json!(terms).to_string()])
        }
        (true, "buy") => {
            let terms = request.terms.ok_or("Review the relay terms first.")?;
            let route = request
                .route
                .ok_or("Choose the replacement relay route first.")?;
            let machines = request
                .machines
                .ok_or("Approve the affected servers first.")?;
            store
                .stage_paid_pass_renewal(&url, &terms, route, machines)
                .await?;
            json!(["pass", "buy", json!(terms).to_string()])
        }
        // A cutover needs the replacement's own status, fetched just now.
        (true, "activate") => json!(["pass", "status"]),
        (false, "status")
            if store
                .allocation()
                .paid_pass
                .as_ref()
                .is_none_or(|p| p.relay_locator.url != url) =>
        {
            return Ok("{}".into());
        }
        (true, "status")
            if store
                .pending_paid_pass()
                .is_none_or(|p| p.pass.relay_locator.url != url) =>
        {
            return Ok("{}".into());
        }
        (_, "status") => json!(["pass", "status"]),
        (false, "revoke") => json!(["pass", "revoke"]),
        (false, "record") => {
            let machine = request.machine.ok_or("No machine selected.")?;
            let target = store
                .poc_target(&machine)
                .filter(|t| t.profile == "paid-v2" && t.relay == url)
                .ok_or("No paid handover.")?;
            let purchase = store.procurement_current_view();
            if purchase["phase"] != "handed_off"
                || purchase["machine"] != machine
                || purchase["target"] != json!(target)
            {
                return Err("No confirmed handover.".into());
            }
            json!(["pass", "record", target.host])
        }
        (true, "record") => {
            let machine = request.machine.ok_or("No machine selected.")?;
            let active_url = store
                .allocation()
                .paid_pass
                .as_ref()
                .map(|p| p.relay_locator.url.as_str())
                .ok_or("No saved relay pass.")?;
            let target = store
                .poc_target(&machine)
                .filter(|t| t.profile == "paid-v2" && t.relay == active_url)
                .ok_or("Server does not use the active paid relay pass.")?;
            if !store
                .pending_paid_pass()
                .is_some_and(|p| p.approved.contains(&machine))
            {
                return Err("Approve this server for the replacement relay pass first.".into());
            }
            json!(["pass", "record", target.host])
        }
        _ => return Err("Unknown relay action.".into()),
    };
    continuation.check()?;
    let (pass, key) = if request.renewal {
        let pending = store
            .pending_paid_pass()
            .filter(|p| p.pass.relay_locator.url == url)
            .ok_or("No pending pass renewal for this relay.")?;
        let key = store
            .pending_paid_pass_key()
            .ok_or("Pending relay key unavailable.")?;
        (&pending.pass, key)
    } else {
        let pass = store
            .allocation()
            .paid_pass
            .as_ref()
            .filter(|p| p.relay_locator.url == url)
            .ok_or("No pass for this relay.")?;
        let key = store.relay_key().ok_or("Relay key unavailable.")?;
        (pass.as_ref(), key)
    };
    let mut aux = [0u8; 32];
    getrandom::fill(&mut aux).map_err(|_| "Randomness unavailable.")?;
    let tags = json!([["relay", url], ["challenge", "pass-control-v1"], tag]);
    let event =
        crate::relay_auth::sign_event(&key.0, tags, (js_sys::Date::now() / 1000.0) as u64, &aux)?;
    if event["pubkey"] != pass.public_key {
        return Err("Unexpected relay identity.".into());
    }
    if request.renewal {
        let known = store.pending_paid_pass().and_then(|p| p.invoice_expires);
        RENEWAL_ASKED.set(Some((event["id"].clone(), known)));
    }
    Ok(json!({"body":event.to_string(),"terms":pass.approved_terms}).to_string())
}

#[wasm_bindgen]
pub fn relay_pass_reply(op: String, status: u16, input: String) -> Result<String, JsValue> {
    let result =
        parse_relay_pass_reply(&op, status, &input, (js_sys::Date::now() / 1000.0) as u64)?;
    Ok(result.to_string())
}

thread_local! {
    /// The last signed replacement request and the invoice expiry the vault knew when signing it.
    static RENEWAL_ASKED: RefCell<Option<(Value, Option<u64>)>> = const {RefCell::new(None)};
}

/// Validates a relay reply for a replacement pass and journals what it proves before the page
/// sees it: an issued invoice, a replacement the relay has ended, a registration bound to the
/// replacement key and the server's address, or the fresh active status a cutover needs.
/// `body` is the signed request the reply answers.
#[wasm_bindgen]
pub async fn relay_pass_settle(
    input: String,
    body: String,
    status: u16,
    reply: String,
) -> Result<String, JsValue> {
    let bad = "The relay response could not be verified.";
    let request: PassRequest = serde_json::from_str(&input).map_err(|_| "Invalid relay action.")?;
    if !request.renewal {
        return Err("Invalid relay action.".into());
    }
    let url = request.url;
    let op = request.op.as_str();
    let now = (js_sys::Date::now() / 1000.0) as u64;
    let result = parse_relay_pass_reply(
        if op == "activate" { "status" } else { op },
        status,
        &reply,
        now,
    )?;
    // An unsigned terms answer is a quote: it proves nothing about the replacement.
    if body.is_empty() {
        return Ok(result.to_string());
    }
    let signed: Value = serde_json::from_str(&body).map_err(|_| bad)?;
    let tags = signed["tags"].as_array().ok_or(bad)?;
    let tag = |name: &str| {
        tags.iter()
            .filter_map(Value::as_array)
            .find(|tag| tag.first().and_then(Value::as_str) == Some(name))
    };
    if tag("relay").and_then(|t| t.get(1)).and_then(Value::as_str) != Some(url.as_str()) {
        return Err(bad.into());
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
    let pending = store
        .pending_paid_pass()
        .filter(|p| p.pass.relay_locator.url == url)
        .ok_or("No pending pass renewal for this relay.")?;
    // The reply answers a request signed with the replacement key, never the active one.
    if signed["pubkey"] != pending.pass.public_key {
        return Err(bad.into());
    }
    let state = result["status"].as_str().ok_or(bad)?;
    if state == "pending" && result["terms"] != json!(pending.pass.approved_terms) {
        return Err(bad.into());
    }
    match (op, state) {
        ("record", "recorded") => {
            let machine = request.machine.ok_or(bad)?;
            let host = tag("pass")
                .filter(|t| t.get(1).and_then(Value::as_str) == Some("record"))
                .and_then(|t| t.get(2))
                .and_then(Value::as_str)
                .ok_or(bad)?;
            store.record_pending_pass_host(&url, &machine, host).await?;
        }
        ("activate", "active") => {
            let expires = result["expires"].as_u64().ok_or(bad)?;
            continuation.check()?;
            store.activate_paid_pass_renewal(&url, expires, now).await?;
            return Ok(json!({"status": "activated"}).to_string());
        }
        _ => {
            let asked = RENEWAL_ASKED.with_borrow(|asked| {
                asked
                    .as_ref()
                    .filter(|(id, _)| id == &signed["id"])
                    .and_then(|(_, known)| *known)
            });
            store
                .record_pending_pass_status(&url, &result, asked)
                .await?;
        }
    }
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
        vm_id: u64,
    },
    InitialInvoice {
        billing: crate::store::provisioning::Billing,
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
        if !automatic { store.provider_generate().await?; }
        continuation.check()?;
        restore(store.provider_account());
        let mut api = Browser {
            vendor: store.procurement_vendor(),
            origin: store.procurement_origin().into(),
            account: store.provider_account().ok_or("Provider account unavailable.")?.copy(),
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
                if !store.procurement_review_selection().is_some_and(|current| current.same_terms(&selection)) {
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
        };
        if api.vendor != store.procurement_vendor() {
            return Err(REFUSED.into());
        }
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
        PENDING.with_borrow_mut(|p| *p = None);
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
    fn check_vendor(&self, vendor: Vendor) -> Result<(), String> {
        if self.vendor != vendor {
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
                .is_none_or(|a| a.public() != self.account.public())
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
