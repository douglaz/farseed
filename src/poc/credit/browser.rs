//! Worker-only credit exchanges. A writer is held only for a dispatch or one append.
use super::*;
use crate::credential::SessionInferenceKey;
use crate::poc::inference::Configuration;
use crate::store::credit::Record;
use crate::store::poc::Task;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use tokio::sync::{Mutex, Notify, OwnedMutexGuard};
use wasm_bindgen::{JsCast, JsValue, closure::Closure, prelude::wasm_bindgen};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Request, RequestInit, Response, WorkerGlobalScope};

struct Leftover {
    keys: Vec<(String, Mint)>,
    note: Option<&'static str>,
    incomplete: bool,
}

#[derive(PartialEq, Eq)]
enum KeyListStatus {
    Complete,
    Incomplete,
    LaterPageFailed,
}

thread_local! {
    static ACTIVE: std::sync::Arc<Mutex<()>> = std::sync::Arc::new(Mutex::new(()));
    static MINT_FAILURE: RefCell<std::collections::BTreeMap<String, String>> = const { RefCell::new(std::collections::BTreeMap::new()) };
    static REVISION: Cell<u64> = const { Cell::new(0) };
    static SELECTED: Cell<bool> = const { Cell::new(false) };
    static SESSION_KEY: RefCell<Option<(String, SessionInferenceKey)>> = const { RefCell::new(None) };
    static PENDING: RefCell<Vec<std::rc::Weak<Pending>>> = const { RefCell::new(Vec::new()) };
    static LEFTOVER: RefCell<Leftover> = const { RefCell::new(Leftover {
        keys: Vec::new(),
        note: None,
        incomplete: false,
    }) };
    // 0 due, 1 under way, 2 done.
    static LEFTOVER_READ: Cell<u8> = const { Cell::new(0) };
    static READING: Cell<bool> = const { Cell::new(false) };
    static REVOKING: Cell<bool> = const { Cell::new(false) };
    static LEFTOVER_AGAIN: Cell<bool> = const { Cell::new(false) };
    static LEFTOVER_LINE: Cell<u32> = const { Cell::new(0) };
    #[cfg(feature = "tracer")]
    static ORIGIN: RefCell<Option<String>> = const { RefCell::new(None) };
    #[cfg(feature = "tracer")]
    static CONVERSATION_ORIGIN: RefCell<Option<String>> = const { RefCell::new(None) };
}
/// Marks that the current credit operation only reads.
struct Reading;
impl Reading {
    fn begin() -> Self {
        READING.set(true);
        Self
    }
}
impl Drop for Reading {
    fn drop(&mut self) {
        READING.set(false);
    }
}
struct Active;
impl Active {
    fn acquire() -> Result<OwnedMutexGuard<()>, String> {
        ACTIVE
            .with(Clone::clone)
            .try_lock_owned()
            .map_err(|_| "The current credit operation is still in progress.".into())
    }
    async fn wait() -> OwnedMutexGuard<()> {
        ACTIVE.with(Clone::clone).lock_owned().await
    }
}
pub(crate) fn selected() -> bool {
    SELECTED.get()
}
pub(crate) fn select_byo() {
    SELECTED.set(false);
    SESSION_KEY.with_borrow_mut(|key| *key = None);
}
pub(crate) fn has_key(session: &str) -> bool {
    SESSION_KEY.with_borrow(|key| key.as_ref().is_some_and(|(owner, _)| owner == session))
}
pub(crate) fn held_key() -> Option<SessionInferenceKey> {
    SESSION_KEY.with_borrow(|key| {
        key.as_ref()
            .map(|(_, key)| SessionInferenceKey(key.0.clone()))
    })
}
pub(crate) fn key_present() -> bool {
    SESSION_KEY.with_borrow(Option::is_some)
}
/// Lends the credit account's own key to one conversation turn, which has no session to mint a
/// capped key for. It goes only to the selected credit configuration and never leaves this
/// worker; the prepaid balance is its limit.
pub(crate) fn with_account_key<T>(
    store: &crate::store::Store<crate::store::opfs::Opfs>,
    use_key: impl FnOnce(&[u8]) -> Result<T, String>,
) -> Result<T, String> {
    let account = store.credit_account().ok_or(ACCOUNT_FAILED)?;
    use_key(&account.default_key.0)
}
/// A fresh balance read, recorded in the store as every read is.
pub(crate) async fn balance_now() -> Result<f64, String> {
    read_balance(&Fence::new(None)?).await
}
pub(crate) fn retry_mint(session: &str) {
    MINT_FAILURE.with_borrow_mut(|failures| failures.remove(session));
}
pub(crate) fn with_key<T>(
    session: &str,
    use_key: impl FnOnce(&[u8]) -> Result<T, String>,
) -> Result<T, String> {
    SESSION_KEY.with_borrow(|key| {
        let (owner, key) = key.as_ref().ok_or(MINT_FAILED)?;
        if owner != session {
            return Err(MINT_FAILED.into());
        }
        use_key(&key.0)
    })
}
pub(crate) fn freeze() {
    REVISION.set(REVISION.get().wrapping_add(1));
    PENDING.with_borrow(|pending| {
        for p in pending.iter().filter_map(std::rc::Weak::upgrade) {
            p.stop();
        }
    });
}
pub(crate) fn retire() {
    freeze();
    SELECTED.set(false);
    SESSION_KEY.with_borrow_mut(|key| *key = None);
    MINT_FAILURE.with_borrow_mut(|failures| failures.clear());
    name_leftover(Vec::new(), false);
}
/// The keys the line names; a new number, so a press from a line drawn before does nothing.
fn name_leftover(keys: Vec<(String, Mint)>, incomplete: bool) {
    LEFTOVER.with_borrow_mut(|leftover| {
        *leftover = Leftover {
            keys,
            note: None,
            incomplete,
        };
    });
    LEFTOVER_LINE.set(LEFTOVER_LINE.get().wrapping_add(1));
}
/// The line shows the unexpired listed keys, any incomplete read, and the last press's note.
pub(crate) fn leftover_view() -> Value {
    LEFTOVER.with_borrow(|leftover| {
        let count = leftover
            .keys
            .iter()
            .filter(|(_, mint)| mint.retry_eligible(cleanup_now()))
            .count();
        if count > 0 || leftover.incomplete {
            serde_json::json!({
                "count": count,
                "note": leftover.note,
                "line": LEFTOVER_LINE.get(),
                "incomplete": leftover.incomplete,
            })
        } else {
            Value::Null
        }
    })
}
pub(crate) fn stop_session(session: &str) {
    freeze();
    MINT_FAILURE.with_borrow_mut(|failures| failures.remove(session));
    SESSION_KEY.with_borrow_mut(|key| {
        if key.as_ref().is_some_and(|(owner, _)| owner == session) {
            *key = None;
        }
    });
    let session = session.to_owned();
    wasm_bindgen_futures::spawn_local(async move {
        let _ = cleanup(&session, true).await;
    });
}

#[cfg(feature = "tracer")]
#[wasm_bindgen]
pub fn test_credit_origin(
    origin: String,
    conversation_origin: Option<String>,
) -> Result<(), JsValue> {
    crate::local_network::check_https_origin(&origin).map_err(JsValue::from_str)?;
    if let Some(origin) = &conversation_origin {
        crate::local_network::check_https_origin(origin).map_err(JsValue::from_str)?;
    }
    CONVERSATION_ORIGIN.with_borrow_mut(|current| *current = conversation_origin);
    ORIGIN.with_borrow_mut(|current| *current = Some(origin));
    Ok(())
}
fn origin() -> Result<String, String> {
    #[cfg(feature = "tracer")]
    {
        ORIGIN
            .with_borrow(Clone::clone)
            .ok_or_else(|| "Credit fixture origin missing.".into())
    }
    #[cfg(not(feature = "tracer"))]
    {
        Ok(env!("TAU_INFERENCE_ORIGIN").trim_end_matches('/').into())
    }
}

/// The account credential is only for the credit issuer's service.
pub(crate) fn account_chat_allowed(endpoint: &str) -> bool {
    #[cfg(feature = "tracer")]
    let trusted = CONVERSATION_ORIGIN
        .with_borrow(Clone::clone)
        .map_or_else(origin, Ok);
    #[cfg(not(feature = "tracer"))]
    let trusted = origin();
    trusted
        .ok()
        .and_then(|trusted| web_sys::Url::new(&trusted).ok())
        .zip(web_sys::Url::new(endpoint).ok())
        .is_some_and(|(trusted, chat)| trusted.origin() == chat.origin())
}

#[derive(Clone)]
struct Fence {
    guard: OperationFence,
    session: Option<String>,
}
impl Fence {
    fn new(session: Option<&str>) -> Result<Self, String> {
        Ok(Self {
            guard: OperationFence::new(crate::lifecycle::owner().continuation()?, REVISION.get()),
            session: session.map(str::to_owned),
        })
    }
    fn scoped(&self, session: &str) -> Self {
        Self {
            guard: self.guard.clone(),
            session: Some(session.into()),
        }
    }
    fn check(&self) -> Result<(), String> {
        self.guard.check(REVISION.get())
    }
    fn store<'a>(
        &self,
        local: &'a mut crate::store::Local<crate::store::opfs::Opfs, crate::store::opfs::WebCrypto>,
    ) -> Result<&'a mut crate::store::Store<crate::store::opfs::Opfs>, String> {
        self.check()?;
        if local.dispatch_refusal().is_some() {
            return Err("Unlock before using inference credit.".into());
        }
        let store = local
            .store()
            .ok_or("Unlock before using inference credit.")?;
        store.credit_ready()?;
        if let Some(session) = &self.session {
            store.credit_authority(session)?;
        }
        Ok(store)
    }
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
struct Exchange {
    pending: Rc<Pending>,
    worker: WorkerGlobalScope,
    timer: i32,
    _callback: Closure<dyn FnMut()>,
}
impl Exchange {
    fn new() -> Result<Self, String> {
        let pending = Rc::new(Pending {
            controller: web_sys::AbortController::new().map_err(|_| REFUSED)?,
            stopped: Cell::new(false),
            notify: Notify::new(),
        });
        let worker: WorkerGlobalScope = js_sys::global().unchecked_into();
        let weak = Rc::downgrade(&pending);
        let callback = Closure::<dyn FnMut()>::new(move || {
            if let Some(p) = weak.upgrade() {
                p.stop();
            }
        });
        let timer = worker
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                callback.as_ref().unchecked_ref(),
                15_000,
            )
            .map_err(|_| REFUSED)?;
        PENDING.with_borrow_mut(|list| list.push(Rc::downgrade(&pending)));
        Ok(Self {
            pending,
            worker,
            timer,
            _callback: callback,
        })
    }
    async fn finish(&self, request: &Request) -> Result<(u16, ClearedValue), String> {
        #[cfg(feature = "tracer")]
        crate::local_network::check(&request.url())?;
        let stopped = self.pending.notify.notified();
        let work = async {
            let response: Response = JsFuture::from(self.worker.fetch_with_request(request))
                .await
                .map_err(|_| REFUSED)?
                .dyn_into()
                .map_err(|_| REFUSED)?;
            if request.method() == "DELETE"
                && crate::poc::key_renewal::delete_status_without_body(response.status())
            {
                return Ok((response.status(), ClearedValue(Value::Null)));
            }
            let stream = js_sys::Reflect::get(&response, &"body".into()).map_err(|_| REFUSED)?;
            let reader = function(&stream, "getReader")?
                .call0(&stream)
                .map_err(|_| REFUSED)?;
            let read = function(&reader, "read")?;
            let mut bytes = Zeroizing::new(Vec::new());
            loop {
                let chunk = JsFuture::from(
                    read.call0(&reader)
                        .map_err(|_| REFUSED)?
                        .dyn_into::<js_sys::Promise>()
                        .map_err(|_| REFUSED)?,
                )
                .await
                .map_err(|_| REFUSED)?;
                if self.pending.stopped.get() {
                    return Err(REFUSED.into());
                }
                if js_sys::Reflect::get(&chunk, &"done".into())
                    .map_err(|_| REFUSED)?
                    .as_bool()
                    == Some(true)
                {
                    break;
                }
                let array = js_sys::Uint8Array::new(
                    &js_sys::Reflect::get(&chunk, &"value".into()).map_err(|_| REFUSED)?,
                );
                if bytes.len().saturating_add(array.length() as usize) > 256 * 1024 {
                    array.fill(0, 0, array.length());
                    return Err(REFUSED.into());
                }
                let offset = bytes.len();
                bytes.resize(offset + array.length() as usize, 0);
                array.copy_to(&mut bytes[offset..]);
                array.fill(0, 0, array.length());
            }
            let value = super::decode(&bytes)?;
            Ok((response.status(), value))
        };
        match futures_util::future::select(Box::pin(work), Box::pin(stopped)).await {
            futures_util::future::Either::Left((value, _)) if !self.pending.stopped.get() => value,
            _ => Err(REFUSED.into()),
        }
    }
}
impl Drop for Exchange {
    fn drop(&mut self) {
        self.pending.stop();
        self.worker.clear_timeout_with_handle(self.timer);
        PENDING.with_borrow_mut(|list| {
            list.retain(|p| p.upgrade().is_some_and(|p| !Rc::ptr_eq(&p, &self.pending)))
        });
    }
}
fn function(object: &JsValue, name: &str) -> Result<js_sys::Function, String> {
    js_sys::Reflect::get(object, &name.into())
        .map_err(|_| REFUSED)?
        .dyn_into()
        .map_err(|_| REFUSED.into())
}
#[derive(Clone, Copy)]
enum Auth {
    None,
    Default,
    Account,
    Balance,
}
fn prepare(
    store: &crate::store::Store<crate::store::opfs::Opfs>,
    exchange: &Exchange,
    method: &str,
    path: &str,
    auth: Auth,
    body: Option<Value>,
) -> Result<Request, String> {
    let url = format!("{}{path}", origin()?);
    let init = RequestInit::new();
    init.set_method(method);
    init.set_mode(web_sys::RequestMode::Cors);
    init.set_credentials(web_sys::RequestCredentials::Omit);
    init.set_cache(web_sys::RequestCache::NoStore);
    init.set_redirect(web_sys::RequestRedirect::Error);
    init.set_signal(Some(&exchange.pending.controller.signal()));
    let headers = web_sys::Headers::new().map_err(|_| REFUSED)?;
    let mut body = ClearedValue(body.unwrap_or(Value::Null));
    if !matches!(auth, Auth::None) {
        let account = store.credit_account().ok_or(ACCOUNT_FAILED)?;
        let id = std::str::from_utf8(&account.credit_id.0).map_err(|_| REFUSED)?;
        match auth {
            Auth::Default => {
                let key = std::str::from_utf8(&account.default_key.0).map_err(|_| REFUSED)?;
                let value = Zeroizing::new(format!("Bearer {key}"));
                headers.set("Authorization", &value).map_err(|_| REFUSED)?;
            }
            Auth::Account => headers.set("x-credit-id", id).map_err(|_| REFUSED)?,
            Auth::Balance => body.0 = serde_json::json!({"credit_id":id}),
            Auth::None => (),
        }
    }
    if !body.0.is_null() {
        headers
            .set("Content-Type", "application/json")
            .map_err(|_| REFUSED)?;
        let bytes = Zeroizing::new(serde_json::to_vec(&body.0).map_err(|_| REFUSED)?);
        let array = js_sys::Uint8Array::from(bytes.as_slice());
        init.set_body(&array);
        init.set_headers(&headers);
        let request = Request::new_with_str_and_init(&url, &init);
        array.fill(0, 0, array.length());
        let _ = headers.delete("Authorization");
        let _ = headers.delete("x-credit-id");
        request.map_err(|_| REFUSED.into())
    } else {
        init.set_headers(&headers);
        let request = Request::new_with_str_and_init(&url, &init);
        let _ = headers.delete("Authorization");
        let _ = headers.delete("x-credit-id");
        request.map_err(|_| REFUSED.into())
    }
}
async fn exchange(
    fence: &Fence,
    method: &str,
    path: &str,
    auth: Auth,
    body: Option<Value>,
) -> Result<(u16, ClearedValue), String> {
    let exchange = Exchange::new()?;
    let request = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = fence.store(&mut local)?;
        prepare(store, &exchange, method, path, auth, body)?
    };
    fence.check()?;
    exchange.finish(&request).await
}
fn exchange_error(why: String, fallback: &str) -> String {
    #[cfg(feature = "tracer")]
    if why == crate::local_network::REFUSED {
        return why;
    }
    let _ = why;
    fallback.into()
}
async fn read_balance(fence: &Fence) -> Result<f64, String> {
    let response = exchange(fence, "POST", "/credits/balance", Auth::Balance, None).await;
    let local = crate::worker::local();
    let mut local = local.lock().await;
    let store = fence.store(&mut local)?;
    let amount = response.as_ref().ok().and_then(|(status, value)| {
        (200..300)
            .contains(status)
            .then(|| balance(&value.0))
            .flatten()
    });
    store.credit_balance(amount);
    amount.ok_or_else(|| {
        exchange_error(
            response.err().unwrap_or_default(),
            "Couldn't read inference credit balance.",
        )
    })
}
async fn append(fence: &Fence, record: Record) -> Result<(), String> {
    let local = crate::worker::local();
    let mut local = local.lock().await;
    fence
        .store(&mut local)?
        .credit_commit(record)
        .await
        .map_err(|_| "Credit store write failed; unlock again before continuing.".to_string())?;
    fence.check()
}
async fn fund(fence: &Fence, amount: u64) -> Result<(), String> {
    if !(100..=5000).contains(&amount) {
        return Err("Choose 100 through 5,000 sat.".into());
    }
    {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        if fence.store(&mut local)?.credit_invoice().is_some_and(|i| {
            !matches!(
                i.outcome,
                Payment::Paid | Payment::ExpiredUnpaid | Payment::Abandoned
            )
        }) {
            return Err("Check the saved invoice; its payment outcome is unresolved.".into());
        }
    }
    let needs_account = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        fence.store(&mut local)?.credit_account().is_none()
    };
    if needs_account {
        let (status, value) = exchange(fence, "POST", "/accounts/create", Auth::None, None)
            .await
            .map_err(|why| exchange_error(why, ACCOUNT_FAILED))?;
        let account = AccountRecord::from_response(status, &value.0)?;
        let local = crate::worker::local();
        let mut local = local.lock().await;
        fence
            .store(&mut local)?
            .credit_install(&account)
            .await
            .map_err(|_| "Credit store write failed; no invoice requested.")?;
        fence.check()?;
    }
    let baseline = read_balance(fence).await?;
    let (status, value) = exchange(
        fence,
        "POST",
        "/topup/create/btc-lightning",
        Auth::Default,
        Some(serde_json::json!({"amount":amount,"currency":"SATS"})),
    )
    .await
    .map_err(|why| exchange_error(why, INVOICE_FAILED))?;
    fence.check()?;
    if status != 201 {
        return Err(INVOICE_FAILED.into());
    }
    {
        let candidate = ClearedValue(
            serde_json::json!({"id":value.0["invoice_id"],"invoice":value.0["lightning_invoice"]}),
        );
        let local = crate::worker::local();
        let mut local = local.lock().await;
        if !crate::poc::inference::safe(fence.store(&mut local)?, &candidate.0, &[]) {
            return Err(INVOICE_INVALID.into());
        }
    }
    let invoice = Invoice::from_response(status, &value.0, amount, baseline)?;
    append(fence, Record::Invoice(invoice)).await
}
async fn check_invoice(fence: &Fence, automatic: bool) -> Result<(), String> {
    let invoice = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = fence.store(&mut local)?;
        store.credit_invoice().cloned()
    };
    let Some(invoice) = invoice else {
        return read_balance(fence).await.map(|_| ());
    };
    if invoice.outcome == Payment::Abandoned {
        return read_balance(fence).await.map(|_| ());
    }
    if automatic && !invoice.may_poll(now()) {
        return Ok(());
    }
    let status = exchange(
        fence,
        "GET",
        &format!("/topup/status/{}", invoice.id),
        Auth::Default,
        None,
    )
    .await;
    fence.check()?;
    let status_value = status
        .as_ref()
        .ok()
        .filter(|(s, _)| (200..300).contains(s))
        .map(|(_, v)| &v.0);
    let balance = read_balance(fence).await.ok();
    fence.check()?;
    let outcome = invoice.observe(status_value, balance, now());
    let raw = status_value
        .and_then(|s| s["status"].as_str())
        .filter(|s| s.len() <= 128)
        .unwrap_or("unreadable");
    let raw = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = fence.store(&mut local)?;
        let safe = store.protect_output(&Value::String(raw.into()))?;
        safe.as_str().unwrap_or("unavailable").to_owned()
    };
    append(
        fence,
        Record::Status {
            id: invoice.id,
            status: raw,
            outcome,
            balance,
        },
    )
    .await
}
fn now() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Start {
        machine: String,
        goal: String,
        #[serde(default)]
        document_source: Option<String>,
        #[serde(default)]
        template: Option<String>,
        #[serde(default)]
        options: Option<crate::poc::template::Options>,
        #[serde(default)]
        inputs: Option<crate::poc::template::Inputs>,
        endpoint: String,
        model: String,
    },
    Invoice {
        amount: u64,
    },
    Check,
    Refresh,
    Poll,
    NewKey {
        session: String,
    },
    Configure {
        endpoint: String,
        model: String,
    },
    RevokeLeftover {
        line: u32,
    },
}
#[wasm_bindgen]
pub async fn credit_request(request: String) -> String {
    let mut started_session = None;
    let result = async {
        let action: Action =
            serde_json::from_str(&request).map_err(|_| "Invalid credit request.")?;
        let fence = Fence::new(None)?;
        // Mandatory reads wait for the current mutation. Configure checks the operator key before acquiring.
        // The credit screen reads the balance when it opens: an invoice asked for meanwhile waits for that read.
        let reads = matches!(action, Action::Check | Action::Refresh | Action::Poll);
        let _active = if reads || (matches!(action, Action::Invoice { .. }) && READING.get()) {
            Some(Active::wait().await)
        } else if matches!(action, Action::RevokeLeftover { .. } | Action::Configure { .. }) {
            None
        } else {
            Some(Active::acquire()?)
        };
        let _reading = reads.then(Reading::begin);
        fence.check()?;
        match action {
            Action::Start { machine, goal, document_source, template, options, inputs, endpoint, model } => {
                let standard = template.as_deref() == Some(crate::poc::standard_setup::ID);
                let config = if standard && endpoint.is_empty() { Configuration::none() } else { Configuration::new(endpoint,model)? };
                let (session, task) = {
                    let local = crate::worker::local(); let mut local = local.lock().await;
                    let store = fence.store(&mut local)?;
                    if template.is_some() || options.is_some() || inputs.is_some() {
                        let mut candidate = crate::goals::Goal {
                            session: String::new(), text: goal.clone(), source: crate::goals::SOURCE.into(),
                            document_source: document_source.clone(), template: template.clone(), options: options.clone(), inputs: inputs.clone(),
                        };
                        store.prepare_template_goal(Some(&machine), &mut candidate)?;
                    } else if goal.trim().is_empty() { return Err("Enter a goal before Start session.".into()); }
                    if !standard && !store.credit_can_start() { return Err("Read a positive inference credit balance before Start.".into()); }
                    if !crate::poc::inference::safe(store,&serde_json::json!({"goal":goal,"endpoint":config.endpoint,"model":config.model}),&[]) { return Err("Start contains protected material.".into()); }
                    if store.sessions().iter().any(|s| s["session_state"] != "ended" && s["bound_set"].as_array().is_some_and(|b| b.iter().any(|m| m == &machine))) {
                        return Err("Use the existing session controls; End it before starting another.".into());
                    }
                    crate::poc::targets::resolve(store,&machine)?;
                    let session = store.admit_unfunded(&machine,&[],crate::binding::InferenceApproval {approved:true,configuration:config},true).await?;
                    fence.check()?;
                    if document_source.is_some() { return Err("Document source is unavailable for credit Start.".into()); }
                    store.enter_template_goal(&session,goal,None,template,options,inputs).await?;
                    fence.check()?;
                    let task = store.poc_start(&session).await?;
                    (session, task)
                };
                if !standard { mint(&session,MintSource::Start(&task.id),&fence).await?; }
                started_session = Some(session);
                Ok(())
            }
            Action::Invoice { amount } => fund(&fence, amount).await,
            Action::Check | Action::Refresh => check_invoice(&fence, false).await,
            Action::Poll => check_invoice(&fence, true).await,
            Action::NewKey { session } => mint(&session, MintSource::NewKey, &fence).await,
            Action::RevokeLeftover { line } if !REVOKING.replace(true) => {
                let result = revoke_leftover(&fence, line).await;
                REVOKING.set(false);
                result
            }
            Action::RevokeLeftover { .. } => Ok(()),
            Action::Configure { endpoint, model } => {
                let local = crate::worker::local();
                let mut local = local.lock().await;
                let store = fence.store(&mut local)?;
                let sessions = store.sessions();
                let live_sessions = sessions.iter().filter(|s| s["session_state"] != "ended");
                if crate::poc::inference::operator_key_is_set()
                    && live_sessions.clone().any(|s| s["credit_backed"] == true)
                {
                    return Err("This session is using your own AI key. Press New key to switch back to its credit configuration.".into());
                }
                let _active = Active::acquire()?;
                let config = Configuration::new(endpoint, model)?;
                if !store.credit_can_start() {
                    return Err("Read a positive inference credit balance before Start.".into());
                }
                if !crate::poc::inference::safe(
                    store,
                    &serde_json::json!({"endpoint":config.endpoint,"model":config.model}),
                    &[],
                ) {
                    return Err(REFUSED.into());
                }
                if crate::poc::inference::response_pending() { return Err("Credit configuration refused: command response pending; retry after it completes.".into()); }
                for session in live_sessions {
                    let id = session["identity"].as_str().ok_or("session identity")?;
                    // A live credit key goes only to the admitted endpoint and model.
                    if !store.credit_session(id) || store.session_configuration(id)? != config {
                        return Err("Use the admitted inference configuration for the existing session.".into());
                    }
                }
                crate::poc::inference::restore_credit(config);
                SELECTED.set(true);
                Ok(())
            }
        }
    }
    .await;
    let local = crate::worker::local();
    let local = local.lock().await;
    let mut report = local.report(None);
    if let Err(why) = result {
        report["credit_error"] = why.into();
    }
    if let Some(session) = started_session {
        report["page_start_session"] = session.into();
    }
    local.encode_report(report)
}

// This narrow capability permits only best-effort deletion of a returned key after retirement.
struct Cleanup {
    headers: web_sys::Headers,
    origin: String,
}
impl Cleanup {
    fn new(store: &crate::store::Store<crate::store::opfs::Opfs>) -> Result<Self, String> {
        let origin = origin()?;
        let account = store.credit_account().ok_or(MINT_FAILED)?;
        let headers = web_sys::Headers::new().map_err(|_| MINT_FAILED)?;
        headers
            .set(
                "x-credit-id",
                std::str::from_utf8(&account.credit_id.0).map_err(|_| MINT_FAILED)?,
            )
            .map_err(|_| MINT_FAILED)?;
        Ok(Self { headers, origin })
    }
    fn safe_id(&self, id: &str) -> bool {
        identifier(id)
            && self
                .headers
                .get("x-credit-id")
                .ok()
                .flatten()
                .is_some_and(|key| !crate::redaction::contains(id.as_bytes(), key.as_bytes()))
    }
    async fn revoke(&self, id: &str) {
        let _ = self.delete(id).await;
    }
    /// Err(true): sent with no answer, so the outcome is unknown; Err(false): nothing was sent.
    async fn delete(&self, id: &str) -> Result<u16, bool> {
        if !self.safe_id(id) {
            return Err(false);
        }
        let exchange = Exchange::new().map_err(|_| false)?;
        let init = RequestInit::new();
        init.set_method("DELETE");
        init.set_headers(&self.headers);
        init.set_mode(web_sys::RequestMode::Cors);
        init.set_credentials(web_sys::RequestCredentials::Omit);
        init.set_cache(web_sys::RequestCache::NoStore);
        init.set_redirect(web_sys::RequestRedirect::Error);
        init.set_signal(Some(&exchange.pending.controller.signal()));
        let url = format!("{}/keys/{id}", self.origin);
        let request = Request::new_with_str_and_init(&url, &init).map_err(|_| false)?;
        let result = exchange.finish(&request).await;
        result.map(|(status, _)| status).map_err(|_| true)
    }
}
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = self.headers.delete("x-credit-id");
    }
}

async fn cleanup(session: &str, ended: bool) -> Result<(), String> {
    cleanup_mints(session, ended, false).await
}

fn cleanup_now() -> u128 {
    (js_sys::Date::now() as u64) as u128 * 1_000_000
}

/// The unlock's one key-list read, beside its other steps; after a failed read a resume, a return or coming
/// online tries again, also one asked for while a read was under way. Returns the line; revokes nothing.
#[wasm_bindgen]
pub async fn leftover_read() -> String {
    if LEFTOVER_READ.get() != 0 {
        LEFTOVER_AGAIN.set(LEFTOVER_READ.get() == 1);
        return String::new();
    }
    let mut last_view = String::new();
    loop {
        LEFTOVER_READ.set(1);
        LEFTOVER_AGAIN.set(false);
        let read = match Fence::new(None) {
            Ok(fence) => find_leftover(&fence)
                .await
                .ok()
                .filter(|_| fence.check().is_ok()),
            Err(_) => None,
        };
        if let Some((keys, status)) = read {
            let found = !keys.is_empty();
            name_leftover(keys, status != KeyListStatus::Complete);
            let view = leftover_view();
            // Retry if the found keys expired before display or a later page
            // failed without listing any of the keys.
            let retry = if found {
                view["count"].as_u64().unwrap_or_default() == 0
            } else {
                status == KeyListStatus::LaterPageFailed
            };
            last_view = view.to_string();
            if !retry {
                LEFTOVER_READ.set(2);
                return last_view;
            }
        }
        LEFTOVER_READ.set(0);
        if !LEFTOVER_AGAIN.get() {
            return last_view;
        }
    }
}

/// Listed, undeleted keys tied by name (and issuer id) to an unexpired session key of the page's own ended credit
/// sessions, and the status of the read (named next pages followed, up to eight); no read if there is none.
async fn find_leftover(fence: &Fence) -> Result<(Vec<(String, Mint)>, KeyListStatus), String> {
    let (mints, cleanup) = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = fence.store(&mut local)?;
        let mut mints = store.credit_ended_mints(now());
        mints.retain(|mint| mint.retry_eligible(cleanup_now()));
        if mints.is_empty() {
            return Ok((Vec::new(), KeyListStatus::Complete));
        }
        (mints, Cleanup::new(store)?)
    };
    let (mut listed, mut cursors) = (Vec::new(), Vec::<String>::new());
    let status = loop {
        let list = format!(
            "/keys?include_disabled=true{}",
            cursors
                .last()
                .map(|c| format!("&cursor={c}"))
                .unwrap_or_default()
        );
        let answer = exchange(fence, "GET", &list, Auth::Account, None).await;
        let (keys, value) = match answer.as_ref().ok().and_then(|(status, value)| {
            let keys = value.0["data"]
                .as_array()
                .filter(|keys| keys.len() <= 128)?;
            (*status == 200 && value.0["status"] == "success").then_some((keys, value))
        }) {
            Some(page) => page,
            None if cursors.is_empty() => return Err(REFUSED.into()),
            None => break KeyListStatus::LaterPageFailed,
        };
        for key in keys {
            if let (Some(id), Some(name)) = (key["_id"].as_str(), key["name"].as_str()) {
                listed.push((
                    id.to_owned(),
                    name.to_owned(),
                    key.get("deleted_at").is_some_and(|at| !at.is_null()),
                ));
            }
        }
        let more = value
            .0
            .get("has_more")
            .is_some_and(|v| !v.is_null() && v != false);
        match value.0.get("next_cursor").filter(|next| !next.is_null()) {
            None if more => break KeyListStatus::Incomplete,
            None => break KeyListStatus::Complete,
            Some(next) => match next.as_str().filter(|next| identifier(next)) {
                Some(next) if cursors.len() < 7 && !cursors.iter().any(|c| c == next) => {
                    cursors.push(next.into())
                }
                _ => break KeyListStatus::Incomplete,
            },
        }
    };
    let local = crate::worker::local();
    let mut local = local.lock().await;
    let store = fence.store(&mut local)?;
    let mut found: Vec<(String, Mint)> = Vec::new();
    for (id, name, deleted) in &listed {
        let mint = mints.iter().find(|mint| {
            mint.name == *name && mint.issuer_id.as_ref().is_none_or(|issued| issued == id)
        });
        if let Some(mint) = mint
            && cleanup.safe_id(id)
            && !deleted
            && !store.application_key(id, name)
            && !found.iter().any(|(listed, _)| listed == id)
        {
            found.push((id.clone(), mint.clone()));
        }
    }
    found.retain(|(_, mint)| mint.retry_eligible(cleanup_now())); // a key may expire while pages are read
    Ok((found, status))
}

/// The press of line number `line` (an older line's does nothing): a fresh read, then one DELETE per key
/// that line named and the read still lists, never repeated by itself; a partial list keeps the rest named.
async fn revoke_leftover(fence: &Fence, line: u32) -> Result<(), String> {
    if line != LEFTOVER_LINE.get() {
        return Ok(());
    }
    let named = LEFTOVER.with_borrow(|leftover| leftover.keys.clone());
    let (found, status) = match find_leftover(fence).await {
        Ok((found, status)) if status != KeyListStatus::LaterPageFailed || !found.is_empty() => {
            (found, status)
        }
        _ => {
            LEFTOVER.with_borrow_mut(|leftover| leftover.note = Some("unread"));
            return Ok(());
        }
    };
    fence.check()?;
    let shown = |id: &String, keys: &[(String, Mint)]| keys.iter().any(|(key, _)| key == id);
    let delete: Vec<_> = found
        .iter()
        .filter(|(id, _)| shown(id, &named))
        .cloned()
        .collect();
    let mut line = found.clone();
    let incomplete = status != KeyListStatus::Complete;
    if incomplete {
        line.extend(named.into_iter().filter(|(id, _)| !shown(id, &found)));
    }
    name_leftover(line, incomplete);
    if delete.is_empty() {
        return Ok(());
    }
    let cleanup = Cleanup::new(fence.store(&mut *crate::worker::local().lock().await)?)?;
    for (id, _) in &delete {
        fence.check()?;
        let note = match cleanup.delete(id).await {
            Ok(200) => None,
            Ok(_) | Err(false) => Some("not_revoked"),
            Err(true) => Some("unknown"),
        };
        LEFTOVER.with_borrow_mut(|leftover| match note {
            None => {
                leftover.keys.retain(|(key, _)| key != id);
                LEFTOVER_LINE.set(LEFTOVER_LINE.get().wrapping_add(1));
            }
            Some(note) => {
                leftover.note = leftover
                    .note
                    .filter(|kept| *kept == "unknown")
                    .or(Some(note));
            }
        });
    }
    Ok(())
}

async fn cleanup_mints(session: &str, ended: bool, retry: bool) -> Result<(), String> {
    let fence = Fence::new(if ended { None } else { Some(session) })?;
    let mints = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        fence
            .store(&mut local)?
            .credit_mints(session)
            .into_iter()
            .filter(|mint| !retry || mint.retry_eligible(cleanup_now()))
            .collect::<Vec<_>>()
    };
    if mints.is_empty() {
        return Ok(());
    }
    let cleanup = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        Cleanup::new(fence.store(&mut local)?)?
    };
    let mut ids = std::collections::BTreeMap::<String, Vec<&Mint>>::new();
    for mint in &mints {
        if let Some(id) = &mint.issuer_id {
            ids.entry(id.clone()).or_default().push(mint);
        }
    }
    if let Ok((200, value)) = exchange(
        &fence,
        "GET",
        "/keys?include_disabled=true",
        Auth::Account,
        None,
    )
    .await
        && let Some(keys) = value.0["data"].as_array().filter(|a| a.len() <= 128)
    {
        for key in keys {
            if let Some(id) = key["_id"].as_str().filter(|s| cleanup.safe_id(s)) {
                for mint in mints.iter().filter(|mint| key["name"] == mint.name) {
                    ids.entry(id.into()).or_default().push(mint);
                }
            }
        }
    }
    for (id, mints) in ids {
        if retry {
            fence.check()?;
            if !mints.iter().any(|mint| mint.retry_eligible(cleanup_now())) {
                continue;
            }
        }
        cleanup.revoke(&id).await;
    }
    Ok(())
}
#[derive(Clone, Copy)]
enum MintSource<'a> {
    Start(&'a str),
    Task(&'a Task),
    NewKey,
}

impl MintSource<'_> {
    fn check(
        self,
        store: &crate::store::Store<crate::store::opfs::Opfs>,
        session: &str,
    ) -> Result<(), String> {
        match self {
            // A new task may prepare its first read while Start waits for credit.
            Self::Start(id) => store.check_task_session(&store.poc_task(id)?, session),
            Self::Task(task) => store.check_task_session(task, session),
            Self::NewKey => Ok(()),
        }
    }
}

pub(crate) async fn ensure(
    task: &Task,
    session: &str,
    continuation: &crate::lifecycle::Continuation,
    allow_mint: bool,
) -> Result<(), String> {
    let fence = Fence {
        guard: OperationFence::new(continuation.clone(), REVISION.get()),
        session: Some(session.into()),
    };
    let local = crate::worker::local();
    let is_credit = {
        let mut local = local.lock().await;
        continuation.check()?;
        let store = local.store().ok_or("locked")?;
        crate::poc::inference::uses_credit(store.credit_session(session))
    };
    if !is_credit || has_key(session) {
        return Ok(());
    }
    // Recovery can use a held key, but only an explicit Resume may create one.
    // Check here too: a key seen by the caller may be lost while taking the writer.
    if !allow_mint {
        return Err(RECOVERY_KEY_PRESS.into());
    }
    let _active = Active::wait().await;
    fence.check()?;
    if has_key(session) {
        return Ok(());
    }
    let source = MintSource::Task(task);
    if let Some(why) = MINT_FAILURE.with_borrow(|failures| failures.get(session).cloned()) {
        pause_mint_failure(session, &why, &fence, source).await;
        return Err(why);
    }
    mint(session, source, &fence).await
}
async fn pause_mint_failure(session: &str, why: &str, parent: &Fence, source: MintSource<'_>) {
    let fence = parent.scoped(session);
    let local = crate::worker::local();
    let mut local = local.lock().await;
    if let Ok(store) = fence.store(&mut local)
        && store.credit_session(session)
        && source.check(store, session).is_ok()
    {
        MINT_FAILURE.with_borrow_mut(|failures| failures.insert(session.into(), why.into()));
        let _ = store.credit_pause_mint_failure(session, why).await;
    }
}
async fn mint(session: &str, source: MintSource<'_>, parent: &Fence) -> Result<(), String> {
    let result = mint_inner(session, source, parent).await;
    if result.is_ok() {
        MINT_FAILURE.with_borrow_mut(|failures| failures.remove(session));
    }
    if let Err(why) = &result
        && matches!(
            why.as_str(),
            MINT_FAILED | "Couldn't read inference credit balance." | "Inference credit used up."
        )
        && parent.check().is_ok()
    {
        // Collection and verification proceed; pause only at the next inference boundary.
        pause_mint_failure(session, why, parent, source).await;
    }
    result
}
async fn mint_inner(session: &str, source: MintSource<'_>, parent: &Fence) -> Result<(), String> {
    if !matches!(source, MintSource::NewKey) && has_key(session) {
        return Ok(());
    }
    let fence = parent.scoped(session);
    fence.check()?;
    session_mint_ready()?;
    #[cfg(feature = "tracer")]
    crate::testonly::session_point("credit_mint_writer").await;
    {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = fence.store(&mut local)?;
        if !store.credit_session(session) {
            return Err(MINT_FAILED.into());
        }
        source.check(store, session)?;
        store.check_ai_connection(session)?;
        let config = store.session_configuration(session)?;
        crate::poc::inference::restore_credit(config);
        SELECTED.set(true);
    }
    SESSION_KEY.with_borrow_mut(|key| *key = None);
    cleanup(session, false).await?;
    let balance = read_balance(&fence).await;
    let (mint, cleanup, exchange, request) = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = fence.store(&mut local)?;
        source.check(store, session)?;
        if balance? <= 0.0 {
            return Err("Inference credit used up.".into());
        }
        let mint = Mint {
            session: session.into(),
            name: mint_name()?,
            requested_cap: CAP,
            requested_expiry: Some(now().checked_add(LIFETIME).ok_or(MINT_FAILED)?),
            requested_reset_period: None,
            issuer_id: None,
            returned_cap: None,
            returned_expiry: None,
        };
        let expiry = js_sys::Date::new(&JsValue::from_f64(
            mint.requested_expiry.ok_or(MINT_FAILED)? as f64 * 1000.0,
        ))
        .to_iso_string()
        .as_string()
        .ok_or(MINT_FAILED)?;
        let cleanup = Cleanup::new(store)?;
        store
            .credit_commit(Record::MintName(mint.clone()))
            .await
            .map_err(|_| {
                "Credit store write failed; unlock again before continuing.".to_string()
            })?;
        let store = fence.store(&mut local)?;
        let exchange = Exchange::new().map_err(|_| MINT_FAILED)?;
        let request = prepare(
            store,
            &exchange,
            "POST",
            "/keys",
            Auth::Account,
            Some(serde_json::json!({"name":mint.name,"usage_limit_usd":CAP,"expire_at":expiry})),
        )
        .map_err(|_| MINT_FAILED)?;
        (mint, cleanup, exchange, request)
    };
    // Stop task takes the same writer. There is no yield from releasing it to fetch.
    let (status, mut value) = exchange.finish(&request).await.map_err(|_| MINT_FAILED)?;
    let id = value.0["data"]["_id"]
        .as_str()
        .filter(|id| identifier(id))
        .map(|id| Zeroizing::new(id.to_owned()));
    let raw_key = value.0["data"]["api_key"].take();
    let raw_key = ClearedValue(raw_key);
    let key = raw_key
        .0
        .as_str()
        .map(|s| Zeroizing::new(s.as_bytes().to_vec()));

    #[cfg(feature = "tracer")]
    crate::testonly::session_point("credit_mint_return").await;
    let accepted: Result<(), String> = async {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = fence.store(&mut local)?;
        if status != 201 {
            return Err(MINT_FAILED.into());
        }
        let key = key.as_ref().ok_or(MINT_FAILED)?;
        crate::poc::inference::valid_key(key).map_err(|_| MINT_FAILED)?;
        let account = store.credit_account().ok_or(MINT_FAILED)?;
        if key.as_slice() == account.credit_id.0 || key.as_slice() == account.default_key.0 {
            return Err(MINT_FAILED.into());
        }
        let metadata = ClearedValue(serde_json::json!({"id":value.0["data"]["_id"],"name":value.0["data"]["name"],"cap":value.0["data"]["usage_limit_usd"],"expiry":value.0["data"]["expire_at"]}));
        if !crate::poc::inference::safe(store, &metadata.0, &[key]) { return Err(MINT_FAILED.into()); }
        let (id, expiry) = returned_mint(&value.0, &mint)?;
        store
            .credit_commit(Record::MintId {
                name: mint.name.clone(),
                issuer_id: id,
                returned_cap: CAP,
                returned_expiry: expiry.ok_or(MINT_FAILED)?,
            })
            .await?;
        fence.check()?;
        store.credit_authority(session)?;
        SESSION_KEY.with_borrow_mut(|held| {
            *held = Some((session.into(), SessionInferenceKey(key.to_vec())))
        });
        Ok(())
    }
    .await;
    drop(key);
    drop(raw_key);
    drop(value);
    if accepted.is_err()
        && let Some(id) = id
    {
        cleanup.revoke(&id).await;
    }
    accepted.map_err(|_| MINT_FAILED.into())
}

pub(crate) async fn refusal(status: u16, bytes: &[u8], session: &str) -> String {
    match inference_failure(status, bytes) {
        InferenceFailure::Expired => "This session's inference key expired.".into(),
        InferenceFailure::Exhaustion(minimum) => {
            let Ok(fence) = Fence::new(Some(session)) else {
                return REFUSED.into();
            };
            match read_balance(&fence).await {
                Ok(balance)
                    if balance <= 0.0 || minimum.is_some_and(|minimum| balance < minimum) =>
                {
                    "Inference credit used up.".into()
                }
                // The account can still pay, so the limit that was met is the key's own.
                Ok(_) => KEY_LIMIT.into(),
                Err(_) => REFUSED.into(),
            }
        }
        InferenceFailure::Refused => REFUSED.into(),
    }
}

/// A recorded request is never minted twice. Missing custody after it means unknown outcome.
pub(crate) async fn prepare_ai_key(
    task: &crate::store::poc::Task,
    continuation: &crate::lifecycle::Continuation,
) -> Result<bool, String> {
    use crate::store::ai_keys::Preparation;
    use crate::store::ai_keys::Record as KeyRecord;
    const UNKNOWN: &str =
        "AI key creation outcome is unknown; the recorded request will not be sent again";
    let proposal = task.proposal.as_ref().ok_or("AI key request missing")?;
    if !task.ai_key_approved {
        return Err("AI key request needs the operator's decision".into());
    }
    let (guard, _active) =
        OperationFence::after_wait(continuation, Active::wait(), || REVISION.get()).await?;
    let fence = Fence {
        guard,
        session: Some(task.start_session.clone()),
    };
    let local = crate::worker::local();
    let mint = {
        let mut local = local.lock().await;
        let store = fence.store(&mut local)?;
        let preparation = store.ai_key_preparation(task)?;
        if preparation == Preparation::Held {
            return Ok(true);
        }
        if preparation == Preparation::Unknown {
            if crate::poc::key_renewal::is_renewal(task) {
                return Err(crate::poc::key_renewal::UNKNOWN_KEY.into());
            }
            if store
                .ai_key(&task.id, &proposal.call_id)
                .is_some_and(|entry| entry.mint.requested_reset_period.is_some())
            {
                return Err(UNKNOWN.into());
            }
            store
                .poc_change(
                    &task.id,
                    task.revision,
                    crate::store::poc::Change::AiKeyFailed(
                        "the AI key outcome is unknown; no key was saved".into(),
                    ),
                )
                .await?;
            return Ok(false);
        }
        if preparation == Preparation::AccountRequired {
            if crate::poc::key_renewal::is_renewal(task) {
                return Err(crate::poc::key_renewal::CREDIT.into());
            }
            store
                .poc_change(
                    &task.id,
                    task.revision,
                    crate::store::poc::Change::AiKeyFailed(
                        "no inference credit account is available".into(),
                    ),
                )
                .await?;
            return Ok(false);
        }
        let mint = Mint::ai_key(task, mint_name()?)?;
        store
            .ai_key_commit(KeyRecord::Request {
                task: task.id.clone(),
                call: proposal.call_id.clone(),
                path: crate::store::ai_keys::path(task),
                mint: mint.clone(),
                configuration: Some(
                    crate::poc::inference::configuration().ok_or("inference endpoint missing")?,
                ),
            })
            .await?;
        mint
    };
    let (status, mut value) = exchange(
        &fence,
        "POST",
        "/keys",
        Auth::Account,
        Some(ai_key_request(&mint)),
    )
    .await
    .map_err(|_| UNKNOWN)?;
    let raw_key = ClearedValue(value.0["data"]["api_key"].take());
    let key = raw_key
        .0
        .as_str()
        .map(|s| Zeroizing::new(s.as_bytes().to_vec()));

    if status >= 500 {
        return Err(UNKNOWN.into());
    }
    let accepted: Result<(), String> = async {
        let mut local = local.lock().await;
        let store = fence.store(&mut local)?;
        store.check_task_session(task, &task.start_session)?;
        if status != 201 {
            return Err("the credit service refused the key request".into());
        }
        let key = key
            .as_ref()
            .ok_or("the credit service returned an unusable key")?;
        crate::poc::inference::valid_key(key)
            .map_err(|_| "the credit service returned an unusable key")?;
        let account = store
            .credit_account()
            .ok_or("no inference credit account is available")?;
        if key.as_slice() == account.credit_id.0 || key.as_slice() == account.default_key.0 {
            return Err("the credit service returned an unusable key".into());
        }
        let (issuer_id, expires) = returned_mint(&value.0, &mint)
            .map_err(|_| "the credit service did not confirm the key limits")?;
        store
            .ai_key_commit(KeyRecord::Held {
                machine: task.machine.clone(),
                name: mint.name.clone(),
                issuer_id,
                expires,
                key: SecretText(Zeroizing::new(
                    std::str::from_utf8(key).map_err(|_| MINT_FAILED)?.into(),
                )),
            })
            .await?;
        Ok(())
    }
    .await;
    drop(key);
    drop(raw_key);
    drop(value);
    if let Err(reason) = accepted {
        // Keep the durable request open: an unusable answer cannot authorize another mint.
        return Err(format!(
            "{reason}. The recorded key request will not be sent again; check the credit account and Stop task before starting another request."
        ));
    }
    Ok(true)
}

/// Account-scoped, fenced retirement, serialized with minting and session cleanup.
pub(crate) async fn retire_ai_key(
    task: &crate::store::poc::Task,
    continuation: &crate::lifecycle::Continuation,
) -> Result<(), String> {
    let (guard, _active) =
        OperationFence::after_wait(continuation, Active::wait(), || REVISION.get())
            .await
            .map_err(|_| crate::poc::key_renewal::RETIRE_FAILED)?;
    let fence = Fence {
        guard,
        session: Some(task.start_session.clone()),
    };
    crate::poc::key_renewal::retire(&mut KeyRetirement { task, fence }).await
}

struct KeyRetirement<'a> {
    task: &'a crate::store::poc::Task,
    fence: Fence,
}
impl crate::poc::key_renewal::RetirementRuntime for KeyRetirement<'_> {
    async fn retirement(&mut self) -> Result<crate::store::ai_keys::Retirement, String> {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = self.fence.store(&mut local)?;
        store.poc_authority(&self.task.id, &self.task.start_session)?;
        store.check_key_retirement(self.task)?;
        store
            .ai_key_retirements_for(self.task)
            .cloned()
            .ok_or("key retirement missing".into())
    }
    async fn record(
        &mut self,
        state: crate::store::ai_keys::RetirementState,
    ) -> Result<(), String> {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = self.fence.store(&mut local)?;
        let issuer_id = store
            .ai_key_retirements_for(self.task)
            .ok_or("key retirement missing")?
            .key
            .record_id
            .clone();
        store
            .ai_key_commit(crate::store::ai_keys::Record::Retirement {
                task: self.task.id.clone(),
                issuer_id,
                state,
            })
            .await
    }
    async fn list(&mut self) -> Result<(u16, Value), String> {
        let (status, value) = exchange(
            &self.fence,
            "GET",
            "/keys?include_disabled=true",
            Auth::Account,
            None,
        )
        .await?;
        // Only public key metadata enters the shared decision logic; key bytes stay zeroizing.
        let keys = value.0["data"].as_array().map(|keys| {
            keys.iter()
                .map(|key| {
                    let mut public = serde_json::json!({"_id":key["_id"],"name":key["name"]});
                    if let Some(deleted_at) = key.get("deleted_at") {
                        public["deleted_at"] = deleted_at.clone();
                    }
                    public
                })
                .collect::<Vec<_>>()
        });
        let public = serde_json::json!({"status":value.0["status"],"has_more":value.0.get("has_more"),"next_cursor":value.0.get("next_cursor"),"data":keys});
        Ok((status, public))
    }
    async fn delete(&mut self, id: &str) -> Result<u16, String> {
        let exchange = Exchange::new()?;
        let request = {
            let local = crate::worker::local();
            let mut local = local.lock().await;
            let store = self.fence.store(&mut local)?;
            store.poc_authority(&self.task.id, &self.task.start_session)?;
            store.check_key_retirement(self.task)?;
            let retirement = store
                .ai_key_retirements_for(self.task)
                .ok_or("key retirement missing")?;
            if retirement.key.record_id != id
                || retirement.state != crate::store::ai_keys::RetirementState::Pending
            {
                return Err("key retirement identity changed".into());
            }
            prepare(
                store,
                &exchange,
                "DELETE",
                &format!("/keys/{id}"),
                Auth::Account,
                None,
            )?
        };
        // No writer wait between the last task check and dispatch.
        self.fence.check()?;
        exchange.finish(&request).await.map(|(status, _)| status)
    }
}
