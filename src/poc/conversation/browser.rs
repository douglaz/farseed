//! One conversation turn from the worker: the held key goes only into this request's header,
//! and the reply reaches the page only after publication protection.
use super::*;
use std::cell::Cell;
use std::rc::Rc;
use wasm_bindgen::{JsCast, JsValue, closure::Closure};
use wasm_bindgen_futures::JsFuture;
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Own,
    Credit,
}

fn failure(code: &str, lost: Option<&str>) -> Value {
    json!({"error": code, "lost": lost})
}

fn function(object: &JsValue, name: &str) -> Option<js_sys::Function> {
    js_sys::Reflect::get(object, &name.into())
        .ok()
        .and_then(|value| value.dyn_into().ok())
}

/// Aborts the fetch when the browser timer fires; ADR-0024 keeps timers in the browser.
struct Deadline {
    worker: web_sys::WorkerGlobalScope,
    timer: i32,
    expired: Rc<Cell<bool>>,
    _callback: Closure<dyn FnMut()>,
}
impl Deadline {
    fn new(controller: &web_sys::AbortController) -> Result<Self, String> {
        let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let expired = Rc::new(Cell::new(false));
        let (flag, controller) = (expired.clone(), controller.clone());
        let callback = Closure::<dyn FnMut()>::new(move || {
            flag.set(true);
            controller.abort();
        });
        let timer = worker
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                callback.as_ref().unchecked_ref(),
                TIMEOUT_MS,
            )
            .map_err(|_| DOWN)?;
        Ok(Self {
            worker,
            timer,
            expired,
            _callback: callback,
        })
    }
}
impl Drop for Deadline {
    fn drop(&mut self) {
        self.worker.clear_timeout_with_handle(self.timer);
    }
}

async fn read_body(response: &web_sys::Response) -> Result<Zeroizing<Vec<u8>>, String> {
    let stream = js_sys::Reflect::get(response, &"body".into()).map_err(|_| DOWN)?;
    let mut output = Zeroizing::new(Vec::new());
    if stream.is_null() {
        return Ok(output);
    }
    let reader = function(&stream, "getReader")
        .ok_or(DOWN)?
        .call0(&stream)
        .map_err(|_| DOWN)?;
    let read = function(&reader, "read").ok_or(DOWN)?;
    loop {
        let promise: js_sys::Promise = read
            .call0(&reader)
            .map_err(|_| DOWN)?
            .dyn_into()
            .map_err(|_| DOWN)?;
        let chunk = JsFuture::from(promise).await.map_err(|_| DOWN)?;
        if js_sys::Reflect::get(&chunk, &"done".into())
            .map_err(|_| DOWN)?
            .as_bool()
            == Some(true)
        {
            return Ok(output);
        }
        let bytes = js_sys::Uint8Array::new(
            &js_sys::Reflect::get(&chunk, &"value".into()).map_err(|_| DOWN)?,
        );
        if output.len().saturating_add(bytes.length() as usize) > RESPONSE_BYTES {
            bytes.fill(0, 0, bytes.length());
            return Err(MALFORMED.into());
        }
        let offset = output.len();
        output.resize(offset + bytes.length() as usize, 0);
        bytes.copy_to(&mut output[offset..]);
        bytes.fill(0, 0, bytes.length());
    }
}

fn with_key<T>(
    store: &crate::store::Store<crate::store::opfs::Opfs>,
    source: Source,
    use_key: impl FnOnce(&[u8]) -> Result<T, String>,
) -> Result<T, String> {
    match source {
        Source::Own => crate::poc::inference::with_operator_key(use_key),
        Source::Credit => crate::poc::credit::browser::with_account_key(store, use_key),
    }
}

async fn turn(request: &str) -> Value {
    let turn = match Turn::parse(request) {
        Ok(turn) => turn,
        Err(code) => return failure(code, None),
    };
    let Ok(continuation) = crate::lifecycle::owner().continuation() else {
        return failure(NO_AI, None);
    };
    let controller = match web_sys::AbortController::new() {
        Ok(controller) => controller,
        Err(_) => return failure(DOWN, Some(DOWN)),
    };
    let local = crate::worker::local();
    // Choose the credential and build the request under the writer: Lock cannot interleave.
    let prepared = async {
        let mut local = local.lock().await;
        continuation.check().map_err(|_| NO_AI)?;
        if local.dispatch_refusal().is_some() {
            return Err(NO_AI.to_string());
        }
        let store = local.store().ok_or(NO_AI)?;
        let config = crate::poc::inference::configuration().ok_or(NO_AI)?;
        let source = if crate::poc::inference::operator_key_is_set() {
            Source::Own
        } else if crate::poc::credit::browser::selected()
            && store.credit_can_start()
            && crate::poc::credit::browser::account_chat_allowed(&config.endpoint)
        {
            Source::Credit
        } else {
            return Err(NO_AI.into());
        };
        #[cfg(feature = "tracer")]
        crate::local_network::check(&config.endpoint)?;
        let body = request_body(&config.model, &turn);
        let request = with_key(store, source, |key| {
            // Nothing held may leave inside the body: the turn must pass protection unchanged.
            if !crate::poc::inference::safe(store, &body, &[key]) {
                return Err(SECRET.into());
            }
            let encoded = Zeroizing::new(serde_json::to_vec(&body).map_err(|_| INVALID)?);
            let init = web_sys::RequestInit::new();
            init.set_method("POST");
            init.set_signal(Some(&controller.signal()));
            init.set_mode(web_sys::RequestMode::Cors);
            init.set_credentials(web_sys::RequestCredentials::Omit);
            init.set_cache(web_sys::RequestCache::NoStore);
            init.set_redirect(web_sys::RequestRedirect::Error);
            let headers = web_sys::Headers::new().map_err(|_| DOWN)?;
            headers
                .set("Content-Type", "application/json")
                .map_err(|_| DOWN)?;
            let authorization = Zeroizing::new(format!(
                "Bearer {}",
                std::str::from_utf8(key).map_err(|_| NO_AI)?
            ));
            headers
                .set("Authorization", &authorization)
                .map_err(|_| DOWN)?;
            init.set_headers(&headers);
            let array = js_sys::Uint8Array::from(encoded.as_slice());
            init.set_body(&array);
            let request = web_sys::Request::new_with_str_and_init(&config.endpoint, &init)
                .map_err(|_| DOWN.to_string());
            array.fill(0, 0, array.length());
            let _ = headers.delete("Authorization");
            request
        })?;
        Ok::<_, String>((source, request, config, crate::poc::inference::revision()))
    }
    .await;
    let (source, request, config, revision) = match prepared {
        Ok(prepared) => prepared,
        Err(code) if code == SECRET || code == NO_AI || code == INVALID => {
            return failure(&code, None);
        }
        Err(_) => return failure(DOWN, Some(DOWN)),
    };
    let credit = source == Source::Credit;
    let deadline = match Deadline::new(&controller) {
        Ok(deadline) => deadline,
        Err(_) => return failure(DOWN, Some(DOWN)),
    };
    let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    let exchange = async {
        let response: web_sys::Response = JsFuture::from(worker.fetch_with_request(&request))
            .await
            .map_err(|_| None)?
            .dyn_into()
            .map_err(|_| None)?;
        let status = response.status();
        let bytes = read_body(&response).await.map_err(|_| Some(status))?;
        Ok::<_, Option<u16>>((status, bytes))
    }
    .await;
    let timed_out = deadline.expired.get();
    drop(deadline);
    if continuation.check().is_err() {
        // Locked meanwhile: the reply belongs to nobody now.
        return failure(NO_AI, None);
    }
    let bytes = match exchange {
        Ok((status, bytes)) if (200..300).contains(&status) && !timed_out => bytes,
        Ok((status, _)) | Err(Some(status)) => {
            let balance = if credit && matches!(status, 401..=403 | 429) {
                crate::poc::credit::browser::balance_now().await.ok()
            } else {
                None
            };
            let loss = lost(Some(status), credit, balance);
            return failure(loss, Some(loss));
        }
        Err(None) => return failure(DOWN, Some(DOWN)),
    };
    let reply = match parse_reply(&bytes) {
        Ok(reply) => reply,
        Err(code) => return failure(code, None),
    };
    let shown = json!({
        "speak": reply.speak,
        "ui_card": reply.ui_card,
        "card_payload": reply.card_payload,
        "proposed_action": reply.proposed_action,
    });
    let mut local = local.lock().await;
    if continuation.check().is_err()
        || revision != crate::poc::inference::revision()
        || crate::poc::inference::configuration().as_ref() != Some(&config)
    {
        return failure(NO_AI, None);
    }
    let Some(store) = local.store() else {
        return failure(NO_AI, None);
    };
    let protected = with_key(store, source, |key| {
        store.protect_publication(&shown, &[key])
    });
    match protected {
        Ok(safe) if safe == shown => {
            json!({"ok": safe, "source": if credit { "credit" } else { "own" }})
        }
        _ => failure(WITHHELD, None),
    }
}

/// One conversation turn: `{lang, history, text?, servers}` in, `{ok: {speak, ui_card,
/// card_payload, proposed_action}, source}` or `{error, lost}` out.
#[wasm_bindgen::prelude::wasm_bindgen]
pub async fn conversation_turn(request: String) -> String {
    turn(&request).await.to_string()
}
