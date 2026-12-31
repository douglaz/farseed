//! The account-free provider's worker entry. It has no default origin.
use super::*;
use crate::poc::provisioning::provisiond::{Transport, WireReply, quote};
use crate::store::provisiond::{
    Approval, CertificateIntroduction, DeleteApproval, ENROLMENT_UNKNOWN, Enrollment,
    ExtendApproval, INVITATION_REFUSED, RECOVERY_OTHER_BALANCE, RECOVERY_REJECTED,
    RECOVERY_REPLACED, RECOVERY_UNANSWERED, Read, RelayStep,
};

thread_local! {
    static REQUEST: RefCell<std::rc::Weak<Pending>> = const { RefCell::new(std::rc::Weak::new()) };
    static LATE_REPLIES: RefCell<Vec<LateReply>> = const { RefCell::new(Vec::new()) };
    static ENROLLMENT: RefCell<Option<Rc<Enrollment>>> = const { RefCell::new(None) };
}

struct LateReply {
    pending: std::rc::Weak<Pending>,
    extension: bool,
}

fn clear_for_account_change() {
    ENROLLMENT.with_borrow_mut(|saved| *saved = None);
    LATE_REPLIES.with_borrow_mut(|replies| {
        replies.retain(|reply| {
            let Some(pending) = reply.pending.upgrade() else {
                return false;
            };
            if reply.extension {
                pending.stop();
            }
            !reply.extension
        });
    });
}

pub(super) fn clear() {
    ENROLLMENT.with_borrow_mut(|saved| *saved = None);
    pause();
}

/// Stops the open requests. A new account that is not saved yet stays in memory: a person leaves
/// the page for a moment to put its recovery code somewhere safe.
pub(super) fn pause() {
    LATE_REPLIES.with_borrow_mut(|replies| {
        for pending in replies
            .drain(..)
            .filter_map(|reply| reply.pending.upgrade())
        {
            pending.stop();
        }
    });
    REQUEST.with_borrow(|pending| {
        if let Some(pending) = pending.upgrade() {
            pending.stop();
        }
    });
}

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Enrol {
        invitation: crate::poc::credit::SecretText,
        #[serde(default)]
        replace_closed: bool,
    },
    ShowRecovery {
        enrollment_id: String,
    },
    ConfirmRecoverySaved {
        enrollment_id: Option<String>,
    },
    Restore {
        recovery: crate::poc::credit::SecretText,
    },
    Status,
    MachineStatus {
        machine: String,
    },
    Delete {
        approval: DeleteApproval,
    },
    DisposeDelete {
        machine: String,
        key: String,
    },
    SettleCommands {
        machine: String,
        calls: Vec<u64>,
    },
    ExtensionPrice {
        machine: String,
        additional_seconds: u64,
    },
    ApproveExtension {
        approval: ExtendApproval,
    },
    AdvanceExtension {
        machine: String,
        #[serde(default)]
        another_deposit: bool,
    },
    ExtensionStatus {
        machine: String,
    },
    DisposeExtension {
        machine: String,
        key: String,
        continuation: crate::dispatch::Continuation,
    },
    Read {
        request: Read,
        enrollment_id: Option<String>,
    },
    Quote {
        offer: serde_json::Value,
        runway_seconds: u64,
        headroom_sats: u64,
    },
    DisposeOrder {
        order_key: String,
    },
    Activate {
        #[serde(default)]
        another_deposit: bool,
    },
    Approve {
        plan: Approval,
    },
    Advance {
        machine: Option<String>,
        #[serde(default)]
        retry_sold_out: bool,
        #[serde(default)]
        another_deposit: bool,
        relay: Option<RelayStep>,
    },
}

#[derive(Serialize)]
struct EnrolmentReply<'a> {
    recovery: &'a str,
    enrollment_id: &'a str,
}

struct BrowserTransport(crate::lifecycle::Continuation);

impl Transport for BrowserTransport {
    async fn exchange(
        &mut self,
        origin: &str,
        path: &str,
        body: Option<&str>,
        bearer: Option<&str>,
        key: Option<&str>,
    ) -> Option<WireReply> {
        let url = format!("{origin}{path}");
        #[cfg(feature = "tracer")]
        crate::local_network::check(&url).ok()?;
        self.0.check().ok()?;
        if !VISIBLE.get() {
            return None;
        }
        let extension = path.ends_with("/actions/extend-runway");
        let late_key = key.filter(|_| path == "/v1/deposits" || extension);
        let pending = Rc::new(Pending {
            controller: web_sys::AbortController::new().ok()?,
            stopped: Cell::new(false),
            notify: Notify::new(),
        });
        let headers = web_sys::Headers::new().ok()?;
        if let Some(bearer) = bearer {
            let authorization = Zeroizing::new(format!("Bearer {bearer}"));
            headers.set("Authorization", &authorization).ok()?;
        }
        if let Some(key) = key {
            headers.set("Idempotency-Key", key).ok()?;
        }
        let init = web_sys::RequestInit::new();
        init.set_mode(web_sys::RequestMode::Cors);
        init.set_credentials(web_sys::RequestCredentials::Omit);
        init.set_redirect(web_sys::RequestRedirect::Error);
        init.set_cache(web_sys::RequestCache::NoStore);
        init.set_signal(Some(&pending.controller.signal()));
        if let Some(body) = body {
            init.set_method("POST");
            init.set_body(&JsValue::from_str(body));
            headers.set("Content-Type", "application/json").ok()?;
        } else {
            init.set_method("GET");
        }
        init.set_headers(&headers);
        let request = web_sys::Request::new_with_str_and_init(&url, &init).ok()?;
        let _ = headers.delete("Authorization");
        let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
        let weak = Rc::downgrade(&pending);
        REQUEST.with_borrow_mut(|slot| *slot = weak.clone());
        let callback = Closure::<dyn FnMut()>::new(move || {
            if let Some(pending) = weak.upgrade() {
                pending.stop();
            }
        });
        let timer = worker
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                callback.as_ref().unchecked_ref(),
                if late_key.is_some() { 30_000 } else { 15_000 },
            )
            .ok()?;
        PENDING.with_borrow_mut(|slot| *slot = Some(Rc::clone(&pending)));
        let registration = Wait {
            pending: Rc::clone(&pending),
            worker: worker.clone(),
            timer,
            _callback: callback,
        };
        let continuation = self.0.clone();
        let response = worker.fetch_with_request(&request);
        let request_pending = Rc::clone(&pending);
        let fetch = async move {
            let pending = request_pending;
            let cancelled = pending.notify.notified();
            let read_response = async {
                let response: web_sys::Response =
                    JsFuture::from(response).await.ok()?.dyn_into().ok()?;
                continuation.check().ok()?;
                let status = response.status();
                let headers = js_sys::Reflect::get(response.as_ref(), &"headers".into()).ok()?;
                let retry_after = function(&headers, "get")
                    .ok()?
                    .call1(&headers, &"Retry-After".into())
                    .ok()?
                    .as_string();
                let stream = js_sys::Reflect::get(&response, &"body".into()).ok()?;
                let reader = function(&stream, "getReader").ok()?.call0(&stream).ok()?;
                let read = function(&reader, "read").ok()?;
                let mut body = Zeroizing::new(Vec::new());
                loop {
                    let promise: js_sys::Promise = read.call0(&reader).ok()?.dyn_into().ok()?;
                    let chunk = JsFuture::from(promise).await.ok()?;
                    continuation.check().ok()?;
                    if pending.stopped.get() {
                        return None;
                    }
                    if js_sys::Reflect::get(&chunk, &"done".into()).ok()?.as_bool() == Some(true) {
                        break;
                    }
                    let bytes = js_sys::Uint8Array::new(
                        &js_sys::Reflect::get(&chunk, &"value".into()).ok()?,
                    );
                    let amount = bytes.length() as usize;
                    if body.len().saturating_add(amount) > BODY_LIMIT {
                        bytes.fill(0, 0, bytes.length());
                        return None;
                    }
                    let start = body.len();
                    body.resize(start + amount, 0);
                    bytes.copy_to(&mut body[start..]);
                    bytes.fill(0, 0, bytes.length());
                }
                Some(WireReply {
                    status,
                    retry_after,
                    received_at_ms: js_sys::Date::now() as u64,
                    body,
                })
            };
            let result =
                match futures_util::future::select(Box::pin(read_response), Box::pin(cancelled))
                    .await
                {
                    futures_util::future::Either::Left((result, _)) => result,
                    _ => None,
                };
            drop(registration);
            result
        };
        let Some(key) = late_key else {
            return fetch.await;
        };

        // Release the caller at the normal deadline. Keep listening for the exact
        // request until the hard timeout, visibility loss or worker retirement.
        let elapsed = Rc::new(Notify::new());
        let signal = Rc::clone(&elapsed);
        let soft_timeout = Closure::<dyn FnMut()>::new(move || signal.notify_one());
        let deadline = worker
            .set_timeout_with_callback_and_timeout_and_arguments_0(
                soft_timeout.as_ref().unchecked_ref(),
                15_000,
            )
            .ok()?;
        let outcome =
            futures_util::future::select(Box::pin(fetch), Box::pin(elapsed.notified())).await;
        worker.clear_timeout_with_handle(deadline);
        match outcome {
            futures_util::future::Either::Left((result, _)) => result,
            futures_util::future::Either::Right((_, pending_reply)) => {
                LATE_REPLIES.with_borrow_mut(|requests| {
                    requests.retain(|reply| reply.pending.strong_count() != 0);
                    requests.push(LateReply {
                        pending: Rc::downgrade(&pending),
                        extension,
                    });
                });
                let continuation = self.0.clone();
                let origin = origin.to_owned();
                let key = key.to_owned();
                wasm_bindgen_futures::spawn_local(async move {
                    if let Some(reply) = pending_reply.await {
                        let now_ms = reply.received_at_ms;
                        let local = crate::worker::local();
                        let mut local = local.lock().await;
                        if continuation.check().is_ok()
                            && VISIBLE.get()
                            && let Some(store) = local.store()
                        {
                            if extension {
                                let _ = store
                                    .provisiond_extension_answer(&origin, &key, reply)
                                    .await;
                            } else {
                                let _ = store
                                    .provisiond_deposit_answer(&origin, &key, reply, now_ms)
                                    .await;
                            }
                        }
                    }
                });
                None
            }
        }
    }
}

/// Called only from an explicitly configured provisiond flow. The enrolment answer is returned
/// directly to that caller for one-time display, outside the normal store report.
#[wasm_bindgen]
pub async fn provisiond_request(origin: String, request: String) -> Result<String, String> {
    answer(origin, request).await.or_else(|error| {
        // Each of these has its own next step for the person.
        matches!(
            error.as_str(),
            RECOVERY_REJECTED | RECOVERY_UNANSWERED | RECOVERY_REPLACED | RECOVERY_OTHER_BALANCE
        )
        .then(|| json!({"phase":error}).to_string())
        .ok_or(error)
    })
}

async fn answer(origin: String, request: String) -> Result<String, String> {
    let request = Zeroizing::new(request);
    let _active = Active::acquire()?;
    let origin = provider_origin(&origin)?;
    let action: Action = serde_json::from_str(&request).map_err(|_| REFUSED)?;
    let owner = crate::lifecycle::owner();
    let mut api = BrowserTransport(owner.continuation()?);
    let local = crate::worker::local();
    let mut local = local.lock().await;
    api.0.check()?;
    if !VISIBLE.get() || local.dispatch_refusal().is_some() {
        return Err(REFUSED.into());
    }
    crate::poc::inference::provider_entry_ready()?;
    let store = local.store().ok_or(REFUSED)?;
    let view = match action {
        Action::Enrol {
            invitation,
            replace_closed,
        } => {
            clear_for_account_change();
            match store
                .provisiond_enrol(&mut api, &origin, &invitation.0, replace_closed)
                .await
            {
                Ok(enrollment) => {
                    api.0.check()?;
                    if !VISIBLE.get() {
                        return Err(REFUSED.into());
                    }
                    let view = json!({"enrollment_id":enrollment.id()});
                    ENROLLMENT.with_borrow_mut(|saved| *saved = Some(Rc::new(enrollment)));
                    view
                }
                Err(error) if matches!(error.as_str(), INVITATION_REFUSED | ENROLMENT_UNKNOWN) => {
                    json!({"phase":error})
                }
                Err(error) => return Err(error),
            }
        }
        Action::ShowRecovery { enrollment_id } => {
            return ENROLLMENT.with_borrow_mut(|pending| {
                let enrollment = pending
                    .as_mut()
                    .filter(|enrollment| enrollment.for_request(&origin, &enrollment_id))
                    .and_then(Rc::get_mut)
                    .ok_or(REFUSED)?;
                let recovery = enrollment.show_recovery().ok_or(REFUSED)?;
                serde_json::to_string(&EnrolmentReply {
                    recovery: recovery.as_str(),
                    enrollment_id: enrollment.id(),
                })
                .map_err(|_| REFUSED.into())
            });
        }
        Action::ConfirmRecoverySaved { enrollment_id } => {
            if let Some(id) = enrollment_id {
                let enrollment = ENROLLMENT
                    .with_borrow_mut(|pending| Enrollment::take_confirmed(pending, &origin, &id))?;
                store.provisiond_confirm(enrollment).await?;
            } else if ENROLLMENT.with_borrow(Option::is_none) {
                store.provisiond_confirm_restored(&origin).await?;
            } else {
                return Err(REFUSED.into());
            }
            json!({"confirmed":true})
        }
        Action::Restore { recovery } => {
            clear_for_account_change();
            store
                .provisiond_restore(&mut api, &origin, &recovery.0)
                .await?
        }
        Action::Status => {
            let mut status = store.provisiond_status(&origin);
            ENROLLMENT.with_borrow(|pending| {
                if let Some(pending) = pending.as_ref().filter(|p| p.for_request(&origin, p.id())) {
                    status["enrollment_id"] = json!(pending.id());
                }
            });
            status
        }
        Action::MachineStatus { machine } => {
            store
                .provisiond_machine_status(&mut api, &origin, &machine, js_sys::Date::now() as u64)
                .await?
        }
        Action::Delete { approval } => {
            store
                .provisiond_delete(&mut api, &origin, approval, js_sys::Date::now() as u64)
                .await?
        }
        Action::DisposeDelete { machine, key } => {
            store
                .provisiond_dispose_delete(&origin, &machine, &key)
                .await?
        }
        Action::SettleCommands { machine, calls } => {
            store
                .provisiond_settle_commands(&origin, &machine, calls)
                .await?
        }
        Action::ExtensionPrice {
            machine,
            additional_seconds,
        } => {
            store
                .provisiond_extension_price(
                    &mut api,
                    &origin,
                    &machine,
                    additional_seconds,
                    js_sys::Date::now() as u64,
                )
                .await?
        }
        Action::ApproveExtension { approval } => {
            store
                .provisiond_approve_extension(
                    &mut api,
                    &origin,
                    approval,
                    js_sys::Date::now() as u64,
                )
                .await?
        }
        Action::AdvanceExtension {
            machine,
            another_deposit,
        } => {
            store
                .provisiond_advance_extension(
                    &mut api,
                    &origin,
                    &machine,
                    another_deposit,
                    js_sys::Date::now() as u64,
                )
                .await?
        }
        Action::ExtensionStatus { machine } => {
            store
                .provisiond_extension_status(
                    &mut api,
                    &origin,
                    &machine,
                    js_sys::Date::now() as u64,
                )
                .await?
        }
        Action::DisposeExtension {
            machine,
            key,
            continuation,
        } => {
            store
                .provisiond_dispose_extension(&origin, &machine, &key, continuation)
                .await?
        }
        Action::Read {
            request,
            enrollment_id,
        } => {
            let now_ms = js_sys::Date::now() as u64;
            if let Some(id) = enrollment_id {
                let Read::Offers { provider } = request else {
                    return Err(REFUSED.into());
                };
                // The account stays where it is: hiding the page ends this read, not the account.
                let pending = ENROLLMENT
                    .with_borrow(Option::clone)
                    .filter(|pending| pending.for_request(&origin, &id))
                    .ok_or(REFUSED)?;
                store
                    .provisiond_pending_offers(&mut api, &pending, provider, now_ms)
                    .await?
            } else {
                store
                    .provisiond_read_at(&mut api, &origin, request, now_ms)
                    .await?
            }
        }
        Action::Quote {
            offer,
            runway_seconds,
            headroom_sats,
        } => quote(&offer, runway_seconds, headroom_sats).ok_or(REFUSED)?,
        Action::DisposeOrder { order_key } => {
            store.provisiond_dispose_order(&origin, &order_key).await?
        }
        Action::Activate { another_deposit } => {
            store
                .provisiond_activate(
                    &mut api,
                    &origin,
                    0,
                    another_deposit,
                    js_sys::Date::now() as u64,
                )
                .await?
        }
        Action::Approve { plan } => store.provisiond_approve(&mut api, &origin, plan).await?,
        Action::Advance {
            machine,
            retry_sold_out,
            another_deposit,
            relay,
        } => {
            store
                .provisiond_advance_named(
                    &mut api,
                    &mut CertificateIntroduction,
                    (&origin, machine.as_deref(), relay.as_ref()),
                    retry_sold_out,
                    another_deposit,
                    js_sys::Date::now() as u64,
                )
                .await?
        }
    };
    api.0.check()?;
    drop(local);
    // A saved order keeps this phase; only the step that names the endpoint connects.
    if view["phase"] == "first_contact" && view.get("endpoint").is_some() {
        use crate::harness::first_contact::{Outcome, connect};
        let endpoint = serde_json::from_value(view["endpoint"].clone()).map_err(|_| REFUSED)?;
        return Ok(match connect(endpoint).await {
            Ok(Outcome::Pinned(target)) => json!({"phase":"pinned","target":target}),
            Ok(Outcome::Paused) => view,
            Err(refusal) => {
                let mut view = view;
                view["status"] = refusal.to_json();
                view
            }
        }
        .to_string());
    }
    Ok(view.to_string())
}
