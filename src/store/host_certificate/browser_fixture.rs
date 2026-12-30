//! The tracer's loopback typed-create stand-in. User-data stays in the request body.
use super::*;
use crate::harness::first_contact::{self, Outcome};
use wasm_bindgen::{JsCast, prelude::wasm_bindgen};

const MACHINE: &str = "machine-a";

#[wasm_bindgen]
pub async fn test_first_contact_prepare() -> Result<String, String> {
    let (data, relay_key) = {
        let local = crate::worker::local();
        let mut local = local.lock().await;
        let store = local.store().ok_or("locked")?;
        let mut entries = crate::dispatch::fixture_setup();
        entries[0].machine = MACHINE.into();
        store.approve_setup(entries).await?;
        store.allocate(Family::Passes).await?;
        let data = store.prepare_host_certificate(MACHINE).await?;
        let relay_key = store.relay_key().ok_or("missing fixture relay key")?;
        (data, hex::encode(relay_key.public_key()))
    };
    let worker: web_sys::WorkerGlobalScope = js_sys::global().unchecked_into();
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    init.set_redirect(web_sys::RequestRedirect::Error);
    let bytes = js_sys::Uint8Array::from(data.as_bytes());
    init.set_body(&bytes);
    let request = web_sys::Request::new_with_str_and_init("/fixture-first-boot", &init)
        .map_err(|_| "fixture create request")?;
    bytes.fill(0, 0, bytes.length());
    crate::local_network::check(&request.url())?;
    let response = wasm_bindgen_futures::JsFuture::from(worker.fetch_with_request(&request))
        .await
        .map_err(|_| "fixture create closed")?;
    if !response.unchecked_into::<web_sys::Response>().ok() {
        return Err("fixture create refused".into());
    }
    Ok(relay_key)
}

#[wasm_bindgen]
pub async fn test_first_contact_refusals() -> Result<String, String> {
    let local = crate::worker::local();
    let mut local = local.lock().await;
    let store = local.store().ok_or("locked")?;
    let binding = store.certificate_binding(MACHINE).ok_or(INELIGIBLE)?;
    let endpoint = store
        .introduction(&binding)
        .and_then(|intro| intro.endpoint.as_ref())
        .ok_or(INELIGIBLE)?
        .endpoint
        .clone();
    let session = store.admit_fixture("fixture-other").await?;
    let tool = crate::goals::Tool::Exec {
        machine: MACHINE.into(),
        command: "true".into(),
    };
    let model = store
        .check_tool(&session, &tool)
        .is_err_and(|why| why == "bound set");
    store.end_session(&session).await?;
    let restore = store.test_unpinned_restore(endpoint, binding.identity.index)?;
    Ok(json!({"model":model,"restore":restore}).to_string())
}

#[wasm_bindgen]
pub async fn test_first_contact_run(relay: String) -> String {
    let endpoint = TargetRecord {
        machine: MACHINE.into(),
        relay,
        profile: "v1".into(),
        host: "192.0.2.10".into(),
        port: 22,
        user: "root".into(),
        elevation: crate::jobs::Elevation::None,
        pin: String::new(),
    };
    match first_contact::connect(endpoint).await {
        Ok(Outcome::Pinned(target)) => json!({"pinned":target.pin}),
        Ok(Outcome::Paused) => json!({"paused":true}),
        Err(why) => why.to_json(),
    }
    .to_string()
}

#[wasm_bindgen]
pub async fn test_first_contact_state(handoff: bool) -> Result<String, String> {
    let local = crate::worker::local();
    let mut local = local.lock().await;
    let store = local.store().ok_or("locked")?;
    let binding = store.certificate_binding(MACHINE).ok_or(INELIGIBLE)?;
    let intro = store.introduction(&binding).ok_or(INELIGIBLE)?;
    let (state, deadline) = match intro.state {
        State::Open { deadline, .. } => ("open", Some(deadline)),
        State::Expired => ("expired", None),
        State::Consumed { removed: false, .. } => {
            ("consumed", intro.endpoint.as_ref().map(|c| c.deadline))
        }
        State::Consumed { removed: true, .. } => {
            ("removed", intro.endpoint.as_ref().map(|c| c.deadline))
        }
    };
    if handoff {
        let contact = intro.endpoint.clone().ok_or(INELIGIBLE)?;
        let ContactStatus::Pinned {
            fingerprint,
            removed: true,
        } = store
            .first_contact_status(&contact)
            .await
            .map_err(|_| INELIGIBLE)?
        else {
            return Err(INELIGIBLE.into());
        };
        // Stand in for the typed purchase handoff. The real pin still comes from the store.
        let mut target = contact.endpoint;
        target.pin = fingerprint;
        let pass = super::super::poc_targets::eligible_pass(store.allocation())
            .ok_or(INELIGIBLE)?
            .clone();
        let record = Store::<crate::store::opfs::Opfs>::purchase_target_record(
            target,
            binding.identity,
            pass,
            None,
            crate::dispatch::Access::ad_hoc(),
        );
        store.poc_targets.insert(MACHINE.into(), record);
    }
    Ok(json!({"state":state,"deadline":deadline,"records":store.next}).to_string())
}
