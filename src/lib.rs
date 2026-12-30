//! The tau-web harness: the build's pin on the specification and the publisher-chosen inputs
//! it compiles in from that pinned tree (ADR-0031, gated in `build.rs`), and the harness worker's
//! wasm module: one recorded command over a pinned SSH connection through the relay
//! (`harness`), the encrypted local store it records to (`store`), the operator seed and its
//! child keys (`seed`), the dedicated seed-backup ceremony, allocation indices for those keys
//! (`allocation`), and the credential types with their `SEC-5` rows (`credential`).
//! `testonly` is the tracer's, and only the `tracer` feature compiles it.

pub mod allocation;
pub mod binding;
mod bolt11;
pub mod clock;
pub mod credential;
pub mod declaration;
pub mod delivery;
pub mod dispatch;
pub mod goals;
pub mod harness;
pub mod inference;
pub mod inference_limits;
pub mod jobs;
pub mod lifecycle;
#[cfg(any(all(feature = "tracer", target_arch = "wasm32"), test))]
mod local_network;
pub mod modes;
pub mod pins;
pub mod poc;
pub mod redaction;
pub mod relay_auth;
pub mod seed;
pub mod store;
#[cfg(feature = "tracer")]
pub mod testonly;

/// The spec commit this build was compiled from. Every release records it (ADR-0031).
pub const SPEC_COMMIT: &str = env!("TAU_SPEC_COMMIT");

include!(concat!(env!("OUT_DIR"), "/pinned.rs"));

/// What code in the harness worker's context can call, in every build.
#[cfg(target_arch = "wasm32")]
mod worker {
    use crate::credential::LocalPassphrase;
    use crate::dispatch::{Approval, Terminal};
    use crate::harness::{AppendRefusal, Entry, Journal};
    use crate::store::Local;
    use crate::store::opfs::{Opfs, WebCrypto};
    use js_sys::Uint8Array;
    use std::rc::Rc;
    use tokio::sync::Mutex;
    use wasm_bindgen::prelude::wasm_bindgen;

    type Harness = Local<Opfs, WebCrypto>;

    thread_local! {
        /// The worker's one store. `worker.js` opens it only once it holds the writer lock.
        static LOCAL: Rc<Mutex<Harness>> =
            Rc::new(Mutex::new(Local::new(Opfs::default(), WebCrypto)));
    }

    pub(crate) fn local() -> Rc<Mutex<Harness>> {
        LOCAL.with(Rc::clone)
    }

    #[wasm_bindgen(start)]
    fn start() {
        console_error_panic_hook::set_once();
    }

    /// The spec commit the module was built from, which the page shows once the worker is up.
    #[wasm_bindgen]
    pub fn spec_commit() -> String {
        super::SPEC_COMMIT.to_string()
    }

    /// Reads the store's directory, once `worker.js` holds the writer lock (`STA-1`, `STA-7`):
    /// the state the page shows, as JSON.
    #[wasm_bindgen]
    pub async fn open() -> String {
        local().lock().await.open().await.to_string()
    }

    #[wasm_bindgen]
    pub fn identify_execution(identity: String) -> Result<(), wasm_bindgen::JsValue> {
        crate::lifecycle::owner()
            .identify(identity)
            .map_err(Into::into)
    }

    /// Creates the store with the passphrase's UTF-8 bytes, which are zero-filled at once.
    #[wasm_bindgen]
    pub async fn create(passphrase: Uint8Array) -> String {
        let passphrase = take(&passphrase);
        local().lock().await.create(passphrase).await.to_string()
    }

    /// Restores a vault where there is none, from its twelve words and exported server list.
    /// The words and the passphrase are zero-filled at once.
    #[wasm_bindgen]
    pub async fn restore(words: Uint8Array, list: String, passphrase: Uint8Array) -> String {
        let secret = zeroize::Zeroizing::new(words.to_vec());
        words.fill(0, 0, words.length());
        let passphrase = take(&passphrase);
        local()
            .lock()
            .await
            .restore(passphrase, secret, &list)
            .await
            .to_string()
    }

    /// The unlocked vault's non-secret server list (`farseed-servers-v1:`), or its refusal.
    #[wasm_bindgen]
    pub async fn server_list() -> String {
        local().lock().await.server_list().to_string()
    }

    /// Erases a closed vault on explicit request. An in-flight store operation refuses the erase.
    #[wasm_bindgen]
    pub async fn erase_closed_vault() -> bool {
        let local = local();
        match local.try_lock() {
            Ok(mut vault) => vault.erase_closed_vault().await.is_ok(),
            Err(_) => false,
        }
    }

    /// Unlocks the store with the passphrase's UTF-8 bytes, which are zero-filled at once.
    #[wasm_bindgen]
    pub async fn unlock(passphrase: Uint8Array) -> String {
        let passphrase = take(&passphrase);
        let shared = local();
        let mut local = shared.lock().await;
        let report = local.unlock(passphrase).await;
        let timing = crate::store::unlock_marks::Timer::new(
            crate::store::unlock_marks::Mark::UnlockSerialize,
        );
        let encoded = report.to_string();
        timing.count(
            crate::store::unlock_marks::Counter::UnlockReportBytes,
            encoded.len() as u64,
        );
        encoded
    }

    /// Numeric-only JS measurements use the same output scan as Rust's timing post.
    #[wasm_bindgen]
    pub async fn publish_unlock_worker_timings(call_ms: f64, json_ms: f64) {
        let shared = local();
        let mut local = shared.lock().await;
        crate::store::unlock_marks::post_worker(
            local.store().map(|store| &*store),
            call_ms,
            json_ms,
        );
    }

    #[wasm_bindgen]
    pub async fn deployment_configure(
        origin: Option<String>,
        bytes: Uint8Array,
        public_fields: String,
    ) -> Result<bool, wasm_bindgen::JsValue> {
        let secret = zeroize::Zeroizing::new(bytes.to_vec());
        bytes.fill(0, 0, bytes.length());
        local()
            .lock()
            .await
            .deployment_configure(origin, &secret, &public_fields)
            .map_err(Into::into)
    }

    /// The only mnemonic output: the dedicated seed-backup display message, or null.
    #[wasm_bindgen]
    pub async fn seed_backup_display() -> String {
        local().lock().await.seed_backup_display().to_string()
    }

    #[wasm_bindgen]
    pub async fn seed_backup_answer() -> String {
        local().lock().await.seed_backup_answer().to_string()
    }

    #[wasm_bindgen]
    pub async fn seed_backup_reentry(words: Uint8Array) -> String {
        let secret = zeroize::Zeroizing::new(words.to_vec());
        words.fill(0, 0, words.length());
        local()
            .lock()
            .await
            .seed_backup_complete(Some(secret))
            .await
            .to_string()
    }

    #[wasm_bindgen]
    pub async fn seed_backup_skip() -> String {
        local()
            .lock()
            .await
            .seed_backup_complete(None)
            .await
            .to_string()
    }

    /// Called only on a fresh locked worker, after the page terminated the previous one.
    #[wasm_bindgen]
    pub async fn seed_backup_redisplay(passphrase: Uint8Array) -> String {
        let passphrase = take(&passphrase);
        let shared = local();
        let mut local = shared.lock().await;
        let report = local.seed_backup_redisplay(passphrase).await;
        let timing = crate::store::unlock_marks::Timer::new(
            crate::store::unlock_marks::Mark::UnlockSerialize,
        );
        let encoded = report.to_string();
        timing.count(
            crate::store::unlock_marks::Counter::UnlockReportBytes,
            encoded.len() as u64,
        );
        encoded
    }

    #[wasm_bindgen]
    pub async fn poc_configure(
        endpoint: String,
        model: String,
        key: Uint8Array,
        sessions: String,
    ) -> String {
        let secret = zeroize::Zeroizing::new(key.to_vec());
        key.fill(0, 0, key.length());
        let result = match serde_json::from_str::<Vec<String>>(&sessions) {
            Ok(sessions) => {
                crate::poc::inference::configure(endpoint, model, secret, sessions).await
            }
            Err(_) => Err("invalid inference session context".into()),
        };
        local()
            .lock()
            .await
            .report(result.as_ref().err().map(String::as_str))
            .to_string()
    }

    #[wasm_bindgen]
    pub fn poc_key_is_set() -> bool {
        crate::poc::inference::key_is_set()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_poc_protect_output(value: String) -> String {
        let local = local();
        let mut local = local.lock().await;
        let result = match (
            local.store(),
            serde_json::from_str::<serde_json::Value>(&value),
        ) {
            (Some(store), Ok(value)) => store.protect_output(&value),
            _ => Err("protected output unavailable".into()),
        };
        result
            .unwrap_or_else(|why| serde_json::json!({"withheld":why}))
            .to_string()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_poc_job_evidence(
        output: String,
        stderr: String,
        key: String,
        previous_key: String,
        command: Option<String>,
        sudo: bool,
    ) -> String {
        crate::store::poc_targets::test_poc_job_evidence(
            output,
            stderr,
            key,
            previous_key,
            command,
            sudo,
        )
        .await
        .unwrap_or_else(|why| serde_json::json!({"withheld":why}))
        .to_string()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_poc_prepare_release(
        output: String,
        held: bool,
    ) -> Result<(), wasm_bindgen::JsValue> {
        let local = local();
        let mut local = local.lock().await;
        let evidence = local
            .store()
            .ok_or("locked")?
            .test_poc_prepare_release(output)
            .await?;
        crate::testonly::prepare_poc_release(evidence, held);
        Ok(())
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_poc_release_counts() -> Result<String, wasm_bindgen::JsValue> {
        Ok(local()
            .lock()
            .await
            .store()
            .ok_or("locked")?
            .test_poc_release_counts()
            .to_string())
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_poc_next(goal: String, machine: String, steps: String) -> String {
        let Ok(steps) =
            serde_json::from_str::<Vec<(String, crate::goals::Tool, serde_json::Value)>>(&steps)
        else {
            return serde_json::json!({"pause":"invalid completed steps"}).to_string();
        };
        let context = async {
            if !crate::poc::inference::key_is_set() {
                return Err("inference endpoint missing or key missing".to_string());
            }
            let local = local();
            let mut writer = local.lock().await;
            let store = writer.store().ok_or("locked")?;
            store
                .test_poc_inference_request(&machine, goal, steps)
                .await
        }
        .await;
        let (task, session) = match context {
            Ok(context) => context,
            Err(pause) => return serde_json::json!({"pause":pause}).to_string(),
        };
        match crate::poc::inference::next(&task, &session).await {
            Ok((id, tool, _)) => serde_json::json!({"id":id,"tool":tool}).to_string(),
            Err(crate::poc::inference::ReplyError::Pause(reason)) => {
                serde_json::json!({"pause":reason}).to_string()
            }
            Err(crate::poc::inference::ReplyError::Malformed { reason, cut_off }) => {
                serde_json::json!({"malformed":reason,"cut_off":cut_off}).to_string()
            }
        }
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_poc_journal(needle: String) -> String {
        local()
            .lock()
            .await
            .store()
            .expect("fixture unlocked")
            .test_poc_journal(&needle)
            .await
            .expect("authenticated fixture journal")
            .to_string()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_application_key_history() -> String {
        let local = local();
        let mut writer = local.lock().await;
        let result = writer
            .store()
            .expect("fixture unlocked")
            .test_application_key_history();
        writer
            .report(result.as_ref().err().map(String::as_str))
            .to_string()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_task_history(update: bool) -> String {
        let local = local();
        let mut writer = local.lock().await;
        let result = writer
            .store()
            .expect("fixture unlocked")
            .test_task_history(update);
        writer
            .report(result.as_ref().err().map(String::as_str))
            .to_string()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_command_history(stage: String, publish: bool) -> String {
        let local = local();
        let mut writer = local.lock().await;
        writer
            .store()
            .expect("fixture unlocked")
            .test_command_history(&stage)
            .expect("command history fixture");
        if publish {
            writer.report(None).to_string()
        } else {
            String::new()
        }
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_session_history(stage: String) -> String {
        let local = local();
        let mut writer = local.lock().await;
        let result = writer
            .store()
            .expect("fixture unlocked")
            .test_session_history(&stage);
        writer
            .report(result.as_ref().err().map(String::as_str))
            .to_string()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_purchase_history(end: u32, renew: bool) -> String {
        let local = local();
        let mut writer = local.lock().await;
        let result = writer
            .store()
            .expect("fixture unlocked")
            .test_purchase_history(end, renew);
        writer
            .report(result.as_ref().err().map(String::as_str))
            .to_string()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_approval_neighbor() -> String {
        let local = local();
        let mut writer = local.lock().await;
        let result = writer
            .store()
            .expect("fixture unlocked")
            .test_approval_neighbor()
            .await;
        writer
            .report(result.as_ref().err().map(String::as_str))
            .to_string()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_pending_context(kind: String) -> String {
        let local = local();
        let mut writer = local.lock().await;
        writer
            .store()
            .expect("fixture unlocked")
            .test_pending_context(&kind)
            .await
            .expect("pending fixture context");
        writer.report(None).to_string()
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_credit_append_probe(value: String) -> String {
        let local = local();
        let mut local = local.lock().await;
        let result = local
            .store()
            .expect("fixture unlocked")
            .test_credit_append_probe(value)
            .await;
        serde_json::json!({"refused":result.is_err()}).to_string()
    }

    /// Fixture-only corruption of the access projection to exercise the real admission
    /// path. Nothing is appended and the valid projection is restored before returning.
    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_poc_transport(machine: String, collect: bool, replacement: String) -> String {
        let writer = local();
        let old = if replacement.is_empty() {
            None
        } else {
            let target: crate::poc::targets::TargetRecord = match serde_json::from_str(&replacement)
            {
                Ok(target) => target,
                Err(_) => return serde_json::json!({"refused":"fixture schema"}).to_string(),
            };
            match writer
                .lock()
                .await
                .store()
                .expect("fixture unlocked")
                .test_poc_replace_target(&machine, target)
            {
                Ok(old) => Some(old),
                Err(why) => return serde_json::json!({"refused":why}).to_string(),
            }
        };
        let target = crate::harness::Target {
            machine: machine.clone(),
            stored: true,
            relay: String::new(),
            profile: String::new(),
            host: String::new(),
            port: 0,
            user: String::new(),
        };
        let mut journal = StoreJournal {
            local: writer.clone(),
            unavailable: false,
        };
        let pins = crate::poc::targets::StoredPins::default();
        let report = if collect {
            match crate::harness::collect_jobs(&pins, &mut journal, &target, false).await {
                Ok(records) => serde_json::json!({"collected":records}),
                Err(why) => why.to_json(),
            }
        } else {
            crate::harness::report(
                &crate::harness::run_command(
                    &pins,
                    &mut journal,
                    &target,
                    b"printf ok",
                    None,
                    false,
                )
                .await,
            )
        };
        if let Some(old) = old {
            writer
                .lock()
                .await
                .store()
                .expect("fixture unlocked")
                .test_poc_replace_target(&machine, old)
                .expect("fixture restored");
        }
        report.to_string()
    }

    /// Corrupt only the fixture projection after binding; no durable target changes.
    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_poc_profile(
        machine: String,
        profile: String,
    ) -> Result<(), wasm_bindgen::JsValue> {
        let local = local();
        let mut writer = local.lock().await;
        let store = writer.store().ok_or("locked")?;
        let mut target = store.poc_target(&machine).ok_or("fixture target")?.clone();
        target.profile = profile;
        store.test_poc_replace_target(&machine, target)?;
        Ok(())
    }

    #[wasm_bindgen]
    pub async fn poc_enroll(request: String) -> String {
        local().lock().await.poc_enroll(&request).await.to_string()
    }

    #[wasm_bindgen]
    pub async fn poc_bind(machine: String, start: Option<String>) -> String {
        let local = local();
        let mut local = local.lock().await;
        match start {
            Some(request) => local.poc_bind_start(&machine, &request).await,
            None => local.poc_bind(&machine).await,
        }
        .to_string()
    }

    #[wasm_bindgen]
    pub async fn poc_accept(request: String) -> String {
        local().lock().await.poc_accept(&request).await.to_string()
    }

    #[wasm_bindgen]
    pub async fn poc_propose_requirements(request: String) -> String {
        local()
            .lock()
            .await
            .poc_propose_requirements(&request)
            .to_string()
    }

    #[wasm_bindgen]
    pub async fn poc_public_keys(machine: String) -> String {
        let local = local();
        let mut local = local.lock().await;
        let keys = local.poc_public_keys(&machine);
        let mut report = local.report(None);
        report["poc_keys"] = keys;
        report.to_string()
    }

    #[wasm_bindgen]
    pub async fn setup_approve() -> String {
        local().lock().await.setup_approve().await.to_string()
    }

    #[wasm_bindgen]
    pub async fn setup_answer(request: String) -> String {
        local()
            .lock()
            .await
            .setup_answer(&request)
            .await
            .to_string()
    }

    #[wasm_bindgen]
    pub async fn bind(request: String) -> String {
        local().lock().await.bind(&request).await.to_string()
    }

    /// Exercise the real store allocator without adding a served consumer.
    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_allocate(family: String) -> String {
        let family = match serde_json::from_value::<crate::allocation::Family>(family.into()) {
            Ok(family) => family,
            Err(_) => return serde_json::json!({"refused":"unknown family"}).to_string(),
        };
        let local = local();
        let mut local = local.lock().await;
        match local.store() {
            Some(store) => match store.allocate(family).await {
                Ok(identity) => serde_json::json!({"identity":identity}).to_string(),
                Err(reason) => serde_json::json!({"refused":reason}).to_string(),
            },
            None => serde_json::json!({"refused":"locked"}).to_string(),
        }
    }

    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_seed_backup_fail_append() {
        if let Some(store) = local().lock().await.store() {
            store.storage().fail_next_move.set(true);
        }
    }

    /// The replayed calls, terminal evidence and dispositions, with the store's lock state and
    /// record numbers. No key material.
    #[wasm_bindgen]
    pub async fn store_state() -> String {
        local().lock().await.inspect().to_string()
    }

    /// Hold the real store writer until the tracer releases its promise.
    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_writer(
        release: js_sys::Promise,
        acquired: js_sys::Function,
    ) -> Result<(), wasm_bindgen::JsValue> {
        let local = local();
        let _writer = local.lock().await;
        acquired.call0(&wasm_bindgen::JsValue::NULL)?;
        wasm_bindgen_futures::JsFuture::from(release).await?;
        Ok(())
    }

    /// Hold the actual writer, then apply one synthetic affected-session condition before
    /// a queued command can acquire it. No global end or generation change is involved.
    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_writer_transition(
        session: String,
        transition: String,
        release: js_sys::Promise,
        acquired: js_sys::Function,
    ) -> Result<(), wasm_bindgen::JsValue> {
        let local = local();
        let mut writer = local.lock().await;
        acquired.call0(&wasm_bindgen::JsValue::NULL)?;
        wasm_bindgen_futures::JsFuture::from(release).await?;
        if transition != "eligible" && transition != "expired" {
            writer
                .store()
                .ok_or("locked")?
                .synthetic_session_transition(&session, &transition)
                .map_err(wasm_bindgen::JsValue::from)?;
        }
        Ok(())
    }

    /// End and rebind while holding the real writer ahead of a queued admission.
    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub async fn test_writer_rebind(
        session: String,
        transition: String,
        release: js_sys::Promise,
        acquired: js_sys::Function,
    ) -> Result<String, wasm_bindgen::JsValue> {
        let local = local();
        let mut writer = local.lock().await;
        let origin = writer
            .store()
            .ok_or("locked")?
            .live_goal_session(&session)?;
        acquired.call0(&wasm_bindgen::JsValue::NULL)?;
        wasm_bindgen_futures::JsFuture::from(release).await?;
        let store = writer.store().ok_or("locked")?;
        let current = if transition == "eligible" {
            store.check_current_session(&origin)?;
            origin.clone()
        } else {
            store.synthetic_session_transition(&session, &transition)?;
            // Re-entry requires durable End even after synthetic readiness loss.
            store.end_session(&session).await?;
            store.admit_fixture(&origin.bound_set[0]).await?;
            store
                .connection_session(&origin.bound_set[0])
                .await
                .map_err(|why| format!("{why:?}"))?
        };
        Ok(
            serde_json::json!({"original":origin.identity,"ended":origin.ended.get(),
            "current":current.identity,"same_object":Rc::ptr_eq(&origin,&current),"before":writer.inspect()})
            .to_string(),
        )
    }

    /// Count completed held-request reads without acquiring the writer.
    #[cfg(feature = "tracer")]
    #[wasm_bindgen]
    pub fn test_completed_reads() -> u32 {
        crate::testonly::completed_reads()
    }

    /// The passphrase as the secret type; the JavaScript array it came in is zero-filled.
    fn take(passphrase: &Uint8Array) -> LocalPassphrase {
        let secret = LocalPassphrase::new(passphrase.to_vec());
        passphrase.fill(0, 0, passphrase.length());
        secret
    }

    /// The store's journal, which holds the store only inside an append or a read, so a command
    /// awaiting its record never holds it.
    pub(crate) struct StoreJournal {
        pub(crate) local: Rc<Mutex<Harness>>,
        pub(crate) unavailable: bool,
    }

    impl Journal for StoreJournal {
        async fn check_signature(
            &mut self,
            machine: &str,
            command: &[u8],
        ) -> Result<(), AppendRefusal> {
            #[cfg(feature = "tracer")]
            crate::testonly::session_point("signature_writer").await;
            let mut local = self.local.lock().await;
            if crate::harness::inference::ending() {
                return Err(AppendRefusal::Storage("sessions ended".into()));
            }
            match local.store() {
                Some(store) => store.check_signature(machine, command).await,
                None => Err(AppendRefusal::Storage("the store is locked".into())),
            }
        }

        async fn check(&self, machine: &str) -> Result<(), AppendRefusal> {
            match self.local.lock().await.store() {
                Some(store) => store.check(machine).await,
                None => Err(AppendRefusal::Storage("the store is locked".into())),
            }
        }

        async fn terminal(&mut self, terminal: &Terminal) -> Result<u64, String> {
            match self.local.lock().await.store() {
                Some(store) => store.terminal(terminal).await,
                None => Err("the store is locked".into()),
            }
        }

        async fn append(
            &mut self,
            entry: &Entry,
            approval: &Approval,
        ) -> Result<u64, AppendRefusal> {
            let continuation = crate::lifecycle::owner()
                .continuation()
                .map_err(AppendRefusal::Storage)?;
            #[cfg(feature = "tracer")]
            crate::testonly::session_point("command_writer").await;
            let mut local = self.local.lock().await;
            continuation.check().map_err(AppendRefusal::Storage)?;
            if crate::harness::inference::ending() {
                return Err(AppendRefusal::Storage("sessions ended".into()));
            }
            match local.store() {
                Some(store) => store.append(entry, approval).await,
                None => Err(AppendRefusal::Storage("the store is locked".into())),
            }
        }

        async fn read(&self, seq: u64) -> Option<Entry> {
            match self.local.lock().await.store() {
                Some(store) => store.read(seq).await,
                None => None,
            }
        }

        async fn intent(&self, call: u64) -> Option<crate::dispatch::Intent> {
            match self.local.lock().await.store() {
                Some(store) => store.intent(call).await,
                None => None,
            }
        }

        async fn collectable(&self, machine: &str) -> Result<Vec<crate::dispatch::Intent>, String> {
            match self.local.lock().await.store() {
                Some(store) => store.collectable(machine).await,
                None => Err("the store is locked".into()),
            }
        }

        async fn job_evidence(
            &mut self,
            evidence: &crate::jobs::Evidence,
        ) -> Result<crate::jobs::Report, String> {
            match self.local.lock().await.store() {
                Some(store) => store.job_evidence(evidence).await,
                None => Err("the store is locked".into()),
            }
        }

        async fn job_evidence_unless_stopped(
            &mut self,
            evidence: &crate::jobs::Evidence,
            stop: &crate::harness::Stop,
        ) -> Option<Result<crate::jobs::Report, String>> {
            #[cfg(feature = "tracer")]
            crate::testonly::session_point("evidence_writer").await;
            crate::harness::write::unless_stopped(
                self.local.lock(),
                stop.notified(),
                || stop.stopped(),
                async |mut local| match local.store() {
                    Some(store) => store.job_evidence(evidence).await,
                    None => Err("the store is locked".into()),
                },
            )
            .await
        }
    }

    impl crate::harness::BoundJournal for StoreJournal {
        async fn append_bound(
            &mut self,
            session: &crate::binding::Session,
            entry: &Entry,
            approval: &Approval,
        ) -> Result<u64, AppendRefusal> {
            let continuation = crate::lifecycle::owner()
                .continuation()
                .map_err(AppendRefusal::Storage)?;
            #[cfg(feature = "tracer")]
            crate::testonly::session_point("command_writer").await;
            let mut local = self.local.lock().await;
            continuation.check().map_err(AppendRefusal::Storage)?;
            if crate::harness::inference::ending() {
                return Err(AppendRefusal::Storage("sessions ended".into()));
            }
            let store = local
                .store()
                .ok_or_else(|| AppendRefusal::Storage("the store is locked".into()))?;
            store
                .check_current_session(session)
                .map_err(AppendRefusal::Storage)?;
            if !session.bound_set.contains(&entry.machine)
                || entry.provenance.as_ref().and_then(|p| p.session.as_deref())
                    != Some(&session.identity)
            {
                return Err(AppendRefusal::Storage("stale session binding".into()));
            }
            store.append(entry, approval).await
        }
        async fn uncommitted(
            &self,
            evidence: &crate::jobs::Evidence,
            machine: &str,
            command: &str,
        ) -> Result<crate::jobs::Report, String> {
            self.local
                .lock()
                .await
                .store()
                .ok_or("locked")?
                .uncommitted(evidence, machine, command)
                .await
        }
        async fn release(&self, value: serde_json::Value) -> Result<serde_json::Value, String> {
            #[cfg(feature = "tracer")]
            crate::testonly::session_point("command_release_writer").await;
            let mut local = self.local.lock().await;
            let store = local.store().ok_or("locked")?;

            store.protect_command_results(&value)
        }
        async fn machine_contact(
            &self,
            session: &crate::binding::Session,
            machine: &str,
        ) -> Result<(), String> {
            self.local
                .lock()
                .await
                .store()
                .ok_or("locked")?
                .check_bound_contact(session, machine)
        }
        async fn current(&self, session: &crate::binding::Session) -> Result<(), String> {
            self.local
                .lock()
                .await
                .store()
                .ok_or("locked")?
                .check_current_session(session)
        }
        async fn connection_session(
            &mut self,
            machine: &str,
            origin: Option<&Rc<crate::binding::Session>>,
        ) -> Result<Rc<crate::binding::Session>, crate::binding::AdmissionRefusal> {
            #[cfg(feature = "tracer")]
            crate::testonly::session_point("connection_writer").await;
            let writer = std::pin::pin!(self.local.lock());
            #[cfg(feature = "tracer")]
            let mut writer = writer;
            #[cfg(feature = "tracer")]
            let mut local = match futures_util::poll!(writer.as_mut()) {
                std::task::Poll::Ready(guard) => guard,
                std::task::Poll::Pending => {
                    crate::testonly::session_point("connection_queued").await;
                    writer.await
                }
            };
            #[cfg(not(feature = "tracer"))]
            let mut local = writer.await;
            if crate::harness::inference::ending() {
                return Err(crate::binding::AdmissionRefusal::Journal(
                    "sessions ended".into(),
                ));
            }
            match local.store() {
                Some(store) => store.connection_session_for(machine, origin).await,
                None => Err(crate::binding::AdmissionRefusal::Journal(
                    "the store is locked".into(),
                )),
            }
        }
        async fn relay_key(&self) -> Option<crate::credential::RelayKey> {
            self.local.lock().await.store()?.relay_key()
        }
        fn credentials_available(&self) -> bool {
            !self.unavailable
        }
    }

    /// Runs one command: `request` is JSON naming the machine, the relay's URL, the destination,
    /// the SSH user and the command. The page holds no reference to the worker's instance and
    /// defines no way to reach it; today only the tracer calls it there, over the DevTools
    /// protocol. Another same-origin script can load its own copy of the module, which holds no
    /// unlocked store. While the store is not unlocked, every request is refused before any
    /// contact (`STA-23`). The pins, keys and journal never come from the request: the journal
    /// is the store's, and both builds use the bound machine's derived client key and the harness-derived relay key. The report is JSON and carries no key material.
    #[wasm_bindgen]
    pub async fn run_command(request: String) -> Result<String, wasm_bindgen::JsValue> {
        request_operation(request, false).await
    }

    #[wasm_bindgen]
    pub async fn task_request(request: String) -> String {
        crate::poc::web::request(request).await
    }

    /// Preserve the existing page exercises in builds that include the browser fixtures.
    #[wasm_bindgen]
    pub async fn run_page_goal(session: String) -> String {
        run_page_goal_with(session, crate::poc::web::Response::default()).await
    }
    pub(crate) async fn run_page_goal_with(
        session: String,
        response: crate::poc::web::Response,
    ) -> String {
        #[cfg(feature = "tracer")]
        if !crate::poc::web::page_uses_runner(&session).await {
            return crate::harness::goals::run_goal(session).await;
        }
        {
            let result = async {
                let task = local()
                    .lock()
                    .await
                    .store()
                    .ok_or("locked")?
                    .poc_page_start(&session)
                    .await?;
                crate::poc::web::publish_progress(&session).await;
                if task.status == crate::store::poc::Status::Paused {
                    return Ok(serde_json::json!({"task":task.id}));
                }
                let request = serde_json::json!({"action":"resume","id":task.id,"session":session})
                    .to_string();
                let report = crate::poc::web::request_with(request, response).await;
                let report = serde_json::from_str(&report).map_err(|_| "task report")?;
                Ok::<_, String>(crate::poc::run::page_outcome(&task.id, &report))
            }
            .await;
            result
                .unwrap_or_else(|why| serde_json::json!({"refused":why}))
                .to_string()
        }
    }

    /// Stop the current unresolved-command waits on this machine. Settles nothing.
    #[wasm_bindgen]
    pub fn stop_waits(machine: String) -> usize {
        crate::harness::stop_waits(&machine)
    }

    /// Read a machine's outstanding job records, waiting for its running commands. A call whose
    /// own dispatch still awaits its record is reported not read, and is not read separately.
    #[wasm_bindgen]
    pub async fn collect_jobs(request: String) -> Result<String, wasm_bindgen::JsValue> {
        request_operation(request, true).await
    }

    async fn request_operation(
        request: String,
        collect: bool,
    ) -> Result<String, wasm_bindgen::JsValue> {
        // No await separates reservation and registration's check on this worker thread.
        // Retain it through final scanning/encoding, including every early return.
        let _response = crate::poc::inference::CommandResponse::reserve();
        let continuation = crate::lifecycle::owner().continuation();
        #[cfg(feature = "tracer")]
        use crate::harness::Target;
        let request: serde_json::Value = serde_json::from_str(&request)
            .map_err(|e| wasm_bindgen::JsValue::from_str(&format!("request: {e}")))?;
        if crate::harness::inference::ending() {
            return Ok(serde_json::json!({"outcome":{"refused":"sessions ended"}}).to_string());
        }
        if let Some(reason) = local().lock().await.dispatch_refusal() {
            return Ok(serde_json::json!({ "outcome": { "refused": reason } }).to_string());
        }
        if !crate::harness::valid_request(&request) {
            return Ok(serde_json::json!({"outcome":{"refused":"request"}}).to_string());
        }
        let text = |name: &str| request[name].as_str().unwrap_or_default().to_string();
        #[cfg(feature = "tracer")]
        let target = Target {
            machine: text("machine"),
            relay: text("relay"),
            profile: "v1".into(),
            stored: false,
            host: text("host"),
            port: request["port"]
                .as_u64()
                .and_then(|p| u16::try_from(p).ok())
                .unwrap_or(0),
            user: text("user"),
        };
        #[cfg(not(feature = "tracer"))]
        let (target, pins) = {
            let local = local();
            let mut local = local.lock().await;
            let Some(store) = local.store() else {
                return Ok(serde_json::json!({"outcome":{"refused":"locked"}}).to_string());
            };
            match crate::poc::targets::resolve(store, &text("machine")) {
                Ok(resolved) => resolved,
                Err(reason) => {
                    let safe = (|| {
                        // Protect the dynamic value separately to retain the refusal category
                        // when the credential filter replaces an entire matching string.
                        let reason = if let Some(profile) =
                            reason.strip_prefix("unsupported relay profile: ")
                        {
                            let profile = store.protect_output(&serde_json::json!(profile))?;
                            format!(
                                "unsupported relay profile: {}",
                                profile.as_str().ok_or("profile protection")?
                            )
                        } else {
                            reason
                        };
                        store.protect_output(&serde_json::json!({"outcome":{"refused":reason}}))
                    })()
                    .unwrap_or_else(|why: String| serde_json::json!({"outcome":{"refused":why}}));
                    let encoded = safe.to_string();
                    store
                        .check_output_bytes(encoded.as_bytes())
                        .map_err(wasm_bindgen::JsValue::from)?;
                    return Ok(encoded);
                }
            }
        };
        let command = text("command");
        let local = local();
        let mut journal = StoreJournal {
            local,
            unavailable: false,
        };
        #[cfg(feature = "tracer")]
        let report =
            crate::testonly::run(&target, command.as_bytes(), &request, &mut journal, collect)
                .await
                .map_err(|e| wasm_bindgen::JsValue::from_str(&e))?;
        #[cfg(not(feature = "tracer"))]
        let report = {
            if collect {
                match crate::harness::collect_jobs(&pins, &mut journal, &target).await {
                    Ok(records) => crate::harness::response(crate::harness::collected(records)),
                    Err(refusal) => serde_json::json!({"outcome":refusal.to_json()}),
                }
            } else {
                let outcome = crate::harness::run_command(
                    &pins,
                    &mut journal,
                    &target,
                    command.as_bytes(),
                    None,
                )
                .await;
                crate::harness::response(crate::harness::report(&outcome))
            }
        };
        #[cfg(feature = "tracer")]
        crate::testonly::session_point("command_release_writer").await;
        let mut local = journal.local.lock().await;
        let Some(store) = local.store() else {
            return Ok(serde_json::json!({"outcome":{"refused":"locked"}}).to_string());
        };

        let mut report = store
            .protect_output(&report)
            .unwrap_or_else(|why| serde_json::json!({"outcome":{"refused":why}}));
        let mut interrupted = false;
        loop {
            let encoded = report.to_string();
            let mut changed = store.current_command_results(&mut report);
            if !interrupted && !continuation.as_ref().is_ok_and(|c| c.check().is_ok()) {
                crate::jobs::historical(
                    &mut report,
                    "stale actionable result; reconciliation required",
                );
                interrupted = true;
                changed = true;
            }
            if changed {
                continue;
            }
            store
                .check_output_bytes(encoded.as_bytes())
                .map_err(wasm_bindgen::JsValue::from)?;
            return Ok(encoded);
        }
    }

    /// The tracer build's switch on the store: the next append fails at its move, a real OPFS
    /// call (`testonly::run`).
    #[cfg(feature = "tracer")]
    impl crate::testonly::FailAppend for StoreJournal {
        fn withhold_credentials(&mut self, unavailable: bool) {
            self.unavailable = unavailable;
        }
        async fn fail_next_append(&self, fail: bool) {
            if let Some(store) = self.local.lock().await.store() {
                store.storage().fail_next_move.set(fail);
            }
        }

        async fn commands(&self) -> Vec<(u64, Entry)> {
            match self.local.lock().await.store() {
                Some(store) => store.commands().to_vec(),
                None => Vec::new(),
            }
        }
    }
    /// The legacy goal loop has no stored target configuration.
    #[cfg(not(feature = "tracer"))]
    pub(crate) struct NoPins;

    #[cfg(not(feature = "tracer"))]
    impl crate::harness::PinSource for NoPins {
        fn pin(&self, _machine: &str) -> Option<crate::credential::HostKeyPin> {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    /// The wiring, not the values: which model or tenant the publisher chose is the
    /// specification's to say (ADR-0031), and the gates in `build.rs` are what hold it.
    #[test]
    fn the_pinned_inputs_are_compiled_in() {
        assert_eq!(super::SPEC_COMMIT.len(), 40, "{}", super::SPEC_COMMIT);
        for compiled_in in [super::BUNDLE, super::TENANT_PROFILES] {
            assert!(!compiled_in.is_empty());
            assert!(
                compiled_in
                    .iter()
                    .all(|(name, text)| !name.is_empty() && !text.is_empty())
            );
        }
    }
}
