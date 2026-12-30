//! Current session, reference and original-limit admission under the Store owner.
use super::*;
use crate::clock::{Observation, Pair};
use crate::inference_limits::{Confirmed, Limits};

impl<S: Storage> Store<S> {
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn clock_verification_authority(
        &self,
        session: &str,
    ) -> Result<(crate::lifecycle::Continuation, Rc<Session>), String> {
        if self.inference.ended || !self.authority.verification() {
            return Err(crate::poc::wait::SESSIONS_ENDED.into());
        }
        let live = self
            .stored_session(session)
            .filter(|s| !s.ended.get())
            .ok_or("no live clock-verification session")?;
        if !self.inference.limits.borrow().contains_key(session) {
            return Err("no issuer clock profile".into());
        }
        Ok((self.authority.clock_continuation()?, live.clone()))
    }
    /// Explicitly synthetic confirmed sessions; never compiled into the served build.
    #[cfg(any(
        test,
        feature = "tracer",
        all(feature = "history-bench", not(target_arch = "wasm32"))
    ))]
    pub fn synthetic_confirm_limits(&mut self, issuer_seconds: u64) -> Result<(), String> {
        let pair = current_pair(issuer_seconds);
        for session in self
            .sessions
            .iter()
            .filter(|s| !s.ended.get())
            .map(|s| s.identity.clone())
            .collect::<Vec<_>>()
        {
            if self.inference.limits.borrow().contains_key(&session) {
                continue;
            }
            let confirmed = Confirmed {
                session: session.clone(),
                account_record: self.inference.account_record.ok_or("no fixture account")?,
                choice_generation: format!("synthetic-{session}"),
                profile: "inference-profile-fixture-v1".into(),
                cap_hundredths: 10,
                unit: "account units".into(),
                lifetime_seconds: 900,
            };
            let rate = crate::clock::Rate {
                numerator: 1,
                denominator: 1,
            };
            self.consume_confirmed_limits(
                confirmed,
                Observation {
                    sent: pair,
                    received: pair,
                    earliest: issuer_seconds,
                    latest: issuer_seconds,
                    minimum: rate,
                    maximum: rate,
                },
            )?;
        }
        Ok(())
    }
    /// Shared consumer seam. Confirmation construction and issuer profile admission are callers'
    /// responsibilities; replay never constructs this memory-only authority.
    pub fn consume_confirmed_limits(
        &mut self,
        confirmed: Confirmed,
        observation: Observation,
    ) -> Result<(), String> {
        if !cfg!(any(
            test,
            feature = "tracer",
            all(feature = "history-bench", not(target_arch = "wasm32"))
        )) {
            return Err("missing reviewed issuer profile".into());
        }
        self.authority.ordinary()?;
        if observation.minimum.numerator != observation.minimum.denominator
            || observation.maximum.numerator != observation.maximum.denominator
            || self.inference_choice_used(&confirmed.choice_generation)
            || confirmed.profile != "inference-profile-fixture-v1"
            || confirmed.unit != "account units"
            || self
                .inference
                .limits
                .borrow()
                .values()
                .any(|l| l.confirmed.choice_generation == confirmed.choice_generation)
        {
            return Err("unsupported profile/unit or reused choice generation".into());
        }
        if self.inference.account_record != Some(confirmed.account_record)
            || self.stored_session(&confirmed.session).is_none()
            || self
                .inference
                .limits
                .borrow()
                .contains_key(&confirmed.session)
            || self.mint_attempted(&confirmed.session)
        {
            return Err("confirmed session/account differs or limits already consumed".into());
        }
        let session = confirmed.session.clone();
        self.inference
            .limits
            .borrow_mut()
            .insert(session, Limits::new(confirmed, observation)?);
        Ok(())
    }

    pub fn suspend_clocks(&self) {
        for limits in self.inference.limits.borrow_mut().values_mut() {
            limits.clock.suspend();
        }
    }

    pub fn check_session_authority(&self, session: &str, now: Pair) -> Result<(), String> {
        if self.failed.is_some() {
            return Err(
                "journal append outcome uncertain; reopen to validate before further work".into(),
            );
        }
        if self.inference.ended {
            return Err(crate::poc::wait::SESSIONS_ENDED.into());
        }
        let live = self
            .stored_session(session)
            .ok_or(crate::poc::wait::NO_SESSION)?;
        if live.ended.get() {
            return Err(crate::poc::wait::SESSION_ENDED.into());
        }
        if self.mint_attempted(session) && !self.inference.limits.borrow().contains_key(session) {
            return Err("paid session readiness withheld after replay".into());
        }
        if let Some(limits) = self.inference.limits.borrow_mut().get_mut(session) {
            let result = limits.check(now);
            if limits.ended.is_some() {
                // A report can cache a copy of these holdings between projections.
                // Drop the cached bytes with the holdings, before ending the session.
                if !live.given.borrow().is_empty() {
                    for matcher in self
                        .report_matchers
                        .borrow()
                        .iter()
                        .filter_map(std::rc::Weak::upgrade)
                    {
                        drop(matcher.take());
                    }
                }
                #[cfg(target_arch = "wasm32")]
                if let Some(id) = self.session_revocation(session) {
                    crate::harness::inference::schedule_revocation(id);
                }
                #[cfg(all(test, not(target_arch = "wasm32")))]
                super::inference::tests::confinement::ending(session);
                live.ended.set(true);
                live.given.borrow_mut().clear();
                self.invalidate_session_history();
                #[cfg(target_arch = "wasm32")]
                {
                    crate::harness::goals::end_session(session);
                    // Read-only admission can retire a session without publishing a new report.
                    let generation = self.authority.generation();
                    wasm_bindgen_futures::spawn_local(async move {
                        let owner = crate::lifecycle::owner();
                        if owner.generation() == generation && owner.ordinary().is_ok() {
                            crate::harness::inference::publish_report(
                                generation,
                                String::new(),
                                "{}".into(),
                            )
                            .await;
                        }
                    });
                }
            }
            result?;
        }
        self.authority.ordinary()?;
        Ok(())
    }

    #[cfg(any(target_arch = "wasm32", feature = "history-bench"))]
    pub(crate) fn check_report_sessions(&self, report: &Value) -> Result<(), String> {
        if let Some(views) = report["sessions"].as_array() {
            for view in views {
                if view["session_state"] != "ended"
                    && view["session_state"] != "waiting"
                    && view["inference_limits"]["state"] != "clock-withheld"
                    && let Some(identity) = view["identity"].as_str()
                {
                    self.check_session_authority(identity, current_pair(0))?;
                }
            }
        }
        Ok(())
    }

    pub fn check_current_session(&self, session: &Session) -> Result<(), String> {
        if !self
            .sessions
            .iter()
            .any(|s| std::ptr::eq(s.as_ref(), session) && s.bound_set == session.bound_set)
        {
            return Err("stale session binding".into());
        }
        self.check_session_authority(&session.identity, self.session_pair(&session.identity))
    }

    pub(crate) fn check_bound_contact(
        &self,
        session: &Session,
        machine: &str,
    ) -> Result<(), String> {
        if !session.bound_set.iter().any(|entry| entry == machine) {
            return Err("the machine is outside the session".into());
        }
        use crate::dispatch::Target;
        let target = self
            .session_exposure(&session.identity)
            .and_then(|exposure| {
                exposure
                    .bound_set
                    .iter()
                    .find(|bound| bound.machine == machine)
            })
            .map_or_else(
                || Target::Entry(machine.into()),
                |bound| Target::AllocationIndex(bound.identity.index),
            );
        self.dispatch
            .check_contact(&target)
            .map_err(|_| "The machine contact is no longer available.".into())
    }

    pub(super) fn sessions_with_retiring_holdings(&self) -> Vec<&Session> {
        self.inference
            .limits
            .borrow()
            .iter()
            .filter(|(_, limits)| limits.may_retire_on_check())
            .filter_map(|(session, _)| self.stored_session(session).map(Rc::as_ref))
            .filter(|live| !live.ended.get() && !live.given.borrow().is_empty())
            .collect()
    }

    pub(crate) fn session_pair(&self, session: &str) -> Pair {
        #[cfg(all(test, not(target_arch = "wasm32")))]
        if let Some(sample) = REPORT_CLOCK_SAMPLES.with(|samples| samples.borrow_mut().pop_front())
        {
            return sample;
        }
        #[cfg(not(target_arch = "wasm32"))]
        if let Some(limits) = self.inference.limits.borrow().get(session) {
            return limits.clock.last_pair();
        }
        let _ = session;
        current_pair(0)
    }

    pub fn limit_state(&self, session: &str) -> Value {
        self.inference.limits.borrow().get(session).map_or(Value::Null, |l| {
            json!({"confirmed":l.confirmed,"original_origin":l.origin,"original_expiry":l.expires,
                "observed_spend":l.spent.text(),
                "state":l.ended.as_deref().unwrap_or(if l.clock.is_valid() { "running" } else { "clock-withheld" })})
        })
    }
}

pub(crate) fn current_pair(fallback_seconds: u64) -> Pair {
    #[cfg(all(feature = "tracer", target_arch = "wasm32"))]
    if let Some(pair) = SAMPLE.with(std::cell::Cell::get) {
        return pair;
    }
    #[cfg(target_arch = "wasm32")]
    {
        let global = js_sys::global();
        let monotonic = js_sys::Reflect::get(&global, &"performance".into())
            .ok()
            .and_then(|p| {
                js_sys::Reflect::get(&p, &"now".into()).ok().and_then(|f| {
                    use wasm_bindgen::JsCast;
                    f.dyn_into::<js_sys::Function>()
                        .ok()?
                        .call0(&p)
                        .ok()?
                        .as_f64()
                })
            });
        let ticks = |n: f64| -> Option<u64> {
            let value = n * 1000.;
            (value.is_finite() && value >= 0. && value < u64::MAX as f64)
                .then(|| value.floor() as u64)
        };
        let _ = fallback_seconds;
        Pair {
            monotonic: monotonic.and_then(ticks).unwrap_or(u64::MAX),
            wall: ticks(js_sys::Date::now()).unwrap_or(u64::MAX),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        // The history benchmark holds one fixed fixture time, as host fixtures do.
        #[cfg(feature = "history-bench")]
        if let Some(pair) = BENCH_PAIR.with(std::cell::Cell::get) {
            return pair;
        }
        fallback_seconds.checked_mul(crate::clock::TICKS).map_or(
            Pair {
                monotonic: u64::MAX,
                wall: u64::MAX,
            },
            |ticks| Pair {
                monotonic: ticks,
                wall: ticks,
            },
        )
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
thread_local! {
    pub(super) static REPORT_CLOCK_SAMPLES: std::cell::RefCell<std::collections::VecDeque<Pair>> =
        const { std::cell::RefCell::new(std::collections::VecDeque::new()) };
}

#[cfg(all(feature = "history-bench", not(target_arch = "wasm32")))]
thread_local! { pub(crate) static BENCH_PAIR: std::cell::Cell<Option<Pair>> = const { std::cell::Cell::new(None) }; }
#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
thread_local! { static SAMPLE: std::cell::Cell<Option<Pair>> = const { std::cell::Cell::new(None) }; }
#[cfg(all(feature = "tracer", target_arch = "wasm32"))]
pub(crate) fn synthetic_clock_pair(pair: Option<Pair>) {
    SAMPLE.set(pair);
}

#[cfg(any(test, feature = "tracer"))]
impl<S: Storage> Store<S> {
    pub fn synthetic_session_transition(
        &self,
        session: &str,
        transition: &str,
    ) -> Result<(), String> {
        {
            let mut limits = self.inference.limits.borrow_mut();
            let limits = limits.get_mut(session).ok_or("no synthetic limits")?;
            match transition {
                "ended" => limits.ended = Some(crate::poc::wait::SESSION_ENDED.into()),
                "exhausted" => limits
                    .spent
                    .add(&crate::inference_limits::Decimal::parse(&limits.cap())?),
                "uncertain" => limits.clock.suspend(),
                _ => return Err("synthetic transition".into()),
            }
        }
        let _ = self.check_session_authority(session, self.session_pair(session));
        Ok(())
    }
}
