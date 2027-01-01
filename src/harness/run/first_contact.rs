//! Model-free first contact for the typed purchase flow.
use super::*;
use crate::poc::targets::{self, TargetRecord};
use crate::store::host_certificate::{Contact, ContactStatus};
use std::cell::Cell;
use std::rc::Rc;

const RETRY_MS: i32 = 3_000;
/// The page waits two minutes for an answer, so what is not done yet is left to its next question. A
/// sign-in that began in time may take another minute.
const ROUND_MS: f64 = 45_000.0;

thread_local! {
    static VISIBLE: Cell<bool> = const { Cell::new(false) };
    static ACTIVE: RefCell<Option<(u64, Rc<wait::Stop>)>> = const { RefCell::new(None) };
    static NEXT: Cell<u64> = const { Cell::new(0) };
}

pub(crate) fn visibility(visible: bool) {
    VISIBLE.set(visible);
    if !visible {
        ACTIVE.with_borrow(|active| {
            if let Some((_, stop)) = active {
                stop.fire();
            }
        });
    }
}

struct Active;
impl Drop for Active {
    fn drop(&mut self) {
        ACTIVE.with_borrow_mut(|active| *active = None);
    }
}

/// A pin ready for purchase handover, or a pause that can be re-entered with the same endpoint.
pub enum Outcome {
    Pinned(TargetRecord),
    Paused,
}

/// Run the purchase's fixed bootstrap connection through certificate removal. The endpoint must
/// come from the typed purchase, with an empty pin. No command or credential input is accepted.
pub async fn connect(endpoint: TargetRecord) -> Result<Outcome, Refusal> {
    if !VISIBLE.get() || crate::lifecycle::owner().ordinary().is_err() {
        return Ok(Outcome::Paused);
    }
    if ACTIVE.with_borrow(Option::is_some) {
        return Err(Refusal::Failed("First contact is already running.".into()));
    }
    let stop = wait::Stop::new(&endpoint.machine);
    let id = NEXT.get().checked_add(1).ok_or_else(unavailable)?;
    NEXT.set(id);
    ACTIVE.with_borrow_mut(|active| *active = Some((id, stop.clone())));
    let _active = Active;
    let binding_stop = stop.clone();
    let Some(contact) = with_connection_writer(async move |store| {
        if binding_stop.stopped() {
            return None;
        }
        Some(store.bind_first_contact(&endpoint).await.map_err(refusal))
    })
    .await
    .flatten() else {
        return Ok(Outcome::Paused);
    };
    let attempt = Attempt {
        contact: contact?,
        id,
    };
    match stop.until(run(&attempt, &stop)).await {
        Some(outcome) => outcome,
        None => Ok(Outcome::Paused),
    }
}

enum ContactStep {
    Paused,
    Dial(Session, Target, Option<String>),
    Pinned(String),
}

async fn run(attempt: &Attempt, stop: &Rc<wait::Stop>) -> Result<Outcome, Refusal> {
    #[cfg(feature = "tracer")]
    crate::testonly::session_point("first_contact_before_dial").await;
    let round_ends = js_sys::Date::now() + ROUND_MS;
    loop {
        let current = attempt.clone();
        let step = with_connection_writer(async move |store| {
            let status = current.status(store).await?;
            let pin = match status {
                ContactStatus::Open | ContactStatus::Pinned { removed: false, .. }
                    if js_sys::Date::now() >= round_ends =>
                {
                    return Ok(ContactStep::Paused);
                }
                ContactStatus::Open => None,
                ContactStatus::Pinned {
                    fingerprint,
                    removed: false,
                } => Some(fingerprint),
                ContactStatus::Pinned {
                    fingerprint,
                    removed: true,
                } => {
                    return Ok(ContactStep::Pinned(fingerprint));
                }
            };
            Ok(ContactStep::Dial(
                store
                    .first_contact_session(&current.contact)
                    .map_err(refusal)?,
                targets::certificate_endpoint(store, &current.contact.endpoint)
                    .map_err(|_| unavailable())?,
                pin,
            ))
        })
        .await
        .ok_or_else(unavailable)??;
        let (session, target, pin) = match step {
            ContactStep::Paused => return Ok(Outcome::Paused),
            ContactStep::Dial(session, target, pin) => (session, target, pin),
            ContactStep::Pinned(fingerprint) => {
                let mut endpoint = attempt.contact.endpoint.clone();
                endpoint.pin = fingerprint;
                return Ok(Outcome::Pinned(endpoint));
            }
        };
        let opening = connect_target(
            Connection {
                target,
                elevation: attempt.contact.endpoint.elevation,
                pin: pin.clone(),
                first_contact: Some(attempt.clone()),
            },
            attempt,
            &session,
            stop,
            #[cfg(feature = "tracer")]
            false,
        );
        // The browser's deadline and the round bound an open introduction, including a dial already in flight.
        // After consumption the ordinary transport timers govern sign-in and cleanup.
        let outcome = if pin.is_none() {
            use futures_util::future::{Either, select};
            let result = {
                let opening = std::pin::pin!(opening);
                let round_ms = (round_ends - js_sys::Date::now()).ceil() as i32;
                let limit = std::pin::pin!(relay_wait(attempt.remaining_ms().min(round_ms), stop));
                match select(opening, limit).await {
                    Either::Left((result, _)) => Some(result),
                    Either::Right((waited, _)) => {
                        waited?;
                        None
                    }
                }
            };
            let Some(result) = result else {
                // The dial has been dropped. Re-read under the writer to settle expiry or
                // continue with the fingerprint from a completed acceptance.
                #[cfg(feature = "tracer")]
                crate::testonly::session_point("first_contact_deadline").await;
                continue;
            };
            result
        } else {
            opening.await
        };
        match outcome {
            Ok((_ssh, _, fingerprint, link)) => {
                drop(link);
                let mut endpoint = attempt.contact.endpoint.clone();
                endpoint.pin = fingerprint;
                return Ok(Outcome::Pinned(endpoint));
            }
            Err(Refusal::HostIntroduction(host_certificate::Refusal::PlainKey)) => (),
            Err(Refusal::Relay { ref reason, .. }) if pin.is_none() && reason == "dial" => (),
            Err(err) => return Err(safe_failure(err)),
        }
        relay_wait(RETRY_MS.min(attempt.remaining_ms()), stop).await?;
    }
}

#[derive(Clone)]
pub(super) struct Attempt {
    contact: Contact,
    id: u64,
}

impl Attempt {
    pub(super) fn live(&self) -> bool {
        ACTIVE.with_borrow(|active| {
            active
                .as_ref()
                .is_some_and(|(id, stop)| *id == self.id && !stop.stopped())
        })
    }

    fn remaining_ms(&self) -> i32 {
        (self.contact.deadline as f64 * 1_000.0 - js_sys::Date::now()).ceil() as i32
    }

    async fn status<S: crate::store::Storage>(
        &self,
        store: &mut crate::store::Store<S>,
    ) -> Result<ContactStatus, Refusal> {
        if !self.live() {
            return Err(unavailable());
        }
        store
            .first_contact_status(&self.contact)
            .await
            .map_err(refusal)
    }

    pub(super) async fn admit<S: crate::store::Storage>(
        &self,
        store: &mut crate::store::Store<S>,
        presented: Option<(String, Option<Certificate>)>,
    ) -> Result<(), Refused> {
        if !self.live() {
            return Err(Refused::Halted(Halt::NoPin));
        }
        let status = store.first_contact_status(&self.contact).await?;
        let machine = &self.contact.endpoint.machine;
        match (status, presented) {
            (ContactStatus::Open, Some((_, None))) => {
                Err(Refused::Introduction(host_certificate::Refusal::PlainKey))
            }
            (ContactStatus::Open, Some((key, Some(cert)))) => {
                store
                    .check_server_host_key(machine, &key, Some(&cert))
                    .await
            }
            (ContactStatus::Pinned { .. }, Some((key, _))) => {
                store.check_host_key(machine, System::Installed, &key).await
            }
            (ContactStatus::Pinned { .. }, None) => Ok(()),
            (ContactStatus::Open, None) => Err(Refused::Halted(Halt::NoPin)),
        }
    }
}

impl Opens for Attempt {
    fn has_keys(&self) -> bool {
        self.live()
    }

    fn key(&self) -> Local<'_, Option<crate::credential::RelayKey>> {
        Box::pin(async move { crate::worker::local().lock().await.store()?.relay_key() })
    }

    fn cycle(&self) -> Option<u64> {
        None
    }

    fn holds<'a>(
        &'a self,
        _session: &'a Session,
        _machine: &'a str,
    ) -> Local<'a, Result<(), Refusal>> {
        Box::pin(async move {
            let current = self.clone();
            with_connection_writer(async move |store| current.status(store).await.map(|_| ()))
                .await
                .ok_or_else(unavailable)?
        })
    }
}

fn unavailable() -> Refusal {
    Refusal::Failed("The first contact is no longer available.".into())
}

fn refusal(why: Refused) -> Refusal {
    match why {
        Refused::Introduction(why) => Refusal::HostIntroduction(why),
        Refused::Journal(_) => Refusal::Journal("The first contact could not be recorded.".into()),
        Refused::Halted(_) => Refusal::NoPin,
    }
}

fn safe_failure(error: Refusal) -> Refusal {
    match error {
        Refusal::HostIntroduction(_)
        | Refusal::CertificateRemovalPending
        | Refusal::NoPin
        | Refusal::NoCredentials => error,
        Refusal::Journal(_) => Refusal::Journal("The first contact could not be recorded.".into()),
        Refusal::Transport(_) => {
            Refusal::Transport("The connection closed during first contact.".into())
        }
        _ => Refusal::Failed("The first connection was refused.".into()),
    }
}
