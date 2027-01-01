//! CHN-R5a: boot-time authority and the journal transition from certificate to pin.
use super::*;
use crate::pins::{Halt, System};
use crate::poc::targets::TargetRecord;
use ssh_key::{Certificate, HashAlg, PublicKey, public};

/// Placeholder until the slowest first boot plus time to first contact is measured (CHN-6).
const PLACEHOLDER_INTRODUCTION_SECONDS: &str = env!("FARSEED_CERTIFICATE_PLACEHOLDER_SECONDS");
const PLACEHOLDER_DEDICATED_SECONDS: &str =
    env!("FARSEED_CERTIFICATE_PLACEHOLDER_DEDICATED_SECONDS");
const PLACEHOLDER_TIME_LEFT_SECONDS: &str =
    env!("FARSEED_CERTIFICATE_PLACEHOLDER_TIME_LEFT_SECONDS");
const PLACEHOLDER_DEDICATED_CONTACT_SECONDS: &str =
    env!("FARSEED_CERTIFICATE_PLACEHOLDER_DEDICATED_CONTACT_SECONDS");
const AUTHORITY_FILE: &str = "/run/farseed-host-authority";
const FIRST_BOOT: &str = include_str!("host-certificate-boot.sh");
#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) const REMOVE_CERTIFICATE: &str = include_str!("host-certificate-remove.sh");

const INELIGIBLE: &str = "This machine has no eligible certificate introduction.";
const CLOCK: &str = "The clock is unavailable for this certificate introduction.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Expired,
    InvalidCertificate,
    PlainKey,
}

impl Refusal {
    pub fn message(self) -> &'static str {
        match self {
            Self::Expired => "Host certificate introduction expired. Destroy and create again.",
            Self::InvalidCertificate => {
                "The machine did not present its authorized host certificate."
            }
            Self::PlainKey => "The machine is still waiting to install its host certificate.",
        }
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Route {
    AttestCertificate,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Record {
    Open {
        binding: Binding,
        route: Route,
        authority: String,
        deadline: u64,
    },
    Endpoint {
        binding: Binding,
        installation: u64,
        endpoint: Box<TargetRecord>,
    },
    Expired {
        binding: Binding,
    },
    Consumed {
        binding: Binding,
        route: Route,
        installation: u64,
        fingerprint: String,
    },
    Removed {
        binding: Binding,
        installation: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding {
    machine: String,
    identity: Identity,
}

enum State {
    Open {
        authority: String,
        deadline: u64,
    },
    Expired {
        deadline: u64,
    },
    Consumed {
        installation: u64,
        fingerprint: Option<String>,
        removed: bool,
    },
}

pub(super) struct Introduction {
    binding: Binding,
    state: State,
    endpoint: Option<Contact>,
}

/// The exact endpoint the typed purchase supplied for this installation's introduction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Contact {
    binding: Binding,
    installation: u64,
    pub(crate) deadline: u64,
    pub(crate) endpoint: TargetRecord,
}

#[cfg(any(test, target_arch = "wasm32"))]
pub(crate) enum ContactStatus {
    Open,
    Pinned { fingerprint: String, removed: bool },
}

fn seconds(setting: &str) -> Result<u64, String> {
    setting
        .parse()
        .map_err(|_| "Invalid placeholder certificate time.".into())
}

/// The longest time an offer may name for its server to get ready. Sending the order takes time too.
pub(crate) fn longest_ready() -> Option<u64> {
    seconds(PLACEHOLDER_DEDICATED_SECONDS)
        .ok()?
        .checked_sub(seconds(PLACEHOLDER_DEDICATED_CONTACT_SECONDS).ok()?)?
        .checked_sub(seconds(PLACEHOLDER_TIME_LEFT_SECONDS).ok()?)
}

// Read inside the writer's critical section, including for callbacks delayed by another handshake.
pub(crate) fn now() -> Result<u64, String> {
    #[cfg(target_arch = "wasm32")]
    let seconds = (js_sys::Date::now() / 1000.0).floor() as u64;
    #[cfg(not(target_arch = "wasm32"))]
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| CLOCK)?
        .as_secs();
    (1..=crate::clock::MAX_UTC)
        .contains(&seconds)
        .then_some(seconds)
        .ok_or_else(|| CLOCK.into())
}

fn user_data(
    machine: &str,
    deadline: u64,
    seed: &Seed,
    identity: &Identity,
) -> Result<Zeroizing<String>, String> {
    let (version, index) = (identity.derivation_version, identity.index);
    let authority = seed
        .attest_authority_key(version, index)
        .map_err(|_| crate::poc::wait::DERIVATION.to_string())?;
    let secret = authority
        .openssh()
        .map_err(|_| "Cannot encode the first-boot authority.")?;
    let client = seed
        .ssh_client_key(version, index)
        .map_err(|_| crate::poc::wait::DERIVATION.to_string())?;
    let public = public::Ed25519PublicKey(client.public_key());
    let public = PublicKey::new(public.into(), "")
        .to_openssh()
        .map_err(|_| "Cannot encode the first-boot SSH public key.")?;

    #[derive(Serialize)]
    struct File<'a> {
        path: &'static str,
        permissions: &'static str,
        content: &'a str,
    }
    #[derive(Serialize)]
    struct Config<'a> {
        ssh_deletekeys: bool,
        ssh_genkeytypes: [&'static str; 1],
        ssh_authorized_keys: [&'a str; 1],
        write_files: [File<'a>; 1],
        runcmd: [[&'a str; 6]; 1],
    }
    let deadline = deadline.to_string();
    let config = Config {
        ssh_deletekeys: true,
        ssh_genkeytypes: ["ed25519"],
        ssh_authorized_keys: [&public],
        write_files: [File {
            path: AUTHORITY_FILE,
            permissions: "0600",
            content: &secret,
        }],
        runcmd: [[
            "sh",
            "-c",
            FIRST_BOOT,
            "farseed-host-certificate",
            machine,
            &deadline,
        ]],
    };
    // A cloud-config content marker followed by a JSON document.
    let mut bytes = Zeroizing::new(Vec::with_capacity(32 * 1024));
    bytes.extend_from_slice(b"#cloud-config\n");
    serde_json::to_writer(&mut *bytes, &config)
        .map_err(|_| "Cannot encode first-boot user-data.")?;
    if bytes.len() > 32 * 1024 {
        return Err("First-boot user-data exceeds 32 KiB.".into());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| "First-boot user-data is not text.")?;
    Ok(Zeroizing::new(text.into()))
}

fn certificate_key(
    cert: &Certificate,
    authority: &str,
    machine: &str,
    deadline: u64,
    now: u64,
) -> Option<String> {
    let signer = cert.signature_key().ed25519()?;
    if hex::encode(signer.0) != authority
        || !cert.cert_type().is_host()
        || !cert.public_key().is_ed25519()
        || cert.valid_principals() != [machine]
        || !cert.critical_options().is_empty()
        || cert.valid_before() > deadline
    {
        return None;
    }
    // validate_at checks the signature and the validity interval. KEX has already verified
    // possession of the certified key's private half, independently of this signature.
    cert.validate_at(now, &[cert.signature_key().fingerprint(HashAlg::Sha256)])
        .ok()?;
    Some(cert.public_key().fingerprint(HashAlg::Sha256).to_string())
}

impl<S: Storage> Store<S> {
    pub(super) fn certificate_binding(&self, machine: &str) -> Option<Binding> {
        let approved = self.dispatch.approved_entries.get(machine)?;
        Some(Binding {
            machine: machine.into(),
            identity: approved.approved.identity.clone(),
        })
    }

    fn introduction(&self, binding: &Binding) -> Option<&Introduction> {
        self.certificate_introductions
            .iter()
            .find(|intro| intro.binding.identity == binding.identity)
    }

    /// Until when a machine without a pin may, or could, prove itself, in seconds.
    pub(super) fn certificate_deadline(&self, machine: &str) -> Option<u64> {
        let binding = self.certificate_binding(machine)?;
        match self.introduction(&binding)?.state {
            State::Open { deadline, .. } | State::Expired { deadline } => Some(deadline),
            State::Consumed { .. } => None,
        }
    }

    /// The deadline of an order never moves. A server ordered too close to it could not prove itself.
    /// `ready`: how long a dedicated server takes, from its offer.
    pub(super) fn certificate_time_left(
        &self,
        machine: &str,
        ready: Option<u64>,
    ) -> Result<bool, String> {
        let end = match ready {
            Some(_) => self.certificate_ready_by(machine)?,
            None => self.certificate_deadline(machine),
        };
        let needed = match ready {
            Some(seconds) => seconds,
            None => seconds(PLACEHOLDER_TIME_LEFT_SECONDS)?,
        };
        let now = now()?;
        Ok(end.is_none_or(|end| end.checked_sub(now).is_some_and(|left| left >= needed)))
    }

    /// The last moment at which a dedicated server may be ready: after it, its first connection
    /// would come too late, and the provider ends the order without a server.
    pub(super) fn certificate_ready_by(&self, machine: &str) -> Result<Option<u64>, String> {
        let contact = seconds(PLACEHOLDER_DEDICATED_CONTACT_SECONDS)?;
        Ok(self
            .certificate_deadline(machine)
            .map(|deadline| deadline.saturating_sub(contact)))
    }

    fn new_introduction_seed(&self, binding: &Binding) -> Option<&Seed> {
        let identity = &binding.identity;
        let allocation = self.allocation.as_ref()?;
        if identity.family != Family::Machines
            || allocation.restored_from_import()
            || allocation.create_intents().contains(identity)
            || self.introduction(binding).is_some()
            || self.pins.current_installation(&binding.machine, identity) != 0
            || !allocation
                .entries()
                .iter()
                .any(|e| e.identity == *identity && e.status == allocation::Status::Reserved)
            || !self.pins.can_introduce(&binding.machine, identity)
        {
            return None;
        }
        self.seed().filter(|seed| seed.id() == identity.seed)
    }

    /// Compose user-data for a reserved machine. It is returned only after the introduction
    /// append, and must be handed directly to the typed create call, outside request history.
    /// A dedicated server gets the longer window.
    pub async fn prepare_host_certificate(
        &mut self,
        machine: &str,
        dedicated: bool,
    ) -> Result<Zeroizing<String>, String> {
        self.authority.ordinary()?;
        let binding = self.certificate_binding(machine).ok_or(INELIGIBLE)?;
        let seed = self.new_introduction_seed(&binding).ok_or(INELIGIBLE)?;
        if machine.is_empty()
            || machine.len() > 64
            || !machine.as_bytes()[0].is_ascii_alphanumeric()
            || !machine
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        {
            return Err(INELIGIBLE.into());
        }
        let window = if dedicated {
            PLACEHOLDER_DEDICATED_SECONDS
        } else {
            PLACEHOLDER_INTRODUCTION_SECONDS
        };
        let deadline = now()?
            .checked_add(seconds(window)?)
            .filter(|seconds| *seconds <= crate::clock::MAX_UTC)
            .ok_or(CLOCK)?;
        let data = user_data(machine, deadline, seed, &binding.identity)?;
        let authority = seed
            .attest_authority_key(binding.identity.derivation_version, binding.identity.index)
            .map_err(|_| crate::poc::wait::DERIVATION.to_string())?;
        self.write_host_certificate(Record::Open {
            binding,
            route: Route::AttestCertificate,
            authority: hex::encode(authority.public_key()),
            deadline,
        })
        .await?;
        Ok(data)
    }

    /// Rebuild the same typed create body from its open introduction, without a journal write.
    /// The purchase flow decides whether it may send a create.
    pub fn resume_host_certificate(&self, machine: &str) -> Result<Zeroizing<String>, String> {
        self.authority.ordinary()?;
        let binding = self.certificate_binding(machine).ok_or(INELIGIBLE)?;
        let Some(Introduction {
            state: State::Open { deadline, .. },
            ..
        }) = self
            .introduction(&binding)
            .filter(|intro| intro.binding == binding)
        else {
            return Err(INELIGIBLE.into());
        };
        if now()? >= *deadline {
            return Err(INELIGIBLE.into());
        }
        let seed = self
            .seed()
            .filter(|seed| seed.id() == binding.identity.seed)
            .ok_or(INELIGIBLE)?;
        user_data(machine, *deadline, seed, &binding.identity)
    }

    /// The certificate introduction is considered only when no installed-system pin is active.
    /// Expiration, once seen, is also durable. The absolute deadline survives every unlock.
    pub(crate) async fn host_certificate_open(
        &mut self,
        machine: &str,
    ) -> Result<bool, pins::Refused> {
        if self.certificate_introductions.is_empty() {
            return Ok(false);
        }
        let Some(binding) = self.certificate_binding(machine) else {
            return Ok(false);
        };
        let Some(intro) = self.introduction(&binding) else {
            return Ok(false);
        };
        if intro.binding != binding
            || self.pins.current_installation(machine, &binding.identity) != 0
            || !self.allocation.as_ref().is_some_and(|allocation| {
                allocation.entries().iter().any(|entry| {
                    entry.identity == binding.identity
                        && matches!(
                            entry.status,
                            allocation::Status::Reserved | allocation::Status::Created
                        )
                })
            })
            || !self.pins.can_introduce(machine, &binding.identity)
        {
            return Ok(false);
        }
        match intro.state {
            State::Open { deadline, .. } => {
                if now().map_err(pins::Refused::Journal)? < deadline {
                    return Ok(true);
                }
                self.authority.ordinary().map_err(pins::Refused::Journal)?;
                self.write_host_certificate(Record::Expired { binding })
                    .await
                    .map_err(pins::Refused::Journal)?;
            }
            State::Expired { .. } => {}
            State::Consumed { .. } => return Ok(false),
        }
        Err(pins::Refused::Introduction(Refusal::Expired))
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) async fn bind_first_contact(
        &mut self,
        endpoint: &TargetRecord,
    ) -> Result<Contact, pins::Refused> {
        self.authority.ordinary().map_err(pins::Refused::Journal)?;
        self.check_provisiond_endpoint(endpoint)
            .map_err(pins::Refused::Journal)?;
        let machine = &endpoint.machine;
        let binding = self
            .certificate_binding(machine)
            .ok_or_else(no_introduction)?;
        if let Some(contact) = self
            .introduction(&binding)
            .and_then(|i| i.endpoint.as_ref())
        {
            return if &contact.endpoint == endpoint && contact.binding == binding {
                Ok(contact.clone())
            } else {
                Err(no_introduction())
            };
        }
        if !self.host_certificate_open(machine).await? {
            return Err(no_introduction());
        }
        let installation = self.pins.current_installation(machine, &binding.identity);
        self.write_host_certificate(Record::Endpoint {
            binding: binding.clone(),
            installation,
            endpoint: Box::new(endpoint.clone()),
        })
        .await
        .map_err(pins::Refused::Journal)?;
        self.introduction(&binding)
            .and_then(|intro| intro.endpoint.clone())
            .ok_or_else(no_introduction)
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) async fn first_contact_status(
        &mut self,
        contact: &Contact,
    ) -> Result<ContactStatus, pins::Refused> {
        self.authority.ordinary().map_err(pins::Refused::Journal)?;
        if self.failed.is_some() || self.inference.ended {
            return Err(no_introduction());
        }
        let Binding { machine, identity } = &contact.binding;
        self.check_bindable_identity(identity, "first contact")
            .map_err(pins::Refused::Journal)?;
        self.dispatch
            .check_contact(&crate::dispatch::Target::AllocationIndex(identity.index))
            .map_err(|_| no_introduction())?;
        self.dispatch
            .check_operation(
                &crate::dispatch::Resource::Entry(machine.clone()),
                crate::dispatch::Operation::Exec,
                crate::dispatch::Requester::HarnessFlow,
            )
            .map_err(|_| no_introduction())?;
        if self.certificate_binding(machine).as_ref() != Some(&contact.binding)
            || self.pins.current_installation(machine, identity) != contact.installation
            || self.restored_targets.contains(machine)
        {
            return Err(no_introduction());
        }
        let intro = self
            .introduction(&contact.binding)
            .ok_or_else(no_introduction)?;
        if intro.endpoint.as_ref() != Some(contact) {
            return Err(no_introduction());
        }
        match intro.state {
            State::Consumed {
                ref fingerprint,
                removed,
                ..
            } if self.pins.has_active_certificate(machine, identity) => {
                let fingerprint = fingerprint.as_ref().ok_or_else(no_introduction)?;
                if self
                    .pins
                    .check(machine, System::Installed, fingerprint)
                    .is_err()
                {
                    return Err(no_introduction());
                }
                Ok(ContactStatus::Pinned {
                    fingerprint: fingerprint.clone(),
                    removed,
                })
            }
            State::Open { .. } | State::Expired { .. } => {
                if self.host_certificate_open(machine).await? {
                    Ok(ContactStatus::Open)
                } else {
                    Err(no_introduction())
                }
            }
            _ => Err(no_introduction()),
        }
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) fn first_contact_session(
        &self,
        contact: &Contact,
    ) -> Result<Session, pins::Refused> {
        let identity = &contact.binding.identity;
        let key = self
            .seed()
            .filter(|seed| seed.id() == identity.seed)
            .ok_or_else(no_introduction)?
            .ssh_client_key(identity.derivation_version, identity.index)
            .map_err(|_| no_introduction())?;
        let machine = contact.binding.machine.clone();
        Ok(Session::new(
            format!("first-contact-{machine}"),
            machine,
            key,
        ))
    }

    /// Call from the SSH key-exchange callback, after proof of possession and before authentication.
    pub async fn check_server_host_key(
        &mut self,
        machine: &str,
        presented: &str,
        certificate: Option<&Certificate>,
    ) -> Result<(), pins::Refused> {
        self.authority.ordinary().map_err(pins::Refused::Journal)?;
        if !self.host_certificate_open(machine).await? {
            return self
                .check_host_key(machine, System::Installed, presented)
                .await;
        }
        let binding = self
            .certificate_binding(machine)
            .ok_or(pins::Refused::Halted(Halt::NoPin))?;
        let Some(Introduction {
            state: State::Open {
                authority,
                deadline,
            },
            ..
        }) = self.introduction(&binding)
        else {
            return Err(pins::Refused::Halted(Halt::NoPin));
        };
        let now = now().map_err(pins::Refused::Journal)?;
        if now >= *deadline {
            self.write_host_certificate(Record::Expired { binding })
                .await
                .map_err(pins::Refused::Journal)?;
            return Err(pins::Refused::Introduction(Refusal::Expired));
        }
        let fingerprint = certificate
            .and_then(|cert| certificate_key(cert, authority, machine, *deadline, now))
            .filter(|key| key == presented)
            .ok_or(pins::Refused::Introduction(Refusal::InvalidCertificate))?;
        let installation = self.pins.current_installation(machine, &binding.identity);
        self.write_host_certificate(Record::Consumed {
            binding,
            route: Route::AttestCertificate,
            installation,
            fingerprint,
        })
        .await
        .map_err(pins::Refused::Journal)
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) fn host_certificate_removal(&self, machine: &str) -> Option<u64> {
        let binding = self.certificate_binding(machine)?;
        let installation = self.pins.current_installation(machine, &binding.identity);
        if !self.pins.has_active_certificate(machine, &binding.identity) {
            return None;
        }
        match self.introduction(&binding).map(|intro| &intro.state) {
            Some(State::Consumed {
                installation: accepted,
                removed: false,
                ..
            }) if *accepted == installation => Some(installation),
            None => Some(installation),
            _ => None,
        }
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) async fn host_certificate_removed(
        &mut self,
        machine: &str,
        installation: u64,
    ) -> Result<(), String> {
        self.authority.ordinary()?;
        if self.host_certificate_removal(machine) != Some(installation) {
            return Ok(());
        }
        let binding = self.certificate_binding(machine).ok_or(INELIGIBLE)?;
        self.write_host_certificate(Record::Removed {
            binding,
            installation,
        })
        .await
    }

    pub(super) async fn write_host_certificate(&mut self, record: Record) -> Result<(), String> {
        let change = self.check_host_certificate_record(&record)?;
        self.commit(&Event::HostCertificate(record)).await?;
        self.apply_host_certificate_record(change);
        Ok(())
    }

    pub(super) fn replay_host_certificate(&mut self, record: &Record) -> Result<(), String> {
        let change = self.check_host_certificate_record(record)?;
        self.apply_host_certificate_record(change);
        Ok(())
    }

    fn check_host_certificate_record(
        &self,
        record: &Record,
    ) -> Result<(Introduction, Option<crate::pins::Book>), String> {
        let binding = match record {
            Record::Open { binding, .. }
            | Record::Endpoint { binding, .. }
            | Record::Expired { binding }
            | Record::Consumed { binding, .. }
            | Record::Removed { binding, .. } => binding,
        };
        if self.certificate_binding(&binding.machine).as_ref() != Some(binding) {
            return Err(INELIGIBLE.into());
        }
        let current = self
            .introduction(binding)
            .filter(|intro| intro.binding == *binding);
        let mut book = None;
        let mut endpoint = current.and_then(|intro| intro.endpoint.clone());
        let state = match (record, current.map(|intro| &intro.state)) {
            (
                Record::Open {
                    authority,
                    deadline,
                    ..
                },
                None,
            ) => {
                let seed = self.new_introduction_seed(binding).ok_or(INELIGIBLE)?;
                let key = seed
                    .attest_authority_key(
                        binding.identity.derivation_version,
                        binding.identity.index,
                    )
                    .map_err(|_| crate::poc::wait::DERIVATION.to_string())?;
                if *authority != hex::encode(key.public_key())
                    || !(1..=crate::clock::MAX_UTC).contains(deadline)
                {
                    return Err(INELIGIBLE.into());
                }
                State::Open {
                    authority: authority.clone(),
                    deadline: *deadline,
                }
            }
            (
                Record::Endpoint {
                    installation,
                    endpoint: target,
                    ..
                },
                Some(State::Open {
                    deadline,
                    authority,
                }),
            ) if endpoint.is_none()
                && *installation == 0
                && *installation
                    == self
                        .pins
                        .current_installation(&binding.machine, &binding.identity)
                && target.machine == binding.machine
                && target.pin.is_empty() =>
            {
                self.check_provisiond_endpoint(target)?;
                crate::poc::targets::certificate_endpoint(self, target)?;
                endpoint = Some(Contact {
                    binding: binding.clone(),
                    installation: *installation,
                    deadline: *deadline,
                    endpoint: *target.clone(),
                });
                State::Open {
                    deadline: *deadline,
                    authority: authority.clone(),
                }
            }
            (Record::Expired { .. }, Some(State::Open { deadline, .. })) => State::Expired {
                deadline: *deadline,
            },
            (
                Record::Consumed {
                    installation,
                    fingerprint,
                    ..
                },
                Some(State::Open { .. }),
            ) => {
                book = Some(self.pins.certified(
                    &binding.machine,
                    &binding.identity,
                    *installation,
                    fingerprint,
                )?);
                State::Consumed {
                    installation: *installation,
                    fingerprint: Some(fingerprint.clone()),
                    removed: false,
                }
            }
            (Record::Removed { installation, .. }, None)
                if *installation
                    == self
                        .pins
                        .current_installation(&binding.machine, &binding.identity)
                    && self
                        .pins
                        .has_active_certificate(&binding.machine, &binding.identity) =>
            {
                State::Consumed {
                    installation: *installation,
                    fingerprint: None,
                    removed: true,
                }
            }
            (
                Record::Removed { installation, .. },
                Some(State::Consumed {
                    installation: accepted,
                    fingerprint,
                    removed: false,
                }),
            ) if installation == accepted => State::Consumed {
                installation: *accepted,
                fingerprint: fingerprint.clone(),
                removed: true,
            },
            _ => return Err(INELIGIBLE.into()),
        };
        Ok((
            Introduction {
                binding: binding.clone(),
                state,
                endpoint,
            },
            book,
        ))
    }

    fn apply_host_certificate_record(
        &mut self,
        (intro, book): (Introduction, Option<crate::pins::Book>),
    ) {
        if let Some(book) = book {
            self.hold_to(&intro.binding.machine, book);
        }
        // The server a purchase introduced is saved with the key its certificate vouched for. Both
        // come from records that are already durable, so a reload saves it again by itself.
        if let State::Consumed {
            fingerprint: Some(fingerprint),
            removed: true,
            ..
        } = &intro.state
            && let Some(contact) = &intro.endpoint
        {
            self.save_provisiond_target(TargetRecord {
                pin: fingerprint.clone(),
                ..contact.endpoint.clone()
            });
        }
        self.certificate_introductions
            .retain(|old| old.binding.identity != intro.binding.identity);
        self.certificate_introductions.push(intro);
    }
}

#[cfg(any(test, target_arch = "wasm32"))]
fn no_introduction() -> pins::Refused {
    pins::Refused::Halted(Halt::NoPin)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(super) mod tests;

#[cfg(all(target_arch = "wasm32", feature = "tracer"))]
mod browser_fixture;
