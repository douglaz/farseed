//! Bounded provider protocol. Responses are observations, never instructions.
#[cfg(test)]
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::Value;
#[cfg(test)]
use serde_json::json;
#[cfg(test)]
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

pub(crate) use lnvps::{KEY_WAIT, LnvpsAccount, PublishedKeys};
pub(crate) const EMAIL_REQUIRED: &str = lnvps::EMAIL_REQUIRED;

macro_rules! providers {
    ($declare:ident $($args:tt)*) => {
        $declare! {
            $($args)*;
            Lnvps => lnvps::LnvpsAccount,
            #[cfg(test)]
            Fixture => fixture::FixtureAccount,
        }
    };
}

macro_rules! declare_providers {
    (; $($(#[$attr:meta])* $variant:ident => $module:ident :: $account:ident,)*) => {
        $($(#[$attr])* mod $module;)*

        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(rename_all = "snake_case")]
        pub enum Vendor {
            $($(#[$attr])* $variant,)*
        }

        pub struct Account(AccountKind);

        enum AccountKind {
            $($(#[$attr])* $variant($module::$account),)*
        }

        impl Account {
            pub(crate) fn vendor(&self) -> Vendor {
                match self.0 {
                    $($(#[$attr])* AccountKind::$variant(_) => Vendor::$variant,)*
                }
            }

            pub(crate) fn copy(&self) -> Self {
                match &self.0 {
                    $($(#[$attr])* AccountKind::$variant(account) =>
                        Self(AccountKind::$variant(account.copy())),)*
                }
            }

            pub fn public(&self) -> String {
                match &self.0 {
                    $($(#[$attr])* AccountKind::$variant(account) => account.public(),)*
                }
            }

            pub(crate) fn held_text(&self) -> Zeroizing<String> {
                match &self.0 {
                    $($(#[$attr])* AccountKind::$variant(account) => account.held_text(),)*
                }
            }

            pub fn authorization(
                &self,
                url: &str,
                method: &str,
                body: Option<&[u8]>,
                now: u64,
                nonce: &[u8; 32],
            ) -> Result<Zeroizing<String>, String> {
                match &self.0 {
                    $($(#[$attr])* AccountKind::$variant(account) =>
                        account.authorization(url, method, body, now, nonce),)*
                }
            }
        }

        impl Vendor {
            pub(crate) fn parse_account(self, input: &[u8]) -> Result<Account, String> {
                match self {
                    $($(#[$attr])* Self::$variant =>
                        $module::$account::parse(input).map(|account| Account(AccountKind::$variant(account))),)*
                }
            }
        }
    };
}

providers!(declare_providers);

pub mod provisiond;

macro_rules! dispatch_provider {
    ($vendor:expr, $provider:ident => $call:expr;
     $($(#[$attr:meta])* $variant:ident => $module:ident :: $account:ident,)*) => {
        match $vendor {
            $($(#[$attr])* Vendor::$variant => {
                use $module as $provider;
                $call
            },)*
        }
    };
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountRecord {
    #[serde(
        default = "Vendor::legacy_lnvps",
        skip_serializing_if = "Vendor::is_lnvps"
    )]
    pub vendor: Vendor,
    pub key: crate::poc::credit::SecretText,
    pub source: AccountSource,
    pub origin: String,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AccountSource {
    Generated,
    Entered,
}

impl AccountRecord {
    pub(crate) fn account(&self) -> Result<Account, String> {
        let account = self.vendor.parse_account(self.key.0.as_bytes())?;
        if account.held_text().as_str() != self.key.0.as_str()
            || provider_origin(&self.origin)? != self.origin
        {
            return Err("Invalid provider account record.".into());
        }
        Ok(account)
    }
}

impl Account {
    /// The page's existing account entry accepts an LNVPS private key.
    pub fn parse(input: &[u8]) -> Result<Self, String> {
        Vendor::Lnvps.parse_account(input)
    }

    pub(crate) fn record(&self, source: AccountSource, origin: String) -> AccountRecord {
        AccountRecord {
            vendor: self.vendor(),
            key: crate::poc::credit::SecretText(self.held_text()),
            source,
            origin,
        }
    }
}

pub(crate) enum FundingStatus {
    Pending,
    Confirmed(FundingEvidence),
}

pub(crate) enum FundingEvidence {
    Invoice {
        payment: Value,
        paid_at: u64,
    },
    Balance {
        machine: ProviderId,
        observed_at: u64,
    },
}

pub(crate) struct MachineEvidence {
    pub id: Option<ProviderId>,
    pub ssh_key: Option<ProviderId>,
    pub unpaid: bool,
}

#[derive(PartialEq, Eq)]
pub(crate) struct PaymentTimes {
    pub created_ns: u64,
    pub expires_ns: u64,
}

pub(crate) struct PaymentInventory {
    pub ids: BTreeSet<String>,
    pub paid_for_machine: bool,
    pub truncated: bool,
}

pub(crate) struct VendorRequest {
    pub method: &'static str,
    pub path: String,
    pub body: Option<Value>,
}

pub(crate) struct RequestPolicy {
    pub mutation: bool,
    pub missing_read: bool,
    pub email_refusal: bool,
}

pub(crate) struct AccountFields {
    pub email: &'static str,
    pub verified: &'static str,
    pub contact_flags: [&'static str; 4],
}

impl Vendor {
    pub fn is_lnvps(&self) -> bool {
        matches!(self, Self::Lnvps)
    }
    pub(crate) fn uses_balance(self) -> bool {
        match self {
            Self::Lnvps => false,
            #[cfg(test)]
            Self::Fixture => true,
        }
    }

    pub(crate) fn balance_evidence(self, machine: &Value) -> Option<ProviderId> {
        providers!(dispatch_provider self, provider => provider::balance_evidence(machine))
    }

    pub(crate) fn funding_confirmed(
        self,
        payment: Option<&Value>,
        balance: Option<&ProviderId>,
    ) -> bool {
        providers!(dispatch_provider self, provider => provider::funding_confirmed(payment, balance))
    }

    pub(crate) fn valid_account_id(self, account: &str) -> bool {
        providers!(dispatch_provider self, provider => provider::valid_account_id(account))
    }
    // The original vault and server-list formats predate the provider field.
    pub(crate) fn legacy_lnvps() -> Self {
        Self::Lnvps
    }

    pub(crate) fn name(self) -> &'static str {
        providers!(dispatch_provider self, provider => provider::NAME)
    }
    pub(crate) fn default_user(self) -> String {
        providers!(dispatch_provider self, provider => provider::default_user())
    }
    pub(crate) fn request_url(self, origin: &str, path: &str) -> Result<String, String> {
        providers!(dispatch_provider self, provider => provider::request_url(origin, path))
    }
    pub(crate) fn request_method_allowed(self, origin: &str, method: &str, url: &str) -> bool {
        providers!(dispatch_provider self, provider => provider::request_method_allowed(origin, method, url))
    }
    pub(crate) fn request_policy(self, method: &str, url: &str) -> RequestPolicy {
        providers!(dispatch_provider self, provider => provider::request_policy(method, url))
    }
    pub(crate) fn authorization(
        self,
        account: &Account,
        url: &str,
        method: &str,
        body: Option<&[u8]>,
        now: u64,
        nonce: &[u8; 32],
    ) -> Result<Zeroizing<String>, String> {
        if account.vendor() != self {
            return Err(REFUSED.into());
        }
        account.authorization(url, method, body, now, nonce)
    }
    pub(crate) fn decoded_missing(self, method: &str, url: &str, status: u16, body: &[u8]) -> bool {
        providers!(dispatch_provider self, provider => provider::decoded_missing(method, url, status, body))
    }
    pub(crate) fn decoded_email_required(
        self,
        method: &str,
        url: &str,
        status: u16,
        body: &[u8],
    ) -> bool {
        providers!(dispatch_provider self, provider => provider::decoded_email_required(method, url, status, body))
    }
    pub(crate) fn decode_response(self, body: &[u8]) -> Result<Value, String> {
        providers!(dispatch_provider self, provider => provider::decode_response(body))
    }
    pub(crate) fn id(self, value: &Value) -> Result<ProviderId, String> {
        providers!(dispatch_provider self, provider => provider::read_id(value))
    }
    pub(crate) fn valid_id(self, id: &ProviderId) -> bool {
        providers!(dispatch_provider self, provider => provider::valid_id(id))
    }
    pub(crate) fn unique_ids(self, rows: &Value) -> Result<Vec<ProviderId>, String> {
        let ids = array(rows)?
            .iter()
            .map(|row| self.id(row))
            .collect::<Result<Vec<_>, _>>()?;
        if ids.iter().collect::<std::collections::BTreeSet<_>>().len() != ids.len() {
            return Err(REFUSED.into());
        }
        Ok(ids)
    }
    pub(crate) fn machine_evidence(self, value: &Value) -> MachineEvidence {
        providers!(dispatch_provider self, provider => provider::machine_evidence(value))
    }
    pub(crate) fn candidate_summary(self, value: &Value) -> Value {
        providers!(dispatch_provider self, provider => provider::candidate_summary(value))
    }
    pub(crate) fn payment_times(self, value: &Value) -> Result<PaymentTimes, String> {
        providers!(dispatch_provider self, provider => provider::payment_times(value))
    }
    pub(crate) fn canonical_payment_id(self, value: &Value) -> Result<String, String> {
        providers!(dispatch_provider self, provider => provider::canonical_payment_id(value))
    }
    pub(crate) fn payment_inventory(
        self,
        value: &Value,
        vm: &ProviderId,
    ) -> Option<PaymentInventory> {
        providers!(dispatch_provider self, provider => provider::payment_inventory(value, vm))
    }
    pub(crate) fn initial_history(self, value: &Value) -> Result<Vec<Value>, String> {
        providers!(dispatch_provider self, provider => provider::initial_history(value))
    }
    pub(crate) fn is_machine_payment(self, payment: &Value, vm: &ProviderId) -> bool {
        providers!(dispatch_provider self, provider => provider::is_machine_payment(payment, vm))
    }
    pub(crate) fn owns_read(self, path: &str, vm: &ProviderId, payment: Option<&Value>) -> bool {
        providers!(dispatch_provider self, provider => provider::owns_read(path, vm, payment))
    }
    pub(crate) fn account_fields(self) -> AccountFields {
        providers!(dispatch_provider self, provider => provider::account_fields())
    }
    pub(crate) fn account(self, body: Option<Value>) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::account(body))
    }
    pub(crate) fn notification_channels(self) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::notification_channels())
    }
    pub(crate) fn catalogue(self) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::catalogue())
    }
    pub(crate) fn honours_order_id(self, catalogue: &Value) -> bool {
        providers!(dispatch_provider self, provider => provider::honours_order_id(catalogue))
    }
    pub(crate) fn offers_exactly(self, offers: &Value, custom: bool, offer: &Value) -> bool {
        providers!(dispatch_provider self, provider => provider::offers_exactly(offers, custom, offer))
    }
    pub(crate) fn images(self) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::images())
    }
    pub(crate) fn custom_price(self, resources: Value) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::custom_price(resources))
    }
    pub(crate) fn keys(self) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::keys())
    }
    pub(crate) fn register_key(self, public: &Value, identity_index: u32) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::register_key(public, identity_index))
    }
    pub(crate) fn list(self) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::list())
    }
    pub(crate) fn get(self, vm_id: &ProviderId) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::get(vm_id))
    }
    pub(crate) fn invoice_history(self, vm_id: &ProviderId) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::invoice_history(vm_id))
    }
    pub(crate) fn invoice_quote(self, vm_id: &ProviderId) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::invoice_quote(vm_id))
    }
    pub(crate) fn invoice(self, vm_id: &ProviderId) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::invoice(vm_id))
    }
    pub(crate) fn payment(self, payment_id: &str) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::payment(payment_id))
    }
    pub(crate) fn create(
        self,
        selected: &Selection,
        key: &ProviderId,
        order_id: &str,
    ) -> VendorRequest {
        providers!(dispatch_provider self, provider => provider::create(selected, key, order_id))
    }
    pub(crate) fn parse_charge(self, value: &Value) -> Result<Charge, String> {
        providers!(dispatch_provider self, provider => provider::parse_charge(value))
    }
    pub(crate) fn catalogue_public(
        self,
        offers: Value,
        images: Value,
    ) -> Result<(Value, Value), String> {
        providers!(dispatch_provider self, provider => provider::catalogue_public(offers, images))
    }
    pub(crate) fn validate_selection(self, selected: &Selection) -> Result<(), String> {
        providers!(dispatch_provider self, provider => provider::validate_selection(selected))
    }
    pub(crate) fn same_terms(self, selection: &Selection, other: &Selection) -> bool {
        providers!(dispatch_provider self, provider => provider::same_terms(selection, other))
    }
    pub(crate) fn matches(
        self,
        selection: &Selection,
        vm: &Value,
        key: &ProviderId,
        not_before: u64,
        latest: u64,
        addresses: bool,
    ) -> bool {
        providers!(dispatch_provider self, provider => provider::matches(selection, vm, key, not_before, latest, addresses))
    }
    /// `matches` under the earlier address rule, for purchases approved before it.
    pub(crate) fn matches_earlier_address_rule(
        self,
        selection: &Selection,
        vm: &Value,
        key: &ProviderId,
        not_before: u64,
        latest: u64,
    ) -> bool {
        providers!(dispatch_provider self, provider => provider::matches_earlier_address_rule(selection, vm, key, not_before, latest))
    }
    pub(crate) fn validate_vm(self, vm: &Value) -> Result<(), String> {
        providers!(dispatch_provider self, provider => provider::validate_vm(vm))
    }
    pub(crate) fn image_user(self, image: &Value) -> Result<&str, String> {
        providers!(dispatch_provider self, provider => provider::image_user(image))
    }
    pub(crate) fn parse_billing(self, value: &Value) -> Result<BillingTerms, String> {
        providers!(dispatch_provider self, provider => provider::parse_billing(value))
    }
    pub(crate) fn validate_billing(self, terms: &BillingTerms) -> Result<(), String> {
        providers!(dispatch_provider self, provider => provider::validate_billing(terms))
    }
    pub(crate) fn suitable_payment(
        self,
        payment: &Value,
        vm: &ProviderId,
        expected: &BillingTerms,
        created: u64,
    ) -> bool {
        providers!(dispatch_provider self, provider => provider::matches_payment(payment, vm, expected, created))
    }
    pub(crate) fn lightning_invoice_terms(self, payment: &Value) -> Option<LightningInvoiceTerms> {
        providers!(dispatch_provider self, provider => provider::lightning_invoice_terms(payment))
    }
    pub(crate) fn new_invoice_terms(
        self,
        payment: &Value,
        maximum: u64,
    ) -> Option<LightningInvoiceTerms> {
        providers!(dispatch_provider self, provider => provider::new_invoice_terms(payment, maximum))
    }
    pub(crate) fn published_pin(self, vm: &Value) -> Result<(Value, String), String> {
        providers!(dispatch_provider self, provider => provider::published_pin(vm))
    }
    /// Every host key a status publishes, and the complete set where it is one.
    pub(crate) fn published_keys(self, vm: &Value) -> PublishedKeys {
        providers!(dispatch_provider self, provider => provider::published_keys(vm))
    }
    pub(crate) fn allocated_ipv4(self, vm: &Value) -> Result<String, String> {
        providers!(dispatch_provider self, provider => provider::allocated_ipv4(vm))
    }
    pub(crate) fn handoff_host(self, selection: &Selection, vm: &Value) -> Result<String, String> {
        providers!(dispatch_provider self, provider => provider::handoff_host(selection, vm))
    }
    pub(crate) fn same_readiness(self, old: &Value, fresh: &Value) -> Result<bool, String> {
        providers!(dispatch_provider self, provider => provider::same_readiness(old, fresh))
    }
    pub(crate) fn readiness_state(self, vm: &Value) -> &Value {
        providers!(dispatch_provider self, provider => provider::readiness_state(vm))
    }
    pub(crate) fn auto_renewal_enabled(self, vm: &Value) -> Option<&Value> {
        providers!(dispatch_provider self, provider => provider::auto_renewal_enabled(vm))
    }
    pub(crate) fn product(self, selection: &Selection) -> Result<&str, String> {
        providers!(dispatch_provider self, provider => provider::product(selection))
    }
    pub(crate) fn region(self, selection: &Selection) -> Result<&str, String> {
        providers!(dispatch_provider self, provider => provider::selection_region(selection))
    }
    pub(crate) fn publication(self, origin: &str, vm_id: &Value, vm: &Value, key: Value) -> Value {
        providers!(dispatch_provider self, provider => provider::publication(origin, vm_id, vm, key))
    }
    pub(crate) fn readiness_kind(self, result: &Result<(), String>) -> &'static str {
        providers!(dispatch_provider self, provider => provider::readiness_kind(result))
    }
    pub(crate) fn boot_wait(self) -> &'static str {
        providers!(dispatch_provider self, provider => provider::BOOT_WAIT)
    }
    pub(crate) fn close_refused(self) -> &'static str {
        providers!(dispatch_provider self, provider => provider::CLOSE_REFUSED)
    }
    pub(crate) fn close_payment_eligible(self, payment: &Value, now: u64) -> bool {
        providers!(dispatch_provider self, provider => provider::close_payment_eligible(payment, now))
    }
    pub(crate) fn missing_pause(self, vm: &ProviderId) -> String {
        providers!(dispatch_provider self, provider => provider::missing_pause(vm))
    }
    pub(crate) fn closed_message(self, vm: &Value, payment: Option<&Value>) -> String {
        providers!(dispatch_provider self, provider => provider::closed_message(vm, payment))
    }
    pub(crate) fn catalogue_has_offers(self, catalogue: &Value) -> bool {
        providers!(dispatch_provider self, provider => provider::catalogue_has_offers(catalogue))
    }
    pub(crate) fn catalogue_shape(self, catalogue: &Value) -> Result<(), String> {
        providers!(dispatch_provider self, provider => provider::catalogue_shape(catalogue))
    }
    pub(crate) fn selection_inputs(
        self,
        catalogue: &Value,
        resources: Option<&Value>,
        offer_id: &ProviderId,
        image_id: &ProviderId,
    ) -> Result<(Value, Value), String> {
        providers!(dispatch_provider self, provider => provider::selection_inputs(catalogue, resources, offer_id, image_id))
    }
    pub(crate) fn validate_custom(
        self,
        offer: &Value,
        image: &Value,
        r: &Value,
    ) -> Result<(), String> {
        providers!(dispatch_provider self, provider => provider::validate_custom(offer, image, r))
    }
    pub(crate) fn offer_charge(self, offer: &Value) -> Result<Charge, String> {
        providers!(dispatch_provider self, provider => provider::offer_charge(offer))
    }
    pub(crate) fn validate_registered(self, key: &Value) -> Result<(), String> {
        providers!(dispatch_provider self, provider => provider::validate_registered(key))
    }
    pub(crate) fn payment_changed(self, old: &Value, payment: &Value) -> bool {
        providers!(dispatch_provider self, provider => provider::payment_changed(old, payment))
    }
    pub(crate) fn raw_id(self, value: &Value) -> &Value {
        providers!(dispatch_provider self, provider => provider::raw_id(value))
    }
    pub(crate) fn created(self, value: &Value) -> Result<u64, String> {
        providers!(dispatch_provider self, provider => provider::created(value))
    }
    pub(crate) fn same_vm_identity(self, old: &Value, vm: &Value) -> bool {
        providers!(dispatch_provider self, provider => provider::same_vm_identity(old, vm))
    }
    pub(crate) fn same_vm_id(self, old: &Value, vm: &Value) -> bool {
        providers!(dispatch_provider self, provider => provider::same_vm_id(old, vm))
    }
    pub(crate) fn paid(self, payment: &Value) -> bool {
        providers!(dispatch_provider self, provider => provider::paid(payment))
    }
    pub(crate) fn is_unpaid_payment(self, payment: &Value) -> bool {
        providers!(dispatch_provider self, provider => provider::is_unpaid_payment(payment))
    }
    pub(crate) fn payment_expires(self, payment: &Value) -> Result<u64, String> {
        providers!(dispatch_provider self, provider => provider::payment_expires(payment))
    }
    pub(crate) fn has_billing_evidence(self, vm: &Value) -> bool {
        providers!(dispatch_provider self, provider => provider::has_billing_evidence(vm))
    }
    pub(crate) fn payment_id(self, payment: &Value) -> Result<&str, String> {
        providers!(dispatch_provider self, provider => provider::payment_id(payment))
    }
}

pub const REFUSED: &str = "Provider response refused; saved identities remain unchanged.";
/// A valid provider answer that does not list the chosen size or system any more.
pub const OFFER_GONE: &str = "This server is no longer for sale, so it was not ordered.";
pub const IMAGE_GONE: &str =
    "The provider no longer offers this operating system, so the server was not ordered.";
pub const INCOMPLETE: &str = "Provider request incomplete or browser access unavailable; unlock and Refresh the saved purchase. Uncertain operations are never resent.";
pub const BODY_LIMIT: usize = 256 * 1024;

/// Strict origin grammar, checked before any URL parser can repair forbidden input.
pub(crate) fn provider_origin(input: &str) -> Result<String, String> {
    const INVALID: &str = "Provider HTTPS origin: enter an HTTPS provider origin with a DNS or IP host and optional port. Leave out credentials, path, query, fragment, whitespace and backslash.";
    let refuse = || INVALID.to_string();
    if input.len() > 320
        || input.chars().any(|c| c.is_whitespace() || c.is_control())
        || input.contains(['@', '?', '#', '\\', '%'])
    {
        return Err(refuse());
    }
    let authority = input.strip_prefix("https://").ok_or_else(refuse)?;
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    if authority.is_empty() || authority.contains('/') {
        return Err(refuse());
    }
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']').ok_or_else(refuse)?;
        let ip = host.parse::<std::net::Ipv6Addr>().map_err(|_| refuse())?;
        // Browsers serialize mapped IPv6 using hexadecimal segments as well.
        let host = if let Some(ip4) = ip.to_ipv4_mapped() {
            let bytes = ip4.octets();
            format!(
                "::ffff:{:x}:{:x}",
                u16::from_be_bytes([bytes[0], bytes[1]]),
                u16::from_be_bytes([bytes[2], bytes[3]])
            )
        } else {
            ip.to_string()
        };
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or_else(refuse)?)
        };
        (format!("[{host}]"), port)
    } else {
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        let host = host.to_ascii_lowercase();
        let dns = host.strip_suffix('.').unwrap_or(&host);
        if dns.is_empty()
            || dns.len() > 253
            || dns.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || !label.as_bytes()[0].is_ascii_alphanumeric()
                    || !label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
        {
            return Err(refuse());
        }
        let last = dns.rsplit('.').next().ok_or_else(refuse)?;
        // Refuse alternative numeric IPv4 forms that fetch would reinterpret.
        if (last.bytes().all(|b| b.is_ascii_digit())
            || last
                .strip_prefix("0x")
                .is_some_and(|s| s.bytes().all(|b| b.is_ascii_hexdigit())))
            && (host.parse::<std::net::Ipv4Addr>().is_err() || host != dns)
        {
            return Err(refuse());
        }
        (host, port)
    };
    let port = port
        .map(|p| {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return Err(refuse());
            }
            p.parse::<u16>().map_err(|_| refuse())
        })
        .transpose()?;
    Ok(match port {
        Some(port) if port != 443 => format!("https://{host}:{port}"),
        _ => format!("https://{host}"),
    })
}

pub(crate) const READ_REFUSED: &str =
    "Provider read refused; saved operation identities remain unchanged.";

/// Missing evidence is distinct from transport, authentication and decoding failures.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ReadError {
    Refused(String),
    NotFound,
    EmailRequired,
}
impl From<String> for ReadError {
    fn from(value: String) -> Self {
        Self::Refused(value)
    }
}
impl From<&str> for ReadError {
    fn from(value: &str) -> Self {
        Self::Refused(value.into())
    }
}
impl ReadError {
    pub(crate) fn message(self) -> String {
        match self {
            Self::Refused(message) => message,
            Self::NotFound => READ_REFUSED.into(),
            Self::EmailRequired => EMAIL_REQUIRED.into(),
        }
    }
}

#[allow(async_fn_in_trait)]
pub(crate) trait Api {
    /// One exchange; no retries. All successful data must pass store credential protection.
    async fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, ReadError>;
    fn check_provider(&self, vendor: Vendor, _origin: &str) -> Result<(), String> {
        if vendor != Vendor::Lnvps {
            return Err(REFUSED.into());
        }
        Ok(())
    }
    fn response_status(&self) -> u16 {
        200
    }
    fn account(&self) -> String;
    fn now(&self) -> u64;
    fn now_millis(&self) -> u64 {
        self.now().saturating_mul(1_000)
    }
    fn current(&self) -> Result<(), String>;
}

pub(crate) fn number(v: &Value, name: &str) -> Result<u64, String> {
    v[name]
        .as_u64()
        .filter(|n| *n <= 9_007_199_254_740_991)
        .ok_or_else(|| REFUSED.into())
}
pub(crate) fn text<'a>(v: &'a Value, name: &str, max: usize) -> Result<&'a str, String> {
    v[name]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= max && !s.chars().any(char::is_control))
        .ok_or_else(|| REFUSED.into())
}
pub(crate) fn array(v: &Value) -> Result<&Vec<Value>, String> {
    v.as_array()
        .filter(|a| a.len() <= 128)
        .ok_or_else(|| REFUSED.into())
}
/// A provider's identifier. Keep the JSON type so an existing LNVPS vault can still be
/// opened by older readers and a textual identifier keeps its exact spelling.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ProviderId {
    Number(u64),
    Text(String),
}

impl From<u64> for ProviderId {
    fn from(value: u64) -> Self {
        Self::Number(value)
    }
}

#[cfg(test)]
impl PartialEq<u64> for ProviderId {
    fn eq(&self, other: &u64) -> bool {
        self.number() == Some(*other)
    }
}

impl ProviderId {
    fn number(&self) -> Option<u64> {
        match self {
            Self::Number(n) => Some(*n),
            Self::Text(_) => None,
        }
    }
}

impl std::fmt::Display for ProviderId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Number(n) => n.fmt(f),
            Self::Text(text) => text.fmt(f),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Charge {
    pub currency: String,
    pub amount: u64,
    pub interval_amount: u64,
    pub interval_type: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub offer: Value,
    pub image: Value,
    pub resources: Option<Value>,
    pub charge: Charge,
}

/// ISO-8601 UTC provider dates, optionally fractional. No locale or permissive date parser.
pub fn timestamp(text: &str) -> Result<u64, String> {
    let bytes = text.as_bytes();
    if bytes.len() < 20
        || bytes.len() > 30
        || &bytes[4..5] != b"-"
        || &bytes[7..8] != b"-"
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || *bytes.last().ok_or(REFUSED)? != b'Z'
    {
        return Err(REFUSED.into());
    }
    if bytes.len() > 20
        && (bytes[19] != b'.' || !bytes[20..bytes.len() - 1].iter().all(u8::is_ascii_digit))
    {
        return Err(REFUSED.into());
    }
    let n = |start: usize, end: usize| {
        std::str::from_utf8(&bytes[start..end])
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or_else(|| REFUSED.to_string())
    };
    let (year, month, day, hour, minute, second) = (
        n(0, 4)?,
        n(5, 7)?,
        n(8, 10)?,
        n(11, 13)?,
        n(14, 16)?,
        n(17, 19)?,
    );
    let leap = |y: u64| y.is_multiple_of(4) && (!y.is_multiple_of(100) || y.is_multiple_of(400));
    if !(1970..=2200).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(REFUSED.into());
    }
    let months = [
        31,
        if leap(year) { 29 } else { 28 },
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ];
    if day == 0 || day > months[month as usize - 1] {
        return Err(REFUSED.into());
    }
    let days = (1970..year)
        .map(|y| if leap(y) { 366 } else { 365 })
        .sum::<u64>()
        + months[..month as usize - 1].iter().sum::<u64>()
        + day
        - 1;
    Ok(days * 86400 + hour * 3600 + minute * 60 + second)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BillingTerms {
    pub amount: u64,
    pub tax: u64,
    pub processing_fee: u64,
    pub currency: String,
    pub time: u64,
}

use crate::bolt11::LightningInvoiceTerms;

#[cfg(target_arch = "wasm32")]
pub(crate) mod browser;
#[cfg(test)]
pub(crate) mod tests;

pub(crate) const READINESS_STOP: &str = "Published host-key wait expired after three hours from recorded payment. First contact is stopped. This page cannot reinstall the machine: copy the details for the provider, then archive this purchase to start another.";

fn readiness_seconds(name: &str) -> u64 {
    let timing = crate::BUNDLE
        .iter()
        .find(|(name, _)| *name == "timing.toml")
        .expect("compiled timing input")
        .1;
    let value = timing
        .lines()
        .find_map(|line| {
            let (key, value) = line.split_once('=')?;
            (key.trim() == name).then(|| value.trim().trim_matches('"'))
        })
        .expect("published-key timing");
    let (number, unit) = value.split_at(value.len() - 1);
    number.parse::<u64>().expect("timing number")
        * match unit {
            "m" => 60,
            "h" => 3600,
            "s" => 1,
            _ => panic!("timing unit"),
        }
}
pub(crate) fn readiness_poll_seconds() -> u64 {
    readiness_seconds("published_key_poll_interval")
}
pub(crate) fn readiness_wait_seconds() -> u64 {
    readiness_seconds("published_key_wait_max")
}

impl Charge {
    pub fn parse(value: &Value) -> Result<Self, String> {
        Vendor::Lnvps.parse_charge(value)
    }
}

impl Selection {
    pub fn same_terms(&self, other: &Self) -> bool {
        Vendor::Lnvps.same_terms(self, other)
    }
    pub fn validate(&self) -> Result<(), String> {
        Vendor::Lnvps.validate_selection(self)
    }
    pub fn create(&self, key: u64) -> (&'static str, Value) {
        self.lnvps_create(key)
    }
    pub fn matches(&self, vm: &Value, key: u64, not_before: u64) -> bool {
        Vendor::Lnvps.matches(self, vm, &key.into(), not_before, not_before, true)
    }
}

impl BillingTerms {
    pub fn parse(value: &Value) -> Result<Self, String> {
        Vendor::Lnvps.parse_billing(value)
    }
    pub fn validate(&self) -> Result<(), String> {
        Vendor::Lnvps.validate_billing(self)
    }
}

pub fn supported_image(image: &Value) -> bool {
    lnvps::supported_image(image)
}
pub fn payment_id(payment: &Value) -> Result<&str, String> {
    lnvps::payment_id(payment)
}

#[cfg(test)]
pub(crate) use lnvps::{catalogue_public, decoded_missing, same_readiness};
#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) use lnvps::{decoded_email_required, request_method_allowed};

pub fn suitable_payment(payment: &Value, vm: u64, expected: &BillingTerms, created: u64) -> bool {
    lnvps::suitable_payment(payment, vm, expected, created)
}

pub fn published_pin(vm: &Value) -> Result<(Value, String), String> {
    Vendor::Lnvps.published_pin(vm)
}

pub fn allocated_ipv4(vm: &Value) -> Result<String, String> {
    Vendor::Lnvps.allocated_ipv4(vm)
}

/// Validates a relay `/pass` HTTP response against the exact operation requested.
///
/// Only states that the requested operation can return are accepted: for example,
/// `"recorded"` is valid only for `"record"`, never for `"status"` or `"buy"`.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn parse_relay_pass_reply(
    op: &str,
    status: u16,
    input: &str,
    now_secs: u64,
) -> Result<Value, &'static str> {
    let bad = "The relay response could not be verified.";
    let v: Value = serde_json::from_str(input).map_err(|_| bad)?;
    let state = v["status"].as_str().ok_or(bad)?;
    match (op, status, state) {
        ("status", 200, "none") | ("status" | "buy", 402, "pending") => {
            let terms: crate::allocation::PaidTerms =
                serde_json::from_value(v["terms"].clone()).map_err(|_| bad)?;
            if !terms.valid() {
                return Err(bad);
            }
            let mut out = serde_json::json!({"status": state, "terms": terms});
            if state == "none" {
                return Ok(out);
            }
            let payment = serde_json::json!({"id": v["id"], "data": {"lightning": v["invoice"]}});
            let invoice = lnvps::lightning_invoice_terms(&payment).ok_or(bad)?;
            if invoice.amount_millisats != terms.price_sat * 1000 {
                return Err(bad);
            }
            out["invoice_expires"] = invoice.expires.into();
            // "pending" covers a payment still settling, and the local clock may be wrong: past
            // its expiry the invoice is no longer offered, but only the relay can end it.
            if invoice.expires > now_secs {
                out["invoice"] = v["invoice"].clone();
            }
            Ok(out)
        }
        ("status" | "buy", 200, "active" | "expired") => {
            let mut out = serde_json::json!({"status": state});
            for field in ["expires", "remaining"] {
                if v[field].is_u64() {
                    out[field] = v[field].clone();
                } else if state == "active" {
                    return Err(bad);
                }
            }
            if state == "active" && v["expires"].as_u64() <= Some(now_secs) {
                return Err(bad);
            }
            Ok(out)
        }
        ("status" | "buy" | "revoke", 200, "revoked") => Ok(serde_json::json!({"status": state})),
        // The relay answered and offers nothing now. The page explains the reasons it knows.
        ("status" | "buy", 200, "unavailable") => {
            let reason = v["reason"]
                .as_str()
                .filter(|reason| {
                    matches!(
                        *reason,
                        "sales-off"
                            | "sales-paused"
                            | "purchase-limit"
                            | "payment-check-in-progress"
                            | "invoice-unconfirmed"
                            | "payment-unavailable"
                    )
                })
                .unwrap_or("other");
            Ok(serde_json::json!({"status": state, "reason": reason}))
        }
        ("record", 200, "recorded") | ("record", 403, "refused") => {
            Ok(serde_json::json!({"status": state}))
        }
        _ => Err(bad),
    }
}
