//! LNVPS protocol, recipes and projections. No transport or journal ownership.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use k256::elliptic_curve::bigint::U256;
use k256::schnorr::SigningKey;
use serde_json::json;
use sha2::{Digest, Sha256};

pub(super) const NAME: &str = "LNVPS";
pub(crate) const EMAIL_REQUIRED: &str = "Email verification is required before creating a VM";

fn id(value: &Value) -> Result<u64, String> {
    number(value, "id").and_then(|id| if id > 0 { Ok(id) } else { Err(REFUSED.into()) })
}

pub(super) fn read_id(value: &Value) -> Result<ProviderId, String> {
    id(value).map(ProviderId::from)
}

pub(super) fn valid_id(id: &ProviderId) -> bool {
    id.number().is_some_and(|value| (1..=9_007_199_254_740_991).contains(&value))
}

pub(super) fn machine_evidence(vm: &Value) -> MachineEvidence {
    MachineEvidence {
        id: read_id(vm).ok(),
        ssh_key: read_id(&vm["ssh_key"]).ok(),
        // Older deployments omit the deletion field. Expiration must be present and null.
        unpaid: vm.get("expires").is_some_and(Value::is_null)
            && vm.get("deleting_on").is_none_or(Value::is_null),
    }
}

pub(super) fn candidate_summary(vm: &Value) -> Value {
    json!({"id": vm["id"], "created": vm["created"], "addresses": vm["ip_assignments"]})
}

pub(super) fn is_machine_payment(payment: &Value, vm: &ProviderId) -> bool {
    number(payment, "vm_id").ok().is_some_and(|id| vm.number() == Some(id))
}

pub(super) fn default_user() -> String {
    "arch".into()
}

pub(super) fn request_policy(method: &str, url: &str) -> RequestPolicy {
    let mutation = method == "PATCH"
        || method == "POST" && !url.ends_with("/api/v1/vm/custom-template/price")
        || url.contains("/renew?");
    let email_refusal = method == "POST"
        && (url.ends_with("/api/v1/vm") || url.ends_with("/api/v1/vm/custom-template"));
    RequestPolicy {
        mutation,
        missing_read: missing_read(method, url),
        email_refusal,
    }
}

pub(super) fn decode_response(body: &[u8]) -> Result<Value, String> {
    let value: Value = serde_json::from_slice(body).map_err(|_| REFUSED)?;
    let data = value.get("data").ok_or(REFUSED)?.clone();
    Ok(data)
}

pub(super) fn owns_read(path: &str, vm: &ProviderId, payment: Option<&Value>) -> bool {
    path == format!("/api/v1/vm/{vm}")
        || path == format!("/api/v1/vm/{vm}/payments?limit=100&offset=0")
        || payment
            .and_then(|pay| payment_id(pay).ok())
            .is_some_and(|pay| path == format!("/api/v1/payment/{pay}"))
}

pub(super) fn account_fields() -> AccountFields {
    AccountFields {
        email: "email",
        verified: "email_verified",
        contact_flags: [
            "contact_nip17",
            "contact_email",
            "contact_telegram",
            "contact_whatsapp",
        ],
    }
}

pub(super) fn account(body: Option<Value>) -> VendorRequest {
    VendorRequest {
        method: if body.is_some() { "PATCH" } else { "GET" },
        path: "/api/v1/account".into(),
        body,
    }
}
pub(super) fn notification_channels() -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: "/api/v1/notification/channels".into(),
        body: None,
    }
}
pub(super) fn catalogue() -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: "/api/v1/vm/templates".into(),
        body: None,
    }
}
pub(super) fn images() -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: "/api/v1/image".into(),
        body: None,
    }
}
pub(super) fn custom_price(resources: Value) -> VendorRequest {
    VendorRequest {
        method: "POST",
        path: "/api/v1/vm/custom-template/price".into(),
        body: Some(resources),
    }
}
pub(super) fn keys() -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: "/api/v1/ssh-key".into(),
        body: None,
    }
}
pub(super) fn register_key(public: &Value, identity_index: u32) -> VendorRequest {
    VendorRequest {
        method: "POST",
        path: "/api/v1/ssh-key".into(),
        body: Some(
            json!({"name":format!("tau-{identity_index}"),"key_data":public["authorized_keys"]}),
        ),
    }
}
pub(super) fn list() -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: "/api/v1/vm".into(),
        body: None,
    }
}
pub(super) fn get(vm_id: &ProviderId) -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: format!("/api/v1/vm/{vm_id}"),
        body: None,
    }
}
pub(super) fn invoice_history(vm_id: &ProviderId) -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: format!("/api/v1/vm/{vm_id}/payments?limit=100&offset=0"),
        body: None,
    }
}
pub(super) fn invoice_quote(vm_id: &ProviderId) -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: format!("/api/v1/vm/{vm_id}/renew/quote?method=lightning&intervals=1"),
        body: None,
    }
}
pub(super) fn invoice(vm_id: &ProviderId) -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: format!("/api/v1/vm/{vm_id}/renew?method=lightning&intervals=1"),
        body: None,
    }
}
pub(super) fn payment(payment_id: &str) -> VendorRequest {
    VendorRequest {
        method: "GET",
        path: format!("/api/v1/payment/{payment_id}"),
        body: None,
    }
}

pub(super) fn readiness_state(vm: &Value) -> &Value {
    &vm["status"]["state"]
}
pub(super) fn auto_renewal_enabled(vm: &Value) -> Option<&Value> {
    vm.get("auto_renewal_enabled")
}
pub(super) fn product(selected: &Selection) -> Result<&str, String> {
    text(&selected.offer, "name", 128)
}
pub(super) fn selection_region(selected: &Selection) -> Result<&str, String> {
    text(&selected.offer["region"], "name", 128)
}
pub(super) fn publication(origin: &str, vm_id: &Value, vm: &Value, key: Value) -> Value {
    json!({"origin":origin,"vm_id":vm_id,"created":vm["created"],"selected_key":key,"host_ssh_keys":vm["host_ssh_keys"]})
}

macro_rules! readiness_message {
    ($message:ident, $prefix:ident, $start:literal, $end:literal) => {
        pub(crate) const $message: &str = concat!($start, $end);
        const $prefix: &str = $start;
    };
}
readiness_message!(
    BOOT_WAIT,
    BOOT_PREFIX,
    "Waiting for provider boot readiness",
    "; unknown state is not ready. Refresh later."
);
readiness_message!(
    KEY_WAIT,
    KEY_PREFIX,
    "Waiting for an unambiguous supported published host key",
    "; Refresh later."
);
const ADDRESS_WAIT: &str = "Waiting for one allocated IPv4 address.";
const ORDERED_ADDRESS_WAIT: &str = "Waiting for the ordered IPv4 and IPv6 addresses.";

pub(super) fn readiness_kind(result: &Result<(), String>) -> &'static str {
    match result {
        Ok(()) => "ready",
        Err(why) if why.starts_with(BOOT_PREFIX) => "starting",
        Err(why) if why.starts_with(KEY_PREFIX) => "published_key",
        Err(why) if why == ADDRESS_WAIT || why == ORDERED_ADDRESS_WAIT => "address",
        Err(_) => "refused",
    }
}

pub(super) const CLOSE_REFUSED: &str = "Close is only for a purchase with no recorded payment whose machine the provider no longer has.";
pub(super) fn close_payment_eligible(pay: &Value, now: u64) -> bool {
    pay["is_paid"] == false
        && text(pay, "expires", 40)
            .and_then(timestamp)
            .is_ok_and(|expires| expires <= now)
}
pub(super) fn missing_pause(vm: &ProviderId) -> String {
    format!(
        "The provider reports machine {vm} or its payment not found. LNVPS deletes a machine left unpaid for about an hour, with its payments. Close purchase checks that the provider has no record of the machine or any payment for it and that this purchase meets the closing conditions, then closes it. These checks cannot establish whether you paid."
    )
}
pub(super) fn closed_message(vm: &Value, payment: Option<&Value>) -> String {
    let vm = &vm["id"];
    let mut message = format!(
        "Closed: the provider no longer has machine {vm} or any payment record for it, and this purchase recorded no payment. You can approve a new purchase."
    );
    if let Some(payment) = payment {
        message.push_str(&format!(" If you paid invoice {}, the provider no longer has a record of that payment; keep your proof of payment.", payment["id"].as_str().expect("saved payment id")));
    }
    message
}

/// Store authority supplies the entire URL to both preparation and dispatch.
pub(crate) fn request_url(origin: &str, path: &str) -> Result<String, String> {
    if provider_origin(origin)? != origin
        || !path.starts_with("/api/v1/")
        || path.contains(['#', '%', '\\', '\r', '\n'])
    {
        return Err(REFUSED.into());
    }
    Ok(format!("{origin}{path}"))
}

/// Only the recorded provider's exact account URL admits an additional mutation method.
pub(crate) fn request_method_allowed(origin: &str, method: &str, url: &str) -> bool {
    matches!(method, "GET" | "POST")
        || method == "PATCH"
            && request_url(origin, "/api/v1/account").is_ok_and(|account| url == account)
}

pub(super) fn valid_account_id(account: &str) -> bool {
    account.len() == 64 && account.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Separate from inference credential admission: a hexadecimal scalar is required here.
pub(crate) struct LnvpsAccount(Zeroizing<[u8; 32]>);
impl LnvpsAccount {
    pub fn parse(input: &[u8]) -> Result<Self, String> {
        if input.len() != 64 || !input.iter().all(u8::is_ascii_hexdigit) {
            return Err("Enter a valid 64-hex provider account private key.".into());
        }
        let mut bytes = Zeroizing::new([0; 32]);
        hex::decode_to_slice(input, bytes.as_mut()).map_err(|_| REFUSED)?;
        SigningKey::from_bytes(bytes.as_ref()).map_err(|_| "Invalid provider account scalar.")?;
        Ok(Self(bytes))
    }
    pub(crate) fn copy(&self) -> Self {
        Self(Zeroizing::new(*self.0))
    }
    pub fn public(&self) -> String {
        hex::encode(
            SigningKey::from_bytes(self.0.as_ref())
                .expect("validated scalar")
                .verifying_key()
                .to_bytes(),
        )
    }
    pub(super) fn held_text(&self) -> Zeroizing<String> {
        Zeroizing::new(hex::encode(*self.0))
    }
    /// A random nonce changes the event id even for repeated reads in the same second.
    pub fn authorization(
        &self,
        url: &str,
        method: &str,
        body: Option<&[u8]>,
        now: u64,
        nonce: &[u8; 32],
    ) -> Result<Zeroizing<String>, String> {
        let key = SigningKey::from_bytes(self.0.as_ref()).map_err(|_| REFUSED)?;
        let public = self.public();
        let mut tags = json!([
            ["u", url],
            ["method", method],
            ["nonce", hex::encode(nonce)]
        ]);
        if let Some(body) = body {
            tags.as_array_mut()
                .expect("tags")
                .push(json!(["payload", hex::encode(Sha256::digest(body))]));
        }
        let id = crate::relay_auth::event_id(&public, now, 27235, &tags, "");
        let signature = key.sign_raw(&id, nonce).map_err(|_| REFUSED)?;
        let event = Zeroizing::new(json!({"id":hex::encode(id),"pubkey":public,"created_at":now,"kind":27235,"tags":tags,"content":"","sig":hex::encode(signature.to_bytes())}).to_string());
        Ok(Zeroizing::new(format!(
            "Nostr {}",
            STANDARD.encode(event.as_bytes())
        )))
    }
}

/// Only the existing machine/detail/history and saved-payment read routes qualify.
pub(crate) fn missing_read(method: &str, url: &str) -> bool {
    if method != "GET" {
        return false;
    }
    let Some((_, path)) = url.split_once("/api/v1/") else {
        return false;
    };
    if let Some(id) = path.strip_prefix("payment/") {
        return !id.is_empty() && id.bytes().all(|b| b.is_ascii_hexdigit());
    }
    let Some(tail) = path.strip_prefix("vm/") else {
        return false;
    };
    let id = tail
        .strip_suffix("/payments?limit=100&offset=0")
        .unwrap_or(tail);
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit())
}

pub(crate) fn decoded_missing(method: &str, url: &str, status: u16, body: &[u8]) -> bool {
    status == 404
        && missing_read(method, url)
        && serde_json::from_slice::<Value>(body)
            .ok()
            .is_some_and(|v| v.is_object() && v.get("error").is_some_and(Value::is_string))
}

/// Only a complete, exact refusal from an order establishes that no VM was created.
pub(crate) fn decoded_email_required(method: &str, url: &str, status: u16, body: &[u8]) -> bool {
    status == 403
        && method == "POST"
        && (url.ends_with("/api/v1/vm") || url.ends_with("/api/v1/vm/custom-template"))
        && serde_json::from_slice::<Value>(body)
            .ok()
            .is_some_and(|value| value["error"].as_str() == Some(EMAIL_REQUIRED))
}

pub(crate) fn validate_vm(vm: &Value) -> Result<(), String> {
    id(vm)?;
    timestamp(text(vm, "created", 40)?)?;
    id(&vm["image"])?;
    id(&vm["template"])?;
    id(&vm["ssh_key"])?;
    resources(&vm["template"], "disk_size")?;
    transfer_allowance(&vm["template"])?;
    region(&vm["template"]["region"])?;
    let cost = &vm["template"]["cost_plan"];
    number(cost, "amount")?;
    number(cost, "interval_amount")?;
    text(cost, "currency", 3)?;
    text(cost, "interval_type", 5)?;
    array(&vm["ip_assignments"])?;
    array(&vm["host_ssh_keys"])?;
    if !vm["status"].is_object() {
        return Err(REFUSED.into());
    }
    Ok(())
}

impl Charge {
    pub(super) fn lnvps_parse(v: &Value) -> Result<Self, String> {
        let charge = Self {
            currency: text(v, "currency", 3)?.into(),
            amount: number(v, "amount")?,
            interval_amount: number(v, "interval_amount")?,
            interval_type: text(v, "interval_type", 5)?.into(),
        };
        if !matches!(charge.currency.as_str(), "BTC" | "EUR" | "USD")
            || charge.amount == 0
            || !(1..=12).contains(&charge.interval_amount)
            || !matches!(charge.interval_type.as_str(), "day" | "month" | "year")
        {
            return Err("Hourly credit plans or unknown charge terms are unsupported.".into());
        }
        Ok(charge)
    }
}

fn region(v: &Value) -> Result<(), String> {
    id(v)?;
    text(v, "name", 128)?;
    number(v, "company_id")?;
    Ok(())
}
fn resources(v: &Value, disk: &str) -> Result<(), String> {
    if !(1..=256).contains(&number(v, "cpu")?)
        || !(128 * 1024 * 1024..=16 * 1024u64.pow(4)).contains(&number(v, "memory")?)
        || !(1024u64.pow(3)..=1024u64.pow(5)).contains(&number(v, disk)?)
        || !matches!(text(v, "disk_type", 3)?, "hdd" | "ssd")
        || !matches!(text(v, "disk_interface", 4)?, "sata" | "scsi" | "pcie")
    {
        return Err(REFUSED.into());
    }
    Ok(())
}

/// Only documented, bounded catalogue fields may reach a page or an approval candidate.
pub(crate) fn catalogue_public(
    mut offers: Value,
    mut images: Value,
) -> Result<(Value, Value), String> {
    fn keep(value: &mut Value, names: &[&str]) -> Result<(), String> {
        value
            .as_object_mut()
            .ok_or(REFUSED)?
            .retain(|name, _| names.contains(&name.as_str()));
        Ok(())
    }
    fn bounded(value: &Value, depth: usize) -> Result<(), String> {
        if depth > 12 {
            return Err(REFUSED.into());
        }
        match value {
            Value::String(s) if s.len() > 8192 || s.chars().any(char::is_control) => {
                Err(REFUSED.into())
            }
            Value::Array(a) => {
                if a.len() > 128 {
                    return Err(REFUSED.into());
                }
                for v in a {
                    bounded(v, depth + 1)?;
                }
                Ok(())
            }
            Value::Object(o) => {
                if o.len() > 64 || o.keys().any(|k| k.len() > 64) {
                    return Err(REFUSED.into());
                }
                for v in o.values() {
                    bounded(v, depth + 1)?;
                }
                Ok(())
            }
            _ => Ok(()),
        }
    }
    keep(&mut offers, &["templates", "custom_template"])?;
    for (field, is_custom) in [("templates", false), ("custom_template", true)] {
        if field == "custom_template" && offers.get(field).is_none() {
            continue;
        }
        Vendor::Lnvps.unique_ids(&offers[field])?;
        for offer in offers[field].as_array_mut().ok_or(REFUSED)? {
            keep(
                offer,
                &[
                    "id",
                    "name",
                    "created",
                    "expires",
                    "cpu",
                    "cpu_mfg",
                    "cpu_arch",
                    "cpu_features",
                    "memory",
                    "disk_size",
                    "disk_type",
                    "disk_interface",
                    "cost_plan",
                    "region",
                    "limits",
                    "transfer_gb",
                    "min_cpu",
                    "max_cpu",
                    "min_memory",
                    "max_memory",
                    "disks",
                    "interval_amount",
                    "interval_type",
                    "transfer",
                    "network",
                ],
            )?;
            id(offer)?;
            text(offer, "name", 128)?;
            keep(
                &mut offer["region"],
                &["id", "name", "country_code", "company_id"],
            )?;
            region(&offer["region"])?;
            if let Some(country) = offer["region"].get("country_code").filter(|v| !v.is_null())
                && !country
                    .as_str()
                    .is_some_and(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_alphabetic()))
            {
                return Err(REFUSED.into());
            }
            normalize_cpu(offer)?;
            transfer_allowance(offer)?;
            if is_custom {
                for (min, max) in [("min_cpu", "max_cpu"), ("min_memory", "max_memory")] {
                    if number(offer, min)? == 0 || number(offer, min)? > number(offer, max)? {
                        return Err(REFUSED.into());
                    }
                }
                if array(&offer["disks"])?.is_empty() {
                    return Err(REFUSED.into());
                }
                for disk in offer["disks"].as_array_mut().ok_or(REFUSED)? {
                    keep(
                        disk,
                        &["min_disk", "max_disk", "disk_type", "disk_interface"],
                    )?;
                    if number(disk, "min_disk")? == 0
                        || number(disk, "min_disk")? > number(disk, "max_disk")?
                        || !matches!(text(disk, "disk_type", 3)?, "ssd" | "hdd")
                        || !matches!(text(disk, "disk_interface", 4)?, "sata" | "scsi" | "pcie")
                    {
                        return Err(REFUSED.into());
                    }
                }
                for field in ["transfer", "network"] {
                    if let Some(range) = offer.get_mut(field) {
                        keep(range, &["min", "max", "default"])?;
                        if number(range, "min")? > number(range, "default")?
                            || number(range, "default")? > number(range, "max")?
                        {
                            return Err(REFUSED.into());
                        }
                    }
                }
            } else {
                resources(offer, "disk_size")?;
                timestamp(text(offer, "created", 40)?)?;
                keep(
                    &mut offer["cost_plan"],
                    &[
                        "id",
                        "name",
                        "currency",
                        "amount",
                        "interval_amount",
                        "interval_type",
                    ],
                )?;
                id(&offer["cost_plan"])?;
                text(&offer["cost_plan"], "name", 128)?;
            }
            let mut terms = if is_custom {
                json!({"currency":"BTC","amount":1,"interval_amount":offer["interval_amount"],"interval_type":offer["interval_type"]})
            } else {
                offer["cost_plan"].clone()
            };
            if terms["interval_type"] == "hour" {
                terms["interval_type"] = "day".into();
            }
            Charge::lnvps_parse(&terms)?;
            if !offer["limits"].is_object() {
                return Err(REFUSED.into());
            }
            if let Some(limits) = offer.get_mut("limits") {
                keep(
                    limits,
                    &[
                        "disk_iops_read",
                        "disk_iops_write",
                        "disk_mbps_read",
                        "disk_mbps_write",
                        "network_mbps",
                        "cpu_limit",
                        "firewall_rule_limit",
                    ],
                )?;
                if limits
                    .as_object()
                    .ok_or(REFUSED)?
                    .values()
                    .any(|v| v.as_f64().is_none_or(|n| !n.is_finite() || n < 0.0))
                {
                    return Err(REFUSED.into());
                }
            }
            bounded(offer, 0)?;
        }
    }
    Vendor::Lnvps.unique_ids(&images)?;
    for image in images.as_array_mut().ok_or(REFUSED)? {
        keep(
            image,
            &[
                "id",
                "distribution",
                "flavour",
                "version",
                "release_date",
                "cpu_arch",
                "default_username",
                "encrypted",
                "popularity",
            ],
        )?;
        for field in ["distribution", "flavour", "version"] {
            text(image, field, 128)?;
        }
        for field in ["cpu_arch", "default_username"] {
            if image.get(field).is_some_and(|v| !v.is_null()) {
                text(image, field, 64)?;
            }
        }
        timestamp(text(image, "release_date", 40)?)?;
        if !image["encrypted"].is_boolean()
            || image["popularity"]
                .as_f64()
                .is_none_or(|n| !(0.0..=1.0).contains(&n))
        {
            return Err(REFUSED.into());
        }
        bounded(image, 0)?;
    }
    Ok((offers, images))
}
/// The distributions a purchase may run: those the bundle recipes cover, and NixOS, which the
/// vendored control-centre template needs and the page no longer offers for a new purchase.
pub fn supported_image(image: &Value) -> bool {
    id(image).is_ok()
        && matches!(
            image["distribution"].as_str(),
            Some("debian" | "ubuntu" | "archlinux" | "nixos")
        )
        && image["encrypted"] == false
        && image_user(image).is_ok()
        && text(image, "flavour", 128).is_ok()
        && text(image, "version", 128).is_ok()
}
pub(crate) fn image_user(image: &Value) -> Result<&str, String> {
    let user = match image.get("default_username") {
        None if image["distribution"] == "archlinux" => "arch",
        Some(value) => value.as_str().ok_or(REFUSED)?,
        None => return Err(REFUSED.into()),
    };
    if !crate::poc::targets::valid_login_user(user) {
        return Err(REFUSED.into());
    }
    Ok(user)
}
fn optional_cpu(value: &Value, field: &str) -> Result<Option<String>, String> {
    if value.get(field).is_none_or(Value::is_null) {
        return Ok(None);
    }
    Ok(Some(text(value, field, 32)?.to_ascii_lowercase()))
}
fn cpu_features(value: &Value) -> Result<std::collections::BTreeSet<String>, String> {
    if value.get("cpu_features").is_none_or(Value::is_null) {
        return Ok(Default::default());
    }
    array(&value["cpu_features"])?
        .iter()
        .map(|feature| {
            feature
                .as_str()
                .filter(|s| !s.is_empty() && s.len() <= 64 && !s.chars().any(char::is_control))
                .map(str::to_ascii_lowercase)
                .ok_or_else(|| REFUSED.to_string())
        })
        .collect()
}
fn normalize_cpu(value: &mut Value) -> Result<(), String> {
    for field in ["cpu_arch", "cpu_mfg"] {
        match optional_cpu(value, field)? {
            Some(v) => value[field] = v.into(),
            None => {
                value.as_object_mut().ok_or(REFUSED)?.remove(field);
            }
        }
    }
    let features = cpu_features(value)?;
    if features.is_empty() {
        value.as_object_mut().ok_or(REFUSED)?.remove("cpu_features");
    } else {
        value["cpu_features"] = json!(features);
    }
    Ok(())
}
fn same_limits(approved: &Value, observed: &Value) -> bool {
    let (Some(approved), Some(observed)) = (approved.as_object(), observed.as_object()) else {
        return false;
    };
    approved.len() == observed.len()
        && approved.iter().all(|(key, expected)| {
            expected.as_f64().is_some_and(|number| {
                number.is_finite()
                    && number >= 0.0
                    && observed.get(key).and_then(Value::as_f64) == Some(number)
            })
        })
}
fn cpu_matches(offer: &Value, image: &Value, vm: &Value) -> Result<bool, String> {
    let template = &vm["template"];
    for field in ["cpu_arch", "cpu_mfg"] {
        let approved = optional_cpu(offer, field)?;
        let observed = optional_cpu(template, field)?;
        if approved.is_some() && approved != observed {
            return Ok(false);
        }
    }
    let approved_features = cpu_features(offer)?;
    if !approved_features.is_subset(&cpu_features(template)?) {
        return Ok(false);
    }
    let image_arch = optional_cpu(image, "cpu_arch")?;
    let template_arch = optional_cpu(template, "cpu_arch")?;
    let host_arch = optional_cpu(vm, "cpu_arch")?;
    if let Some(expected) = image_arch
        && (template_arch.as_ref().is_some_and(|a| a != &expected)
            || host_arch.as_ref().is_some_and(|a| a != &expected)
            || template_arch.is_none() && host_arch.is_none())
    {
        return Ok(false);
    }
    Ok(template_arch.is_none() || host_arch.is_none() || template_arch == host_arch)
}

/// Image statistics do not identify the installed image. Missing optional fields and null
/// both mean unspecified; every stable identity/configuration field must otherwise agree.
fn same_image(left: &Value, right: &Value) -> bool {
    [
        "id",
        "distribution",
        "flavour",
        "version",
        "release_date",
        "cpu_arch",
        "default_username",
        "encrypted",
    ]
    .iter()
    .all(|field| left[*field] == right[*field])
}
impl Selection {
    pub(super) fn lnvps_same_terms(&self, other: &Self) -> bool {
        self.offer == other.offer
            && same_image(&self.image, &other.image)
            && self.resources == other.resources
            && self.charge == other.charge
    }

    pub(super) fn lnvps_validate(&self) -> Result<(), String> {
        transfer_allowance(&self.offer)?;
        if !self.offer["limits"].is_object() {
            return Err(REFUSED.into());
        }
        id(&self.offer)?;
        region(&self.offer["region"])?;
        text(&self.offer, "name", 128)?;
        if !supported_image(&self.image) {
            return Err(
                "Choose a supported unencrypted image; console unlock is unsupported.".into(),
            );
        }
        if let (Some(a), Some(b)) = (
            self.offer["cpu_arch"].as_str(),
            self.image["cpu_arch"].as_str(),
        ) && a != b
        {
            return Err(REFUSED.into());
        }
        let charge =
            Charge::lnvps_parse(&serde_json::to_value(&self.charge).map_err(|_| REFUSED)?)?;
        if let Some(r) = &self.resources {
            resources(r, "disk")?;
            if !r.as_object().is_some_and(|o| {
                o.keys().all(|k| {
                    [
                        "pricing_id",
                        "cpu",
                        "memory",
                        "disk",
                        "disk_type",
                        "disk_interface",
                        "ip4_count",
                        "ip6_count",
                        "transfer_gb",
                        "network_mbps",
                    ]
                    .contains(&k.as_str())
                })
            }) || number(r, "pricing_id")? != id(&self.offer)?
            {
                return Err(REFUSED.into());
            }
            for (field, min, max) in [
                ("cpu", "min_cpu", "max_cpu"),
                ("memory", "min_memory", "max_memory"),
            ] {
                let n = number(r, field)?;
                if n < number(&self.offer, min)? || n > number(&self.offer, max)? {
                    return Err(REFUSED.into());
                }
            }
            if !array(&self.offer["disks"])?.iter().any(|d| {
                d["disk_type"] == r["disk_type"]
                    && d["disk_interface"] == r["disk_interface"]
                    && number(d, "min_disk")
                        .is_ok_and(|min| number(r, "disk").is_ok_and(|n| n >= min))
                    && number(d, "max_disk")
                        .is_ok_and(|max| number(r, "disk").is_ok_and(|n| n <= max))
            }) {
                return Err(REFUSED.into());
            }
            if number(r, "ip4_count")? != 1 || number(r, "ip6_count")? > 1 {
                return Err(REFUSED.into());
            }
            for (field, range) in [("transfer_gb", "transfer"), ("network_mbps", "network")] {
                if self.offer.get(range).is_some() {
                    let n = number(r, field)?;
                    if n < number(&self.offer[range], "min")?
                        || n > number(&self.offer[range], "max")?
                    {
                        return Err(REFUSED.into());
                    }
                } else if r.get(field).is_some() {
                    return Err(REFUSED.into());
                }
            }
            if charge.interval_amount != number(&self.offer, "interval_amount")?
                || charge.interval_type != text(&self.offer, "interval_type", 5)?
            {
                return Err(REFUSED.into());
            }
        } else {
            resources(&self.offer, "disk_size")?;
            if charge != Charge::lnvps_parse(&self.offer["cost_plan"])? {
                return Err(REFUSED.into());
            }
        }
        Ok(())
    }
    pub(super) fn lnvps_create(&self, key: u64) -> (&'static str, Value) {
        if let Some(resources) = &self.resources {
            let mut body = resources.clone();
            body["image_id"] = self.image["id"].clone();
            body["ssh_key_id"] = key.into();
            ("/api/v1/vm/custom-template", body)
        } else {
            (
                "/api/v1/vm",
                json!({"template_id":self.offer["id"],"image_id":self.image["id"],"ssh_key_id":key}),
            )
        }
    }
    /// Sufficient association requires creation, key, image, region, price and every resource.
    /// `latest` is the last send of the same Order ID, the first send unless it was sent again.
    /// `addresses` also checks a custom order's live address list; it is false only for readings
    /// of the machine already associated, whose addresses the handoff alone decides.
    pub(super) fn lnvps_matches(
        &self,
        vm: &Value,
        key: u64,
        not_before: u64,
        latest: u64,
        addresses: bool,
    ) -> bool {
        let rule = if addresses {
            CustomAddresses::Association
        } else {
            CustomAddresses::Observation
        };
        self.lnvps_check(vm, key, not_before, latest, rule)
    }
    /// `lnvps_matches` under the address rule of builds before the template counts, for records of
    /// purchases those builds approved. A custom order's live list then held exactly the ordered
    /// counts, by family, and the template's counts were not read. Never used to choose a machine
    /// live; a later live reading of such a purchase's machine falls back to it.
    pub(super) fn lnvps_matches_earlier_address_rule(
        &self,
        vm: &Value,
        key: u64,
        not_before: u64,
        latest: u64,
    ) -> bool {
        self.lnvps_check(vm, key, not_before, latest, CustomAddresses::EarlierRule)
    }
    fn lnvps_check(
        &self,
        vm: &Value,
        key: u64,
        not_before: u64,
        latest: u64,
        rule: CustomAddresses,
    ) -> bool {
        let check = || -> Result<bool, String> {
            validate_vm(vm)?;
            if !self.offer["limits"].is_object() {
                return Ok(false);
            }
            let created = timestamp(text(vm, "created", 40)?)?;
            // Authentication permits 60s clock skew; journal/dispatch work shares the 60s action bound.
            if created.saturating_add(60) < not_before
                || created > latest.max(not_before).saturating_add(120)
                || !cpu_matches(&self.offer, &self.image, vm)?
                || id(&vm["ssh_key"])? != key
                || !same_image(&vm["image"], &self.image)
                || vm["template"]["region"] != self.offer["region"]
                || Charge::lnvps_parse(&vm["template"]["cost_plan"])? != self.charge
            {
                return Ok(false);
            }
            let template = &vm["template"];
            resources(template, "disk_size")?;
            let expected = self.resources.as_ref().unwrap_or(&self.offer);
            // Omission is an approved unmetered service, not permission to add a cap.
            if transfer_allowance(expected)? != transfer_allowance(template)? {
                return Ok(false);
            }
            if self.resources.is_none() {
                if id(template)? != id(&self.offer)? {
                    return Ok(false);
                }
                if let Some(limits) = self.offer.get("limits")
                    && !same_limits(limits, &template["limits"])
                {
                    return Ok(false);
                }
            }
            for field in ["cpu", "memory", "disk_type", "disk_interface"] {
                if template[field] != expected[field] {
                    return Ok(false);
                }
            }
            if template["disk_size"]
                != expected[if self.resources.is_some() {
                    "disk"
                } else {
                    "disk_size"
                }]
            {
                return Ok(false);
            }
            if let Some(r) = &self.resources {
                // Chosen network speed overrides only that inherited cap. Omitted
                // cap fields mean uncapped, so extra observed caps also conflict.
                let mut limits = self
                    .offer
                    .get("limits")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if let Some(network) = r.get("network_mbps") {
                    limits["network_mbps"] = network.clone();
                }
                if !same_limits(&limits, &template["limits"]) {
                    return Ok(false);
                }
                if let Some(value) = r.get("network_mbps")
                    && template.pointer("/limits/network_mbps") != Some(value)
                {
                    return Ok(false);
                }
                if let CustomAddresses::EarlierRule = rule {
                    return earlier_address_counts_match(r, vm);
                }
                // The template carries the ordered address counts. The provider assigns addresses
                // only after payment, so the live list may be empty or still partial, but every
                // entry is a usable address and it never holds more of either family than the
                // order. Readiness requires the exact counts.
                let ordered = ordered_addresses(r)?;
                if (
                    number(template, "ip4_count")?,
                    number(template, "ip6_count")?,
                ) != ordered
                {
                    return Ok(false);
                }
                if let CustomAddresses::Association = rule {
                    let Some((v4, v6)) = address_counts(vm)? else {
                        return Ok(false);
                    };
                    if v4 > ordered.0 || v6 > ordered.1 {
                        return Ok(false);
                    }
                }
            }
            Ok(true)
        };
        check().unwrap_or(false)
    }
    /// The handoff address. A custom order also waits until every listed entry is a usable address
    /// and the list holds exactly the ordered IPv4 and IPv6 counts; a fixed offer keeps the single
    /// allocated IPv4 rule.
    pub(super) fn lnvps_handoff_host(&self, vm: &Value) -> Result<String, String> {
        if let Some(r) = &self.resources
            && address_counts(vm)? != Some(ordered_addresses(r)?)
        {
            return Err(ORDERED_ADDRESS_WAIT.into());
        }
        allocated_ipv4(vm)
    }
}
/// The address rule a custom order's machine check applies.
enum CustomAddresses {
    /// Choosing the machine: the template's counts, and a live list of usable addresses never
    /// above them.
    Association,
    /// A later reading of the chosen machine: the template's counts; the handoff decides addresses.
    Observation,
    /// For purchases approved before the template counts: the earlier rule.
    EarlierRule,
}
/// The custom address rule of builds before the template counts, unchanged, for purchases they
/// approved. The live list holds exactly the ordered counts, an entry counted as IPv4 if it
/// contains '.' and as IPv6 if it contains ':'.
fn earlier_address_counts_match(resources: &Value, vm: &Value) -> Result<bool, String> {
    let ips = array(&vm["ip_assignments"])?;
    let v4 = ips
        .iter()
        .filter(|ip| ip["ip"].as_str().is_some_and(|s| s.contains('.')))
        .count() as u64;
    let v6 = ips
        .iter()
        .filter(|ip| ip["ip"].as_str().is_some_and(|s| s.contains(':')))
        .count() as u64;
    Ok(v4 == number(resources, "ip4_count")? && v6 == number(resources, "ip6_count")?)
}
fn ordered_addresses(resources: &Value) -> Result<(u64, u64), String> {
    Ok((
        number(resources, "ip4_count")?,
        number(resources, "ip6_count")?,
    ))
}
/// Usable IPv4 and IPv6 entries in the provider's address list, or `None` if any entry is neither.
fn address_counts(vm: &Value) -> Result<Option<(u64, u64)>, String> {
    let mut counts = (0, 0);
    for ip in array(&vm["ip_assignments"])? {
        let Some(text) = ip["ip"].as_str() else {
            return Ok(None);
        };
        if usable_ipv4(text).is_some() {
            counts.0 += 1;
        } else if usable_ipv6(text) {
            counts.1 += 1;
        } else {
            return Ok(None);
        }
    }
    Ok(Some(counts))
}
/// An IPv4 entry as `allocated_ipv4` accepts it: `address/prefix` with a public-usable address.
fn usable_ipv4(text: &str) -> Option<std::net::Ipv4Addr> {
    let (address, prefix) = text.split_once('/')?;
    prefix.parse::<u8>().ok().filter(|p| *p <= 32)?;
    let address = address.parse::<std::net::Ipv4Addr>().ok()?;
    (!(address.is_unspecified()
        || address.is_loopback()
        || address.is_multicast()
        || address.is_broadcast()
        || address.is_link_local()))
    .then_some(address)
}
/// An IPv6 entry: `address` or `address/prefix` with a prefix of at most 128, neither
/// unspecified, loopback nor multicast.
fn usable_ipv6(text: &str) -> bool {
    let (address, prefix) = text
        .split_once('/')
        .map_or((text, None), |(a, p)| (a, Some(p)));
    if prefix.is_some_and(|p| p.parse::<u8>().ok().is_none_or(|p| p > 128)) {
        return false;
    }
    address
        .parse::<std::net::Ipv6Addr>()
        .is_ok_and(|a| !(a.is_unspecified() || a.is_loopback() || a.is_multicast()))
}
fn transfer_allowance(value: &Value) -> Result<Option<u64>, String> {
    value
        .get("transfer_gb")
        .map(|_| number(value, "transfer_gb"))
        .transpose()
}

pub fn payment_id(payment: &Value) -> Result<&str, String> {
    text(payment, "id", 128).and_then(|s| {
        if s.len() >= 2 && s.len().is_multiple_of(2) && s.bytes().all(|b| b.is_ascii_hexdigit()) {
            Ok(s)
        } else {
            Err(REFUSED.into())
        }
    })
}
impl BillingTerms {
    pub(super) fn lnvps_parse(value: &Value) -> Result<Self, String> {
        let terms = Self {
            amount: number(value, "amount")?,
            tax: number(value, "tax")?,
            processing_fee: number(value, "processing_fee")?,
            currency: text(value, "currency", 3)?.into(),
            time: number(value, "time")?,
        };
        if terms.amount == 0 || terms.time == 0 || terms.currency != "BTC" {
            return Err(REFUSED.into());
        }
        Ok(terms)
    }
    pub(super) fn lnvps_validate(&self) -> Result<(), String> {
        Self::lnvps_parse(&serde_json::to_value(self).map_err(|_| REFUSED)?).map(|_| ())
    }
}
pub fn suitable_payment(payment: &Value, vm: u64, expected: &BillingTerms, created: u64) -> bool {
    let check = || -> Result<bool, String> {
        payment_id(payment)?;
        let invoice = text(&payment["data"], "lightning", 8192)?;
        let made = timestamp(text(payment, "created", 40)?)?;
        let expires = timestamp(text(payment, "expires", 40)?)?;
        expected.lnvps_validate()?;
        Ok(number(payment, "vm_id")? == vm
            && payment["is_upgrade"] == false
            && payment["is_paid"].is_boolean()
            && payment["currency"] == expected.currency
            && number(payment, "amount")? == expected.amount
            && number(payment, "time")? == expected.time
            && number(payment, "tax")? == expected.tax
            && number(payment, "processing_fee")? == expected.processing_fee
            && made >= created
            && expires > made
            && invoice.starts_with("lnbc")
            && invoice
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()))
    };
    check().unwrap_or(false)
}

pub(super) fn lightning_invoice_terms(payment: &Value) -> Option<LightningInvoiceTerms> {
    let invoice = text(&payment["data"], "lightning", 8192).ok()?;
    crate::bolt11::terms(invoice, payment_id(payment).ok()?, "lnbc")
}

pub(super) fn new_invoice_terms(payment: &Value, maximum: u64) -> Option<LightningInvoiceTerms> {
    let invoice = text(&payment["data"], "lightning", 8192).ok()?;
    let terms = crate::bolt11::decode(invoice, "lnbc", Some(maximum))?;
    terms.matches_hash(payment_id(payment).ok()?).then_some(terms)
}

const HOST_KEY_FAMILIES: [&str; 3] = ["ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256"];

/// The next length-prefixed field of an SSH key blob.
fn ssh_field<'a>(blob: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (size, rest) = blob.split_first_chunk::<4>()?;
    let (field, rest) = rest.split_at_checked(u32::from_be_bytes(*size) as usize)?;
    *blob = rest;
    Some(field)
}

/// A positive integer in its one SSH encoding, without the sign byte.
fn ssh_number<'a>(blob: &mut &'a [u8]) -> Option<&'a [u8]> {
    match ssh_field(blob)? {
        [0, rest @ ..] if rest.first().is_some_and(|byte| *byte >= 0x80) => Some(rest),
        field @ [1..=0x7f, ..] => Some(field),
        _ => None,
    }
}

const P256: U256 =
    U256::from_be_hex("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");

#[inline(never)]
fn add(sum: &mut U256, term: &U256) {
    *sum = sum.add_mod(term, &P256);
}

/// `a * b + c` in P-256's field, by doubling and adding: a public key needs no constant time.
fn times_plus(a: &U256, b: &[u8], c: &U256) -> U256 {
    let mut sum = U256::ZERO;
    for byte in b {
        for bit in (0..8).rev() {
            let once = sum;
            add(&mut sum, &once);
            if byte >> bit & 1 == 1 {
                add(&mut sum, a);
            }
        }
    }
    add(&mut sum, c);
    sum
}

/// Whether `x` and `y`, of 32 bytes each, are a point of P-256: both within the field, zero included,
/// and y^2 = x^3 - 3x + b. The curve has prime order, so every such point is a usable key.
fn on_p256(x: &[u8], y: &[u8]) -> bool {
    const B: U256 =
        U256::from_be_hex("5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b");
    let (own_x, own_y) = (U256::from_be_slice(x), U256::from_be_slice(y));
    if own_x >= P256 || own_y >= P256 {
        return false;
    }
    let (xx, yy) = (
        times_plus(&own_x, x, &U256::ZERO),
        times_plus(&own_y, y, &U256::ZERO),
    );
    // y^2 + 3x = x^3 + b
    times_plus(&own_x, &[3], &yy) == times_plus(&xx, x, &B)
}

/// Whether `blob` is exactly one well-formed public key of `family`: a usable Ed25519 point, an
/// RSA key of 2048 to 16384 bits, or an uncompressed point on P-256.
fn host_key(family: &str, mut blob: &[u8]) -> bool {
    let blob = &mut blob;
    let mut parse = || {
        if ssh_field(blob)? != family.as_bytes() {
            return None;
        }
        let odd = |number: &[u8]| number.last().is_some_and(|byte| byte % 2 == 1);
        Some(match family {
            "ssh-ed25519" => {
                let key = ssh_field(blob)?.try_into().ok()?;
                !ed25519_dalek::VerifyingKey::from_bytes(key).ok()?.is_weak()
            }
            "ssh-rsa" => {
                let (exponent, modulus) = (ssh_number(blob)?, ssh_number(blob)?);
                odd(exponent)
                    && exponent != [1]
                    && exponent.len() <= 8
                    && odd(modulus)
                    && modulus[0] >= 0x80
                    && (256..=2048).contains(&modulus.len())
            }
            _ => {
                let curve = ssh_field(blob)?;
                let point = ssh_field(blob)?;
                curve == b"nistp256"
                    && point.len() == 65
                    && point[0] == 4
                    && on_p256(&point[1..33], &point[33..])
            }
        })
    };
    parse() == Some(true) && blob.is_empty()
}

/// The published key's fingerprint, if it is a well-formed key of `family` and names its own.
fn host_key_fingerprint(family: &str, key: &Value) -> Option<String> {
    let blob = STANDARD.decode(key["public_key"].as_str()?).ok()?;
    let digest = base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&blob));
    let fingerprint = format!("SHA256:{digest}");
    (host_key(family, &blob) && key["fingerprint_sha256"] == fingerprint).then_some(fingerprint)
}

/// What one status says of a machine's host keys (`CHN-R7`).
#[derive(Debug, PartialEq, Eq)]
pub struct PublishedKeys {
    /// Its Ed25519, RSA and ECDSA fingerprints, where it published exactly one key of each family,
    /// however often, and nothing malformed among them. Only this can be pinned.
    pub complete: Option<[String; 3]>,
    /// Every different well-formed key it named, in that order, conflicting ones included.
    pub observed: Vec<String>,
    /// Whether a family has two different keys.
    pub conflicting: bool,
}

impl PublishedKeys {
    /// The one reading it is to the pin model, and so its one journal record: every key observed.
    /// The model takes exactly three keys for a complete set. Three that are none, or that may not
    /// pin anything (`valid` false), are therefore written with the last key repeated, and a
    /// conflict is never shorter than [`crate::pins::CONFLICT`].
    pub fn reading(&self, valid: bool) -> Vec<String> {
        let mut keys = self.observed.clone();
        let least = if self.conflicting {
            crate::pins::CONFLICT
        } else if keys.len() == 3 && !(valid && self.complete.is_some()) {
            4
        } else {
            0
        };
        while keys.len() < least {
            keys.push(keys[keys.len() - 1].clone());
        }
        keys
    }
}

pub fn published_keys(vm: &Value) -> PublishedKeys {
    let published = vm["host_ssh_keys"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut observed = Vec::new();
    let (mut whole, mut conflicting) = (true, false);
    for family in HOST_KEY_FAMILIES {
        let mut keys: Vec<String> = Vec::new();
        for key in published.iter().filter(|key| key["key_type"] == family) {
            match host_key_fingerprint(family, key) {
                Some(key) if !keys.contains(&key) => keys.push(key),
                Some(_) => (),
                None => whole = false,
            }
        }
        whole &= keys.len() == 1;
        conflicting |= keys.len() > 1;
        observed.append(&mut keys);
    }
    PublishedKeys {
        complete: whole.then(|| observed.clone().try_into().ok()).flatten(),
        observed,
        conflicting,
    }
}

/// Support Ed25519 first, which the existing SSH client also negotiates first.
pub fn published_pin(vm: &Value) -> Result<(Value, String), String> {
    let mut supported: Option<(Value, String)> = None;
    for key in array(&vm["host_ssh_keys"])? {
        if key["key_type"] == "ssh-ed25519" {
            let fingerprint = host_key_fingerprint("ssh-ed25519", key).ok_or(REFUSED)?;
            // A copy of the key is that key, whatever else the provider says of it.
            match &supported {
                Some((_, first)) if *first != fingerprint => return Err(KEY_WAIT.into()),
                Some(_) => (),
                None => supported = Some((key.clone(), fingerprint)),
            }
        }
    }
    supported.ok_or_else(|| KEY_WAIT.into())
}
pub fn allocated_ipv4(vm: &Value) -> Result<String, String> {
    let mut found = std::collections::BTreeSet::new();
    for ip in array(&vm["ip_assignments"])? {
        let text = text(ip, "ip", 64)?;
        if text.contains(':') {
            continue;
        }
        found.insert(usable_ipv4(text).ok_or(REFUSED)?.to_string());
    }
    if found.len() != 1 {
        return Err(ADDRESS_WAIT.into());
    }
    Ok(found.into_iter().next().expect("one"))
}

/// Status means the provider state, not incidental uptime or utilization counters.
pub(crate) fn same_readiness(old: &Value, fresh: &Value) -> Result<bool, String> {
    let keys = |vm: &Value| -> Result<std::collections::BTreeSet<String>, String> {
        Ok(array(&vm["host_ssh_keys"])?
            .iter()
            .map(Value::to_string)
            .collect())
    };
    // Preserve address diagnostics even when the selected facts otherwise match.
    let addresses = (allocated_ipv4(old), allocated_ipv4(fresh));
    let same_address = match addresses {
        (Ok(a), Ok(b)) => a == b,
        (Err(a), Err(b)) => a == b,
        _ => false,
    };
    Ok(old["status"]["state"] == fresh["status"]["state"]
        && keys(old)? == keys(fresh)?
        && same_address)
}

pub(super) fn catalogue_has_offers(catalogue: &Value) -> bool {
    ["templates", "custom_template"]
        .iter()
        .any(|name| catalogue[name].as_array().is_some_and(|list| !list.is_empty()))
}

pub(super) fn catalogue_shape(catalogue: &Value) -> Result<(), String> {
    array(&catalogue["templates"])?;
    if let Some(custom) = catalogue.get("custom_template") {
        array(custom)?;
    }
    Ok(())
}

/// Only an explicit JSON true makes a Honouring provider; any other value or its absence does not.
pub(super) fn honours_order_id(catalogue: &Value) -> bool {
    catalogue.get("honours_order_id") == Some(&Value::Bool(true))
}

/// Whether an answered catalogue's public offers still hold exactly this offer, before any
/// image read.
pub(super) fn offers_exactly(offers: &Value, custom: bool, offer: &Value) -> bool {
    offers[if custom {
        "custom_template"
    } else {
        "templates"
    }]
    .as_array()
    .is_some_and(|offers| offers.contains(offer))
}

pub(super) fn selection_inputs(
    catalogue: &Value,
    resources: Option<&Value>,
    offer_id: &ProviderId,
    image_id: &ProviderId,
) -> Result<(Value, Value), String> {
    let field = if resources.is_some() {
        "custom_template"
    } else {
        "templates"
    };
    // A provider without custom sizes may leave that list out.
    let offers = match catalogue["offers"].get(field) {
        Some(offers) => array(offers)?.as_slice(),
        None => &[],
    };
    let offer = offers
        .iter()
        .find(|o| read_id(o).as_ref() == Ok(offer_id))
        .ok_or(OFFER_GONE)?
        .clone();
    let image = array(&catalogue["images"])?
        .iter()
        .find(|i| read_id(i).as_ref() == Ok(image_id))
        .ok_or(IMAGE_GONE)?
        .clone();
    Ok((offer, image))
}

pub(super) fn validate_custom(offer: &Value, image: &Value, r: &Value) -> Result<(), String> {
    // Validate resources with provisional terms before making even the price request.
    let provisional = Selection {
        offer: offer.clone(),
        image: image.clone(),
        resources: Some(r.clone()),
        charge: Charge {
            currency: "BTC".into(),
            amount: 1,
            interval_amount: number(offer, "interval_amount")?,
            interval_type: text(offer, "interval_type", 5)?.into(),
        },
    };
    provisional.lnvps_validate()?;
    Ok(())
}

pub(super) fn offer_charge(offer: &Value) -> Result<Charge, String> {
    Charge::lnvps_parse(&offer["cost_plan"])
}

pub(super) fn validate_registered(key: &Value) -> Result<(), String> {
    id(key)?;
    text(key, "name", 128)?;
    timestamp(text(key, "created", 40)?)?;
    Ok(())
}

fn payment_timestamp(payment: &Value, field: &str) -> Result<u64, String> {
    let date = text(payment, field, 40)?;
    let seconds = timestamp(date)?;
    let fraction = date
        .split_once('.')
        .map_or("", |(_, fraction)| fraction.trim_end_matches('Z'));
    let nanos = format!("{fraction:0<9}")
        .parse::<u64>()
        .map_err(|_| REFUSED)?;
    Ok(seconds * 1_000_000_000 + nanos)
}

pub(super) fn payment_times(payment: &Value) -> Result<PaymentTimes, String> {
    Ok(PaymentTimes {
        created_ns: payment_timestamp(payment, "created")?,
        expires_ns: payment_timestamp(payment, "expires")?,
    })
}

pub(super) fn canonical_payment_id(value: &Value) -> Result<String, String> {
    payment_id(value).map(str::to_ascii_lowercase)
}

const PAYMENT_PAGE_LIMIT: usize = 100;

pub(super) fn initial_history(value: &Value) -> Result<Vec<Value>, String> {
    let rows = array(value)?;
    if rows.len() >= PAYMENT_PAGE_LIMIT {
        return Err("Payment history incomplete; Refresh without issuing another invoice.".into());
    }
    let mut ids = BTreeSet::new();
    for row in rows {
        if !ids.insert(canonical_payment_id(row)?) {
            return Err(REFUSED.into());
        }
    }
    // Rows for another machine remain evidence. Association checks decide which row can be used.
    Ok(rows.clone())
}

pub(super) fn payment_inventory(value: &Value, vm: &ProviderId) -> Option<PaymentInventory> {
    let rows = value.as_array()?;
    let paid_for_machine = rows.iter().any(|row| paid(row) && is_machine_payment(row, vm));
    let truncated = rows.len() >= PAYMENT_PAGE_LIMIT;
    let ids = if truncated || paid_for_machine {
        BTreeSet::new()
    } else {
        rows.iter().filter_map(|row| canonical_payment_id(row).ok()).collect()
    };
    Some(PaymentInventory { ids, paid_for_machine, truncated })
}

pub(super) fn payment_changed(old: &Value, payment: &Value) -> bool {
    old["id"] != payment["id"]
        || ["created", "expires"].into_iter().any(|field| {
            !matches!(
                (
                    text(old, field, 40).and_then(timestamp),
                    text(payment, field, 40).and_then(timestamp),
                ),
                (Ok(saved), Ok(reading)) if saved == reading
            )
        })
        || old["data"] != payment["data"]
        || (old["is_paid"] == true && payment["is_paid"] != true)
}

pub(super) fn raw_id(value: &Value) -> &Value {
    &value["id"]
}
pub(super) fn created(value: &Value) -> Result<u64, String> {
    timestamp(text(value, "created", 40)?)
}
pub(super) fn same_vm_identity(old: &Value, vm: &Value) -> bool {
    old["id"] == vm["id"] && old["created"] == vm["created"]
}
pub(super) fn same_vm_id(old: &Value, vm: &Value) -> bool {
    old["id"] == vm["id"]
}
pub(super) fn paid(payment: &Value) -> bool {
    payment["is_paid"] == true
}
pub(super) fn is_unpaid_payment(payment: &Value) -> bool {
    payment["is_paid"] == false
}
pub(super) fn payment_expires(payment: &Value) -> Result<u64, String> {
    timestamp(text(payment, "expires", 40)?)
}
pub(super) fn has_billing_evidence(vm: &Value) -> bool {
    vm.get("expires").is_some_and(|v| !v.is_null())
}

pub(super) fn create(selected: &Selection, key: &ProviderId, order_id: &str) -> VendorRequest {
    let (path, mut body) = selected.lnvps_create(key.number().expect("LNVPS SSH key was validated"));
    body["order_id"] = order_id.into();
    VendorRequest {
        method: "POST",
        path: path.into(),
        body: Some(body),
    }
}

pub(super) fn parse_charge(value: &Value) -> Result<Charge, String> {
    Charge::lnvps_parse(value)
}

pub(super) fn validate_selection(selected: &Selection) -> Result<(), String> {
    selected.lnvps_validate()
}

pub(super) fn same_terms(selected: &Selection, other: &Selection) -> bool {
    selected.lnvps_same_terms(other)
}

pub(super) fn matches(
    selected: &Selection, vm: &Value, key: &ProviderId, not_before: u64, latest: u64, addresses: bool,
) -> bool {
    key.number().is_some_and(|key| selected.lnvps_matches(vm, key, not_before, latest, addresses))
}

pub(super) fn matches_earlier_address_rule(
    selected: &Selection, vm: &Value, key: &ProviderId, not_before: u64, latest: u64,
) -> bool {
    key.number().is_some_and(|key| selected.lnvps_matches_earlier_address_rule(vm, key, not_before, latest))
}

pub(super) fn parse_billing(value: &Value) -> Result<BillingTerms, String> {
    BillingTerms::lnvps_parse(value)
}

pub(super) fn validate_billing(terms: &BillingTerms) -> Result<(), String> {
    terms.lnvps_validate()
}

pub(super) fn handoff_host(selected: &Selection, vm: &Value) -> Result<String, String> {
    selected.lnvps_handoff_host(vm)
}

pub(super) fn matches_payment(
    payment: &Value, vm: &ProviderId, expected: &BillingTerms, created: u64,
) -> bool {
    vm.number().is_some_and(|vm| suitable_payment(payment, vm, expected, created))
}

pub(super) fn balance_evidence(_machine: &Value) -> Option<ProviderId> {
    None
}

pub(super) fn funding_confirmed(payment: Option<&Value>, balance: Option<&ProviderId>) -> bool {
    balance.is_none() && payment.is_some_and(paid)
}
