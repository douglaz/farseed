//! The AUTH frame (paid-tcp-relay `WIR-5`/`WIR-6`): a kind 22242 event naming this relay, this
//! connection's challenge and one purpose tag, with its NIP-01 id and a BIP-340 signature.
//! Browsers name a `destination`; reverse connectors name a `register` target or a `session`.

use crate::relay_auth::{AUTH_KIND, event_id, verify_signature};
use k256::schnorr::SigningKey;
use serde_json::{Value, json};
use std::time::{SystemTime, UNIX_EPOCH};

/// A fresh, single-use challenge: 32 random bytes, base64url.
pub fn challenge() -> String {
    use base64::Engine;
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("operating system randomness");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after 1970")
        .as_secs()
}

/// Why an AUTH was refused; the text is the `reason` of `{"ok": false, …}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// Shape, relay, challenge, clock or signature: check 1 or 2 of `WIR-6`.
    Auth,
    /// The key is not on this relay's allowlist.
    Pass,
    /// The key may not reach the named destination, or there is no route to it.
    Destination,
    /// The key holds its share of sessions, or the destination is paced.
    Pace,
    Address,
    Port,
    Family,
    ResolverUnavailable,
    ResolverTimeout,
    Dnssec,
    Lookup,
    /// The destination could not be reached.
    Dial,
}

impl Refusal {
    pub fn reason(self) -> &'static str {
        match self {
            Refusal::Auth => "auth",
            Refusal::Pass => "pass",
            Refusal::Destination => "destination",
            Refusal::Pace => "pace",
            Refusal::Address => "address",
            Refusal::Port => "port-policy",
            Refusal::Family => "ipv6-unavailable",
            Refusal::ResolverUnavailable => "resolver-unavailable",
            Refusal::ResolverTimeout => "resolver-timeout",
            Refusal::Dnssec => "dnssec-failed",
            Refusal::Lookup => "lookup-failed",
            Refusal::Dial => "dial",
        }
    }

    /// The word a tunnel sends. `WIR-7` fixes that list, so whatever leaves no address to dial is
    /// `address` there; recording a destination gives the exact word.
    pub fn tunnel_reason(self) -> &'static str {
        match self {
            Refusal::Port
            | Refusal::Family
            | Refusal::ResolverUnavailable
            | Refusal::ResolverTimeout
            | Refusal::Dnssec
            | Refusal::Lookup => Refusal::Address.reason(),
            other => other.reason(),
        }
    }
}

/// The purpose tag an AUTH must carry exactly once, beside `relay` and `challenge`.
pub fn purpose_tag(auth: &Value, name: &str) -> Option<Vec<String>> {
    let tags = auth["tags"].as_array()?;
    let mut found = tags
        .iter()
        .filter(|tag| tag.get(0).and_then(Value::as_str) == Some(name));
    let tag = found.next()?;
    if found.next().is_some() {
        return None;
    }
    tag.as_array()?
        .iter()
        .map(|part| part.as_str().map(str::to_string))
        .collect()
}

/// Checks 1 and 2 of `WIR-6` for one connection: the event's shape, that it names this relay
/// and this connection's challenge exactly once, that `created_at` is within `skew` seconds of
/// now, and the signature. Returns the signer's public key.
pub fn verify(
    auth: &Value,
    relay_url: &str,
    challenge: &str,
    skew: u64,
    purpose: &str,
) -> Result<String, Refusal> {
    let single = |name: &str| purpose_tag(auth, name);
    let shape = auth.as_object().is_some_and(|fields| {
        fields.len() == 7
            && [
                "id",
                "pubkey",
                "created_at",
                "kind",
                "tags",
                "content",
                "sig",
            ]
            .iter()
            .all(|key| fields.contains_key(*key))
    }) && auth["kind"] == json!(AUTH_KIND)
        && auth["content"] == json!("")
        && auth["tags"].as_array().is_some_and(|tags| tags.len() == 3)
        && single("relay").is_some_and(|tag| tag.len() == 2 && tag[1] == relay_url)
        && single("challenge").is_some_and(|tag| tag.len() == 2 && tag[1] == challenge)
        && single(purpose).is_some()
        && auth["created_at"]
            .as_u64()
            .is_some_and(|at| at.abs_diff(now()) <= skew);
    if !shape {
        return Err(Refusal::Auth);
    }
    verify_signature(auth).map_err(|_| Refusal::Auth)?;
    auth["pubkey"]
        .as_str()
        .map(str::to_string)
        .ok_or(Refusal::Auth)
}

/// A BIP-340 secret key held only in memory, never printed.
pub struct Secret(SigningKey);

impl Secret {
    pub fn from_hex(text: &str) -> Result<Secret, String> {
        let text = text.trim();
        let bytes = hex::decode(text).map_err(|_| "the key is not hex".to_string())?;
        if bytes.len() != 32 {
            return Err("the key must be 32 bytes of hex".into());
        }
        SigningKey::from_bytes(&bytes)
            .map(Secret)
            .map_err(|_| "the key is not a valid secp256k1 secret".into())
    }

    pub fn generate() -> Secret {
        loop {
            let mut bytes = [0u8; 32];
            getrandom::fill(&mut bytes).expect("operating system randomness");
            if let Ok(key) = SigningKey::from_bytes(&bytes) {
                return Secret(key);
            }
        }
    }

    pub fn to_hex(&self) -> String {
        hex::encode(self.0.to_bytes())
    }

    pub fn public_hex(&self) -> String {
        hex::encode(self.0.verifying_key().to_bytes())
    }

    /// An AUTH for `relay_url` and `challenge` carrying `purpose`, signed now.
    pub fn auth(&self, relay_url: &str, challenge: &str, purpose: Vec<&str>) -> Value {
        let pubkey = self.public_hex();
        let created_at = now();
        let tags = json!([["relay", relay_url], ["challenge", challenge], purpose]);
        let id = event_id(&pubkey, created_at, AUTH_KIND, &tags, "");
        let mut aux = [0u8; 32];
        getrandom::fill(&mut aux).expect("operating system randomness");
        let sig = self.0.sign_raw(&id, &aux).expect("BIP-340 signing");
        json!({"id": hex::encode(id), "pubkey": pubkey, "created_at": created_at, "kind": AUTH_KIND,
               "tags": tags, "content": "", "sig": hex::encode(sig.to_bytes())})
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(…)")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const URL: &str = "wss://relay.example.org/";

    #[test]
    fn a_browser_auth_from_the_harness_verifies() {
        let secret = Secret::from_hex(&"07".repeat(32)).unwrap();
        let auth =
            crate::relay_auth::auth_event(&[7; 32], URL, "c1", "home-lab", 22, now(), &[0; 32])
                .unwrap();
        assert_eq!(
            verify(&auth, URL, "c1", 60, "destination"),
            Ok(secret.public_hex())
        );
        assert_eq!(
            purpose_tag(&auth, "destination").unwrap(),
            ["destination", "home-lab", "22"]
        );
    }

    #[test]
    fn checks_one_and_two_refuse() {
        let secret = Secret::generate();
        let good = secret.auth(URL, "c1", vec!["register", "home-lab", "22"]);
        assert!(verify(&good, URL, "c1", 60, "register").is_ok());
        let refused = |auth: &Value, challenge: &str, purpose: &str| {
            verify(auth, URL, challenge, 60, purpose) == Err(Refusal::Auth)
        };
        assert!(
            refused(&good, "c2", "register"),
            "another connection's challenge"
        );
        assert!(refused(&good, "c1", "destination"), "wrong purpose");
        assert!(
            verify(&good, "wss://other.example/", "c1", 60, "register").is_err(),
            "another relay"
        );
        let mut tampered = good.clone();
        tampered["tags"][2][1] = "other-lab".into();
        assert!(
            refused(&tampered, "c1", "register"),
            "the id covers the purpose"
        );
        let mut extra = good.clone();
        extra["extra"] = 1.into();
        assert!(refused(&extra, "c1", "register"), "unknown fields");
        let mut old = good.clone();
        old["created_at"] = (now() - 600).into();
        assert!(refused(&old, "c1", "register"), "outside the clock skew");
        let twice = json!([["relay", URL], ["challenge", "c1"], ["challenge", "c1"]]);
        let mut doubled = good;
        doubled["tags"] = twice;
        assert!(refused(&doubled, "c1", "challenge"), "a repeated tag");
    }

    #[test]
    fn secrets_never_debug_print() {
        let secret = Secret::from_hex(&"07".repeat(32)).unwrap();
        assert_eq!(format!("{secret:?}"), "Secret(…)");
        assert!(Secret::from_hex("00").is_err());
        assert!(Secret::from_hex(&"00".repeat(32)).is_err());
    }
}
