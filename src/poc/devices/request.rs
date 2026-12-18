//! `farseed-access-v1:`: a second device's request for access, copied by hand to a device that
//! already reaches the servers. It names the new device's label, one public SSH key per server
//! and its relay AUTH public key. Nothing in it is secret: no private key, word or passphrase.
use super::{PublicKey, valid_label};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

pub const PREFIX: &str = "farseed-access-v1:";
const VERSION: u32 = 1;
const MAX_CODE: usize = 32 * 1024;
const MAX_SERVERS: usize = 64;
pub const INVALID: &str = "This is not a Farseed access request. Paste the whole code that starts with farseed-access-v1:";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Server {
    pub machine: String,
    pub host: String,
    pub port: u16,
    pub key: PublicKey,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub version: u32,
    pub label: String,
    /// The relay AUTH public key, as 64 lowercase hex digits.
    pub relay_pubkey: String,
    pub servers: Vec<Server>,
}

pub fn encode(request: &Request) -> String {
    let json = serde_json::to_vec(request).expect("a request serializes");
    format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(json))
}

pub fn parse(code: &str) -> Result<Request, String> {
    let code = code.trim();
    let payload = code
        .strip_prefix(PREFIX)
        .filter(|_| code.len() <= MAX_CODE)
        .ok_or(INVALID)?;
    let json = URL_SAFE_NO_PAD.decode(payload).map_err(|_| INVALID)?;
    let request: Request = serde_json::from_slice(&json).map_err(|_| INVALID)?;
    request.validate()?;
    Ok(request)
}

impl Request {
    pub fn validate(&self) -> Result<(), String> {
        if self.version != VERSION {
            return Err(INVALID.into());
        }
        if !valid_label(&self.label) {
            return Err("The device name in this request is not valid.".into());
        }
        if self.relay_pubkey.len() != 64
            || !self
                .relay_pubkey
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(INVALID.into());
        }
        if self.servers.is_empty() || self.servers.len() > MAX_SERVERS {
            return Err("This request names no server.".into());
        }
        let mut names = std::collections::BTreeSet::new();
        for server in &self.servers {
            if !names.insert(&server.machine) || server.port == 0 || server.host.is_empty() {
                return Err(INVALID.into());
            }
        }
        Ok(())
    }

    /// The requested keys for servers this vault has saved under the same name, address and
    /// port. A request for a server this vault does not reach adds nothing there.
    pub fn matching<S: crate::store::Storage>(
        &self,
        store: &crate::store::Store<S>,
    ) -> Result<Vec<(String, PublicKey)>, String> {
        let keys: Vec<_> = self
            .servers
            .iter()
            .filter(|server| {
                store
                    .poc_target(&server.machine)
                    .is_some_and(|target| target.host == server.host && target.port == server.port)
            })
            .map(|server| (server.machine.clone(), server.key.clone()))
            .collect();
        if keys.is_empty() {
            return Err("None of the servers in this request is saved on this device.".into());
        }
        Ok(keys)
    }

    /// The relay operator's `[[client]]` entry for the new device, for the servers it was added
    /// to (`added`: the machine names).
    pub fn relay_block<'a>(&self, added: impl IntoIterator<Item = &'a str>) -> String {
        let added: Vec<&str> = added.into_iter().collect();
        let destinations: Vec<String> = self
            .servers
            .iter()
            .filter(|server| added.contains(&server.machine.as_str()))
            .map(|server| format!("\"{}:{}\"", server.host, server.port))
            .collect();
        format!(
            "[[client]]\npubkey = \"{}\"\ndestinations = [{}]\n",
            self.relay_pubkey,
            destinations.join(", ")
        )
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    fn request() -> Request {
        Request {
            version: 1,
            label: "laptop".into(),
            relay_pubkey: "ab".repeat(32),
            servers: vec![
                Server {
                    machine: "alpha".into(),
                    host: "alpha-lab".into(),
                    port: 22,
                    key: PublicKey::from_bytes(&[1; 32]),
                },
                Server {
                    machine: "beta".into(),
                    host: "beta-lab".into(),
                    port: 2222,
                    key: PublicKey::from_bytes(&[2; 32]),
                },
            ],
        }
    }

    #[test]
    fn a_request_round_trips_and_holds_only_public_keys() {
        let code = encode(&request());
        assert!(code.starts_with(PREFIX));
        assert_eq!(parse(&format!("  {code}\n")).unwrap(), request());
        let json =
            String::from_utf8(URL_SAFE_NO_PAD.decode(&code[PREFIX.len()..]).unwrap()).unwrap();
        for word in ["private", "secret", "seed", "mnemonic", "passphrase"] {
            assert!(!json.contains(word), "{json}");
        }
    }

    #[test]
    fn an_edited_or_foreign_code_is_refused() {
        let json = |value: serde_json::Value| {
            format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(value.to_string()))
        };
        let mut extra = serde_json::to_value(request()).unwrap();
        extra["private_key"] = "x".into();
        let mut label = request();
        label.label = "Laptop; rm".into();
        let mut relay = request();
        relay.relay_pubkey = "AB".repeat(32);
        let mut twice = request();
        twice.servers[1].machine = "alpha".into();
        let mut none = request();
        none.servers.clear();
        let mut version = request();
        version.version = 2;
        let mut key = serde_json::to_value(request()).unwrap();
        key["servers"][0]["key"] = "ssh-rsa AAAA".into();
        for code in [
            "farseed-servers-v1:abc".to_string(),
            format!("{PREFIX}not base64!"),
            json(extra),
            encode(&label),
            encode(&relay),
            encode(&twice),
            encode(&none),
            encode(&version),
            json(key),
            format!("{PREFIX}{}", "A".repeat(MAX_CODE)),
        ] {
            assert!(parse(&code).is_err(), "{code}");
        }
    }

    #[test]
    fn the_relay_entry_names_only_the_servers_the_device_was_added_to() {
        assert_eq!(
            request().relay_block(["beta"]),
            format!(
                "[[client]]\npubkey = \"{}\"\ndestinations = [\"beta-lab:2222\"]\n",
                "ab".repeat(32)
            )
        );
    }
}
