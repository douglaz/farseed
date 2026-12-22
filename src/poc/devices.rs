//! Device keys on a server: the closed steps that read, add and remove this vault's tagged lines
//! in the login's `~/.ssh/authorized_keys`. A Farseed line ends with `# farseed:<label>:<fp>`,
//! where `fp` is the key's own SHA-256 fingerprint. Only such lines are ever added or removed;
//! every other line is kept byte for byte. Lines are removed by the key they hold, never by their
//! tag alone. Every step holds a lock on `~/.ssh` that the pairing script takes too. Each edit
//! verifies the staged file, with the original's owner and mode, before replacing the original.
//! No step makes a model request or spends credit.
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

/// The start of every line a step prints; anything else in the output is ignored.
const MARK: &str = "farseed-access";
/// How many tagged lines a listing reports.
pub const MAX_TAGGED: usize = 64;
/// Why a recorded `Access::Remove` never runs again.
const TAG_REMOVAL: &str = "This removal selects lines by their tag. Rotate again.";
/// How many sign-ins from the SSH journal a listing reports.
const MAX_SIGNINS: usize = 256;

pub fn valid_label(label: &str) -> bool {
    (1..=32).contains(&label.len())
        && label.as_bytes()[0].is_ascii_alphanumeric()
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn valid_fingerprint(fingerprint: &str) -> bool {
    fingerprint.strip_prefix("SHA256:").is_some_and(|encoded| {
        STANDARD_NO_PAD
            .decode(encoded)
            .is_ok_and(|bytes| bytes.len() == 32 && STANDARD_NO_PAD.encode(&bytes) == encoded)
    })
}

/// An Ed25519 public key as `authorized_keys` writes it: `ssh-ed25519 <base64 of its blob>`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PublicKey(String);

impl PublicKey {
    pub fn from_bytes(key: &[u8; 32]) -> PublicKey {
        let mut wire = Vec::with_capacity(51);
        wire.extend_from_slice(&11u32.to_be_bytes());
        wire.extend_from_slice(b"ssh-ed25519");
        wire.extend_from_slice(&32u32.to_be_bytes());
        wire.extend_from_slice(key);
        PublicKey(format!("ssh-ed25519 {}", STANDARD.encode(wire)))
    }
    fn blob(&self) -> Vec<u8> {
        STANDARD
            .decode(&self.0["ssh-ed25519 ".len()..])
            .expect("checked on construction")
    }
    /// `SHA256:` and the unpadded base64 of the blob's digest, as `ssh-keygen -l` prints it.
    pub fn fingerprint(&self) -> String {
        format!(
            "SHA256:{}",
            STANDARD_NO_PAD.encode(Sha256::digest(self.blob()))
        )
    }
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for PublicKey {
    type Error = String;
    fn try_from(text: String) -> Result<PublicKey, String> {
        let refused = || "not an Ed25519 public key line".to_string();
        let encoded = text.strip_prefix("ssh-ed25519 ").ok_or_else(refused)?;
        let blob = STANDARD.decode(encoded).map_err(|_| refused())?;
        if blob.len() != 51
            || STANDARD.encode(&blob) != encoded
            || blob[..19] != *b"\0\0\0\x0bssh-ed25519\0\0\0\x20"
        {
            return Err(refused());
        }
        Ok(PublicKey(text))
    }
}
impl From<PublicKey> for String {
    fn from(key: PublicKey) -> String {
        key.0
    }
}

/// One closed step on a login's `authorized_keys`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Access {
    /// Lists the tagged lines and counts the others.
    Read,
    /// Adds `key` tagged with `label`, unless that exact line is already there.
    Add { label: String, key: PublicKey },
    /// Revokes a label. `keep` records the active key in the stored plan. With `keys`, only the
    /// label's lines whose key has one of these fingerprints: the ones the operator approved.
    Revoke {
        label: String,
        keep: PublicKey,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keys: Option<Vec<String>>,
    },
    /// Removes every tagged line that holds `key`, whatever its tag says: a rotation's old key,
    /// or its new key when the rotation is given up.
    Retire { key: PublicKey },
    /// Selected lines by the fingerprint in their tag, which can name another key. Recorded
    /// plans still read, but it never runs again: `Retire` replaces it.
    Remove {
        label: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fingerprint: Option<String>,
    },
}

/// One tagged line as a listing reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tagged {
    pub label: String,
    pub fingerprint: String,
    /// Whether the key on the line is the one its tag names.
    pub matches: bool,
    /// The key on the line, when it is a canonical Ed25519 key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<PublicKey>,
}

/// What a step read back from the server.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listing {
    pub tagged: Vec<Tagged>,
    /// Lines with no Farseed tag: counted and digested, never changed.
    pub untagged: u32,
    pub untagged_sha256: String,
    /// Each key fingerprint's last sign-in, as the SSH journal shows it when this login can read it.
    pub signins: BTreeMap<String, String>,
}

impl Listing {
    pub fn has(&self, fingerprint: &str) -> bool {
        self.tagged
            .iter()
            .any(|line| line.matches && line.fingerprint == fingerprint)
    }
    pub fn labelled(&self, label: &str) -> impl Iterator<Item = &Tagged> {
        self.tagged.iter().filter(move |line| line.label == label)
    }
    /// The tagged lines that hold `key` itself, whatever their tags say.
    pub fn holding<'a>(&'a self, key: &'a PublicKey) -> impl Iterator<Item = &'a Tagged> {
        self.tagged
            .iter()
            .filter(move |line| line.key.as_ref() == Some(key))
    }
    pub fn holds(&self, key: &PublicKey) -> bool {
        self.holding(key).next().is_some()
    }
    /// The label a rotation from `old` to `new` writes the new key's line under: the new key's,
    /// else the old key's, else `own`. Refused while a line holding either key has a tag that
    /// names another key, so nothing is written or switched under another device's name.
    pub fn rotation_label(
        &self,
        old: &PublicKey,
        new: &PublicKey,
        own: &str,
    ) -> Result<String, String> {
        if self
            .holding(old)
            .chain(self.holding(new))
            .any(|line| !line.matches)
        {
            return Err("A key line on this server holding this device's key has a Farseed tag that names another key, so nothing was changed. Fix or remove that line by hand, then rotate again.".into());
        }
        Ok(self
            .holding(new)
            .next()
            .or_else(|| self.holding(old).min_by(|a, b| a.label.cmp(&b.label)))
            .map_or(own.to_string(), |line| line.label.clone()))
    }
}

/// What a step's exit status establishes about the file.
#[derive(Debug, PartialEq, Eq)]
pub enum Ending {
    Listed(Listing),
    /// Nothing was changed, for this reason.
    Refused(String),
    /// The edit would remove the key the session signs in with. Nothing was changed.
    ActiveKey,
    /// A line the edit selected names another key in its tag. Nothing was changed.
    Mismatched,
    /// The edit would leave no line with the key the session signs in with. Nothing was changed.
    SignerMissing,
    /// An edit that may have replaced the file without confirming it. Only a fresh read says
    /// what the file holds.
    Uncertain,
}

impl Access {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Access::Read | Access::Retire { .. } => Ok(()),
            Access::Remove { .. } => Err(TAG_REMOVAL.into()),
            Access::Revoke {
                label,
                keys: Some(keys),
                ..
            } if valid_label(label)
                && keys.len() <= MAX_TAGGED
                && keys.iter().all(|key| valid_fingerprint(key)) =>
            {
                Ok(())
            }
            Access::Add { label, .. }
            | Access::Revoke {
                label, keys: None, ..
            } if valid_label(label) => Ok(()),
            _ => Err("a device label is 1 to 32 lowercase letters, digits or dashes".into()),
        }
    }

    pub fn changes(&self) -> bool {
        !matches!(self, Access::Read)
    }

    /// Reads a finished step: its exit status, whether its output was cut short, and the output.
    pub fn ending(&self, status: Option<u32>, truncated: bool, output: &[u8]) -> Ending {
        let changes = self.changes();
        match (status, truncated) {
            (Some(0), false) => match parse(output) {
                Ok(listing) => Ending::Listed(listing),
                Err(_) if changes => Ending::Uncertain,
                Err(why) => Ending::Refused(why),
            },
            (Some(3), false) if changes => Ending::Refused(
                "The server's key file could not be changed safely, so it was left as it was."
                    .into(),
            ),
            (Some(4), false) if changes => Ending::ActiveKey,
            (Some(5), false) => {
                Ending::Refused("This server has too many tagged keys to verify safely.".into())
            }
            (Some(6), false) if changes => Ending::Mismatched,
            (Some(8), false) if changes => Ending::SignerMissing,
            _ if changes => Ending::Uncertain,
            _ => Ending::Refused("The server did not confirm its key list.".into()),
        }
    }

    /// The script of a read or an add. A removal needs the signing key: see [`Access::command_as`].
    pub fn command(&self) -> Result<String, String> {
        self.script(None)
    }

    /// The step's script for a session that signs in with `signing_key`, which no removal takes
    /// away.
    pub fn command_as(&self, signing_key: &PublicKey) -> Result<String, String> {
        self.script(Some(signing_key))
    }

    /// Run as the login user.
    fn script(&self, signing_key: Option<&PublicKey>) -> Result<String, String> {
        self.validate()?;
        let signing = || {
            signing_key
                .map(PublicKey::as_str)
                .ok_or("a removal needs the key the session signs in with")
        };
        let (operation, label, value, keep) = match self {
            Access::Read => ("read", "", String::new(), ""),
            Access::Add { label, key } => (
                "add",
                label.as_str(),
                format!("{} # farseed:{label}:{}", key.as_str(), key.fingerprint()),
                "",
            ),
            Access::Retire { key } => ("retire", "", key.as_str().to_string(), signing()?),
            Access::Revoke { label, keys, .. } => (
                "revoke",
                label.as_str(),
                keys.as_ref()
                    .map_or(String::new(), |keys| format!("keys:{}", keys.join(","))),
                signing()?,
            ),
            Access::Remove { .. } => return Err(TAG_REMOVAL.into()),
        };
        // All interpolated arguments were validated above or constructed from a typed public key.
        Ok(format!(
            "python3 - '{operation}' '{label}' '{value}' '{keep}' '{MARK}' '{MAX_TAGGED}' <<'FARSEED_KEYS'\n{}FARSEED_KEYS\nstatus=$?\n[ \"$status\" -eq 0 ] || exit \"$status\"\n\
             journalctl -q --no-pager -o short-iso -u ssh -u sshd -n 2000 2>/dev/null | sed -n 's|^\\([0-9][-0-9T:+]*\\) .* Accepted publickey for .* ED25519 \\(SHA256:[A-Za-z0-9+/]\\{{43\\}}\\)$|{MARK} signin \\1 \\2|p' | tail -n {MAX_SIGNINS}\n",
            include_str!("devices/authorized_keys.py"),
        ))
    }
}

/// Reads a step's output. A tagged line whose key does not hash to its tag is reported as not
/// matching, so it never counts as a working key. A listing counts only once its end line names
/// as many tagged lines as it holds, so a cut-off listing never reads as a shorter one.
pub fn parse(output: &[u8]) -> Result<Listing, String> {
    let text = std::str::from_utf8(output).map_err(|_| "the key listing is not text")?;
    let incomplete = || "the key listing is incomplete".to_string();
    let mut untagged = None;
    let mut tagged = Vec::new();
    let mut ended = false;
    let mut signins = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line
            .strip_prefix(MARK)
            .and_then(|rest| rest.strip_prefix(' '))
        else {
            continue;
        };
        if ended && !rest.starts_with("signin ") {
            return Err(incomplete());
        }
        if let Some(count) = rest.strip_prefix("end ") {
            ended = untagged.is_some() && count.parse() == Ok(tagged.len());
            if !ended {
                return Err(incomplete());
            }
        } else if let Some(counts) = rest.strip_prefix("untagged ") {
            let (count, digest) = counts.split_once(' ').ok_or("a key count is malformed")?;
            let count = count.parse().map_err(|_| "a key count is malformed")?;
            if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err("a key digest is malformed".into());
            }
            untagged = Some((count, digest.to_string()));
        } else if let Some(entry) = rest.strip_prefix("tagged ") {
            let (key, tag) = entry
                .rsplit_once(" # farseed:")
                .ok_or("a tagged line is malformed")?;
            let (label, fingerprint) = tag.split_once(':').ok_or("a tagged line is malformed")?;
            if !valid_label(label) || !valid_fingerprint(fingerprint) {
                return Err("a tagged line is malformed".into());
            }
            let key = PublicKey::try_from(key.trim().to_string()).ok();
            tagged.push(Tagged {
                label: label.into(),
                fingerprint: fingerprint.into(),
                matches: key
                    .as_ref()
                    .is_some_and(|key| key.fingerprint() == fingerprint),
                key,
            });
        } else if let Some(entry) = rest.strip_prefix("signin ") {
            // Oldest first, so the last line for a key is its last sign-in.
            if let Some((at, fingerprint)) = entry.split_once(' ')
                && at.len() <= 32
                && at
                    .bytes()
                    .all(|b| b.is_ascii_digit() || b"-T:+".contains(&b))
                && valid_fingerprint(fingerprint)
            {
                signins.insert(fingerprint.to_string(), at.to_string());
            }
        }
    }
    let (untagged, untagged_sha256) = untagged.ok_or("the server did not list its keys")?;
    if !ended {
        return Err(incomplete());
    }
    Ok(Listing {
        tagged,
        untagged,
        untagged_sha256,
        signins,
    })
}

pub mod request;
#[cfg(target_arch = "wasm32")]
pub(crate) mod run;

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests;
