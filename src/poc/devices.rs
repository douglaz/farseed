//! Device keys on a server: the closed steps that read, add and remove this vault's tagged lines
//! in the login's `~/.ssh/authorized_keys`. A Farseed line ends with `# farseed:<label>:<fp>`,
//! where `fp` is the key's own SHA-256 fingerprint. Only such lines are ever added or removed;
//! every other line is kept byte for byte, and each step reads the file back before it ends.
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
    /// Removes the lines tagged with `label`: only the one for `fingerprint` when it is given.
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
}

/// The tag a line ends with, as a basic regular expression: label and fingerprint characters are
/// literal there, so it is safe to embed.
const TAG_BRE: &str = " # farseed:[a-z0-9][a-z0-9-]*:SHA256:[A-Za-z0-9+/]\\{43\\}$";

impl Access {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Access::Read => Ok(()),
            Access::Remove {
                fingerprint: Some(fingerprint),
                ..
            } if !valid_fingerprint(fingerprint) => Err("not a key fingerprint".into()),
            Access::Add { label, .. } | Access::Remove { label, .. } if valid_label(label) => {
                Ok(())
            }
            _ => Err("a device label is 1 to 32 lowercase letters, digits or dashes".into()),
        }
    }

    pub fn changes(&self) -> bool {
        !matches!(self, Access::Read)
    }

    /// The step's script, run as the login user. It edits through a temporary file in `~/.ssh`
    /// and a rename, then lists the file.
    pub fn command(&self) -> Result<String, String> {
        self.validate()?;
        let prologue =
            "umask 077\nd=\"$HOME/.ssh\"\nf=\"$d/authorized_keys\"\nt=\"$f.farseed-$$\"\n";
        let edit = match self {
            Access::Read => String::new(),
            Access::Add { label, key } => {
                let line = format!("{} # farseed:{label}:{}", key.as_str(), key.fingerprint());
                format!(
                    "mkdir -p \"$d\" && touch \"$f\" || exit 3\n\
                     if ! grep -q -x -F -e '{line}' \"$f\"; then\n\
                     cat \"$f\" > \"$t\" || {{ rm -f \"$t\"; exit 3; }}\n\
                     if [ -s \"$t\" ] && [ -n \"$(tail -c 1 \"$t\")\" ]; then printf '\\n' >> \"$t\"; fi\n\
                     printf '%s\\n' '{line}' >> \"$t\" && mv -f \"$t\" \"$f\" || {{ rm -f \"$t\"; exit 3; }}\n\
                     fi\n"
                )
            }
            Access::Remove { label, fingerprint } => {
                // Literal in a basic regular expression: lowercase, digits, `-`, `+` and `/`.
                let tag = format!(
                    " # farseed:{label}:{}$",
                    fingerprint
                        .as_deref()
                        .unwrap_or("SHA256:[A-Za-z0-9+/]\\{43\\}")
                );
                format!(
                    "if [ -f \"$f\" ] && grep -q -e '{tag}' \"$f\"; then\n\
                     grep -v -e '{tag}' \"$f\" > \"$t\"\n\
                     [ $? -le 1 ] && mv -f \"$t\" \"$f\" || {{ rm -f \"$t\"; exit 3; }}\n\
                     fi\n"
                )
            }
        };
        let list = format!(
            "if [ ! -f \"$f\" ]; then echo '{MARK} untagged 0 {empty}'; exit 0; fi\n\
             printf '{MARK} untagged %s %s\\n' \"$(grep -c -v -e '{TAG_BRE}' \"$f\")\" \"$(grep -v -e '{TAG_BRE}' \"$f\" | sha256sum | cut -c 1-64)\"\n\
             grep -e '{TAG_BRE}' \"$f\" | head -n {MAX_TAGGED} | while IFS= read -r line; do printf '{MARK} tagged %s\\n' \"$line\"; done\n\
             journalctl -q --no-pager -o short-iso -u ssh -u sshd -n 2000 2>/dev/null | sed -n 's|^\\([0-9][-0-9T:+]*\\) .* Accepted publickey for .* ED25519 \\(SHA256:[A-Za-z0-9+/]\\{{43\\}}\\)$|{MARK} signin \\1 \\2|p' | tail -n {MAX_SIGNINS}\n",
            empty = hex::encode(Sha256::digest(b"")),
        );
        Ok(format!("{prologue}{edit}{list}"))
    }
}

/// Reads a step's output. A tagged line whose key does not hash to its tag is reported as not
/// matching, so it never counts as a working key.
pub fn parse(output: &[u8]) -> Result<Listing, String> {
    let text = std::str::from_utf8(output).map_err(|_| "the key listing is not text")?;
    let mut untagged = None;
    let mut tagged = Vec::new();
    let mut signins = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line
            .strip_prefix(MARK)
            .and_then(|rest| rest.strip_prefix(' '))
        else {
            continue;
        };
        if let Some(counts) = rest.strip_prefix("untagged ") {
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
            let matches = PublicKey::try_from(key.trim().to_string())
                .is_ok_and(|key| key.fingerprint() == fingerprint);
            tagged.push(Tagged {
                label: label.into(),
                fingerprint: fingerprint.into(),
                matches,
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
