//! Device keys on a server: the closed steps that read, add and remove this vault's tagged lines
//! in the login's `~/.ssh/authorized_keys`. A Farseed line ends with `# farseed:<label>:<fp>`,
//! where `fp` is the key's own SHA-256 fingerprint. Only such lines are ever added or removed;
//! every other line is kept byte for byte. A rotation removes lines by the key they hold, never by
//! their tag. No edit removes the key the session signs in with, a line whose tag names another
//! key, or the last line that lets that key sign in. Every step holds a lock on `~/.ssh` that the
//! pairing script takes too. Each edit verifies the staged file, with the original's owner and
//! mode, before replacing the original.
//! No step makes a model request or spends credit.
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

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
    /// Revokes a label. `keep` records the active key in the stored plan; the script protects
    /// the key the session actually signs in with.
    Revoke { label: String, keep: PublicKey },
    /// Removes the lines tagged with `label` whose key, read from the line itself, has one of
    /// these fingerprints, separated by commas, in one edit: a rotation's old key, its new key
    /// when the rotation is given up, or the keys a revocation was approved for. The field keeps
    /// 1.0.0's shape, so a vault that journaled it still opens there.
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

pub const MISTAGGED: &str = "A key line on this server holding this device's key has a Farseed tag that names another key, so nothing was changed. Fix or remove that line by hand, then rotate again.";

const STILL_THERE: &str = "This device signed in with the key from before the last rotation. A line with its new key is still in this server's key list but does not let it sign in, for example because it was restricted or turned into a comment, so nothing was changed. Fix or remove that line by hand, then rotate again.";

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
    /// Whether a line holding `key` has a tag that names another key.
    pub fn mistagged(&self, key: &PublicKey) -> bool {
        self.holding(key).any(|line| !line.matches)
    }
    /// The labels of the lines holding `key`, in the order a rotation removes them. The one that
    /// `rotation_label` picks goes last: while an old line is left, it still names that label.
    pub fn removal_order(&self, key: &PublicKey) -> Vec<String> {
        let labels: BTreeSet<_> = self.holding(key).map(|line| line.label.clone()).collect();
        labels.into_iter().rev().collect()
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
        if self.mistagged(old) || self.mistagged(new) {
            return Err(MISTAGGED.into());
        }
        Ok(self
            .holding(new)
            .next()
            .or_else(|| self.holding(old).min_by(|a, b| a.label.cmp(&b.label)))
            .map_or(own.to_string(), |line| line.label.clone()))
    }
}

/// Why a step established nothing, or not enough.
#[derive(Debug, PartialEq, Eq)]
pub enum Problem {
    /// The server answered with another host key; `presented` is its fingerprint.
    HostKey { presented: String },
    /// The relay or the server did not answer, and nothing was sent.
    Unreachable,
    /// The edit would remove the key the session signs in with. Nothing was changed.
    ActiveKey,
    /// A line the edit selected names another key in its tag. Nothing was changed.
    Mismatched,
    /// The edit would leave no line that lets the session's key sign in and run a step. Nothing
    /// was changed.
    SignerMissing,
    /// An edit may have changed the file without confirming it. It is never sent again; the
    /// listing read once afterwards, if any, is only what the file held then.
    Uncertain(Option<Listing>),
    /// Anything else, said plainly. Nothing was changed.
    Refused(String),
}

impl Problem {
    pub fn text(&self) -> String {
        match self {
            Problem::HostKey { .. } => "This server answered with a different host key than the saved one, so nothing was sent. If you reinstalled it, re-pair it.".into(),
            Problem::Unreachable => "The server did not answer. Check that it is on, then try again.".into(),
            Problem::ActiveKey => "This device signs in with that key. It was kept.".into(),
            Problem::Mismatched => "A key line on this server has a Farseed tag that names another key, so nothing was removed. Fix or remove that line by hand.".into(),
            Problem::SignerMissing => "No eligible signer entry was found: after this removal, no line in this server's key list would let the key this device signs in with run a step (a line with from=, command=, an expiry or a similar option does not count), so nothing was removed.".into(),
            Problem::Uncertain(Some(_)) => "The server may have changed its key list, but did not confirm it, so the change was not sent again. The list shown is only what the server held when it was read afterwards. Check it before you try again.".into(),
            Problem::Uncertain(None) => "The server may have changed its key list, but did not confirm it, so the change was not sent again. Show its devices before you try again.".into(),
            Problem::Refused(why) => why.clone(),
        }
    }
}

/// Sends `step` once through `send`. An edit whose outcome is uncertain is never sent again,
/// since the file may have changed since: the key list is read once, and the outcome stays
/// uncertain with that listing.
pub async fn once<F, Sent>(step: Access, mut send: F) -> Result<Listing, Problem>
where
    F: FnMut(Access) -> Sent,
    Sent: std::future::Future<Output = Result<Listing, Problem>>,
{
    match send(step).await {
        Err(Problem::Uncertain(_)) => Err(Problem::Uncertain(send(Access::Read).await.ok())),
        done => done,
    }
}

impl Access {
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Access::Read => Ok(()),
            Access::Remove {
                fingerprint: Some(fingerprints),
                ..
            } if !fingerprints.split(',').all(valid_fingerprint) => {
                Err("not a key fingerprint".into())
            }
            Access::Add { label, .. }
            | Access::Remove { label, .. }
            | Access::Revoke { label, .. }
                if valid_label(label) =>
            {
                Ok(())
            }
            _ => Err("a device label is 1 to 32 lowercase letters, digits or dashes".into()),
        }
    }

    pub fn changes(&self) -> bool {
        !matches!(self, Access::Read)
    }

    /// Reads a finished step: its exit status, whether its output was cut short, and the output.
    /// Only a refusal proves that an edit changed nothing.
    pub fn ending(
        &self,
        status: Option<u32>,
        truncated: bool,
        output: &[u8],
    ) -> Result<Listing, Problem> {
        let changes = self.changes();
        match (status, truncated) {
            (Some(0), false) => parse(output).map_err(|why| {
                if changes {
                    Problem::Uncertain(None)
                } else {
                    Problem::Refused(why)
                }
            }),
            (Some(3), false) if changes => Err(Problem::Refused(
                "The server's key file could not be changed safely, so it was left as it was."
                    .into(),
            )),
            (Some(4), false) if changes => Err(Problem::ActiveKey),
            (Some(5), false) => Err(Problem::Refused(
                "This server has too many tagged keys to verify safely.".into(),
            )),
            (Some(6), false) if changes => Err(Problem::Mismatched),
            (Some(8), false) if changes => Err(Problem::SignerMissing),
            (Some(9), false) if changes => Err(Problem::Refused(STILL_THERE.into())),
            _ if changes => Err(Problem::Uncertain(None)),
            _ => Err(Problem::Refused(
                "The server did not confirm its key list.".into(),
            )),
        }
    }

    /// The script of a read or an add. A removal needs the signing key: see [`Access::command_as`].
    pub fn command(&self) -> Result<String, String> {
        self.script(None, "add")
    }

    /// The script of an add that puts back a key the server refused: it adds nothing while any
    /// other line in the file still names that key.
    pub fn put_back_command(&self) -> Result<String, String> {
        self.script(None, "put-back")
    }

    /// The step's script for a session that signs in with `signing_key`, which no removal takes
    /// away.
    pub fn command_as(&self, signing_key: &PublicKey) -> Result<String, String> {
        self.script(Some(signing_key), "add")
    }

    /// Run as the login user.
    fn script(&self, signing_key: Option<&PublicKey>, add: &str) -> Result<String, String> {
        self.validate()?;
        let signing = || {
            signing_key
                .map(PublicKey::as_str)
                .ok_or("a removal needs the key the session signs in with")
        };
        let (operation, label, value, keep) = match self {
            Access::Read => ("read", "", String::new(), ""),
            Access::Add { label, key } => (
                add,
                label.as_str(),
                format!("{} # farseed:{label}:{}", key.as_str(), key.fingerprint()),
                "",
            ),
            Access::Remove { label, fingerprint } => (
                "remove",
                label.as_str(),
                fingerprint.clone().unwrap_or_default(),
                signing()?,
            ),
            Access::Revoke { label, .. } => ("remove", label.as_str(), String::new(), signing()?),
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
