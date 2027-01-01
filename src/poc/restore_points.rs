//! Fixed restore points for the Standard AI Bundle's tools.
//!
//! A restore point is a directory on the server, `~/.farseed/restore-points/<name>/`, holding one
//! tar archive per tool and a `manifest.json` written last. Four steps exist: `list`, `snapshot`,
//! `restore` and `prune`. Their shell text is written here and nowhere else, from parameters this
//! module has validated, so no path, unit or word the page or the server supplies reaches a shell
//! unchecked. Archive bytes never leave the server: a step prints only typed lines, and
//! [`Step::outcome`] refuses anything else.
//!
//! A mutating step is never run twice blindly. Every step ends with a listing, and `list` alone is
//! enough to learn what an interrupted step left behind.

use serde::{Deserialize, Serialize};

pub const FORMAT: &str = "farseed-restore-point-v1";
/// The newest restore points kept on a machine.
pub const KEEP: u8 = 5;
/// A snapshot refuses when less than this would remain free.
pub const MIN_FREE_KIB: u64 = 200 * 1024;
/// A `localBin` binary larger than this is not archived.
pub const BIN_LIMIT_KIB: u64 = 300 * 1024;

const MAX_TOOLS: usize = 6;
const MAX_PATHS: usize = 4;
const MAX_CHECKS: usize = 3;
const MAX_PATH_BYTES: usize = 64;
const MAX_MANIFEST_BYTES: usize = 16_384;
/// A listing carries the newest points only, which bounds its size.
const LISTED: usize = 12;
const UNIT_DIRECTORY: &str = "/etc/systemd/system";
/// The folders inside a tool's settings that hold only what its installer brings: 3 GB of a
/// finished Hermes. A point shares these files with the server by hard links in place of a copy, so
/// they take no space until an update replaces them, and going back has the version they belong to.
/// An installer replaces program files and does not write into them. Hermes' own scripts, which a
/// person or an agent may edit in place, are copied (`SHARE`); such an edit to any other program file
/// changes it in the point too.
const PROGRAMS: [(&str, &[&str]); 2] = [
    (
        "hermes",
        &[
            ".hermes/hermes-agent",
            ".hermes/tools",
            ".hermes/installs",
            ".hermes/cache/pnpm",
            ".hermes/cache/uv",
        ],
    ),
    ("codex", &[".codex/.tmp/plugins"]),
];
/// How the files begin that connect T3 Code to an account. Going back leaves them as they are on the
/// server, there or not: a connection that was ended stays ended.
const SIGN_IN: &str = ".t3/userdata/secrets/cloud-";
const T3_DATA: &str = ".t3/userdata";
/// The largest count or size a step prints or a manifest records: fifteen digits.
const MAX_NUMBER: u64 = 999_999_999_999_999;

/// One recipe tool, as `www/ui/recipes.js` names it. Every field is validated before any use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    /// The recipe `id`.
    pub id: String,
    /// The recipe `preserve` paths, one to four, each `~/.name` with an optional trailing slash.
    pub paths: Vec<String>,
    /// The recipe `service`, such as `hermes.service`.
    pub service: Option<String>,
    /// The recipe `localBin`, a command in the login user's `~/.local/bin`.
    pub local_bin: Option<String>,
    /// The npm package of an npm tool, such as `@openai/codex`.
    pub npm: Option<String>,
    /// The recipe `checks`, at most three, each the tool's own command followed by one to three
    /// plain words.
    pub checks: Vec<String>,
    /// The recipe `advisory` checks: run and recorded, never required.
    #[serde(default)]
    pub advisory: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    List,
    Snapshot {
        name: String,
        tools: Vec<Tool>,
    },
    /// `point` is the validated manifest of the restore point being put back, from a listing.
    /// `safety` names the pre-rollback point saved first, so the rollback can be undone. `tools`
    /// are the current recipes, whose checks run afterwards. `resume` is the manifest of an
    /// existing `safety` point: after an interrupted restore the same point is reused, because a
    /// fresh one would record the half-restored state.
    Restore {
        name: String,
        safety: String,
        point: Manifest,
        tools: Vec<Tool>,
        #[serde(default)]
        resume: Option<Box<Manifest>>,
    },
    /// Keep the newest `keep` points, 1 to [`KEEP`].
    Prune {
        keep: u8,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Manual,
    PreRollback,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    pub name: String,
    /// The server's clock when the point was saved, `YYYY-MM-DDTHH:MM:SSZ`.
    pub created_utc: String,
    pub kind: Kind,
    pub tools: Vec<SavedTool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedTool {
    pub id: String,
    pub archive: String,
    pub sha256: String,
    pub bytes: u64,
    pub files: u64,
    /// Paths that existed and are in the archive, without a trailing slash.
    pub present: Vec<String>,
    /// Paths that did not exist: a restore moves them away again.
    pub absent: Vec<String>,
    pub unit: Option<SavedUnit>,
    pub local_bin: Option<SavedBin>,
    pub npm: Option<SavedNpm>,
    /// The first line the first check printed, reduced to a plain character set.
    pub version: Option<String>,
    pub checks: Vec<SavedCheck>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedUnit {
    pub name: String,
    /// Whether the unit file existed and is in the archive.
    pub file: bool,
    pub enabled: bool,
    pub active: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedBin {
    pub name: String,
    pub present: bool,
    /// False for a missing binary, one outside the home, or one over [`BIN_LIMIT_KIB`].
    pub included: bool,
    /// The file a symlinked binary points at, when it is archived on its own.
    pub target: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedNpm {
    pub package: String,
    pub version: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedCheck {
    pub command: String,
    pub passed: bool,
    pub advisory: bool,
}

/// One restore point as a listing reports it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Point {
    pub manifest: Manifest,
    /// Every archive the manifest names is there with the recorded size. Hashes are re-read by
    /// `snapshot` after publishing and by `restore` before any change.
    pub verified: bool,
    pub bytes: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Swapping,
    Reverting,
}

/// A restore that did not reach its end. Its safety point holds the state from before it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Interrupted {
    pub point: String,
    pub safety: String,
    pub phase: Phase,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listing {
    /// Newest first, at most the newest twelve.
    pub points: Vec<Point>,
    /// Older points the listing left out.
    pub more: u32,
    /// Entries that are not restore points. No step touches them.
    pub foreign: u32,
    /// Points whose manifest carries the format marker but does not validate.
    pub damaged: u32,
    /// Work directories an interrupted step left without a published manifest.
    pub leftover: u32,
    pub free_kib: u64,
    pub interrupted: Option<Interrupted>,
}

impl Listing {
    pub fn point(&self, name: &str) -> Option<&Point> {
        self.points.iter().find(|point| point.manifest.name == name)
    }

    /// The safety point an interrupted restore of `name` saved before it changed anything: the
    /// next restore of `name` takes its name as `safety` and its manifest as `resume`.
    pub fn resumable(&self, name: &str) -> Option<&Manifest> {
        let state = self.interrupted.as_ref()?;
        self.point(&state.safety)
            .filter(|point| state.point == name && point.verified)
            .map(|point| &point.manifest)
            .filter(|manifest| manifest.kind == Kind::PreRollback)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Refusal {
    /// Less than [`MIN_FREE_KIB`] would remain: `prune` may make room.
    LowDisk {
        free_kib: u64,
        need_kib: u64,
    },
    NoPoint,
    /// An archive does not have the recorded SHA-256, or could not be unpacked.
    Corrupt,
    /// The name is taken: a listing shows the point an earlier attempt saved.
    Exists,
    WriteFailed,
    NoHome,
    NotPermitted,
    LinkedPath,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Verdict {
    Verified,
    /// Everything is back and verified except an npm version that could not be reinstalled.
    Partial,
    /// The point did not verify, so the pre-rollback state was put back once.
    Incomplete {
        reverted: bool,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckResult {
    pub tool: String,
    pub command: String,
    pub passed: bool,
    /// The check passed when the point was saved and is not advisory.
    pub required: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnitResult {
    pub unit: String,
    pub active: bool,
    pub enabled: bool,
    pub want_active: bool,
    pub want_enabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NpmResult {
    pub package: String,
    pub version: String,
    pub installed: bool,
}

/// What a step established. It holds typed, validated values only, never command output.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Outcome {
    Listed {
        listing: Listing,
    },
    Saved {
        name: String,
        /// The archives were hashed and listed again after publishing and match the manifest.
        verified: bool,
        bytes: u64,
        files: u64,
        listing: Listing,
    },
    Refused {
        reason: Refusal,
        listing: Option<Listing>,
    },
    Restored {
        name: String,
        safety: String,
        verdict: Verdict,
        checks: Vec<CheckResult>,
        units: Vec<UnitResult>,
        npm: Vec<NpmResult>,
        listing: Listing,
    },
    Pruned {
        removed: Vec<String>,
        listing: Listing,
    },
    /// The output is not one this step writes: nothing is known, and `list` comes next.
    Failed {
        why: String,
    },
}

impl Outcome {
    /// Every completed step ends with a fresh listing, so the vault's list converges after any
    /// step.
    pub fn listing(&self) -> Option<&Listing> {
        match self {
            Self::Listed { listing }
            | Self::Saved { listing, .. }
            | Self::Restored { listing, .. }
            | Self::Pruned { listing, .. } => Some(listing),
            Self::Refused { listing, .. } => listing.as_ref(),
            Self::Failed { .. } => None,
        }
    }
}

fn word(text: &str, max: usize, first: fn(u8) -> bool, rest: fn(u8) -> bool) -> bool {
    let bytes = text.as_bytes();
    !bytes.is_empty() && bytes.len() <= max && first(bytes[0]) && bytes.iter().all(|&b| rest(b))
}

fn lower_digit(b: u8) -> bool {
    b.is_ascii_lowercase() || b.is_ascii_digit()
}

fn lower_digit_dash(b: u8) -> bool {
    lower_digit(b) || b == b'-'
}

/// A tool id or command name.
fn valid_id(text: &str) -> bool {
    word(text, 32, |b| b.is_ascii_lowercase(), lower_digit_dash)
}

fn number(text: &str) -> Option<u64> {
    (!text.is_empty() && text.len() <= 15 && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 31,
    }
}

/// Six fixed-width decimal fields at the given offsets form a real UTC date and time.
fn valid_time(text: &str, offsets: [usize; 6]) -> bool {
    let field = |index: usize| {
        let width = if index == 0 { 4 } else { 2 };
        text.get(offsets[index]..offsets[index] + width)
            .and_then(number)
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) =
        (field(0), field(1), field(2), field(3), field(4), field(5))
    else {
        return false;
    };
    year >= 1970
        && (1..=12).contains(&month)
        && (1..=days_in_month(year, month)).contains(&day)
        && hour < 24
        && minute < 60
        && second < 60
}

/// `YYYYMMDDTHHMMSSZ-<8 hex>`: the phone's UTC time and four random bytes.
pub fn valid_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() == 25
        && name.is_ascii()
        && bytes[8] == b'T'
        && bytes[15] == b'Z'
        && bytes[16] == b'-'
        && bytes[17..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        && valid_time(name, [0, 4, 6, 9, 11, 13])
}

fn valid_created(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 20
        && text.is_ascii()
        && [
            (4, b'-'),
            (7, b'-'),
            (10, b'T'),
            (13, b':'),
            (16, b':'),
            (19, b'Z'),
        ]
        .iter()
        .all(|&(at, byte)| bytes[at] == byte)
        && valid_time(text, [0, 5, 8, 11, 14, 17])
}

/// Year, month, day, hour, minute and second in UTC.
pub(crate) fn civil(unix_seconds: u64) -> [u64; 6] {
    // The last second of year 9999 keeps the name at its fixed width.
    let seconds = unix_seconds.min(253_402_300_799);
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Days to a civil date, counting from 1 March of year 0.
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 {
        shifted_month + 3
    } else {
        shifted_month - 9
    };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    [year, month, day, rest / 3_600, rest % 3_600 / 60, rest % 60]
}

pub fn point_name(unix_seconds: u64, random: [u8; 4]) -> String {
    let [year, month, day, hour, minute, second] = civil(unix_seconds);
    format!(
        "{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z-{}",
        hex::encode(random)
    )
}

/// The home-relative form the scripts use: no `~/`, no trailing slash.
fn relative(path: &str) -> &str {
    let rest = path.strip_prefix("~/").unwrap_or(path);
    rest.strip_suffix('/').unwrap_or(rest)
}

fn covers(outer: &str, inner: &str) -> bool {
    inner == outer
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Home paths no restore point may hold or replace: sign-in keys, this module's own storage,
/// login profiles, and directories many programs share.
const DENIED_TREES: [&str; 4] = [".ssh", ".farseed", ".gnupg", ".local/bin"];
const DENIED_EXACT: [&str; 11] = [
    ".config",
    ".local",
    ".local/share",
    ".cache",
    ".profile",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".zshrc",
    ".zprofile",
];

/// Only a dot-path in the login user's home: `~/.name` or `~/.name/more`, optionally ending in a
/// slash. No absolute path, parent step, glob, whitespace or shell character passes, so nothing
/// under `/etc` can be named here: a unit file is reached only through [`valid_unit`].
pub fn valid_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("~/") else {
        return false;
    };
    let rest = rest.strip_suffix('/').unwrap_or(rest);
    path.len() <= MAX_PATH_BYTES
        && rest.starts_with('.')
        && rest.split('/').all(|segment| {
            !matches!(segment, "" | "." | "..")
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
        && !DENIED_TREES.iter().any(|tree| covers(tree, rest))
        && !DENIED_EXACT.contains(&rest)
}

/// Units that carry sign-in, network or firewall state are never stopped, replaced or started.
const DENIED_UNITS: [&str; 19] = [
    "ssh",
    "sshd",
    "sudo",
    "dbus",
    "network",
    "networking",
    "network-manager",
    "networkmanager",
    "dhcpcd",
    "wpa-supplicant",
    "nftables",
    "iptables",
    "ip6tables",
    "netfilter-persistent",
    "ufw",
    "firewalld",
    "tailscaled",
    "getty",
    "cron",
];

/// `<name>.service` with a plain lower-case name. Its file is `/etc/systemd/system/<unit>`,
/// written by this module and never taken from a parameter.
pub fn valid_unit(unit: &str) -> bool {
    unit.strip_suffix(".service").is_some_and(|name| {
        word(name, 63, |b| b.is_ascii_lowercase(), lower_digit_dash)
            && !DENIED_UNITS.contains(&name)
            && !name.starts_with("systemd-")
            && !name.starts_with("ssh-")
    })
}

fn valid_package(package: &str) -> bool {
    let name = |text: &str| word(text, 64, lower_digit, |b| lower_digit_dash(b) || b == b'.');
    package.len() <= 64
        && match package.strip_prefix('@') {
            Some(scoped) => scoped.split_once('/').is_some_and(|(scope, rest)| {
                word(scope, 64, lower_digit, lower_digit_dash) && name(rest)
            }),
            None => name(package),
        }
}

fn valid_npm_version(version: &str) -> bool {
    word(
        version,
        40,
        |b| b.is_ascii_digit(),
        |b| b.is_ascii_alphanumeric() || b".+-".contains(&b),
    )
}

fn valid_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= 80
        && version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._()+,@/-".contains(&b))
}

fn valid_sha256(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The command a tool's checks must start with.
fn own_binary<'a>(id: &'a str, local_bin: Option<&'a str>, npm: Option<&'a str>) -> &'a str {
    local_bin
        .or(npm.map(|package| package.rsplit('/').next().unwrap_or(package)))
        .unwrap_or(id)
}

/// The tool's own command, then one to three plain words or `--flags`.
fn valid_check(check: &str, binary: &str) -> bool {
    let mut words = check.split(' ');
    words.next() == Some(binary)
        && (1..=3).contains(&words.clone().count())
        && words.all(|text| {
            word(
                text.strip_prefix("--").unwrap_or(text),
                16,
                |b| b.is_ascii_lowercase(),
                lower_digit_dash,
            )
        })
}

fn unique<T: PartialEq>(items: &[T]) -> bool {
    items
        .iter()
        .enumerate()
        .all(|(index, item)| !items[..index].contains(item))
}

impl Tool {
    fn binary(&self) -> &str {
        own_binary(&self.id, self.local_bin.as_deref(), self.npm.as_deref())
    }

    pub fn validate(&self) -> Result<(), String> {
        let refuse = |what: &str| Err(format!("restore point tool {}: {what}", self.id));
        if !valid_id(&self.id) {
            return Err("restore point tool id is not a plain name".into());
        }
        if self.paths.is_empty() || self.paths.len() > MAX_PATHS {
            return refuse("needs one to four paths");
        }
        if !self.paths.iter().all(|path| valid_path(path)) {
            return refuse("a path is not a plain dot-path in the login user's home");
        }
        if self
            .service
            .as_deref()
            .is_some_and(|unit| !valid_unit(unit))
        {
            return refuse("the service is not a permitted unit name");
        }
        if self
            .local_bin
            .as_deref()
            .is_some_and(|name| !valid_id(name))
        {
            return refuse("the command name is not a plain name");
        }
        if self.npm.as_deref().is_some_and(|name| !valid_package(name)) {
            return refuse("the npm package is not a plain package name");
        }
        if self.checks.len() > MAX_CHECKS
            || !unique(&self.checks)
            || !self
                .checks
                .iter()
                .all(|check| valid_check(check, self.binary()))
        {
            return refuse("a check is not the tool's own command with plain words");
        }
        if !self
            .advisory
            .iter()
            .all(|check| self.checks.contains(check))
        {
            return refuse("an advisory check is not one of the checks");
        }
        Ok(())
    }

    /// The paths to archive: a path inside another listed directory is already covered by it.
    fn covered_paths(&self) -> Vec<&str> {
        let all: Vec<&str> = self.paths.iter().map(|path| relative(path)).collect();
        let mut kept: Vec<&str> = Vec::new();
        for path in &all {
            let inside = all.iter().any(|other| other != path && covers(other, path));
            if !inside && !kept.contains(path) {
                kept.push(path);
            }
        }
        kept
    }
}

/// Two tools never share an id, a unit, a command or a path, so each swap has one owner.
fn validate_set<'a>(
    ids: impl Iterator<Item = &'a str>,
    units: impl Iterator<Item = &'a str>,
    bins: impl Iterator<Item = &'a str>,
    paths: Vec<(usize, &'a str)>,
) -> Result<(), String> {
    let ids: Vec<&str> = ids.collect();
    if ids.is_empty() || ids.len() > MAX_TOOLS {
        return Err("a restore point holds one to six tools".into());
    }
    if !unique(&ids) || !unique(&units.collect::<Vec<_>>()) || !unique(&bins.collect::<Vec<_>>()) {
        return Err("two restore point tools share an id, a unit or a command".into());
    }
    let overlap = paths.iter().any(|(tool, path)| {
        paths
            .iter()
            .any(|(other, inner)| other != tool && covers(path, inner))
    });
    if overlap {
        return Err("two restore point tools share a path".into());
    }
    Ok(())
}

fn validate_tools(tools: &[Tool]) -> Result<(), String> {
    tools.iter().try_for_each(Tool::validate)?;
    validate_set(
        tools.iter().map(|tool| tool.id.as_str()),
        tools.iter().filter_map(|tool| tool.service.as_deref()),
        tools.iter().filter_map(|tool| tool.local_bin.as_deref()),
        tools
            .iter()
            .enumerate()
            .flat_map(|(index, tool)| {
                tool.covered_paths()
                    .into_iter()
                    .map(move |path| (index, path))
            })
            .collect(),
    )
}

impl SavedTool {
    fn binary(&self) -> &str {
        own_binary(
            &self.id,
            self.local_bin.as_ref().map(|bin| bin.name.as_str()),
            self.npm.as_ref().map(|npm| npm.package.as_str()),
        )
    }

    fn validate(&self) -> Result<(), String> {
        let refuse = |what: &str| Err(format!("restore point manifest: {what}"));
        if !valid_id(&self.id) || self.archive != format!("{}.tar", self.id) {
            return refuse("a tool or its archive is misnamed");
        }
        if !valid_sha256(&self.sha256) {
            return refuse("an archive hash is not SHA-256");
        }
        if self.bytes > MAX_NUMBER || self.files > MAX_NUMBER {
            return refuse("an archive size is out of range");
        }
        let paths: Vec<&String> = self.present.iter().chain(&self.absent).collect();
        if paths.is_empty()
            || paths.len() > MAX_PATHS
            || !unique(&paths)
            || !paths
                .iter()
                .all(|path| valid_path(path) && !path.ends_with('/'))
        {
            return refuse("a path is not a plain dot-path in the login user's home");
        }
        if self
            .unit
            .as_ref()
            .is_some_and(|unit| !valid_unit(&unit.name))
        {
            return refuse("a unit is not a permitted unit name");
        }
        if let Some(bin) = &self.local_bin {
            let target = bin.target.as_deref();
            if !valid_id(&bin.name)
                || (bin.included && !bin.present)
                || (target.is_some() && !bin.included)
                || target.is_some_and(|path| {
                    !valid_path(path)
                        || path.ends_with('/')
                        || paths
                            .iter()
                            .any(|other| covers(relative(other), relative(path)))
                })
            {
                return refuse("a command record is not valid");
            }
        }
        if let Some(npm) = &self.npm
            && (!valid_package(&npm.package)
                || npm
                    .version
                    .as_deref()
                    .is_some_and(|version| !valid_npm_version(version)))
        {
            return refuse("an npm record is not valid");
        }
        if self
            .version
            .as_deref()
            .is_some_and(|version| !valid_version(version))
        {
            return refuse("a recorded version has unexpected characters");
        }
        let commands: Vec<&str> = self
            .checks
            .iter()
            .map(|check| check.command.as_str())
            .collect();
        if commands.len() > MAX_CHECKS
            || !unique(&commands)
            || !commands
                .iter()
                .all(|command| valid_check(command, self.binary()))
        {
            return refuse("a recorded check is not the tool's own command");
        }
        Ok(())
    }

    /// One line of the plan a restore applies: every field is a single validated word.
    fn plan(&self) -> String {
        let list = |paths: &[String]| {
            if paths.is_empty() {
                "-".to_owned()
            } else {
                paths
                    .iter()
                    .map(|path| relative(path))
                    .collect::<Vec<_>>()
                    .join(",")
            }
        };
        let flag = |on: bool| u8::from(on);
        let unit = self.unit.as_ref();
        let bin = self.local_bin.as_ref();
        let npm = self.npm.as_ref();
        format!(
            "{} {} {} {} {} {} {} {} {} {} {} {} {} {}",
            self.id,
            self.sha256,
            unit.map_or("-", |unit| unit.name.as_str()),
            flag(unit.is_some_and(|unit| unit.file)),
            flag(unit.is_some_and(|unit| unit.enabled)),
            flag(unit.is_some_and(|unit| unit.active)),
            bin.map_or("-", |bin| bin.name.as_str()),
            bin.map_or("-", |bin| match (bin.present, bin.included) {
                (false, _) => "a",
                (true, true) => "i",
                (true, false) => "s",
            }),
            bin.and_then(|bin| bin.target.as_deref())
                .map_or("-", relative),
            npm.map_or("-", |npm| npm.package.as_str()),
            npm.and_then(|npm| npm.version.as_deref()).unwrap_or("-"),
            list(&self.present),
            list(&self.absent),
            self.files,
        )
    }
}

impl Manifest {
    /// Strict: the format marker, and every name, path, unit and hash against the same grammar a
    /// step's own parameters pass.
    pub fn parse(json: &str) -> Result<Manifest, String> {
        if json.len() > MAX_MANIFEST_BYTES {
            return Err("restore point manifest: too large".into());
        }
        let manifest: Manifest = serde_json::from_str(json)
            .map_err(|_| "restore point manifest: not the expected record".to_owned())?;
        manifest.validate()?;
        Ok(manifest)
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.format != FORMAT {
            return Err("restore point manifest: not a Farseed restore point".into());
        }
        if !valid_name(&self.name) || !valid_created(&self.created_utc) {
            return Err("restore point manifest: the name or time is not valid".into());
        }
        self.tools.iter().try_for_each(SavedTool::validate)?;
        validate_set(
            self.tools.iter().map(|tool| tool.id.as_str()),
            self.tools
                .iter()
                .filter_map(|tool| tool.unit.as_ref().map(|unit| unit.name.as_str())),
            self.tools
                .iter()
                .filter_map(|tool| tool.local_bin.as_ref().map(|bin| bin.name.as_str())),
            self.tools
                .iter()
                .enumerate()
                .flat_map(|(index, tool)| {
                    let target = tool.local_bin.as_ref().and_then(|bin| bin.target.as_ref());
                    tool.present
                        .iter()
                        .chain(&tool.absent)
                        .chain(target)
                        .map(move |path| (index, relative(path)))
                })
                .collect(),
        )
    }

    fn plan(&self) -> String {
        self.tools
            .iter()
            .map(SavedTool::plan)
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn kib(&self) -> u64 {
        self.tools
            .iter()
            .map(|tool| tool.bytes)
            .sum::<u64>()
            .div_ceil(1024)
    }
}

/// The login user `U`, that user's home `H`, and `au`, which runs a command as that user. The
/// standard setup's fixed steps start with the same lines.
pub(crate) const LOGIN: &str = r#"U=${SUDO_USER:-$(id -un)}
H=$(getent passwd "$U" | cut -d: -f6)
case $H in /*) H=$(cd "$H" 2>/dev/null && pwd -P) ;; *) H= ;; esac
O=
if [ "$(id -un)" = "$U" ]; then
au() { env HOME="$H" PATH="$H/.local/bin:$PATH" "$@" </dev/null; }
else
O=$(id -u "$U"):$(id -g "$U")
au() { sudo -n -u "$U" -H env PATH="$H/.local/bin:$PATH" "$@" </dev/null; }
fi
"#;

// The shell text. It is sent with every step, so it is terse: one- and two-letter names, no
// comments. `H` is the login user's home, `B` the restore-point directory, `au` runs a command as
// the login user, and `list` prints the listing every step ends with. Each output line is a
// keyword and plain words; `end <step>` is last, so a cut-off output is recognised.
const PRELUDE: &str = r#"set -uf
LC_ALL=C
export LC_ALL
umask 077
S=@STEP@
echo "rp $S"
fin() { echo "end $S"; exit 0; }
@LOGIN@[ -n "$H" ] || { echo refused home; fin; }
B=$H/.farseed/restore-points
if [ -L "$H/.farseed" ] || [ -L "$B" ]; then echo refused notpermitted; fin; fi
own() { [ -z "$O" ] || chown -hR "$O" "$@"; }
num() { case $1 in ''|*[!0-9]*) echo 0 ;; *) echo "$1" ;; esac; }
free() { num "$(df -P -k "$1" 2>/dev/null | tail -n 1 | tr -s ' ' | cut -d' ' -f4)"; }
isn() {
case $1 in *[!0-9TZa-f-]*) return 1 ;; esac
printf '%s\n' "$1" | grep -Eq '^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$'
}
isp() {
isn "$1" && [ -d "$B/$1" ] && [ ! -L "$B/$1" ] || return 1
mfile=$B/$1/manifest.json
[ -f "$mfile" ] && [ ! -L "$mfile" ] || return 1
case $(head -c 128 "$mfile") in
"{\"format\":\"@FORMAT@\",\"name\":\"$1\",\"created_utc\":"*) return 0 ;;
*) return 1 ;;
esac
}
unlinked() {
while :; do
[ ! -L "$H/$1" ] || return 1
case $1 in */*) set -- "${1%/*}" ;; *) return 0 ;; esac
done
}
scan() {
N= F=0 L=0
[ -d "$B" ] || return 0
set +f
for e in "$B"/* "$B"/.[!.]*; do
set -f
[ -e "$e" ] || [ -L "$e" ] || continue
n=${e##*/}
case $n in
.staging-*|.work-*) L=$((L+1)) ;;
.restore-state*) ;;
*) if isp "$n"; then N="$N $n"; else F=$((F+1)); fi ;;
esac
done
set -f
}
mark() {
M= prior_work=
[ -f "$B/.restore-state" ] && [ ! -L "$B/.restore-state" ] || return 0
read -r ma mb mc md < "$B/.restore-state" || return 0
isn "$ma" && isn "$mb" || return 0
case $mc in swapping|reverting) M=1 ;; esac
case $md in
*[!A-Za-z0-9._-]*) ;;
.work-"$ma"-??????) prior_work=$B/$md ;;
esac
}
list() {
scan
mark
if [ -d "$B" ]; then w=$B; else w=$H; fi
echo "free $(free "$w")"
set -- $N
m=0
while [ $# -gt @LISTED@ ]; do shift; m=$((m+1)); done
echo "foreign $F"
echo "leftover $L"
echo "more $m"
[ -z "$M" ] || echo "interrupted $ma $mb $mc"
for n in "$@"; do
echo "point $n"
set +f
for f in "$B/$n"/*.tar; do
set -f
[ -f "$f" ] || continue
a=${f##*/}
case $a in *[!a-z0-9.-]*) continue ;; esac
echo "archive $a $(($(wc -c < "$f")))"
done
set -f
printf 'manifest '
tr -d '\n\r' < "$B/$n/manifest.json" | head -c @MANIFEST@
echo
done
}
"#;

// `shr DIR PATH TO` repeats PATH of DIR in TO with hard links. Locks, and git's own files beside its
// objects, are written in place, and an updater refuses a lock with a second link: those are copied,
// and so are the scripts of Hermes' own checkout, about 80 MB, which people and agents do edit.
// `calm` gives a unit that is just starting up to 15 seconds to say whether it runs.
const SHARE: &str = r#"calm() {
t=0
while [ $t -lt 15 ]; do case $(systemctl is-active "$1" 2>/dev/null) in activating) sleep 1; t=$((t+1)) ;; *) break ;; esac; done
}
shr() {
(cd "$1" && cp -al --parents "$2" "$3/" && find "$2" -type f \( -name '*.lock' -o -path '*/.git/*' ! -path '*/.git/objects/*' -o -path '*.hermes/hermes-agent/*' \( -name '*.py' -o -name '*.sh' \) ! -path '*/node_modules/*' ! -path '*/hermes-agent/tests/*' \) -exec cp -p --parents --remove-destination -t "$3" -- {} +) 2>/dev/null
}
"#;

const NPM_VERSION: &str = r#"nv() {
v=$(au npm ls -g --depth=0 "$1" 2>/dev/null | grep -o "$1@[0-9][0-9A-Za-z.+-]*" | head -n 1)
[ -n "$v" ] || v=$(au npm ls -g --depth=0 --prefix "$H/.local" "$1" 2>/dev/null | grep -o "$1@[0-9][0-9A-Za-z.+-]*" | head -n 1)
v=${v##*@}
[ ${#v} -le 40 ] || v=
echo "${v:--}"
}
"#;

// `snap` measures and then publishes a staging directory by rename before reading it back.
// `Sp` is the plan of what it saved, in the form a restore applies.
// `tar` exits 1 when files changed while it read them, as a running tool's logs and state do. `arc`
// takes such an archive only when tar says no more than that: a changed file is in it as it was
// read, and a removed one is not in it. A file that got shorter is filled up with zeros, so that
// copy is made again, three times at most. Every other message, and any other exit, is a failure.
// `tpk` names a program folder, which `lnk` puts beside the archive as hard links. One behind a
// symbolic link or on another file system goes into the archive like everything else. `grd` makes
// such an archive refuse to unpack without its program folders: its last entry is a hard link to a
// file that only they bring. An earlier build then says that the point is damaged and changes
// nothing, in place of starting a tool without its program.
const SNAPSHOT: &str = r#"bo() { if [ "$1" = 1 ]; then echo true; else echo false; fi; }
jl() { j=; for p in $1; do j="$j${j:+,}\"~/$p\""; done; echo "[$j]"; }
cs() { c=; for p in $1; do c="$c${c:+,}$p"; done; echo "${c:--}"; }
tb() { ti=$1 to= tz= tp= ta= tu=- tf=0 te=0 tc=0 tn=- ts=- tg=- tm=- tv=- tx= tk=; }
tpk() {
[ -d "$H/$1" ] && unlinked "$1" && [ "$(stat -c %d "$H/$1")" = "$(stat -c %d "$H")" ] || return 0
to="$to --exclude=$1" tz="$tz --exclude=./$1"
[ $P = m ] || Sk="$Sk $ti/$1"
}
lnk() {
for p in $Sk; do
d=$Sd/${p%%/*}.linked p=${p#*/} y=0
until shr "$H" "$p" "$d"; do
y=$((y+1))
[ $y -lt 3 ] && rm -rf "$d/$p" || return 1
done
done
}
grd() {
d=$Sd/$ti.linked
mkdir -p "$d" && { [ -z "$O" ] || chown "$O" "$d"; } && : > "$d/.farseed-program" && ln "$d/.farseed-program" "$Sd/.farseed-point" &&
tar -rpf "$a" -C "$d" .farseed-program -C "$Sd" .farseed-point && tar -f "$a" --delete .farseed-program && rm "$Sd/.farseed-point"
}
tpa() {
unlinked "$1" || { Sl=1; return; }
if [ -e "$H/$1" ]; then
tp="$tp $1"
[ $P = w ] || Sn=$((Sn+$(num "$(cd "$H" && du -sk $tz "./$1" 2>/dev/null | cut -f1)")))
else ta="$ta $1"; fi
}
tun() {
tu=$1
[ ! -L "@UNITS@/$1" ] || { Sl=1; return; }
[ ! -f "@UNITS@/$1" ] || tf=1
[ $P = w ] || return 0
calm "$1"
case $(systemctl is-enabled "$1" 2>/dev/null) in enabled) te=1 ;; esac
case $(systemctl is-active "$1" 2>/dev/null) in active|reloading) tc=1 ;; esac
}
tbi() {
tn=$1 ts=a
unlinked .local/bin || { Sl=1; return; }
b=$H/.local/bin/$1
[ -e "$b" ] || [ -L "$b" ] || return 0
ts=s
r=$(readlink -f "$b" 2>/dev/null) || return 0
[ -f "$r" ] || return 0
case $r in "$H"/.*) ;; *) return 0 ;; esac
q=${r#"$H"/}
case $q in *[!A-Za-z0-9._/-]*|*/.|*/..|*/./*|*/../*|*//*|.ssh|.ssh/*|.farseed|.farseed/*|.gnupg|.gnupg/*) return 0 ;; esac
[ ${#q} -le @PATHMAX@ ] || return 0
k=$(num "$(du -k "$r" 2>/dev/null | cut -f1)")
[ "$k" -lt @BINLIMIT@ ] || return 0
ts=i
[ $P = w ] || Sn=$((Sn+k))
[ "$r" != "$b" ] || return 0
for p in $tp; do case $q in "$p"|"$p"/*) return 0 ;; esac; done
case $q in .local/bin/*) return 0 ;; esac
tg=$q
}
tnm() { tm=$1; [ $P = m ] || tv=$(nv "$1"); }
tck() {
[ $P = w ] || return 0
ad=$1
shift
if o=$(au timeout 60 "$@" 2>/dev/null); then ok=true; else ok=false; fi
[ -n "$tk" ] || [ $ok = false ] || tx=$(printf '%s\n' "$o" | head -n 1 | tr -cd 'A-Za-z0-9 ._()+,@/-' | cut -c1-80)
tk="$tk${tk:+,}{\"command\":\"$*\",\"passed\":$ok,\"advisory\":$ad}"
}
arc() {
y=0
while [ $y -lt 3 ]; do
y=$((y+1))
z=$(tar -cpf "$a" --anchored --wildcards $to -C "$H" $m $x 2>&1)
case $? in 0) return 0 ;; 1) ;; *) return 1 ;; esac
z=$(printf '%s\n' "$z" | grep -v ': file changed as we read it$\|: File removed before we read it$\|: socket ignored$')
case $z in '') return 0 ;; *': File shrank by '*) ;; *) return 1 ;; esac
done
return 1
}
ten() {
[ $P = w ] || return 0
m=$tp
if [ $ts = i ]; then m="$m .local/bin/$tn"; [ $tg = - ] || m="$m $tg"; fi
x=
[ $tf = 0 ] || x="-C @UNITS@ $tu"
a=$Sd/$ti.tar
if [ -n "$m$x" ]; then arc; else tar -cf "$a" -T /dev/null; fi
[ $? = 0 ] || Sf=1
[ -z "$tz" ] || grd 2>/dev/null || Sf=1
h=$(sha256sum "$a" | cut -d' ' -f1)
[ ${#h} = 64 ] || Sf=1
c=$(($(tar -tf "$a" 2>/dev/null | wc -l)))
ju=null jb=null jn=null jx=null jg=null jv=null
[ $tu = - ] || ju="{\"name\":\"$tu\",\"file\":$(bo $tf),\"enabled\":$(bo $te),\"active\":$(bo $tc)}"
[ $tg = - ] || jg="\"~/$tg\""
case $ts in
i) jb="{\"name\":\"$tn\",\"present\":true,\"included\":true,\"target\":$jg}" ;;
s) jb="{\"name\":\"$tn\",\"present\":true,\"included\":false,\"target\":null}" ;;
a) jb="{\"name\":\"$tn\",\"present\":false,\"included\":false,\"target\":null}" ;;
esac
[ $tv = - ] || jv="\"$tv\""
[ $tm = - ] || jn="{\"package\":\"$tm\",\"version\":$jv}"
[ -z "$tx" ] || jx="\"$tx\""
Sj="$Sj${Sj:+,}{\"id\":\"$ti\",\"archive\":\"$ti.tar\",\"sha256\":\"$h\",\"bytes\":$(($(wc -c < "$a"))),\"files\":$c,\"present\":$(jl "$tp"),\"absent\":$(jl "$ta"),\"unit\":$ju,\"local_bin\":$jb,\"npm\":$jn,\"version\":$jx,\"checks\":[$tk]}"
Sp="$Sp$ti $h $tu $tf $te $tc $tn $ts $tg $tm $tv $(cs "$tp") $(cs "$ta") $c
"
}
snap() {
Sd=$B/.staging-$1
mkdir -p "$B" && chmod 700 "$B" || return 2
[ -z "$O" ] || chown "$O" "$H/.farseed" "$B"
rm -rf "$Sd"
P=m Sn=0 Sl=0
st
[ $Sl = 0 ] || return 3
Sr=$(free "$B")
[ $((Sr-Sn)) -ge @MINFREE@ ] || return 1
mkdir "$Sd" || return 2
P=w Sj= Sp= Sk= Sf=0
st
[ $Sl = 0 ] || { rm -rf "$Sd"; return 3; }
Sr=$(free "$B")
[ "$Sr" -ge @MINFREE@ ] || { rm -rf "$Sd"; return 1; }
[ $Sf = 0 ] && printf '{"format":"@FORMAT@","name":"%s","created_utc":"%s","kind":"%s","tools":[%s]}\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$K" "$Sj" > "$Sd/manifest.json" && own "$Sd" && lnk || { rm -rf "$Sd"; return 2; }
Sr=$(free "$B")
[ "$Sr" -ge @MINFREE@ ] || { rm -rf "$Sd"; return 1; }
mv -T "$Sd" "$B/$1" || { rm -rf "$Sd"; return 2; }
Sv=1 Sb=0 Sc=0
while read -r i h x x x x x x x x x x x c <&3; do
[ -n "$i" ] || continue
a=$B/$1/$i.tar
[ "$(sha256sum "$a" | cut -d' ' -f1)" = "$h" ] && [ $(($(tar -tf "$a" 2>/dev/null | wc -l))) = "$c" ] || Sv=0
Sb=$((Sb+$(wc -c < "$a"))) Sc=$((Sc+c))
done 3<<E
$Sp
E
}
"#;

const SNAPSHOT_MAIN: &str = r#"[ ! -e "$B/@NAME@" ] || { echo refused exists; list; fin; }
K=manual
snap @NAME@
case $? in
0) echo "saved @NAME@ $Sv $Sb $Sc" ;;
1) echo "refused lowdisk $Sr $Sn" ;;
3) echo refused linked ;;
*) echo refused failed ;;
esac
list
fin
"#;

// `each FN PLAN` calls FN once per plan line with the line's fields in one-letter variables.
// `c1` checks an archive's hash, `c2` unpacks it into the work directory, `c3` stops a unit, `c4`
// swaps each path into place by rename and puts the unit file back, `c5` restores the unit's
// state and the npm version, `c6` reads the unit back. `now` takes the sign-in files as they are on
// the server instead of those in the archive; after a swap that was cut off the home may have none
// left, and the safety point has them. A linked folder leads to the files on the server already, and
// nothing is removed through it. Reverting puts the safety point back as it is. `A` records a
// failed swap, `V` a failed verification, `NF` a failed npm reinstall. `Q` silences the lines while
// reverting.
const RESTORE: &str = r#"each() {
while read -r i h u uf ue ua b bs g np nw pp pa c <&3; do
[ -n "$i" ] || continue
"$1"
done 3<<E
$2
E
}
c1() { [ "$(sha256sum "$B/$X/$i.tar" 2>/dev/null | cut -d' ' -f1)" = "$h" ] || A=1; }
c2() {
a=$B/$X/$i.tar
[ -f "$a" ] && [ ! -L "$a" ] && mkdir "$W/new/$i" && cp -- "$a" "$W/archive" &&
[ "$(sha256sum "$W/archive" | cut -d' ' -f1)" = "$h" ] &&
{ [ ! -d "$B/$X/$i.linked" ] || shr "$B/$X/$i.linked" . "$W/new/$i"; } &&
tar -xpf "$W/archive" -C "$W/new/$i" 2>/dev/null || A=1
rm -f "$W/archive"
}
stop_unit() {
[ $u != t3code.service ] || systemctl stop farseed-t3-link >/dev/null 2>&1
[ $u = - ] || systemctl stop "$u" >/dev/null 2>&1 && return 0
case $(systemctl is-active "$u" 2>/dev/null) in
active|reloading|activating|deactivating) A=1 ;;
esac
}
out() {
d=$H/$2
case $2 in */*) unlinked "${2%/*}" || { A=1; return 1; } ;; esac
[ -e "$d" ] || [ -L "$d" ] || return 0
o=$W/old/$1/$2
mkdir -p "${o%/*}" && rename "$d" "$o" || { A=1; return 1; }
}
rename() {
from=$(stat -c %d -- "${1%/*}") && to=$(stat -c %d -- "${2%/*}") &&
[ "$from" = "$to" ] && mv -T -- "$1" "$2"
}
put() {
s=$W/new/$1/$2
[ -e "$s" ] || [ -L "$s" ] || { A=1; return 0; }
out "$1" "$2" || return 0
[ -d "${d%/*}" ] || au mkdir -p "${d%/*}" || { A=1; return 0; }
rename "$s" "$d" || A=1
}
now() {
[ ! -L "$W/new/$i/@T3DATA@/secrets" ] || return 0
s=$H
if [ ! -e "$H/@T3DATA@" ]; then
s=$W/live
mkdir "$s" && tar -xpf "$B/@SAFETY@/$i.tar" -C "$s" 2>/dev/null || return 1
fi
z=0
set +f
rm -f "$W/new/$i/@SIGNIN@"* || z=1
for e in "$s/@SIGNIN@"*; do
[ ! -e "$e" ] || (cd "$s" && cp -a --parents "${e#"$s"/}" "$W/new/$i/") || z=1
done
set -f
return $z
}
c4() {
if [ $i = t3code ] && [ -z "$Q" ] && ! now; then A=1; return 0; fi
[ $pp = - ] || for p in $(echo $pp | tr , ' '); do put $i $p; done
[ $pa = - ] || for p in $(echo $pa | tr , ' '); do out $i $p; done
case $bs in
i) [ $g = - ] || same_bin || put $i $g; put $i .local/bin/$b ;;
a) out $i .local/bin/$b ;;
esac
[ $u != - ] || return 0
f=@UNITS@/$u
if [ $uf = 1 ]; then
s=$W/new/$i/$u
if [ ! -f "$s" ] || [ -L "$s" ]; then A=1
elif [ -L "$f" ] || ! cmp -s "$s" "$f"; then
t=$(mktemp "@UNITS@/.farseed-unit-XXXXXX") &&
cp -p "$s" "$t" && mv -fT "$t" "$f" || A=1
[ -z "$t" ] || rm -f "$t"
fi
elif [ -e "$f" ] || [ -L "$f" ]; then systemctl disable "$u" >/dev/null 2>&1; rm -f "$f" || A=1
fi
}
c5() {
if [ $u != - ]; then
if [ $ue = 1 ]; then systemctl enable "$u"; else systemctl disable "$u"; fi >/dev/null 2>&1
if [ $ua = 1 ]; then systemctl start "$u"; else systemctl stop "$u"; fi >/dev/null 2>&1
fi
[ $nw != - ] || return 0
[ "$(nv $np)" != $nw ] || return 0
z=$(au npm prefix -g 2>/dev/null)
if [ -n "$z" ] && au test -w "$z/lib/node_modules"; then au timeout 900 npm install -g "$np@$nw"; else au timeout 900 npm install -g --prefix "$H/.local" "$np@$nw"; fi >/dev/null 2>&1
if [ "$(nv $np)" = $nw ]; then r=ok; else r=failed NF=1; fi
[ -n "$Q" ] || echo "npm $np $r"
}
c6() {
[ $u != - ] || return 0
calm "$u"
sa=0 se=0
case $(systemctl is-active "$u" 2>/dev/null) in active|reloading) sa=1 ;; esac
case $(systemctl is-enabled "$u" 2>/dev/null) in enabled) se=1 ;; esac
[ "$sa $se" = "$ua $ue" ] || V=1
[ -n "$Q" ] || echo "unit $u $sa $se $ua $ue"
}
ck() {
i=$1 n=$2 r=$3
shift 3
if au timeout 60 "$@" >/dev/null 2>&1; then p=1; else p=0; [ $r = 0 ] || V=1; fi
echo "check $i $n $p $r"
}
vfy() { X=$1 A=0; isp $1 || A=1; each c1 "$2"; }
same_bin() { unlinked "$g" && [ -f "$H/$g" ] && cmp -s "$W/new/$i/$g" "$H/$g"; }
covered_bin() {
[ $g = - ] || same_bin || printf '%s\n' "$SP" | awk -v tool="$i" -v path="$g" '$1 == tool && $9 == path { found=1 } END { exit !found }' || A=1
}
stg() {
X=$1 A=0 V=0
W=$(mktemp -d "$B/.work-$1-XXXXXX") || { A=1; return; }
mkdir "$W/new" "$W/old" || A=1
[ $A = 1 ] || each c2 "$2"
}
swp() {
each stop_unit "$1"
[ $A = 0 ] && each c4 "$1"
systemctl daemon-reload >/dev/null 2>&1 || A=1
each c5 "$1"
}
mk() {
markfile=$(mktemp "$B/.restore-state.XXXXXX") || return 1
printf '%s\n' "@NAME@ @SAFETY@ $1 ${W##*/}" > "$markfile" &&
mv -fT "$markfile" "$B/.restore-state" || { rm -f "$markfile"; return 1; }
}
"#;

const RESTORE_MAIN: &str = r#"isp @NAME@ || { echo refused nopoint; list; fin; }
mark
old_work=$prior_work
Sr=$(free "$B")
[ $((Sr-@EXTRA@)) -ge @MINFREE@ ] || { echo "refused lowdisk $Sr @EXTRA@"; list; fin; }
stg @NAME@ "$PL"
[ $A = 0 ] || { rm -rf "$W"; echo refused corrupt; list; fin; }
Sr=$(free "$B")
[ "$Sr" -ge @MINFREE@ ] || { rm -rf "$W"; echo "refused lowdisk $Sr 0"; list; fin; }
@SAFETY_STEP@Q= NF=0
each covered_bin "$PL"
if [ $A != 0 ]; then
[ @SOURCE@ = reused ] || rm -rf "$B/@SAFETY@"
rm -rf "$W"
echo refused linked
list
fin
fi
mk swapping || { rm -rf "$W"; echo refused failed; list; fin; }
echo "safety @SAFETY@ @SOURCE@"
swp "$PL"
chk
each c6 "$PL"
if [ $A = 0 ] && [ $V = 0 ]; then
if [ $NF = 0 ]; then echo verdict verified; else echo verdict partial; fi
else
failed_work=$W
mk reverting || { echo verdict incomplete 0; list; fin; }
Q=1
NF=0
stg @SAFETY@ "$SP"
if [ $A = 0 ]; then swp "$SP"; each c6 "$SP"; fi
if [ $A = 0 ] && [ $V = 0 ] && [ $NF = 0 ]; then
rm -rf "$failed_work"
echo verdict incomplete 1
else echo verdict incomplete 0; list; fin; fi
fi
rm -rf "$W" "$B/.restore-state"
[ -z "$old_work" ] || rm -rf "$old_work"
list
fin
"#;

const SAFETY_FRESH: &str = r#"[ ! -e "$B/@SAFETY@" ] || { echo refused exists; list; fin; }
K=pre_rollback
snap @SAFETY@
case $? in
0) [ $Sv = 1 ] || { rm -rf "$B/@SAFETY@" "$W"; echo refused failed; list; fin; } ;;
1) rm -rf "$W"; echo "refused lowdisk $Sr $Sn"; list; fin ;;
3) rm -rf "$W"; echo refused linked; list; fin ;;
*) rm -rf "$W"; echo refused failed; list; fin ;;
esac
SP=$Sp
"#;

const SAFETY_REUSED: &str = r#"vfy @SAFETY@ "$SP"
[ $A = 0 ] || { rm -rf "$W"; echo refused corrupt; list; fin; }
"#;

const PRUNE_MAIN: &str = r#"scan
mark
set -- $N
k=$#
for n in "$@"; do
[ $k -gt @KEEP@ ] || break
if [ -n "$M" ]; then case $n in "$ma"|"$mb") continue ;; esac; fi
isp "$n" || continue
rm -rf "$B/$n" && echo "removed $n" && k=$((k-1))
done
list
fin
"#;

fn prelude(step: &str) -> String {
    PRELUDE
        .replace("@LOGIN@", LOGIN)
        .replace("@STEP@", step)
        .replace("@FORMAT@", FORMAT)
        .replace("@LISTED@", &LISTED.to_string())
        .replace("@MANIFEST@", &MAX_MANIFEST_BYTES.to_string())
}

fn snapshot_functions() -> String {
    SNAPSHOT
        .replace("@FORMAT@", FORMAT)
        .replace("@UNITS@", UNIT_DIRECTORY)
        .replace("@PATHMAX@", &(MAX_PATH_BYTES - 2).to_string())
        .replace("@BINLIMIT@", &BIN_LIMIT_KIB.to_string())
        .replace("@MINFREE@", &MIN_FREE_KIB.to_string())
}

/// Each check's position among its own tool's checks, which is how a `check` line names it.
fn numbered(checks: &[CheckResult]) -> Vec<usize> {
    let mut index = 0;
    (0..checks.len())
        .map(|at| {
            index = if at > 0 && checks[at - 1].tool == checks[at].tool {
                index + 1
            } else {
                0
            };
            index
        })
        .collect()
}

/// What one tool's snapshot covers.
struct Covered<'a> {
    id: &'a str,
    paths: Vec<&'a str>,
    unit: Option<&'a str>,
    bin: Option<&'a str>,
    npm: Option<&'a str>,
    recipe: &'a Tool,
}

fn programs(id: &str) -> &'static [&'static str] {
    let known = PROGRAMS.iter().find(|(tool, _)| *tool == id);
    known.map_or(&[], |(_, folders)| folders)
}

/// The `st` function: one fixed sequence of calls per tool, every argument a validated word.
fn snapshot_tools(tools: &[Covered]) -> String {
    let mut text = String::from("st() {\n");
    for tool in tools {
        text += &format!("tb {}\n", tool.id);
        for folder in programs(tool.id) {
            text += &format!("tpk {folder}\n");
        }
        for path in &tool.paths {
            text += &format!("tpa {path}\n");
        }
        if let Some(unit) = tool.unit {
            text += &format!("tun {unit}\n");
        }
        if let Some(bin) = tool.bin {
            text += &format!("tbi {bin}\n");
        }
        if let Some(npm) = tool.npm {
            text += &format!("tnm {npm}\n");
        }
        for check in &tool.recipe.checks {
            text += &format!("tck {} {check}\n", tool.recipe.advisory.contains(check));
        }
        text += "ten\n";
    }
    text + "}\n"
}

fn recipe<'a>(tools: &'a [Tool], id: &str) -> Option<&'a Tool> {
    tools.iter().find(|tool| tool.id == id)
}

/// The checks a restore runs, in order: the current recipe's, each required only when it is not
/// advisory and passed when the point was saved. A point of a broken state verifies as that state.
fn restore_checks(point: &Manifest, tools: &[Tool]) -> Vec<CheckResult> {
    point
        .tools
        .iter()
        .flat_map(|saved| {
            let tool = recipe(tools, &saved.id);
            tool.into_iter().flat_map(move |tool| {
                tool.checks.iter().map(move |check| CheckResult {
                    tool: saved.id.clone(),
                    command: check.clone(),
                    passed: false,
                    required: !tool.advisory.contains(check)
                        && saved
                            .checks
                            .iter()
                            .any(|recorded| recorded.passed && &recorded.command == check),
                })
            })
        })
        .collect()
}

/// The tools a restore point may cover: the Standard AI Bundle's, exactly as
/// `www/ui/recipes.js` ships them. A step that names any other tool, or one of these with a
/// changed path, unit, command or check, is refused, so no caller can make a tool's check a
/// command of its own choosing.
pub fn shipped() -> Vec<Tool> {
    let tool = |id: &str,
                paths: &[&str],
                service: Option<&str>,
                local_bin: Option<&str>,
                npm: Option<&str>,
                checks: &[&str],
                advisory: &[&str]| {
        let owned = |items: &[&str]| items.iter().map(|item| (*item).to_owned()).collect();
        Tool {
            id: id.into(),
            paths: owned(paths),
            service: service.map(Into::into),
            local_bin: local_bin.map(Into::into),
            npm: npm.map(Into::into),
            checks: owned(checks),
            advisory: owned(advisory),
        }
    };
    vec![
        tool(
            "hermes",
            &["~/.hermes/config.yaml", "~/.hermes/.env", "~/.hermes/"],
            Some("hermes.service"),
            Some("hermes"),
            None,
            &["hermes --version", "hermes config check"],
            &[],
        ),
        tool(
            "openclaw",
            &[
                "~/.openclaw/openclaw.json",
                "~/.openclaw/workspace/",
                "~/.openclaw/",
            ],
            Some("openclaw.service"),
            None,
            Some("openclaw"),
            &["openclaw --version", "openclaw config validate"],
            &[],
        ),
        tool(
            "claude-code",
            &["~/.claude/", "~/.claude.json"],
            None,
            Some("claude"),
            None,
            &["claude --version", "claude doctor"],
            &["claude doctor"],
        ),
        tool(
            "codex",
            &["~/.codex/config.toml", "~/.codex/"],
            None,
            None,
            Some("@openai/codex"),
            &["codex --version"],
            &[],
        ),
        tool(
            "antigravity",
            &["~/.antigravity/", "~/.config/Antigravity/"],
            None,
            Some("agy"),
            None,
            &["agy --version"],
            &[],
        ),
        // Not its 500 MB runtime folder, which holds only what its installer brings.
        tool(
            "t3code",
            &["~/.t3/userdata/", "~/.t3/service.env"],
            Some("t3code.service"),
            Some("t3"),
            None,
            &["t3 --version"],
            &[],
        ),
    ]
}

impl Step {
    /// Every tool this step names is one of the shipped ones, unchanged.
    pub fn shipped_only(&self) -> Result<(), String> {
        let tools = match self {
            Self::Snapshot { tools, .. } | Self::Restore { tools, .. } => tools.as_slice(),
            Self::List | Self::Prune { .. } => &[],
        };
        let known = shipped();
        if tools.iter().all(|tool| known.contains(tool)) {
            if let Self::Restore { point, resume, .. } = self {
                for manifest in std::iter::once(point).chain(resume.as_deref()) {
                    for saved in &manifest.tools {
                        let tool = recipe(tools, &saved.id).ok_or("a saved tool has no recipe")?;
                        let paths = tool.covered_paths();
                        if saved.present.len() + saved.absent.len() != paths.len()
                            || !saved
                                .present
                                .iter()
                                .chain(&saved.absent)
                                .all(|path| paths.contains(&relative(path)))
                            || saved.unit.as_ref().map(|unit| unit.name.as_str())
                                != tool.service.as_deref()
                            || saved.local_bin.as_ref().map(|bin| bin.name.as_str())
                                != tool.local_bin.as_deref()
                            || saved.npm.as_ref().map(|npm| npm.package.as_str())
                                != tool.npm.as_deref()
                        {
                            return Err("a saved tool's scope differs from its recipe".into());
                        }
                    }
                }
            }
            Ok(())
        } else {
            Err("a restore point covers only the Standard AI Bundle's tools, as shipped".into())
        }
    }

    fn word(&self) -> &'static str {
        match self {
            Self::List => "list",
            Self::Snapshot { .. } => "snapshot",
            Self::Restore { .. } => "restore",
            Self::Prune { .. } => "prune",
        }
    }

    pub fn mutating(&self) -> bool {
        !matches!(self, Self::List)
    }

    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::List => Ok(()),
            Self::Snapshot { name, tools } => {
                if !valid_name(name) {
                    return Err("the restore point name is not valid".into());
                }
                validate_tools(tools)
            }
            Self::Restore {
                name,
                safety,
                point,
                tools,
                resume,
            } => {
                if !valid_name(name) || !valid_name(safety) || name == safety {
                    return Err("the restore point name is not valid".into());
                }
                point.validate()?;
                validate_tools(tools)?;
                if &point.name != name {
                    return Err("the manifest is not the named restore point's".into());
                }
                if !point
                    .tools
                    .iter()
                    .all(|saved| recipe(tools, &saved.id).is_some())
                {
                    return Err("the restore point holds a tool without a current recipe".into());
                }
                if let Some(resume) = resume {
                    resume.validate()?;
                    let ids = |manifest: &Manifest| -> Vec<String> {
                        manifest.tools.iter().map(|tool| tool.id.clone()).collect()
                    };
                    if &resume.name != safety
                        || resume.kind != Kind::PreRollback
                        || ids(resume) != ids(point)
                    {
                        return Err("the safety point is not this restore's".into());
                    }
                }
                Ok(())
            }
            Self::Prune { keep } => (1..=KEEP)
                .contains(keep)
                .then_some(())
                .ok_or_else(|| "a prune keeps one to five restore points".into()),
        }
    }

    /// The exact shell text. Err when `validate` fails: nothing unvalidated ever reaches a
    /// command.
    pub fn command(&self) -> Result<String, String> {
        self.validate()?;
        let text = match self {
            Self::List => prelude("list") + "list\nfin\n",
            Self::Snapshot { name, tools } => {
                let covered: Vec<Covered> = tools
                    .iter()
                    .map(|tool| Covered {
                        id: &tool.id,
                        paths: tool.covered_paths(),
                        unit: tool.service.as_deref(),
                        bin: tool.local_bin.as_deref(),
                        npm: tool.npm.as_deref(),
                        recipe: tool,
                    })
                    .collect();
                prelude("snapshot")
                    + NPM_VERSION
                    + SHARE
                    + &snapshot_functions()
                    + &snapshot_tools(&covered)
                    + &SNAPSHOT_MAIN.replace("@NAME@", name)
            }
            Self::Restore {
                name,
                safety,
                point,
                tools,
                resume,
            } => {
                // The safety point covers exactly what this restore replaces: the point's own
                // paths, unit and command, whatever the recipes list today.
                let covered: Vec<Covered> = point
                    .tools
                    .iter()
                    .filter_map(|saved| {
                        Some(Covered {
                            id: &saved.id,
                            paths: saved
                                .present
                                .iter()
                                .chain(&saved.absent)
                                .map(|path| relative(path))
                                .collect(),
                            unit: saved.unit.as_ref().map(|unit| unit.name.as_str()),
                            bin: saved.local_bin.as_ref().map(|bin| bin.name.as_str()),
                            npm: saved.npm.as_ref().map(|npm| npm.package.as_str()),
                            recipe: recipe(tools, &saved.id)?,
                        })
                    })
                    .collect();
                let expected = restore_checks(point, tools);
                let mut checks = String::from("chk() {\n:\n");
                for (check, index) in expected.iter().zip(numbered(&expected)) {
                    checks += &format!(
                        "ck {} {index} {} {}\n",
                        check.tool,
                        u8::from(check.required),
                        check.command
                    );
                }
                checks += "}\n";
                let (safety_step, source) = match resume {
                    Some(resume) => (format!("SP='{}'\n{SAFETY_REUSED}", resume.plan()), "reused"),
                    None => (SAFETY_FRESH.to_owned(), "fresh"),
                };
                let mut script = prelude("restore") + NPM_VERSION + SHARE;
                if resume.is_none() {
                    script += &snapshot_functions();
                    script += &snapshot_tools(&covered);
                }
                script
                    + &RESTORE
                        .replace("@UNITS@", UNIT_DIRECTORY)
                        .replace("@SIGNIN@", SIGN_IN)
                        .replace("@T3DATA@", T3_DATA)
                    + &checks
                    + &format!("PL='{}'\n", point.plan())
                    + &RESTORE_MAIN
                        .replace("@SAFETY_STEP@", &safety_step)
                        .replace("@EXTRA@", &point.kib().to_string())
                        .replace("@MINFREE@", &MIN_FREE_KIB.to_string())
                        .replace("@SOURCE@", source)
            }
            .replace("@NAME@", name)
            .replace("@SAFETY@", safety),
            Self::Prune { keep } => {
                prelude("prune") + &PRUNE_MAIN.replace("@KEEP@", &keep.to_string())
            }
        };
        Ok(text)
    }

    /// What the approval card says the step does to the machine.
    pub fn approval(&self) -> Vec<String> {
        let covered = |id: &str, paths: Vec<&str>, unit: Option<&str>, bin: Option<&str>| {
            let mut parts: Vec<String> = paths.iter().map(|path| format!("~/{path}")).collect();
            parts.extend(unit.map(|unit| format!("the {unit} unit file")));
            parts.extend(bin.map(|bin| format!("the {bin} command")));
            format!("{id}: {}", parts.join(", "))
        };
        match self {
            Self::List => {
                vec!["Reads the list of restore points on this server. Nothing changes.".into()]
            }
            Self::Snapshot { name, tools } => {
                let mut lines = vec![format!(
                    "Saves a restore point on this server, in ~/.farseed/restore-points/{name}."
                )];
                lines.extend(tools.iter().map(|tool| {
                    covered(
                        &tool.id,
                        tool.covered_paths(),
                        tool.service.as_deref(),
                        tool.local_bin.as_deref(),
                    )
                }));
                lines.push(
                    "Copies only: no file changes, nothing leaves the server, no AI request."
                        .into(),
                );
                lines
            }
            Self::Restore {
                name,
                safety,
                point,
                resume,
                ..
            } => {
                let mut lines = vec![
                    format!(
                        "Rolls this server back to the restore point {name}, saved {}.",
                        point.created_utc
                    ),
                    if resume.is_some() {
                        format!(
                            "Keeps the earlier pre-rollback copy {safety}, so this can be undone."
                        )
                    } else {
                        format!("First saves the current state as {safety}, so this can be undone.")
                    },
                ];
                let units: Vec<&str> = point
                    .tools
                    .iter()
                    .filter_map(|tool| tool.unit.as_ref().map(|unit| unit.name.as_str()))
                    .collect();
                if !units.is_empty() {
                    lines.push(format!(
                        "Stops {}, then returns each to its saved enabled and running state.",
                        units.join(", ")
                    ));
                }
                lines.push("Replaces these with the saved copies:".into());
                lines.extend(point.tools.iter().map(|tool| {
                    covered(
                        &tool.id,
                        tool.present
                            .iter()
                            .chain(&tool.absent)
                            .map(|path| relative(path))
                            .collect(),
                        tool.unit.as_ref().map(|unit| unit.name.as_str()),
                        tool.local_bin.as_ref().map(|bin| bin.name.as_str()),
                    )
                }));
                lines.extend(point.tools.iter().filter_map(|tool| {
                    let npm = tool.npm.as_ref()?;
                    Some(format!(
                        "Reinstalls {}@{} with npm if another version is installed.",
                        npm.package,
                        npm.version.as_ref()?
                    ))
                }));
                lines.push(
                    "Then runs each tool's checks. If they fail, the current state is put back."
                        .into(),
                );
                lines
            }
            Self::Prune { keep } => vec![
                format!(
                    "Deletes the oldest restore points on this server, keeping the newest {keep}."
                ),
                "Only folders Farseed saved are removed.".into(),
            ],
        }
    }

    /// A strict reading of the step's own output. Anything else, a cut-off output or an
    /// unexpected exit status is `Failed`: the caller then lists and never re-runs blindly.
    pub fn outcome(&self, exit: u32, stdout: &str) -> Outcome {
        self.read(exit, stdout)
            .unwrap_or_else(|why| Outcome::Failed { why: why.into() })
    }

    fn read(&self, exit: u32, stdout: &str) -> Result<Outcome, &'static str> {
        const UNEXPECTED: &str = "The step's output was not the expected record.";
        if exit != 0 {
            return Err("The step ended with an unexpected exit status.");
        }
        let lines: Vec<&str> = stdout.lines().collect();
        let [first, body @ .., last] = lines.as_slice() else {
            return Err("The step's output was cut off.");
        };
        if !stdout.ends_with('\n') || *last != format!("end {}", self.word()) {
            return Err("The step's output was cut off.");
        }
        if *first != format!("rp {}", self.word()) {
            return Err(UNEXPECTED);
        }
        let split = body
            .iter()
            .position(|line| line.starts_with("free "))
            .unwrap_or(body.len());
        let (own, rest) = body.split_at(split);
        let listing = if rest.is_empty() {
            None
        } else {
            Some(read_listing(rest).ok_or(UNEXPECTED)?)
        };
        let own: Vec<Vec<&str>> = own.iter().map(|line| line.split(' ').collect()).collect();
        if let [words] = own.as_slice()
            && words[0] == "refused"
        {
            let reason = match words[1..] {
                ["lowdisk", free, need] => Refusal::LowDisk {
                    free_kib: number(free).ok_or(UNEXPECTED)?,
                    need_kib: number(need).ok_or(UNEXPECTED)?,
                },
                ["nopoint"] => Refusal::NoPoint,
                ["corrupt"] => Refusal::Corrupt,
                ["exists"] => Refusal::Exists,
                ["failed"] => Refusal::WriteFailed,
                ["home"] => Refusal::NoHome,
                ["notpermitted"] => Refusal::NotPermitted,
                ["linked"] => Refusal::LinkedPath,
                _ => return Err(UNEXPECTED),
            };
            return Ok(Outcome::Refused { reason, listing });
        }
        let listing = listing.ok_or(UNEXPECTED)?;
        let flag = |text: &str| match text {
            "0" => Ok(false),
            "1" => Ok(true),
            _ => Err(UNEXPECTED),
        };
        match self {
            Self::List if own.is_empty() => Ok(Outcome::Listed { listing }),
            Self::Snapshot { name, .. } => match own.as_slice() {
                [words] => match words[..] {
                    ["saved", saved, verified, bytes, files] if saved == name => {
                        Ok(Outcome::Saved {
                            name: name.clone(),
                            verified: flag(verified)?,
                            bytes: number(bytes).ok_or(UNEXPECTED)?,
                            files: number(files).ok_or(UNEXPECTED)?,
                            listing,
                        })
                    }
                    _ => Err(UNEXPECTED),
                },
                _ => Err(UNEXPECTED),
            },
            Self::Restore {
                name,
                safety,
                point,
                tools,
                resume,
            } => {
                let mut lines = own.iter().map(Vec::as_slice).peekable();
                let source = if resume.is_some() { "reused" } else { "fresh" };
                if lines.next() != Some(&["safety", safety.as_str(), source]) {
                    return Err(UNEXPECTED);
                }
                let mut npm = Vec::new();
                while let Some(["npm", package, result]) = lines.peek().copied() {
                    lines.next();
                    let version = point
                        .tools
                        .iter()
                        .filter_map(|tool| tool.npm.as_ref())
                        .find(|saved| saved.package == *package)
                        .and_then(|saved| saved.version.clone())
                        .ok_or(UNEXPECTED)?;
                    npm.push(NpmResult {
                        package: (*package).to_owned(),
                        version,
                        installed: match *result {
                            "ok" => true,
                            "failed" => false,
                            _ => return Err(UNEXPECTED),
                        },
                    });
                }
                // Every check and unit the step was given answers, in the order it was given.
                let mut checks = restore_checks(point, tools);
                for (at, index) in numbered(&checks).into_iter().enumerate() {
                    let Some(["check", tool, number, passed, required]) = lines.next() else {
                        return Err(UNEXPECTED);
                    };
                    let check = &mut checks[at];
                    if *tool != check.tool
                        || *number != index.to_string()
                        || flag(required)? != check.required
                    {
                        return Err(UNEXPECTED);
                    }
                    check.passed = flag(passed)?;
                }
                let mut units = Vec::new();
                for saved in point.tools.iter().filter_map(|tool| tool.unit.as_ref()) {
                    let Some(["unit", unit, active, enabled, want_active, want_enabled]) =
                        lines.next()
                    else {
                        return Err(UNEXPECTED);
                    };
                    if *unit != saved.name
                        || flag(want_active)? != saved.active
                        || flag(want_enabled)? != saved.enabled
                    {
                        return Err(UNEXPECTED);
                    }
                    units.push(UnitResult {
                        unit: saved.name.clone(),
                        active: flag(active)?,
                        enabled: flag(enabled)?,
                        want_active: saved.active,
                        want_enabled: saved.enabled,
                    });
                }
                let verdict = match lines.next() {
                    Some(["verdict", "verified"]) => Verdict::Verified,
                    Some(["verdict", "partial"]) => Verdict::Partial,
                    Some(["verdict", "incomplete", reverted]) => Verdict::Incomplete {
                        reverted: flag(reverted)?,
                    },
                    _ => return Err(UNEXPECTED),
                };
                // A success the step's own lines contradict is not a success.
                let holds = checks.iter().all(|check| check.passed || !check.required)
                    && units.iter().all(|unit| {
                        unit.active == unit.want_active && unit.enabled == unit.want_enabled
                    });
                let clean = npm.iter().all(|result| result.installed);
                let consistent = match verdict {
                    Verdict::Verified => holds && clean,
                    Verdict::Partial => holds && !clean,
                    Verdict::Incomplete { .. } => true,
                };
                if lines.next().is_some() || !consistent {
                    return Err(UNEXPECTED);
                }
                Ok(Outcome::Restored {
                    name: name.clone(),
                    safety: safety.clone(),
                    verdict,
                    checks,
                    units,
                    npm,
                    listing,
                })
            }
            Self::Prune { .. } => {
                let removed = own
                    .iter()
                    .map(|words| match words[..] {
                        ["removed", name] if valid_name(name) => Ok(name.to_owned()),
                        _ => Err(UNEXPECTED),
                    })
                    .collect::<Result<_, _>>()?;
                Ok(Outcome::Pruned { removed, listing })
            }
            _ => Err(UNEXPECTED),
        }
    }
}

/// `free`, `foreign`, `leftover`, `more`, an optional `interrupted`, then per point a `point`
/// line, its `archive` lines and its `manifest`.
fn read_listing(lines: &[&str]) -> Option<Listing> {
    let mut lines = lines.iter().copied().peekable();
    let mut count = |key: &str| number(lines.next()?.strip_prefix(key)?.strip_prefix(' ')?);
    let free_kib = count("free")?;
    let foreign = u32::try_from(count("foreign")?).ok()?;
    let leftover = u32::try_from(count("leftover")?).ok()?;
    let more = u32::try_from(count("more")?).ok()?;
    let mut interrupted = None;
    if let Some(rest) = lines
        .peek()
        .and_then(|line| line.strip_prefix("interrupted "))
    {
        lines.next();
        let [point, safety, phase] = rest.split(' ').collect::<Vec<_>>()[..] else {
            return None;
        };
        interrupted = Some(Interrupted {
            point: valid_name(point).then(|| point.to_owned())?,
            safety: valid_name(safety).then(|| safety.to_owned())?,
            phase: match phase {
                "swapping" => Phase::Swapping,
                "reverting" => Phase::Reverting,
                _ => return None,
            },
        });
    }
    let mut points = Vec::new();
    let mut damaged = 0;
    while let Some(line) = lines.next() {
        let name = line
            .strip_prefix("point ")
            .filter(|name| valid_name(name))?;
        let mut archives: Vec<(&str, u64)> = Vec::new();
        let json = loop {
            let line = lines.next()?;
            if let Some(json) = line.strip_prefix("manifest ") {
                break json;
            }
            let (file, bytes) = line.strip_prefix("archive ")?.split_once(' ')?;
            archives.push((file, number(bytes)?));
        };
        match Manifest::parse(json) {
            Ok(manifest) if manifest.name == name => points.push(Point {
                verified: manifest
                    .tools
                    .iter()
                    .all(|tool| archives.contains(&(tool.archive.as_str(), tool.bytes))),
                bytes: archives
                    .iter()
                    .fold(0, |sum: u64, (_, bytes)| sum.saturating_add(*bytes)),
                manifest,
            }),
            _ => damaged += 1,
        }
    }
    if points.len() + damaged as usize > LISTED {
        return None;
    }
    points.sort_by(|a, b| b.manifest.name.cmp(&a.manifest.name));
    Some(Listing {
        points,
        more,
        foreign,
        damaged,
        leftover,
        free_kib,
        interrupted,
    })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use std::fs;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    fn owned(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).to_owned()).collect()
    }

    fn tool(id: &str, paths: &[&str], service: Option<&str>, bin: Option<&str>) -> Tool {
        let npm = match id {
            "openclaw" => Some("openclaw"),
            "codex" => Some("@openai/codex"),
            "labcli" => Some("@lab/labcli"),
            _ => None,
        };
        let command = bin.unwrap_or(id);
        Tool {
            id: id.into(),
            paths: owned(paths),
            service: service.map(Into::into),
            local_bin: bin.map(Into::into),
            npm: npm.map(Into::into),
            checks: vec![format!("{command} --version")],
            advisory: Vec::new(),
        }
    }

    fn agent() -> Tool {
        Tool {
            checks: owned(&["labagent --version", "labagent config check"]),
            ..tool(
                "labagent",
                &[
                    "~/.labagent/config.yaml",
                    "~/.labagent/.env",
                    "~/.labagent/",
                ],
                Some("labagent.service"),
                Some("labagent"),
            )
        }
    }

    fn name(number: u8) -> String {
        point_name(1_800_000_000 + u64::from(number), [number; 4])
    }

    fn manifest(point: &str) -> Manifest {
        Manifest {
            format: FORMAT.into(),
            name: point.into(),
            created_utc: "2027-01-15T08:00:01Z".into(),
            kind: Kind::Manual,
            tools: vec![SavedTool {
                id: "labagent".into(),
                archive: "labagent.tar".into(),
                sha256: "ab".repeat(32),
                bytes: 10_240,
                files: 4,
                present: owned(&["~/.labagent"]),
                absent: Vec::new(),
                unit: Some(SavedUnit {
                    name: "labagent.service".into(),
                    file: true,
                    enabled: true,
                    active: true,
                }),
                local_bin: Some(SavedBin {
                    name: "labagent".into(),
                    present: true,
                    included: true,
                    target: None,
                }),
                npm: None,
                version: Some("Lab Agent v1.2.3 (lab)".into()),
                checks: ["labagent --version", "labagent config check"]
                    .map(|command| SavedCheck {
                        command: command.into(),
                        passed: true,
                        advisory: false,
                    })
                    .into(),
            }],
        }
    }

    fn restore(point: &Manifest, safety: &str, resume: Option<Manifest>) -> Step {
        Step::Restore {
            name: point.name.clone(),
            safety: safety.into(),
            point: point.clone(),
            tools: vec![agent(), tool("labcli", &["~/.labcli/"], None, None)],
            resume: resume.map(Box::new),
        }
    }

    /// The recipes as the page ships them: their ids, paths, units, commands and checks.
    fn recipes() -> Vec<Tool> {
        let text = include_str!("../../www/ui/recipes.js");
        let (_, rest) = text.split_once("export const recipes = [").unwrap();
        let (list, _) = rest.split_once("\n];").unwrap();
        let field = |body: &str, key: &str| {
            let (_, rest) = body.split_once(key)?;
            Some(rest.split_once('\'')?.0.to_owned())
        };
        let items = |body: &str, key: &str| -> Vec<String> {
            body.split_once(key).map_or(Vec::new(), |(_, rest)| {
                let (inside, _) = rest.split_once(']').unwrap();
                inside
                    .split('\'')
                    .skip(1)
                    .step_by(2)
                    .map(str::to_owned)
                    .collect()
            })
        };
        list.split("\n  {\n")
            .skip(1)
            .map(|body| {
                let id = field(body, "id: '").unwrap();
                Tool {
                    npm: field(body, "npmPackage: '"),
                    id,
                    paths: items(body, "preserve: ["),
                    service: field(body, "service: '"),
                    local_bin: field(body, "localBin: '"),
                    checks: items(body, "checks: ["),
                    advisory: items(body, "advisory: ["),
                }
            })
            .collect()
    }

    #[test]
    fn the_shipped_recipes_pass_the_grammar_and_make_a_step() {
        let tools = recipes();
        assert_eq!(tools.len(), MAX_TOOLS);
        // The closed list a step is held to is the page's own file, value for value.
        assert_eq!(shipped(), tools);
        let mut changed = tools.clone();
        changed[0].checks[1] = "hermes gateway stop".into();
        for (tools, allowed) in [
            (tools.clone(), true),
            (changed, false),
            (vec![agent()], false),
        ] {
            let step = Step::Snapshot {
                name: name(1),
                tools,
            };
            assert!(step.command().is_ok());
            assert_eq!(step.shipped_only().is_ok(), allowed);
        }
        assert!(Step::List.shipped_only().is_ok());
        assert!(tools.iter().flat_map(|tool| &tool.paths).count() >= 12);
        assert!(tools.iter().all(|tool| !tool.checks.is_empty()));
        let step = Step::Snapshot {
            name: name(1),
            tools,
        };
        let command = step.command().unwrap();
        // A path inside another listed directory is archived once, through that directory.
        assert!(command.contains("\ntpa .hermes\n") && !command.contains("config.yaml"));
        assert!(command.contains("\ntck true claude doctor\n"));
        assert!(step.mutating() && !Step::List.mutating());
        assert!(step.approval().iter().any(|line| {
            line == "hermes: ~/.hermes, the hermes.service unit file, the hermes command"
        }));
    }

    #[test]
    fn only_plain_home_dot_paths_and_bundle_units_pass() {
        for path in [
            "~/.labagent",
            "~/.claude.json",
            "~/.config/Antigravity/",
            "~/.a/b-c/d_e.f",
        ] {
            assert!(valid_path(path), "{path}");
        }
        let long = format!("~/.{}", "a".repeat(MAX_PATH_BYTES));
        for path in [
            "",
            "~",
            "~/",
            "~/labagent",
            "~/.",
            "~/..",
            "~/../etc",
            "~/.labagent/../.ssh",
            "~/.labagent/./x",
            "~/.labagent//x",
            "~/.labagent/*",
            "~/.herme?",
            "~/.labagent/[a]",
            "~/.labagent x",
            "~/.labagent\tx",
            "~/.labagent\nx",
            "~/.labagent\0",
            "~/.labagent;id",
            "~/.labagent|id",
            "~/.labagent&",
            "~/.$HOME",
            "~/.`id`",
            "~/.\"x\"",
            "~/.'x'",
            "~/.x<y",
            "~/.x>y",
            "~/.x(y)",
            "~/.x{y}",
            "~/.x!",
            "~/.x#",
            "~/.x~",
            "~/.x\\y",
            "~/.é",
            "~/.ssh",
            "~/.ssh/authorized_keys",
            "~/.farseed/restore-points",
            "~/.gnupg/",
            "~/.config",
            "~/.local/",
            "~/.local/bin/labagent",
            "~/.profile",
            "~/.bashrc",
            ".labagent",
            "/home/farseed/.labagent",
            "/etc/systemd/system/labagent.service",
            "/etc/ssh/sshd_config",
            "/etc/sudoers",
            "/etc/sudoers.d/farseed",
            "/etc/nftables.conf",
            "/etc/network/interfaces",
            "/etc/netplan/50-cloud-init.yaml",
            "/etc/iptables/rules.v4",
            "/etc/ufw/ufw.conf",
            "/etc/hosts",
            "/etc/resolv.conf",
            long.as_str(),
        ] {
            assert!(!valid_path(path), "{path:?}");
            let refused = Step::Snapshot {
                name: name(1),
                tools: vec![tool("labagent", &[path], None, None)],
            };
            assert!(refused.command().is_err(), "{path:?}");
        }
        for unit in ["hermes.service", "openclaw.service", "demo-harness.service"] {
            assert!(valid_unit(unit), "{unit}");
        }
        let long = format!("{}.service", "a".repeat(64));
        for unit in [
            "labagent",
            ".service",
            "labagent.timer",
            "Hermes.service",
            "labagent .service",
            "labagent;id.service",
            "../labagent.service",
            "her*.service",
            "ssh.service",
            "sshd.service",
            "ssh-agent.service",
            "sudo.service",
            "networking.service",
            "systemd-networkd.service",
            "systemd-resolved.service",
            "NetworkManager.service",
            "networkmanager.service",
            "wpa_supplicant.service",
            "nftables.service",
            "iptables.service",
            "ufw.service",
            "firewalld.service",
            long.as_str(),
        ] {
            assert!(!valid_unit(unit), "{unit:?}");
            let refused = Step::Snapshot {
                name: name(1),
                tools: vec![tool("labagent", &["~/.labagent"], Some(unit), None)],
            };
            assert!(refused.command().is_err(), "{unit:?}");
        }
    }

    #[test]
    fn every_other_parameter_is_refused_before_any_command_exists() {
        let with = |change: fn(&mut Tool)| {
            let mut changed = agent();
            change(&mut changed);
            Step::Snapshot {
                name: name(1),
                tools: vec![changed],
            }
        };
        assert!(with(|_| ()).command().is_ok());
        let refused: [fn(&mut Tool); 12] = [
            |tool| tool.id = "labagent;id".into(),
            |tool| tool.id = "Hermes".into(),
            |tool| tool.paths.clear(),
            |tool| tool.paths = (0..=MAX_PATHS).map(|at| format!("~/.p{at}")).collect(),
            |tool| tool.local_bin = Some("../bin/sh".into()),
            |tool| tool.npm = Some("labagent; id".into()),
            |tool| tool.npm = Some("@scope".into()),
            |tool| tool.checks = owned(&["labagent --version; rm -rf /"]),
            |tool| tool.checks = owned(&["sh --version"]),
            |tool| tool.checks = owned(&["labagent"]),
            |tool| tool.checks = owned(&["labagent a b c d"]),
            |tool| tool.advisory = owned(&["labagent doctor"]),
        ];
        for (index, change) in refused.into_iter().enumerate() {
            assert!(with(change).command().is_err(), "case {index}");
        }
        for check in [
            "labagent --version && id",
            "labagent $(id)",
            "labagent  --version",
            "labagent --Version",
            "labagent -v",
            "labagent config ../check",
            "labagent --version ",
        ] {
            assert!(!valid_check(check, "labagent"), "{check:?}");
        }
        assert!(valid_package("@openai/codex") && valid_package("openclaw"));
        for bad in [
            "",
            "20270115T080000Z-0000000",
            "20270230T080000Z-00000000",
            "20270115T250000Z-00000000",
            "20270115T080000Z-0000000G",
            "20270115T080000Z_00000000",
            "../../../../../../../etc/x",
        ] {
            assert!(!valid_name(bad), "{bad:?}");
            let refused = Step::Snapshot {
                name: bad.into(),
                tools: vec![agent()],
            };
            assert!(refused.command().is_err(), "{bad:?}");
        }
        // Two tools never share a path, a unit or an id.
        let shared = |second: Tool| {
            Step::Snapshot {
                name: name(1),
                tools: vec![agent(), second],
            }
            .command()
        };
        assert!(shared(tool("other", &["~/.labagent/skills"], None, None)).is_err());
        assert!(shared(tool("other", &["~/.o"], Some("labagent.service"), None)).is_err());
        assert!(shared(agent()).is_err());
        assert!(shared(tool("other", &["~/.o"], None, None)).is_ok());
        assert!(Step::Prune { keep: 0 }.command().is_err());
        assert!(Step::Prune { keep: KEEP + 1 }.command().is_err());
        assert!(Step::Prune { keep: KEEP }.command().is_ok());
    }

    #[test]
    fn point_names_are_utc_and_sort_by_time() {
        assert_eq!(point_name(0, [0; 4]), "19700101T000000Z-00000000");
        assert_eq!(
            point_name(951_782_399, [0xab; 4]),
            "20000228T235959Z-abababab"
        );
        assert_eq!(
            point_name(951_782_400, [1, 2, 3, 4]),
            "20000229T000000Z-01020304"
        );
        assert_eq!(
            point_name(1_798_761_599, [0; 4]),
            "20261231T235959Z-00000000"
        );
        assert!(valid_name(&point_name(u64::MAX, [0xff; 4])));
        assert!(name(1) < name(2));
    }

    #[test]
    fn a_manifest_is_accepted_only_whole() {
        let good = manifest(&name(1));
        let json = serde_json::to_string(&good).unwrap();
        assert_eq!(Manifest::parse(&json), Ok(good.clone()));
        let refused: [(&str, &str); 10] = [
            (FORMAT, "farseed-restore-point-v2"),
            ("\"kind\":\"manual\"", "\"kind\":\"manual\",\"extra\":1"),
            ("abababab", "ABABABAB"),
            ("~/.labagent", "~/.ssh"),
            ("~/.labagent", "/etc/sudoers"),
            ("labagent.service", "sshd.service"),
            ("labagent.tar", "other.tar"),
            ("\"bytes\":10240", "\"bytes\":1000000000000000"),
            ("2027-01-15T08:00:01Z", "2027-13-15T08:00:01Z"),
            ("Lab Agent v1.2.3 (lab)", "$(id)"),
        ];
        for (from, to) in refused {
            assert!(json.contains(from));
            assert!(Manifest::parse(&json.replace(from, to)).is_err(), "{to}");
        }
        assert!(Manifest::parse(&json.replace(&name(1), "latest")).is_err());
        assert!(Manifest::parse(&format!("{json}{}", " ".repeat(MAX_MANIFEST_BYTES))).is_err());
        // A restore names its own point, another safety point, and tools with a recipe.
        let point = good;
        assert!(restore(&point, &name(2), None).command().is_ok());
        assert!(restore(&point, &name(1), None).command().is_err());
        let mut other = point.clone();
        other.name = name(3);
        let mismatched = Step::Restore {
            name: name(1),
            safety: name(2),
            point: other.clone(),
            tools: vec![agent()],
            resume: None,
        };
        assert!(mismatched.command().is_err());
        other.tools[0].id = "unknown".into();
        other.tools[0].archive = "unknown.tar".into();
        other.tools[0].local_bin = None;
        other.tools[0].checks.clear();
        assert!(other.validate().is_ok());
        assert!(restore(&other, &name(2), None).command().is_err());
        // Only a pre-rollback point with the safety name resumes.
        let mut safety = manifest(&name(2));
        assert!(
            restore(&point, &name(2), Some(safety.clone()))
                .command()
                .is_err()
        );
        safety.kind = Kind::PreRollback;
        assert!(restore(&point, &name(2), Some(safety)).command().is_ok());
    }

    #[test]
    fn the_largest_step_fits_one_job_launch() {
        // Every field at its longest: six tools, each with four paths, a unit, a command, an npm
        // package and three checks, restored onto an existing safety point.
        let tools: Vec<Tool> = (0..MAX_TOOLS)
            .map(|at| {
                let binary = format!("b{at}{}", "a".repeat(30));
                Tool {
                    id: format!("t{at}{}", "a".repeat(30)),
                    paths: (0..MAX_PATHS)
                        .map(|index| format!("~/.{at}{index}{}", "a".repeat(MAX_PATH_BYTES - 5)))
                        .collect(),
                    service: Some(format!("u{at}{}.service", "a".repeat(61))),
                    npm: Some(format!("@s{at}/{}", "a".repeat(60))),
                    checks: (0..MAX_CHECKS)
                        .map(|index| {
                            let word = format!("--c{index}{}", "a".repeat(14));
                            format!("{binary} {word} {word} {word}")
                        })
                        .collect(),
                    local_bin: Some(binary),
                    advisory: Vec::new(),
                }
            })
            .collect();
        let saved = |point: &str, kind: Kind| Manifest {
            format: FORMAT.into(),
            name: point.into(),
            created_utc: "2027-01-15T08:00:01Z".into(),
            kind,
            tools: tools
                .iter()
                .enumerate()
                .map(|(at, tool)| SavedTool {
                    id: tool.id.clone(),
                    archive: format!("{}.tar", tool.id),
                    sha256: "0".repeat(64),
                    bytes: 1 << 40,
                    files: 999_999_999_999_999,
                    present: tool.paths.clone(),
                    absent: Vec::new(),
                    unit: tool.service.clone().map(|name| SavedUnit {
                        name,
                        file: true,
                        enabled: true,
                        active: true,
                    }),
                    local_bin: tool.local_bin.clone().map(|name| SavedBin {
                        name,
                        present: true,
                        included: true,
                        target: Some(format!("~/.t{at}{}", "a".repeat(MAX_PATH_BYTES - 5))),
                    }),
                    npm: tool.npm.clone().map(|package| SavedNpm {
                        package,
                        version: Some("1".repeat(40)),
                    }),
                    version: None,
                    checks: Vec::new(),
                })
                .collect(),
        };
        let step = Step::Restore {
            name: name(1),
            safety: name(2),
            point: saved(&name(1), Kind::Manual),
            resume: Some(Box::new(saved(&name(2), Kind::PreRollback))),
            tools: tools.clone(),
        };
        let command = step.command().unwrap();
        assert!(command.len() > 15_000, "{}", command.len());
        let launch = |bytes: &[u8]| {
            crate::jobs::launch_fixed(
                &"f".repeat(48),
                &"m".repeat(64),
                bytes,
                crate::jobs::Elevation::SudoNoninteractive,
            )
            .len()
        };
        assert!(crate::jobs::launch_fits(launch(command.as_bytes())));
    }

    const LISTING: &str = "free 900000\nforeign 1\nleftover 0\nmore 0\n";

    #[test]
    fn only_the_steps_own_output_is_an_outcome() {
        let failed =
            |step: &Step, text: &str| matches!(step.outcome(0, text), Outcome::Failed { .. });
        let listed = format!("rp list\n{LISTING}end list\n");
        let Outcome::Listed { listing } = Step::List.outcome(0, &listed) else {
            panic!("a plain listing reads");
        };
        assert_eq!(
            (listing.free_kib, listing.foreign, listing.points.len()),
            (900_000, 1, 0)
        );
        assert!(matches!(
            Step::List.outcome(1, &listed),
            Outcome::Failed { .. }
        ));
        for text in [
            listed.trim_end().to_owned(),
            listed.replace("end list\n", ""),
            listed.replace("rp list", "rp prune"),
            listed.replace("free 900000", "free -1"),
            listed.replace("more 0\n", "more 0\nrm -rf /\n"),
            format!("rp list\nsaved x 1 1 1\n{LISTING}end list\n"),
            String::new(),
        ] {
            assert!(failed(&Step::List, &text), "{text:?}");
        }
        assert!(failed(&Step::Prune { keep: 5 }, &listed));
        assert_eq!(
            Step::List.outcome(0, "rp list\nrefused home\nend list\n"),
            Outcome::Refused {
                reason: Refusal::NoHome,
                listing: None
            }
        );

        // A point reads with its manifest; one whose manifest does not validate is damaged.
        let point = manifest(&name(1));
        let json = serde_json::to_string(&point).unwrap();
        let read = |before: &str, json: &str, bytes: u64| {
            let text = format!(
                "rp list\n{LISTING}{before}point {}\narchive labagent.tar {bytes}\nmanifest {json}\nend list\n",
                name(1)
            );
            let Outcome::Listed { listing } = Step::List.outcome(0, &text) else {
                panic!("{text}");
            };
            listing
        };
        let interrupted = format!("interrupted {} {} swapping\n", name(1), name(2));
        let good = read(&interrupted, &json, 10_240);
        assert_eq!(
            good.point(&name(1))
                .map(|point| (point.verified, point.bytes)),
            Some((true, 10_240))
        );
        assert_eq!(
            good.interrupted.map(|state| state.phase),
            Some(Phase::Swapping)
        );
        assert!(!read("", &json, 512).points[0].verified);
        let damaged = read("", &json.replace("~/.labagent", "~/.ssh"), 10_240);
        assert_eq!((damaged.points.len(), damaged.damaged), (0, 1));

        // A restore answers for every check and unit it was given, and a verdict its own lines
        // contradict is no verdict.
        let step = restore(&point, &name(2), None);
        let lines = format!(
            "rp restore\nsafety {} fresh\ncheck labagent 0 1 1\ncheck labagent 1 1 1\nunit labagent.service 1 1 1 1\nverdict verified\n{LISTING}end restore\n",
            name(2)
        );
        let Outcome::Restored {
            verdict,
            checks,
            units,
            ..
        } = step.outcome(0, &lines)
        else {
            panic!("a complete restore reads");
        };
        assert_eq!(verdict, Verdict::Verified);
        assert_eq!(checks[1].command, "labagent config check");
        assert!(checks[1].required && checks[1].passed && units[0].active);
        for (from, to) in [
            ("check labagent 1 1 1\n", ""),
            ("check labagent 1 1 1", "check labagent 1 0 1"),
            ("check labagent 1 1 1", "check labagent 1 1 0"),
            (
                "unit labagent.service 1 1 1 1",
                "unit labagent.service 0 1 1 1",
            ),
            ("unit labagent.service 1 1 1 1", "unit sshd.service 1 1 1 1"),
            ("fresh", "reused"),
            ("verdict verified", "verdict partial"),
            ("verdict verified\n", ""),
        ] {
            assert!(failed(&step, &lines.replace(from, to)), "{to:?}");
        }
        let reverted = lines
            .replace("check labagent 1 1 1", "check labagent 1 0 1")
            .replace("verdict verified", "verdict incomplete 1");
        assert!(matches!(
            step.outcome(0, &reverted),
            Outcome::Restored {
                verdict: Verdict::Incomplete { reverted: true },
                ..
            }
        ));
        let low = format!("rp restore\nrefused lowdisk 100 5000\n{LISTING}end restore\n");
        assert!(matches!(
            step.outcome(0, &low),
            Outcome::Refused {
                reason: Refusal::LowDisk {
                    free_kib: 100,
                    need_kib: 5000
                },
                listing: Some(_)
            }
        ));
    }

    // The scripts run for real below, as the job wrapper runs them: `sh` on the step's text. The
    // login user's home is a temporary directory a `getent` stand-in answers with, and stand-ins
    // for systemctl and npm keep their state in files.
    struct Lab {
        root: PathBuf,
    }

    const GETENT: &str = "#!/bin/sh\necho \"lab:x:1000:1000::$LAB_HOME:/bin/sh\"\n";
    // The real sha256sum, except that while `flip-hash` is set, content hashed once before reads
    // as something else the next time: an archive that does not read back as written.
    const SHA256SUM: &str = r#"#!/bin/sh
d=${LAB_STATE:?}
PATH=${PATH#*:}
h=$(sha256sum "$@") || exit 1
if [ -f "$d/flip-hash" ] && [ $# = 1 ]; then
m=$d/hashed-${h%% *}
if [ -f "$m" ]; then echo "0000000000000000000000000000000000000000000000000000000000000000  $1"; exit 0; fi
: > "$m"
fi
echo "$h"
"#;
    const SYSTEMCTL: &str = r#"#!/bin/sh
d=${LAB_STATE:?}
if [ "$1" = daemon-reload ]; then
[ ! -f "$d/die-at-reload" ] || kill -9 $PPID
[ ! -f "$d/fail-reload-once" ] || { rm "$d/fail-reload-once"; exit 1; }
exit 0
fi
u=${2:?}
case $1 in
is-active) if [ -f "$d/$u.starting" ]; then rm "$d/$u.starting"; echo activating; exit 3; fi
if [ -f "$d/$u.active" ]; then echo active; else echo inactive; exit 3; fi ;;
is-enabled) if [ -f "$d/$u.enabled" ]; then echo enabled; else echo disabled; exit 1; fi ;;
start) if PATH="$LAB_HOME/.local/bin:$PATH" "${u%.service}" config check >/dev/null 2>&1; then : > "$d/$u.active"; else rm -f "$d/$u.active"; exit 1; fi ;;
stop) rm -f "$d/$u.active" ;;
enable) [ ! -f "$d/refuse-enable" ] && : > "$d/$u.enabled" ;;
disable) rm -f "$d/$u.enabled" ;;
*) exit 2 ;;
esac
"#;
    const AGENT: &str = r#"#!/bin/sh
case "$*" in
--version) echo "Lab Agent v1.2.3 (lab)" ;;
"config check") grep -q '^model: good' "$HOME/.labagent/config.yaml" ;;
*) exit 2 ;;
esac
"#;
    const CLI: &str = "#!/bin/sh\necho \"labcli $(cat \"$LAB_STATE/npm-version\")\"\n";
    const NPM: &str = r#"#!/bin/sh
case $1 in
ls) echo "+-- @lab/labcli@$(cat "$LAB_STATE/npm-version")" ;;
prefix) echo "$LAB_STATE" ;;
install) [ ! -f "$LAB_STATE/npm-offline" ] || exit 1; for a; do case $a in @lab/labcli@*) echo "${a##*@}" > "$LAB_STATE/npm-version" ;; esac; done ;;
esac
"#;
    const FULL_DISK: &str = "#!/bin/sh\necho 'Filesystem 1024-blocks Used Available Capacity Mounted on'\necho '/dev/lab 1000000 900000 100000 90% /'\n";

    impl Lab {
        /// None where the scripts' tools are missing or the tests run as root.
        fn new(case: &str) -> Option<Lab> {
            let needs =
                "command -v tar sha256sum timeout cmp readlink du df && [ \"$(id -u)\" != 0 ]";
            let ready = Command::new("sh")
                .args(["-c", needs])
                .output()
                .is_ok_and(|output| output.status.success());
            if !ready {
                return None;
            }
            let root =
                std::env::temp_dir().join(format!("farseed-rp-{}-{case}", std::process::id()));
            let _ = fs::remove_dir_all(&root);
            let lab = Lab { root };
            for directory in [
                "home/.labagent/skills",
                "home/.local/bin",
                "home/.labcli",
                "stub",
                "state",
            ] {
                fs::create_dir_all(lab.path(directory)).unwrap();
            }
            lab.write("home/.labagent/config.yaml", "model: good\n");
            lab.write("home/.labagent/.env", "KEY=kept\n");
            lab.write("home/.labagent/skills/note.md", "a skill\n");
            lab.write("home/.labcli/config.toml", "model = \"good\"\n");
            lab.write("state/npm-version", "1.0.0\n");
            lab.write("state/labagent.service.active", "");
            lab.write("state/labagent.service.enabled", "");
            lab.script("home/.local/bin/labagent", AGENT);
            for (stub, text) in [
                ("getent", GETENT),
                ("systemctl", SYSTEMCTL),
                ("labcli", CLI),
                ("npm", NPM),
                ("sha256sum", SHA256SUM),
            ] {
                lab.script(&format!("stub/{stub}"), text);
            }
            Some(lab)
        }

        fn path(&self, relative: &str) -> PathBuf {
            self.root.join(relative)
        }

        fn write(&self, relative: &str, text: &str) {
            fs::write(self.path(relative), text).unwrap();
        }

        fn script(&self, relative: &str, text: &str) {
            self.write(relative, text);
            fs::set_permissions(self.path(relative), fs::Permissions::from_mode(0o755)).unwrap();
        }

        fn text(&self, relative: &str) -> String {
            fs::read_to_string(self.path(relative)).unwrap()
        }

        fn has(&self, relative: &str) -> bool {
            self.path(relative).exists()
        }

        fn archive(&self, point: u8, tool: &str) -> PathBuf {
            self.path("home/.farseed/restore-points")
                .join(name(point))
                .join(format!("{tool}.tar"))
        }

        /// The labs of the shipped recipes use Hermes, which keeps its program in its own folder.
        fn hermes(case: &str) -> Option<Lab> {
            let lab = Lab::new(case)?;
            fs::remove_dir_all(lab.path("home/.labagent")).unwrap();
            for directory in [
                "hermes-agent",
                "tools/python",
                "cache/uv",
                "workspace/.hermes/tools",
            ] {
                fs::create_dir_all(lab.path("home/.hermes").join(directory)).unwrap();
            }
            lab.write("home/.hermes/config.yaml", "model: good\n");
            lab.write("home/.hermes/workspace/.hermes/tools/own.txt", "own work\n");
            lab.write(
                "home/.hermes/tools/python/python3",
                &"program ".repeat(40_000),
            );
            lab.write("home/.hermes/hermes-agent/update.lock", "");
            lab.write("home/.hermes/hermes-agent/agent.py", "shipped\n");
            lab.program("1.0.0");
            lab.script(
                "home/.local/bin/hermes",
                "#!/bin/sh\nexec \"$HOME/.hermes/hermes-agent/run\" \"$@\"\n",
            );
            lab.write("state/hermes.service.active", "");
            lab.write("state/hermes.service.enabled", "");
            Some(lab)
        }

        /// An update as the installer makes it: the new file replaces the old one.
        fn program(&self, version: &str) {
            let text = AGENT
                .replace("1.2.3", version)
                .replace(".labagent", ".hermes");
            self.script("home/.hermes/hermes-agent/new", &text);
            let to = self.path("home/.hermes/hermes-agent/run");
            fs::rename(self.path("home/.hermes/hermes-agent/new"), to).unwrap();
        }

        fn tools(&self) -> Vec<Tool> {
            if !self.has("home/.labagent") {
                let id = if self.has("home/.local/bin/t3") {
                    "t3code"
                } else {
                    "hermes"
                };
                return shipped().into_iter().filter(|tool| tool.id == id).collect();
            }
            vec![agent(), tool("labcli", &["~/.labcli/"], None, None)]
        }

        fn members(&self, point: u8, tool: &str) -> String {
            let mut list = Command::new("tar");
            let output = list.arg("-tf").arg(self.archive(point, tool)).output();
            String::from_utf8(output.unwrap().stdout).unwrap()
        }

        fn run(&self, step: &Step) -> Outcome {
            let command = step.command().unwrap();
            let unfilled = |word: &str| {
                word.len() > 3
                    && word
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            };
            assert!(
                !command.split('@').any(unfilled),
                "a word of the script was not filled in"
            );
            let path = format!(
                "{}:{}",
                self.path("stub").display(),
                std::env::var("PATH").unwrap()
            );
            let output = Command::new("sh")
                .args(["-c", &command])
                .env("PATH", path)
                .env("HOME", self.path("home"))
                .env("LAB_HOME", self.path("home"))
                .env("LAB_STATE", self.path("state"))
                .env_remove("SUDO_USER")
                .output()
                .unwrap();
            let exit = output.status.code().map_or(137, |code| code as u32);
            let stdout = String::from_utf8_lossy(&output.stdout);
            let outcome = step.outcome(exit, &stdout);
            // A completed step always reads: the output shows which line did not.
            assert!(
                exit != 0 || !matches!(outcome, Outcome::Failed { .. }),
                "{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            outcome
        }

        fn snapshot(&self, number: u8) -> Manifest {
            let step = Step::Snapshot {
                name: name(number),
                tools: self.tools(),
            };
            let Outcome::Saved {
                verified: true,
                listing,
                ..
            } = self.run(&step)
            else {
                panic!("the snapshot is saved and verified");
            };
            listing.point(&name(number)).unwrap().manifest.clone()
        }

        fn restore(&self, point: &Manifest, safety: u8, resume: Option<Manifest>) -> Outcome {
            self.run(&Step::Restore {
                name: point.name.clone(),
                safety: name(safety),
                point: point.clone(),
                tools: self.tools(),
                resume: resume.map(Box::new),
            })
        }

        fn listing(&self) -> Listing {
            self.run(&Step::List).listing().unwrap().clone()
        }

        /// What `break-config` and `break-binary` leave in the lab, plus a file an edit added.
        fn break_agent(&self) {
            self.write("home/.labagent/config.yaml", "model: invalid\n");
            self.write("home/.labagent/added-later", "new\n");
            fs::remove_file(self.path("home/.local/bin/labagent")).unwrap();
            fs::remove_file(self.path("state/labagent.service.active")).unwrap();
        }

        fn assert_good(&self) {
            assert_eq!(self.text("home/.labagent/config.yaml"), "model: good\n");
            assert_eq!(self.text("home/.labagent/.env"), "KEY=kept\n");
            assert_eq!(self.text("home/.local/bin/labagent"), AGENT);
            assert!(!self.has("home/.labagent/added-later"));
            assert!(self.has("state/labagent.service.active"));
        }

        fn assert_broken(&self) {
            assert_eq!(self.text("home/.labagent/config.yaml"), "model: invalid\n");
            assert!(self.has("home/.labagent/added-later"));
            assert!(!self.has("home/.local/bin/labagent"));
            assert!(!self.has("state/labagent.service.active"));
        }
    }

    impl Drop for Lab {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn sha256(path: &Path) -> String {
        hex::encode(Sha256::digest(fs::read(path).unwrap()))
    }

    #[test]
    fn a_snapshot_is_listed_verified_with_the_archives_own_hash() {
        let Some(lab) = Lab::new("snapshot") else {
            return;
        };
        assert_eq!(lab.listing().points, Vec::new());
        // A service that is just starting counts as the running one it is about to be.
        lab.write("state/labagent.service.starting", "");
        let saved = lab.snapshot(1);
        let listing = lab.listing();
        let point = listing.point(&name(1)).unwrap();
        assert!(point.verified && point.manifest == saved && listing.foreign == 0);
        let directory = lab.archive(1, "labagent").parent().unwrap().to_owned();
        let mode = fs::metadata(directory).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        let labagent = &saved.tools[0];
        assert_eq!(labagent.sha256, sha256(&lab.archive(1, "labagent")));
        assert_eq!(labagent.present, ["~/.labagent"]);
        assert_eq!(labagent.version.as_deref(), Some("Lab Agent v1.2.3 (lab)"));
        assert!(labagent.checks.iter().all(|check| check.passed) && labagent.checks.len() == 2);
        let unit = labagent.unit.as_ref().unwrap();
        assert!(unit.active && unit.enabled);
        assert_eq!(
            labagent.local_bin.as_ref().map(|bin| bin.included),
            Some(true)
        );
        let npm = saved.tools[1].npm.as_ref().unwrap();
        assert_eq!(npm.version.as_deref(), Some("1.0.0"));
        assert_eq!(saved.kind, Kind::Manual);
        // The name is taken now: a second attempt changes nothing and shows the point.
        let again = lab.run(&Step::Snapshot {
            name: name(1),
            tools: lab.tools(),
        });
        assert!(matches!(
            again,
            Outcome::Refused {
                reason: Refusal::Exists,
                listing: Some(_)
            }
        ));
    }

    #[test]
    fn a_rollback_restores_the_bytes_and_undo_returns_the_broken_state() {
        let Some(lab) = Lab::new("rollback") else {
            return;
        };
        let saved = lab.snapshot(1);
        let before = sha256(&lab.archive(1, "labagent"));
        lab.break_agent();
        let Outcome::Restored {
            verdict,
            checks,
            units,
            listing,
            ..
        } = lab.restore(&saved, 2, None)
        else {
            panic!("the rollback completes");
        };
        assert_eq!(verdict, Verdict::Verified);
        assert!(checks.iter().all(|check| check.passed && check.required));
        assert!(units[0].active && units[0].enabled);
        lab.assert_good();
        assert_eq!(sha256(&lab.archive(1, "labagent")), before);
        assert!(listing.interrupted.is_none() && listing.leftover == 0);
        // The pre-rollback point holds the broken state, and restoring it is the undo.
        let safety = listing.point(&name(2)).unwrap();
        assert!(safety.verified && safety.manifest.kind == Kind::PreRollback);
        let broken = &safety.manifest.tools[0];
        assert_eq!(
            broken.local_bin.as_ref().map(|bin| bin.present),
            Some(false)
        );
        assert!(broken.checks.iter().all(|check| !check.passed));
        let Outcome::Restored {
            verdict, checks, ..
        } = lab.restore(&safety.manifest, 3, None)
        else {
            panic!("the undo completes");
        };
        assert_eq!(verdict, Verdict::Verified);
        let mut labagent = checks.iter().filter(|check| check.tool == "labagent");
        assert!(labagent.all(|check| !check.passed && !check.required));
        lab.assert_broken();
    }

    #[test]
    fn a_point_shares_the_program_with_the_server_and_brings_its_own_version_back() {
        let Some(lab) = Lab::hermes("shared") else {
            return;
        };
        let verified = |point: &Manifest, safety: u8| {
            let outcome = lab.restore(point, safety, None);
            let Outcome::Restored {
                verdict: Verdict::Verified,
                listing,
                ..
            } = outcome
            else {
                panic!("the rollback completes: {outcome:?}");
            };
            listing.point(&name(safety)).unwrap().manifest.clone()
        };
        let program = "home/.hermes/hermes-agent/run";
        let first = lab.snapshot(1);
        assert!(
            first.tools[0].bytes < 100_000,
            "{} bytes",
            first.tools[0].bytes
        );
        // Hermes refuses to update while its lock has a second link.
        let links = |file: &str| {
            let path = lab.path("home/.hermes").join(file);
            fs::metadata(path).unwrap().nlink()
        };
        let shared = || {
            (
                links("hermes-agent/update.lock"),
                links("tools/python/python3"),
            )
        };
        assert_eq!(shared(), (1, 2));
        // A folder of the same name in the person's own work is data.
        let listed = lab.members(1, "hermes");
        assert!(
            listed.contains(".hermes/workspace/.hermes/tools/own.txt"),
            "{listed}"
        );
        assert!(!listed.contains(".hermes/tools/python"), "{listed}");

        // The copied scripts count too: a point that would leave too little room is not kept.
        let low = FULL_DISK.replace("#!/bin/sh\n", "#!/bin/sh\n[ -e \"$LAB_HOME\"/.farseed/restore-points/.staging-*/hermes.linked/.hermes ] || PATH=${PATH#*:} exec df \"$@\"\n");
        lab.script("stub/df", &low);
        let step = Step::Snapshot {
            name: name(9),
            tools: lab.tools(),
        };
        let outcome = lab.run(&step);
        assert!(
            matches!(
                outcome,
                Outcome::Refused {
                    reason: Refusal::LowDisk { .. },
                    ..
                }
            ),
            "{outcome:?}"
        );
        fs::remove_file(lab.path("stub/df")).unwrap();
        assert_eq!(lab.listing().points.len(), 1);

        // Without its program folders, as an earlier build reads it, the point changes nothing.
        let folders = lab.archive(1, "hermes").with_extension("linked");
        let aside = lab.path("aside");
        fs::rename(&folders, &aside).unwrap();
        let refused = lab.restore(&first, 2, None);
        assert!(matches!(
            refused,
            Outcome::Refused {
                reason: Refusal::Corrupt,
                ..
            }
        ));
        fs::rename(&aside, &folders).unwrap();

        // An edit of the program's own script in place stays out of the point.
        let script = "home/.hermes/hermes-agent/agent.py";
        lab.write(script, "edited\n");
        // An update and a change after the point: going back brings both back, and so does the undo.
        lab.program("2.0.0");
        lab.write("home/.hermes/config.yaml", "model: good again\n");
        let updated = verified(&first, 2);
        assert!(lab.text(program).contains("v1.0.0") && shared().0 == 1);
        assert_eq!(lab.text("home/.hermes/config.yaml"), "model: good\n");
        assert_eq!(lab.text(script), "shipped\n");
        verified(&updated, 3);
        assert_eq!(lab.text(script), "edited\n");
        assert!(lab.text(program).contains("v2.0.0"));
        assert_eq!(lab.text("home/.hermes/config.yaml"), "model: good again\n");

        // Going back to before the installation removes the tool, and the undo has all of it.
        let kept = lab.path("kept");
        fs::rename(lab.path("home/.hermes"), &kept).unwrap();
        fs::remove_file(lab.path("state/hermes.service.active")).unwrap();
        lab.snapshot(4);
        let absent = lab.listing().point(&name(4)).unwrap().manifest.clone();
        fs::rename(&kept, lab.path("home/.hermes")).unwrap();
        lab.write("state/hermes.service.active", "");
        let installed = verified(&absent, 5);
        assert!(!lab.has("home/.hermes"));
        verified(&installed, 6);
        assert!(
            lab.text(program).contains("v2.0.0") && lab.has("home/.hermes/tools/python/python3")
        );
    }

    /// The connection of T3 Code to its account is no setting: one that was ended must stay ended,
    /// also with a point of an earlier build, which holds the sign-in.
    #[test]
    fn going_back_leaves_the_t3_code_connection_as_it_is_now() {
        let Some(lab) = Lab::new("sign-in") else {
            return;
        };
        fs::remove_dir_all(lab.path("home/.labagent")).unwrap();
        fs::create_dir_all(lab.path("home/.t3/userdata/secrets")).unwrap();
        let (sign_in, own) = (
            "home/.t3/userdata/secrets/cloud-cli-oauth-token.bin",
            "home/.t3/userdata/secrets/server-signing-key.bin",
        );
        let settings = "home/.t3/userdata/settings.json";
        lab.script("home/.local/bin/t3", "#!/bin/sh\necho 't3 v0.1.18'\n");
        lab.write(own, "key");
        lab.write(settings, "before");
        lab.write(sign_in, "first");
        let holding = lab.snapshot(1);
        fs::remove_file(lab.path(sign_in)).unwrap();
        let without = lab.snapshot(2);

        // Disconnected since: neither point connects it again. Then connected to another account.
        for (point, safety, now) in [
            (&holding, 3, None),
            (&without, 4, None),
            (&holding, 5, Some("second")),
            (&without, 6, Some("second")),
        ] {
            if let Some(text) = now {
                lab.write(sign_in, text);
            }
            lab.write(settings, "after");
            assert!(matches!(
                lab.restore(point, safety, None),
                Outcome::Restored {
                    verdict: Verdict::Verified,
                    ..
                }
            ));
            assert_eq!(
                (lab.text(settings), lab.text(own)),
                ("before".into(), "key".into())
            );
            assert_eq!(fs::read_to_string(lab.path(sign_in)).ok().as_deref(), now);
        }

        // Cut off after the swap and connected anew before the next try: the new connection stays.
        lab.write("state/die-at-reload", "");
        lab.write(sign_in, "first");
        lab.restore(&without, 7, None);
        fs::remove_file(lab.path("state/die-at-reload")).unwrap();
        lab.write(sign_in, "second");
        let safety = lab.listing().resumable(&name(2)).cloned();
        assert!(safety.is_some());
        lab.restore(&without, 7, safety);
        assert_eq!(lab.text(sign_in), "second");

        // One of two files cannot be copied: nothing is lost and the rollback does not count as done.
        let state = "home/.t3/userdata/secrets/cloud-state.bin";
        lab.write(state, "state");
        lab.script(
            "stub/cp",
            "#!/bin/sh\ncase \"$*\" in *cloud-state*) exit 1 ;; esac\nPATH=${PATH#*:} exec cp \"$@\"\n",
        );
        let reverted = |outcome: Outcome| {
            assert!(matches!(
                outcome,
                Outcome::Restored {
                    verdict: Verdict::Incomplete { reverted: true },
                    ..
                }
            ));
            assert_eq!(
                (lab.text(sign_in), lab.text(state)),
                ("second".into(), "state".into())
            );
        };
        reverted(lab.restore(&holding, 8, None));
        fs::remove_file(lab.path("stub/cp")).unwrap();

        // Back to before the installation, cut off after the swap, twice. The next try finds no T3
        // Code in the home; it fails, and what it puts back is still connected.
        let kept = lab.path("kept");
        fs::rename(lab.path("home/.t3"), &kept).unwrap();
        lab.snapshot(9);
        let absent = lab.listing().point(&name(9)).unwrap().manifest.clone();
        fs::rename(&kept, lab.path("home/.t3")).unwrap();
        lab.write("state/die-at-reload", "");
        let mut safety = None;
        for _ in 0..2 {
            let cut = lab.restore(&absent, 10, safety);
            assert!(matches!(cut, Outcome::Failed { .. }) && !lab.has("home/.t3/userdata"));
            safety = lab.listing().resumable(&name(9)).cloned();
        }
        fs::remove_file(lab.path("state/die-at-reload")).unwrap();
        lab.write("state/fail-reload-once", "");
        reverted(lab.restore(&absent, 10, safety));

        // A folder that the person keeps elsewhere and linked: its files are neither removed nor replaced.
        fs::rename(lab.path("home/.t3/userdata/secrets"), lab.path("aside")).unwrap();
        let link = lab.path("home/.t3/userdata/secrets");
        std::os::unix::fs::symlink(lab.path("aside"), link).unwrap();
        let linked = lab.snapshot(11);
        lab.write("aside/cloud-state.bin", "newer");
        let outcome = lab.restore(&linked, 12, None);
        assert!(matches!(
            outcome,
            Outcome::Restored {
                verdict: Verdict::Verified,
                ..
            }
        ));
        assert_eq!(lab.text(state), "newer");
    }

    #[test]
    fn a_safety_point_that_does_not_read_back_stops_the_rollback() {
        let Some(lab) = Lab::new("safety") else {
            return;
        };
        let good = lab.snapshot(1);
        lab.break_agent();
        lab.write("state/flip-hash", "");
        // The point to restore is hashed once and passes; the safety point is written, hashed,
        // and fails when it is read back, before any file is swapped.
        let outcome = lab.restore(&good, 2, None);
        let Outcome::Refused {
            reason: Refusal::WriteFailed,
            listing: Some(listing),
        } = outcome
        else {
            panic!("the rollback is refused: {outcome:?}");
        };
        assert_eq!(listing.points.len(), 1, "the unread safety point is gone");
        assert!(listing.interrupted.is_none() && listing.leftover == 0);
        lab.assert_broken();
        fs::remove_file(lab.path("state/flip-hash")).unwrap();
        assert!(matches!(
            lab.restore(&good, 3, None),
            Outcome::Restored {
                verdict: Verdict::Verified,
                ..
            }
        ));
        lab.assert_good();
    }

    #[test]
    fn a_corrupt_archive_refuses_and_changes_nothing() {
        let Some(lab) = Lab::new("corrupt") else {
            return;
        };
        let saved = lab.snapshot(1);
        lab.break_agent();
        let mut bytes = fs::read(lab.archive(1, "labagent")).unwrap();
        bytes[600] ^= 1;
        fs::write(lab.archive(1, "labagent"), bytes).unwrap();
        let Outcome::Refused {
            reason: Refusal::Corrupt,
            listing: Some(listing),
        } = lab.restore(&saved, 2, None)
        else {
            panic!("a changed archive refuses");
        };
        assert_eq!(listing.points.len(), 1);
        lab.assert_broken();
        let missing = lab.restore(&manifest(&name(9)), 2, None);
        assert!(matches!(
            missing,
            Outcome::Refused {
                reason: Refusal::NoPoint,
                ..
            }
        ));
    }

    #[test]
    fn a_matching_hash_for_an_unreadable_archive_does_not_start_a_rollback() {
        let Some(lab) = Lab::new("invalid-tar") else {
            return;
        };
        let mut saved = lab.snapshot(1);
        let archive = lab.archive(1, "labagent");
        fs::write(&archive, b"not a tar archive").unwrap();
        saved.tools[0].sha256 = sha256(&archive);
        lab.break_agent();
        assert!(matches!(
            lab.restore(&saved, 2, None),
            Outcome::Refused {
                reason: Refusal::Corrupt,
                ..
            }
        ));
        assert!(!lab.archive(2, "labagent").exists());
        lab.assert_broken();
    }

    #[test]
    fn a_linked_settings_root_cannot_be_saved_as_verified() {
        let Some(lab) = Lab::new("linked-settings") else {
            return;
        };
        fs::rename(lab.path("home/.labagent"), lab.path("settings")).unwrap();
        std::os::unix::fs::symlink(lab.path("settings"), lab.path("home/.labagent")).unwrap();
        let step = Step::Snapshot {
            name: name(1),
            tools: lab.tools(),
        };
        assert!(matches!(
            lab.run(&step),
            Outcome::Refused {
                reason: Refusal::LinkedPath,
                ..
            }
        ));
        assert!(!lab.archive(1, "labagent").exists());
    }

    #[test]
    fn a_unit_that_cannot_be_enabled_prevents_a_verified_rollback() {
        let Some(lab) = Lab::new("enable") else {
            return;
        };
        let saved = lab.snapshot(1);
        fs::remove_file(lab.path("state/labagent.service.enabled")).unwrap();
        lab.write("state/refuse-enable", "");
        assert!(matches!(
            lab.restore(&saved, 2, None),
            Outcome::Restored {
                verdict: Verdict::Incomplete { reverted: true },
                ..
            }
        ));
        assert!(!lab.has("state/labagent.service.enabled"));
    }

    #[test]
    fn prune_keeps_the_newest_and_leaves_foreign_entries() {
        let Some(lab) = Lab::new("prune") else {
            return;
        };
        for number in 1..=7 {
            lab.snapshot(number);
        }
        let base = lab.path("home/.farseed/restore-points");
        fs::create_dir(base.join("my-notes")).unwrap();
        fs::write(base.join("my-notes/keep.txt"), "mine").unwrap();
        // A directory with a point's name but no manifest is not one of ours either.
        fs::create_dir(base.join(name(0))).unwrap();
        fs::create_dir(base.join(format!(".staging-{}", name(8)))).unwrap();
        let Outcome::Pruned { removed, listing } = lab.run(&Step::Prune { keep: KEEP }) else {
            panic!("the prune completes");
        };
        assert_eq!(removed, [name(1), name(2)]);
        let kept: Vec<&str> = listing
            .points
            .iter()
            .map(|point| point.manifest.name.as_str())
            .collect();
        assert_eq!(kept, [name(7), name(6), name(5), name(4), name(3)]);
        assert_eq!((listing.foreign, listing.leftover), (2, 1));
        assert!(base.join("my-notes/keep.txt").exists() && base.join(name(0)).exists());
    }

    #[test]
    fn a_tool_that_writes_during_the_copy_does_not_stop_it_and_a_failed_copy_does() {
        let Some(lab) = Lab::new("busy") else {
            return;
        };
        let tar = |code| {
            let text = "#!/bin/sh\nPATH=${PATH#*:}\ntar \"$@\" || exit\ncase $1 in -cpf) echo 'tar: x: file changed as we read it' >&2; exit CODE ;; esac\n";
            lab.script("stub/tar", &text.replace("CODE", code));
        };
        tar("1");
        let saved = lab.snapshot(1);
        lab.break_agent();
        assert!(matches!(
            lab.restore(&saved, 2, None),
            Outcome::Restored { .. }
        ));
        lab.assert_good();
        tar("2");
        let step = Step::Snapshot {
            name: name(3),
            tools: lab.tools(),
        };
        assert!(matches!(lab.run(&step), Outcome::Refused { .. }));
    }

    #[test]
    fn a_file_that_shrinks_during_the_copy_is_copied_again_and_never_saved_with_zeros() {
        let Some(lab) = Lab::new("shrink") else {
            return;
        };
        // The real tar; its own checkpoint cuts the file short while tar is reading it.
        lab.script(
            "stub/tar",
            r#"#!/bin/sh
PATH=${PATH#*:}
b=$LAB_HOME/.labagent/big
case "$1 $*" in "-cpf "*.labagent*) ;; *) exec tar "$@" ;; esac
echo copy >>"$LAB_STATE/copies"
[ -f "$LAB_STATE/shrink" ] || exec tar "$@"
[ "$(cat "$LAB_STATE/shrink")" = always ] || rm "$LAB_STATE/shrink"
head -c 4000000 /dev/zero | tr '\0' x >"$b"
exec tar "$@" --checkpoint=10 --checkpoint-action=exec="truncate -s 1000 '$b'"
"#,
        );
        lab.write("state/shrink", "once");
        let saved = lab.snapshot(1);
        lab.break_agent();
        assert!(matches!(
            lab.restore(&saved, 2, None),
            Outcome::Restored { .. }
        ));
        assert!(
            lab.text("home/.labagent/big") == "x".repeat(1000),
            "filled up with zeros"
        );
        lab.write("state/shrink", "always");
        lab.write("state/copies", "");
        let step = Step::Snapshot {
            name: name(3),
            tools: lab.tools(),
        };
        assert!(matches!(lab.run(&step), Outcome::Refused { .. }));
        assert_eq!(lab.text("state/copies").lines().count(), 3);
        assert!(!lab.archive(3, "labagent").exists());
    }

    #[test]
    fn a_full_disk_refuses_the_snapshot_and_writes_nothing() {
        let Some(lab) = Lab::new("disk") else {
            return;
        };
        let saved = lab.snapshot(1);
        lab.script("stub/df", FULL_DISK);
        let step = Step::Snapshot {
            name: name(2),
            tools: lab.tools(),
        };
        let Outcome::Refused {
            reason: Refusal::LowDisk { free_kib, need_kib },
            listing: Some(listing),
        } = lab.run(&step)
        else {
            panic!("a full disk refuses");
        };
        assert!(free_kib == 100_000 && need_kib > 0);
        assert_eq!(
            (listing.points.len(), listing.leftover, listing.free_kib),
            (1, 0, 100_000)
        );
        // The same holds for the safety point a rollback saves first.
        lab.break_agent();
        assert!(matches!(
            lab.restore(&saved, 3, None),
            Outcome::Refused {
                reason: Refusal::LowDisk { .. },
                ..
            }
        ));
        lab.assert_broken();
    }

    #[test]
    fn an_interrupted_restore_is_listed_and_converges_on_its_safety_point() {
        let Some(lab) = Lab::new("interrupted") else {
            return;
        };
        let saved = lab.snapshot(1);
        lab.break_agent();
        // The step dies after the paths were swapped, before units and checks.
        lab.write("state/die-at-reload", "");
        assert!(matches!(
            lab.restore(&saved, 2, None),
            Outcome::Failed { .. }
        ));
        let listing = lab.listing();
        assert_eq!(
            listing.interrupted,
            Some(Interrupted {
                point: name(1),
                safety: name(2),
                phase: Phase::Swapping
            })
        );
        assert_eq!(listing.leftover, 1);
        assert!(listing.resumable(&name(3)).is_none());
        let safety = listing.resumable(&name(1)).unwrap().clone();
        assert_eq!(safety.name, name(2));
        fs::remove_file(lab.path("state/die-at-reload")).unwrap();
        // The second run reuses the safety point, so undo still means the state before the first.
        let Outcome::Restored {
            verdict, listing, ..
        } = lab.restore(&saved, 2, Some(safety.clone()))
        else {
            panic!("the second restore completes");
        };
        assert_eq!(verdict, Verdict::Verified);
        lab.assert_good();
        assert!(listing.interrupted.is_none() && listing.leftover == 0);
        assert_eq!(listing.points.len(), 2);
        assert!(matches!(
            lab.restore(&safety, 3, None),
            Outcome::Restored {
                verdict: Verdict::Verified,
                ..
            }
        ));
        lab.assert_broken();
    }

    #[test]
    fn a_failed_check_puts_the_current_state_back_and_npm_is_reinstalled() {
        let Some(lab) = Lab::new("revert") else {
            return;
        };
        let saved = lab.snapshot(1);
        // An upgrade moved the npm tool on and rewrote its settings: the rollback reinstalls.
        lab.write("state/npm-version", "2.0.0\n");
        lab.write("home/.labcli/config.toml", "model = \"newer\"\n");
        let Outcome::Restored { verdict, npm, .. } = lab.restore(&saved, 2, None) else {
            panic!("the rollback completes");
        };
        assert_eq!(verdict, Verdict::Verified);
        assert_eq!(npm.len(), 1);
        assert!(npm[0].installed && npm[0].package == "@lab/labcli" && npm[0].version == "1.0.0");
        assert_eq!(lab.text("state/npm-version"), "1.0.0\n");
        assert_eq!(lab.text("home/.labcli/config.toml"), "model = \"good\"\n");
        // A reinstall that fails is reported, and the rest stands.
        lab.write("state/npm-version", "2.0.0\n");
        lab.write("state/npm-offline", "");
        let Outcome::Restored { verdict, npm, .. } = lab.restore(&saved, 3, None) else {
            panic!("the rollback completes");
        };
        assert_eq!(verdict, Verdict::Partial);
        assert!(!npm[0].installed);
        // A tool that no longer passes its check fails the rollback: the state from before it
        // comes back, once.
        lab.write("home/.labcli/config.toml", "model = \"newest\"\n");
        fs::remove_file(lab.path("stub/labcli")).unwrap();
        let Outcome::Restored {
            verdict,
            checks,
            listing,
            ..
        } = lab.restore(&saved, 4, None)
        else {
            panic!("the rollback completes");
        };
        assert_eq!(verdict, Verdict::Incomplete { reverted: true });
        assert!(
            checks
                .iter()
                .any(|check| check.tool == "labcli" && check.required && !check.passed)
        );
        assert_eq!(lab.text("home/.labcli/config.toml"), "model = \"newest\"\n");
        assert!(listing.interrupted.is_none() && listing.leftover == 0);
    }
}
