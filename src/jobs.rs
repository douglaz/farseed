//! Installed-system job records and their advisory evidence (`STA-20`, `STA-20a`, `STA-21`).

use serde::{Deserialize, Serialize};

pub const DIRECTORY: &str = "/var/lib/tau-web/jobs";
pub const BOOT_ID: &str = "/proc/sys/kernel/random/boot_id";

pub const BACKGROUND_STATUS: &str = "still running after 5 minutes; it continues in the background";

// sshd runs the launch as one $SHELL -c argument. Linux MAX_ARG_STRLEN is
// 32 × PAGE_SIZE: 131072 bytes at 4 KiB pages, including the terminating NUL.
// The composed text may therefore be at most 131071 bytes.
pub const MAX_LAUNCH_BYTES: usize = 131071;

pub fn launch_fits(bytes: usize) -> bool {
    bytes <= MAX_LAUNCH_BYTES
}

/// Job identities always have 48 ASCII bytes, so this is exact before an intent exists.
pub fn launch_size(machine: &str, command: &[u8]) -> usize {
    launch(
        "000000000000000000000000000000000000000000000000",
        machine,
        command,
    )
    .len()
}

pub fn valid_id(id: &str) -> bool {
    id.len() == 48
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn octal(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("\\0{b:03o}")).collect()
}

/// All inserted command and machine bytes are octal printf operands, never shell syntax.
/// The same text is sent by both browser builds. Existing job records are never changed;
/// the parent jobs directory is restricted to mode 0700.
pub fn launch(id: &str, machine: &str, command: &[u8]) -> String {
    launch_input(id, machine, command, false, false, READ)
}

pub const READ: &str = include_str!("jobs/read.sh");

/// The reader in the launches of 1.0.0, which gave every output whole.
pub fn read_1_0() -> String {
    let (before, rest) = READ
        .split_once("# An output over")
        .expect("the reader shortens an output");
    let (_, after) = rest
        .split_once("# Count exact bytes")
        .expect("the reader's output function ends");
    format!("{before}# Count exact bytes{after}").replace("$(output ", "$(bytes ")
}

fn launch_input(
    id: &str,
    machine: &str,
    command: &[u8],
    input: bool,
    fenced: bool,
    read: &str,
) -> String {
    assert!(valid_id(id));
    // Async shells can reset fd 0 to /dev/null. Carry SSH stdin on fd 3 through
    // the detached wrappers and restore it only in the command child.
    let command_runner = if input {
        include_str!("jobs/command.sh").replace(
            "exec sh \"$d/command\"",
            "exec 0<&3 3<&- || exit 1\n    exec sh \"$d/command\"",
        )
    } else {
        include_str!("jobs/command.sh").into()
    };
    let (attach_input, release_input) = if input {
        ("exec 3<&0 || exit 1\n", "exec 3<&-\n")
    } else {
        ("", "")
    };
    let runner =
        include_str!("jobs/runner.sh").replace("@COMMAND_RUNNER@", &quote(&command_runner));
    let runner = quote(&if fenced {
        // Collection can claim a job that has yet to publish its ready record.
        runner.replace(
            ": > \"$d/go\"",
            "ln -s run \"$d/decision\" || exit 1\n: > \"$d/go\"",
        )
    } else {
        runner
    });
    format!(
        "# tau-web job launch {id}\numask 077\nmkdir -p {DIRECTORY} || exit 1\nchmod 700 {DIRECTORY} || exit 1\nd={DIRECTORY}/{id}\nmkdir \"$d\" || {{ printf '%s\\n' \"refusing existing or unavailable job directory: $d\" >&2; exit 1; }}\nprintf '%b' '{}' > \"$d/command\" || exit 1\nprintf '%b' '{}' > \"$d/machine\" || exit 1\ncat {BOOT_ID} > \"$d/boot\" || exit 1\n: > \"$d/stdout\"\n: > \"$d/stderr\"\n{attach_input}setsid sh -c {runner} sh \"$d\" </dev/null >/dev/null 2> \"$d/runner-stderr\" &\nlauncher=$!\n{release_input}startup_passes=0\nwhile [ ! -f \"$d/ready\" ]; do\n    kill -0 \"$launcher\" 2>/dev/null || {{ [ -f \"$d/ready\" ] && break; cat \"$d/runner-stderr\" >&2; exit 1; }}\n    startup_passes=$((startup_passes + 1))\n    [ \"$startup_passes\" -lt 3000 ] || exit 1\n    # GNU coreutils (Arch) and busybox (Alpine) accept fractional sleep.\n    sleep 0.05\ndone\nwait_job=true\n{}",
        octal(command),
        octal(machine.as_bytes()),
        read
    )
}

/// A read only: neither launch text nor the command bytes are in a collection exec.
pub fn collect(id: &str) -> String {
    assert!(valid_id(id));
    format!("# tau-web job read {id}\nd={DIRECTORY}/{id}\nwait_job=true\n{READ}")
}

/// The immutable machine record selects the privilege route for launch and every read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Elevation {
    #[serde(rename = "none")]
    None,
    #[serde(rename = "sudo -n")]
    SudoNoninteractive,
}

fn elevated(script: String, elevation: Elevation) -> String {
    match elevation {
        Elevation::None => script,
        Elevation::SudoNoninteractive => format!(
            "sudo -n sh -c {} || {{ status=$?; printf '%s\\n' 'sudo -n elevation or job wrapper failed; outcome unresolved' >&2; exit \"$status\"; }}",
            quote(&script)
        ),
    }
}

/// A fixed read's text, run by `sh` whatever the login shell is.
pub fn fixed_read(script: &str, elevation: Elevation) -> String {
    match elevation {
        Elevation::None => format!("sh -c {}", quote(script)),
        Elevation::SudoNoninteractive => format!("sudo -n sh -c {}", quote(script)),
    }
}

pub fn launch_with_elevation(
    id: &str,
    machine: &str,
    command: &[u8],
    elevation: Elevation,
) -> String {
    elevated(launch(id, machine, command), elevation)
}

pub fn launch_with_input(
    id: &str,
    machine: &str,
    command: &[u8],
    elevation: Elevation,
    input: bool,
) -> String {
    elevated(
        launch_input(id, machine, command, input, false, READ),
        elevation,
    )
}

/// Either text of a launch: this build's, or the one of 1.0.0.
#[cfg(test)]
pub type LaunchText = fn(&str, &str, &[u8], Elevation, bool) -> String;

/// The same launch as a build before the shortened output prepared it. One that was saved and not
/// sent yet goes out with the bytes that were saved.
pub fn launch_with_input_1_0(
    id: &str,
    machine: &str,
    command: &[u8],
    elevation: Elevation,
    input: bool,
) -> String {
    elevated(
        launch_input(id, machine, command, input, false, &read_1_0()),
        elevation,
    )
}

pub fn launch_fixed(id: &str, machine: &str, command: &[u8], elevation: Elevation) -> String {
    elevated(
        launch_input(id, machine, command, false, true, READ),
        elevation,
    )
}

pub fn collect_fixed(id: &str, elevation: Elevation) -> String {
    let read = collect(id);
    // A successful claim prevents the detached runner from releasing its command.
    let read = read.replace(
        "wait_job=true\n",
        concat!(
            "if [ ! -f \"$d/ready\" ]; then\n",
            "    umask 077\n",
            "    mkdir -p \"$d\" || exit 1\n",
            "    ln -s cancel \"$d/decision\" 2>/dev/null || :\n",
            "fi\n",
            "if [ \"$(readlink \"$d/decision\")\" = cancel ]; then\n",
            "    printf '{\"kind\":\"missing\"}\\n'\n",
            "    exit 0\n",
            "fi\n",
            "[ -f \"$d/ready\" ] || exit 1\n",
            "wait_job=true\n",
        ),
    );
    elevated(read, elevation)
}

/// A private, synchronous harness read job. Only path bytes are inserted as octal data.
#[cfg(target_arch = "wasm32")]
pub(crate) fn file_read(path: &str, elevation: Elevation) -> String {
    file_read_with_confinement(path, elevation, false)
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn file_read_with_confinement(
    path: &str,
    elevation: Elevation,
    confined: bool,
) -> String {
    let confinement = if confined {
        // Assert the generated path too, before it can be sent to the machine.
        let name = path
            .strip_prefix(crate::poc::files::DIRECTORY)
            .and_then(|rest| rest.strip_prefix('/'))
            .expect("confined file path");
        assert!(crate::poc::files::valid_name(name));
        "confined=true"
    } else {
        "confined=false"
    };
    elevated(
        include_str!("jobs/file-read.sh")
            .replace("@CONFINEMENT@", confinement)
            .replace("@PATH@", &octal(path.as_bytes())),
        elevation,
    )
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn file_list(elevation: Elevation) -> String {
    elevated(
        include_str!("jobs/file-list.sh").replace(
            "@DIRECTORY@",
            &octal(crate::poc::files::DIRECTORY.as_bytes()),
        ),
        elevation,
    )
}

pub fn collect_with_elevation(id: &str, elevation: Elevation) -> String {
    elevated(collect(id), elevation)
}

pub fn launch_size_with_elevation(machine: &str, command: &[u8], elevation: Elevation) -> usize {
    launch_with_elevation(
        "000000000000000000000000000000000000000000000000",
        machine,
        command,
        elevation,
    )
    .len()
}

/// Recompose the complete transmitted argument from the recorded intent and access authority.
pub fn launch_reconciles(
    job: &str,
    entry: &crate::harness::Entry,
    elevation: Elevation,
    input: bool,
    sent: &[u8],
) -> bool {
    valid_id(job)
        && [launch_with_input, launch_with_input_1_0]
            .iter()
            .any(|launch| {
                launch(job, &entry.machine, &entry.command, elevation, input).as_bytes() == sent
            })
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod elevation_tests;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Record {
    Missing,
    Incomplete {
        machine: Option<String>,
        command: Option<String>,
    },
    Background {
        machine: String,
        command: String,
        boot: String,
        current_boot: String,
        /// The command shell leads its process group; this PID is also its group ID.
        pid: u32,
        alive: bool,
        stdout: String,
        stderr: String,
    },
    Present {
        /// Machine and command are exact bytes, encoded as lowercase hex.
        machine: String,
        command: String,
        boot: String,
        current_boot: String,
        pid: u32,
        alive: bool,
        exit_status: Option<u32>,
        stdout: String,
        stderr: String,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Finished,
    Background,
    Running,
    Ended,
    Missing,
    OtherMachine,
    Incomplete,
}

impl Record {
    pub fn validate(&self) -> Result<(), String> {
        if let Self::Incomplete { machine, command } = self {
            for value in machine.iter().chain(command.iter()) {
                if hex::decode(value).is_err() || value.to_ascii_lowercase() != *value {
                    return Err("incomplete record bytes are not lowercase hex".into());
                }
            }
        }
        if let Self::Present {
            machine,
            command,
            stdout,
            stderr,
            boot,
            current_boot,
            ..
        }
        | Self::Background {
            machine,
            command,
            stdout,
            stderr,
            boot,
            current_boot,
            ..
        } = self
        {
            for value in [machine, command, stdout, stderr] {
                if hex::decode(value).is_err() || value.to_ascii_lowercase() != *value {
                    return Err("job record bytes are not lowercase hex".into());
                }
            }
            if boot.is_empty()
                || current_boot.is_empty()
                || self.exit_status().is_some_and(|s| s > 128)
            {
                return Err("job record has invalid boot identity or exit code".into());
            }
        }
        if let Self::Background {
            boot,
            current_boot,
            pid,
            alive,
            ..
        } = self
            && (boot != current_boot || *pid == 0 || !alive)
        {
            return Err("background observation has no live command identity".into());
        }
        Ok(())
    }

    pub fn classify(&self, expected_machine: &str) -> State {
        match self {
            Self::Missing => State::Missing,
            Self::Incomplete { .. } => State::Incomplete,
            Self::Present { machine, .. } | Self::Background { machine, .. }
                if *machine != hex::encode(expected_machine) =>
            {
                State::OtherMachine
            }
            Self::Background { .. } => State::Background,
            Self::Present {
                exit_status: Some(_),
                ..
            } => State::Finished,
            Self::Present { pid: 0, .. } => State::Incomplete,
            Self::Present {
                boot,
                current_boot,
                alive: true,
                pid,
                ..
            } if boot == current_boot && *pid != 0 => State::Running,
            Self::Present { .. } => State::Ended,
        }
    }

    pub fn exit_status(&self) -> Option<u32> {
        match self {
            Self::Present { exit_status, .. } => *exit_status,
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub call: u64,
    pub job: String,
    pub record: Record,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "agreement", rename_all = "snake_case")]
pub enum Comparison {
    AdvisoryMatch,
    Finding { journal: String, received: String },
    NoRecord,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub number: Option<u64>,
    #[serde(flatten)]
    pub evidence: Evidence,
    pub state: State,
    #[serde(flatten)]
    pub comparison: Comparison,
    pub stdout: String,
    pub stderr: String,
    pub exit_status: Option<u32>,
}

/// Channel deliveries accumulated by the transport; the decision is shared on every target.
#[derive(Default)]
pub struct ReadDelivery {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub status: Option<u32>,
    pub closed: bool,
    stderr_capped: bool,
}

pub const WRAPPER_STDERR_LIMIT: usize = 2048;

/// Two shortened outputs and the longest command, as hex, stay under half of this.
pub const RECORD_LIMIT: usize = 4 * 1024 * 1024;

impl ReadDelivery {
    /// The reader shortens what it sends. Only a launch of an earlier build, or a server that sends
    /// something else, gets past the limit; the next read of that job is a short one.
    pub fn data(&mut self, bytes: &[u8]) -> Result<(), String> {
        if self.stdout.len() + bytes.len() > RECORD_LIMIT {
            return Err("job read returned more than a job record can hold".into());
        }
        self.stdout.extend_from_slice(bytes);
        Ok(())
    }

    pub fn extended_data(&mut self, bytes: &[u8]) {
        let remaining = WRAPPER_STDERR_LIMIT.saturating_sub(self.stderr.len());
        self.stderr_capped |= bytes.len() > remaining;
        self.stderr
            .extend_from_slice(&bytes[..bytes.len().min(remaining)]);
    }

    pub fn record(self) -> Result<Record, String> {
        if self.status != Some(0) {
            let mut stderr = self.stderr.as_slice();
            if self.stderr_capped
                && let Some(chunk) = stderr.utf8_chunks().last()
                && !chunk.invalid().is_empty()
                && std::str::from_utf8(chunk.invalid()).is_err_and(|e| e.error_len().is_none())
            {
                // A cap-split code point must not become a replacement character before
                // the marker: publication needs the retained held-value prefix intact.
                stderr = &stderr[..stderr.len() - chunk.invalid().len()];
            }
            return Err(format!(
                "job read ended without a complete record (wrapper status {:?} is not a command status): {}{}",
                self.status,
                String::from_utf8_lossy(stderr),
                if self.stderr_capped { "…" } else { "" }
            ));
        }
        if !self.closed {
            return Err("job read stream ended before channel close".into());
        }
        let record: Record = serde_json::from_slice(&self.stdout)
            .map_err(|_| "job read returned a malformed record")?;
        record.validate()?;
        Ok(record)
    }
}

/// A read can be reported even when its evidence append fails; it has no journal number.
pub fn uncommitted(evidence: &Evidence, machine: &str, command: &str) -> Report {
    let mut report = evidence.report(0, machine, command);
    report.number = None;
    report
}

/// A stale continuation can still carry truthful outcome/accounting information.
pub(crate) fn historical(value: &mut serde_json::Value, why: &str) {
    match value {
        serde_json::Value::Object(fields) => {
            if fields.contains_key("call") || fields.contains_key("done") {
                fields.remove("done");
                fields.insert("historical".into(), true.into());
                fields.insert("actionable".into(), false.into());
                fields.insert("refused".into(), why.into());
            }
            for nested in fields.values_mut() {
                historical(nested, why);
            }
        }
        serde_json::Value::Array(values) => values.iter_mut().for_each(|v| historical(v, why)),
        _ => {}
    }
}

pub fn unresolved(call: u64, why: &str, evidence: Option<&Report>) -> serde_json::Value {
    let mut response = serde_json::json!({"unresolved":true,"call":call,"why":why});
    if let Some(evidence) = evidence {
        response["job_record"] = serde_json::to_value(evidence).expect("report serialization");
    }
    response
}

impl Evidence {
    pub fn report(&self, number: u64, machine: &str, command: &str) -> Report {
        let (comparison, stdout, stderr, exit_status) = match &self.record {
            Record::Missing => (Comparison::NoRecord, String::new(), String::new(), None),
            Record::Incomplete {
                command: received, ..
            } => (
                match received {
                    None => Comparison::NoRecord,
                    Some(received) if received == command => Comparison::AdvisoryMatch,
                    Some(received) => Comparison::Finding {
                        journal: command.into(),
                        received: received.clone(),
                    },
                },
                String::new(),
                String::new(),
                None,
            ),
            Record::Present {
                command: received,
                stdout,
                stderr,
                ..
            }
            | Record::Background {
                command: received,
                stdout,
                stderr,
                ..
            } => (
                if command == received {
                    Comparison::AdvisoryMatch
                } else {
                    Comparison::Finding {
                        journal: command.into(),
                        received: received.clone(),
                    }
                },
                String::from_utf8_lossy(&hex::decode(stdout).expect("validated output"))
                    .into_owned(),
                String::from_utf8_lossy(&hex::decode(stderr).expect("validated output"))
                    .into_owned(),
                self.record.exit_status(),
            ),
        };
        Report {
            number: Some(number),
            evidence: self.clone(),
            state: self.record.classify(machine),
            comparison,
            stdout,
            stderr,
            exit_status,
        }
    }
}

impl Report {
    pub fn settles_call(&self) -> bool {
        self.number.is_some() && matches!(self.state, State::Finished | State::Background)
    }

    pub fn background_outcome(&self) -> serde_json::Value {
        let directory = format!("{DIRECTORY}/{}", self.evidence.job);
        let pid = match self.evidence.record {
            Record::Background { pid, .. } => pid,
            _ => unreachable!("background outcome requires background evidence"),
        };
        serde_json::json!({
            "call":self.evidence.call, "job":self.evidence.job,
            "outcome":"still_running", "status":BACKGROUND_STATUS,
            "background":{
                "pid":pid, "process_group":pid, "directory":directory,
                "stdout":format!("{directory}/stdout"),
                "stderr":format!("{directory}/stderr"),
                "exit":format!("{directory}/exit"),
                "result":format!("{directory}/result"),
                "result_format":"exit <status> or signal_or_high_exit <raw wait status>; above 128 is not an ordinary exit code",
            },
            "stdout":self.stdout, "stderr":self.stderr,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_size_boundary_and_exact_composition() {
        assert!(launch_fits(131071));
        assert!(!launch_fits(131072));
        for machine in ["fixture", "machine with 'quotes' and 日本語"] {
            let base = launch_size(machine, b"");
            let longest = vec![b'x'; (MAX_LAUNCH_BYTES - base) / 5];
            let size = launch_size(machine, &longest);
            assert_eq!(size, launch(&"a".repeat(48), machine, &longest).len());
            assert!(launch_fits(size));
            let mut larger = longest;
            larger.push(b'x');
            assert_eq!(launch_size(machine, &larger), size + 5);
            assert!(!launch_fits(launch_size(machine, &larger)));
            let bytes = b"'\n\xff";
            assert_eq!(launch_size(machine, bytes), base + 5 * bytes.len());
            assert_eq!(
                launch_size(machine, bytes),
                launch(&"b".repeat(48), machine, bytes).len()
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn launch_argument_limit_matches_kernel() {
        use std::process::Command;

        assert!(
            Command::new("sh")
                .args(["-c", "exit 0", "sh", &"x".repeat(MAX_LAUNCH_BYTES)])
                .status()
                .unwrap()
                .success()
        );
        let error = Command::new("sh")
            .args(["-c", "exit 0", "sh", &"x".repeat(MAX_LAUNCH_BYTES + 1)])
            .status()
            .unwrap_err();
        assert_eq!(error.raw_os_error(), Some(7));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn fixed_collection_fences_a_launch_before_its_record_is_ready() {
        use std::{fs, process::Command};

        let root = std::env::temp_dir().join(format!("farseed-start-fence-{}", std::process::id()));
        let id = "f".repeat(48);
        let run = |script: String| {
            Command::new("sh")
                .args(["-c", &script.replace(DIRECTORY, root.to_str().unwrap())])
                .output()
                .unwrap()
        };
        for existing in [false, true] {
            let job = root.join(&id);
            if existing {
                fs::create_dir_all(&job).unwrap();
            }
            let collect = || run(collect_fixed(&id, Elevation::None));
            let output = collect();
            assert!(output.status.success());
            assert_eq!(
                serde_json::from_slice::<Record>(&output.stdout).unwrap(),
                Record::Missing
            );
            if existing {
                // The observer won even though the launch had already reserved its directory.
                assert!(
                    fs::read_link(job.join("decision"))
                        .unwrap()
                        .ends_with("cancel")
                );
            }
            assert!(
                !run(launch_fixed(&id, "fixture", b"exit 0", Elevation::None))
                    .status
                    .success()
            );
            assert_eq!(
                serde_json::from_slice::<Record>(&collect().stdout).unwrap(),
                Record::Missing
            );
            fs::remove_dir_all(&root).unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_large_output_comes_as_its_first_and_last_whole_lines() {
        use std::{fs, process::Command};
        const NOTE: &str = "[Farseed shows only whole lines from the first and last 128 KiB";

        let root = std::env::temp_dir().join(format!("farseed-output-{}", std::process::id()));
        let id = "e".repeat(48);
        let command = b"i=0; while [ $i -lt 50000 ]; do echo \"line $i\"; i=$((i+1)); done; \
            head -c 300000 /dev/zero | tr '\\0' x >&2; exit 3";
        let run = |script: String| {
            let output = Command::new("sh")
                .args(["-c", &script.replace(DIRECTORY, root.to_str().unwrap())])
                .output()
                .unwrap();
            assert!(output.stdout.len() < RECORD_LIMIT / 2);
            serde_json::from_slice::<Record>(&output.stdout).unwrap()
        };
        let launched = run(launch(&id, "fixture", command));
        assert_eq!(launched, run(collect(&id)));
        assert_eq!(launched.exit_status(), Some(3));
        let Record::Present { stdout, stderr, .. } = launched else {
            panic!("the job ended");
        };
        let text = |hex: &str| String::from_utf8(hex::decode(hex).unwrap()).unwrap();
        let whole = fs::read_to_string(root.join(&id).join("stdout")).unwrap();
        let lines: Vec<String> = text(&stdout).lines().map(Into::into).collect();
        let note = lines
            .iter()
            .position(|line| line.starts_with(NOTE))
            .unwrap();
        let first: String = lines[..note]
            .iter()
            .map(|line| format!("{line}\n"))
            .collect();
        let last: String = lines[note + 1..]
            .iter()
            .map(|line| format!("{line}\n"))
            .collect();
        assert!(whole.starts_with(&first) && whole.ends_with(&last));
        assert!(
            (130_000..=131_072).contains(&first.len()),
            "{}",
            first.len()
        );
        assert!((130_000..=131_072).contains(&last.len()), "{}", last.len());
        // One line has no place to cut it at, so nothing of it is shown.
        let stderr = text(&stderr);
        assert!(stderr.starts_with(NOTE), "{stderr}");
        assert_eq!(stderr.lines().count(), 1);
        fs::remove_dir_all(&root).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn an_output_that_cannot_be_read_is_refused_and_never_empty() {
        let file = std::env::temp_dir().join(format!("farseed-unread-{}", std::process::id()));
        let start = READ.find("fail() {").unwrap();
        let end = READ.find("# Count exact bytes").unwrap();
        for lines in [2, 200_000] {
            std::fs::write(&file, "x\n".repeat(lines)).unwrap();
            let run = |stand_in: &str| {
                let script = format!("{}\n{stand_in}\noutput \"$1\"", &READ[start..end]);
                std::process::Command::new("sh")
                    .args(["-c", &script, "sh"])
                    .arg(&file)
                    .output()
                    .unwrap()
            };
            assert!(run("").status.success());
            for command in ["head", "tail", "sed", "od", "tr"] {
                let output = run(&format!("{command}() {{ return 1; }}"));
                let needed = lines > 2 || !["tail", "sed"].contains(&command);
                assert_eq!(!output.status.success(), needed, "{command}, {lines} lines");
                assert_eq!(output.stdout.is_empty(), needed, "{command}, {lines} lines");
            }
            // A part of the output, which ends like the sign for a whole one, and then a failure.
            for (command, only) in [
                ("head", "262145"),
                ("head", "131072"),
                ("tail", "131072"),
                ("od", "-v"),
            ] {
                let output = run(&format!(
                    "{command}() {{ command {command} \"$@\"; case $2 in {only}) printf 'x\\nE'; return 1;; esac; }}"
                ));
                let needed = lines > 2 || only != "131072";
                assert_eq!(
                    !output.status.success(),
                    needed,
                    "{command} {only}, {lines} lines"
                );
                assert_eq!(
                    output.stdout.is_empty(),
                    needed,
                    "{command} {only}, {lines} lines"
                );
            }
        }
        std::fs::remove_file(&file).unwrap();
    }

    #[test]
    fn a_job_read_stops_at_the_record_limit() {
        let mut delivery = ReadDelivery::default();
        delivery.data(&vec![b' '; RECORD_LIMIT]).unwrap();
        assert!(delivery.data(b"x").is_err());
        assert_eq!(delivery.stdout.len(), RECORD_LIMIT);
    }

    pub fn record() -> Record {
        Record::Present {
            machine: hex::encode("fixture"),
            command: hex::encode("exit 7"),
            boot: "boot-a".into(),
            current_boot: "boot-a".into(),
            pid: 12,
            alive: true,
            exit_status: None,
            stdout: hex::encode("out\n"),
            stderr: hex::encode("err\n"),
        }
    }

    #[test]
    fn read_delivery_requires_zero_status_close_and_valid_record() {
        let valid = serde_json::to_vec(&Record::Missing).unwrap();
        let delivered = |stdout, status, closed| ReadDelivery {
            stdout,
            status,
            closed,
            ..Default::default()
        };
        assert_eq!(
            delivered(valid.clone(), Some(0), true).record().unwrap(),
            Record::Missing
        );
        assert!(
            delivered(valid.clone(), Some(0), false)
                .record()
                .unwrap_err()
                .contains("before channel close")
        );
        assert!(delivered(valid.clone(), None, true).record().is_err());
        assert!(
            delivered(b"broken".to_vec(), Some(0), true)
                .record()
                .unwrap_err()
                .contains("malformed")
        );
        let mut invalid = record();
        if let Record::Present { boot, .. } = &mut invalid {
            boot.clear();
        }
        assert!(
            delivered(serde_json::to_vec(&invalid).unwrap(), Some(0), true)
                .record()
                .unwrap_err()
                .contains("invalid boot")
        );
        let mut failed = delivered(valid, Some(7), true);
        failed.extended_data(b"mkdir refused: \xff");
        let why = failed.record().unwrap_err();
        assert!(why.contains("mkdir refused: \u{fffd}"), "{why}");
        let mut bounded = ReadDelivery::default();
        bounded.extended_data(&vec![b'x'; WRAPPER_STDERR_LIMIT + 20]);
        bounded.extended_data(b"overflow");
        assert_eq!(bounded.stderr.len(), WRAPPER_STDERR_LIMIT);
    }

    #[test]
    fn exit_status_ceiling_is_128_in_records_and_deliveries() {
        for status in [128, 129, 137, 255] {
            let mut record = record();
            if let Record::Present { exit_status, .. } = &mut record {
                *exit_status = Some(status);
            }
            assert_eq!(record.validate().is_ok(), status == 128, "status {status}");
            let delivered = ReadDelivery {
                stdout: serde_json::to_vec(&record).unwrap(),
                status: Some(0),
                closed: true,
                ..Default::default()
            };
            assert_eq!(delivered.record().is_ok(), status == 128, "status {status}");
        }
    }

    #[test]
    fn unresolved_live_report_retains_evidence_output_and_finding() {
        let mut record = record();
        if let Record::Present { alive, .. } = &mut record {
            *alive = false;
        }
        let evidence = Evidence {
            call: 1,
            job: "a".repeat(48),
            record,
        };
        let report = evidence.report(2, "fixture", &hex::encode("different"));
        let response = unresolved(1, "job record: Ended", Some(&report));
        assert_eq!(response["unresolved"], true);
        assert_eq!(response["job_record"]["state"], "ended");
        assert_eq!(response["job_record"]["agreement"], "finding");
        assert_eq!(response["job_record"]["stdout"], "out\n");
        assert_eq!(response["job_record"]["stderr"], "err\n");
        assert!(response["job_record"]["exit_status"].is_null());
        assert_eq!(uncommitted(&evidence, "fixture", "").number, None);
    }

    #[test]
    fn every_record_shape_has_a_distinct_decision() {
        assert_eq!(Record::Missing.classify("fixture"), State::Missing);
        assert_eq!(
            Record::Incomplete {
                machine: None,
                command: Some(hex::encode("part"))
            }
            .classify("fixture"),
            State::Incomplete
        );
        let mut r = record();
        assert_eq!(r.classify("fixture"), State::Running);
        assert_eq!(r.classify("other"), State::OtherMachine);
        if let Record::Present { current_boot, .. } = &mut r {
            *current_boot = "boot-b".into();
        }
        assert_eq!(r.classify("fixture"), State::Ended);
        if let Record::Present { exit_status, .. } = &mut r {
            *exit_status = Some(7);
        }
        assert_eq!(r.classify("fixture"), State::Finished);
        assert_eq!(r.classify("other"), State::OtherMachine);
        let mut r = record();
        if let Record::Present { alive, .. } = &mut r {
            *alive = false;
        }
        assert_eq!(r.classify("fixture"), State::Ended);
        if let Record::Present { pid, .. } = &mut r {
            *pid = 0;
        }
        assert_eq!(r.classify("fixture"), State::Incomplete);
    }

    #[test]
    fn comparison_reports_advisory_agreement_or_exact_finding() {
        let e = Evidence {
            call: 1,
            job: "a".repeat(48),
            record: record(),
        };
        let matched = e.report(2, "fixture", &hex::encode("exit 7"));
        assert_eq!(matched.comparison, Comparison::AdvisoryMatch);
        let mismatched = e.report(2, "fixture", &hex::encode("exit 0"));
        assert_eq!(
            mismatched.comparison,
            Comparison::Finding {
                journal: hex::encode("exit 0"),
                received: hex::encode("exit 7")
            }
        );
        for report in [matched, mismatched] {
            let text = serde_json::to_string(&report).unwrap().to_lowercase();
            assert!(
                !text.contains("verif") && !text.contains("passed"),
                "{text}"
            );
        }
    }
}
