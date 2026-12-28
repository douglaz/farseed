use super::*;
use sha2::{Digest, Sha256};
use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

const ID: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

#[test]
fn poc_none_preserves_recorded_wire_bytes() {
    // Pin the current unelevated launch/read arguments, including the supervisor scripts, and the
    // launch of 1.0.0: a vault can hold one that was saved and not sent.
    for (text, hash) in [
        (
            launch_with_input as LaunchText,
            "0c10866f3d65404c6420855a8e62cf87bd7d0b102af983a1daef4c411d79af60",
        ),
        (
            launch_with_input_1_0,
            "88ab89b9a4083d6a39c935d70ffb33d16518eac965d3f239ece666475b1963fd",
        ),
    ] {
        let launch = text(
            ID,
            "machine with 'quotes' and 日本語",
            b"printf '%s\\n' 'quoted'; exit 7",
            Elevation::None,
            false,
        );
        assert_eq!(hex::encode(Sha256::digest(launch.as_bytes())), hash);
    }
    assert_eq!(
        hex::encode(Sha256::digest(
            collect_with_elevation(ID, Elevation::None).as_bytes()
        )),
        "73710b67940ce2b39b587834a3d232cfac014c78fd3fafbf0aa625e2af9107d6"
    );
}

#[test]
fn poc_full_wrapper_size_and_reconciliation() {
    for elevation in [Elevation::None, Elevation::SudoNoninteractive] {
        let machine = "quoted ' machine";
        let base = launch_size_with_elevation(machine, b"", elevation);
        let command = vec![b'x'; (MAX_LAUNCH_BYTES - base) / 5];
        let bytes = launch_with_elevation(ID, machine, &command, elevation).into_bytes();
        assert_eq!(
            bytes.len(),
            launch_size_with_elevation(machine, &command, elevation)
        );
        assert!(launch_fits(bytes.len()));
        let mut longer = command.clone();
        longer.push(b'x');
        assert!(!launch_fits(launch_size_with_elevation(
            machine, &longer, elevation
        )));
        let entry = crate::harness::Entry {
            machine: machine.into(),
            command,
            provenance: None,
        };
        assert!(launch_reconciles(ID, &entry, elevation, false, &bytes));
        let earlier = launch_with_input_1_0(ID, machine, &entry.command, elevation, false);
        assert_ne!(earlier.as_bytes(), bytes);
        assert!(launch_reconciles(
            ID,
            &entry,
            elevation,
            false,
            earlier.as_bytes()
        ));
        let substituted = match elevation {
            Elevation::None => Elevation::SudoNoninteractive,
            Elevation::SudoNoninteractive => Elevation::None,
        };
        assert!(!launch_reconciles(ID, &entry, substituted, false, &bytes));
        let mut changed = entry;
        changed.command.push(b'!');
        assert!(!launch_reconciles(ID, &changed, elevation, false, &bytes));
    }
}

fn scratch_root(
    explicit: Option<std::ffi::OsString>,
    fallback: impl FnOnce() -> PathBuf,
) -> PathBuf {
    explicit.map(PathBuf::from).unwrap_or_else(fallback)
}

#[test]
fn poc_temp_root_fallback_without_external_writes() {
    let owned = std::env::temp_dir();
    assert_eq!(scratch_root(None, || owned.clone()), owned);
    assert_eq!(
        scratch_root(Some(owned.clone().into_os_string()), || panic!(
            "fallback called with TMPDIR"
        )),
        owned
    );
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(refuse: bool) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = scratch_root(std::env::var_os("TMPDIR"), std::env::temp_dir).join(format!(
            "tau-web-poc-jobs-{}-{}-'quoted'",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&path).unwrap();
        let sudo = path.join("sudo");
        std::fs::write(
            &sudo,
            if refuse {
                "#!/bin/sh\nprintf '%s\\n' called >> \"$TAU_TEST_ROUTE\"\nexit 1\n"
            } else {
                "#!/bin/sh\nprintf '%s\\n' called >> \"$TAU_TEST_ROUTE\"\n[ \"$1\" = -n ] || exit 98\nshift\nexec \"$@\"\n"
            },
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(sudo, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        Self(path)
    }

    fn script(&self, script: &str) -> String {
        script.replace(
            DIRECTORY,
            &quote(&self.0.join("jobs").display().to_string()),
        )
    }

    fn run(&self, script: &str) -> Output {
        let path = format!(
            "{}:{}",
            self.0.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        Command::new("sh")
            .args(["-c", script])
            .env("PATH", path)
            .env("TAU_TEST_ROUTE", self.0.join("route"))
            .output()
            .unwrap()
    }

    fn calls(&self) -> usize {
        std::fs::read_to_string(self.0.join("route"))
            .unwrap()
            .lines()
            .count()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn record(output: Output) -> Record {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let record: Record = serde_json::from_slice(&output.stdout).unwrap();
    record.validate().unwrap();
    record
}

#[test]
fn poc_sudo_route_quotes_complete_launch_and_collect_scripts() {
    let scratch = Scratch::new(false);
    let machine = "machine '日本語'";
    let command = b"printf '%s\\n' \"a 'quoted' value\"; printf err >&2; exit 7";
    // Transform only the test script, before applying shell quoting to the whole argument.
    let launch = elevated(
        scratch.script(&launch(ID, machine, command)),
        Elevation::SudoNoninteractive,
    );
    let launched = record(scratch.run(&launch));
    assert_eq!(launched.classify(machine), State::Finished);
    if let Record::Present {
        machine: received_machine,
        command: received,
        stdout,
        stderr,
        exit_status,
        ..
    } = &launched
    {
        assert_eq!(*received_machine, hex::encode(machine));
        assert_eq!(*received, hex::encode(command));
        assert_eq!(*stdout, hex::encode("a 'quoted' value\n"));
        assert_eq!(*stderr, hex::encode("err"));
        assert_eq!(*exit_status, Some(7));
    } else {
        panic!("expected complete job record");
    }
    let read = elevated(scratch.script(&collect(ID)), Elevation::SudoNoninteractive);
    assert_eq!(record(scratch.run(&read)), launched);
    assert_eq!(scratch.calls(), 2);
}

#[test]
fn poc_sudo_refusal_never_downgrades_or_becomes_missing() {
    let scratch = Scratch::new(true);
    for script in [launch(ID, "machine", b"exit 0"), collect(ID)] {
        let wrapped = elevated(scratch.script(&script), Elevation::SudoNoninteractive);
        let output = scratch.run(&wrapped);
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        let delivered = ReadDelivery {
            stdout: output.stdout,
            stderr: output.stderr,
            status: output.status.code().map(|n| n as u32),
            closed: true,
            ..Default::default()
        };
        let why = delivered.record().unwrap_err();
        assert!(why.contains("sudo -n elevation"), "{why}");
        assert!(!scratch.0.join("jobs").exists());
    }
    assert_eq!(scratch.calls(), 2);
}

#[test]
fn poc_sudo_runner_survives_launch_wrapper_exit() {
    let scratch = Scratch::new(false);
    let script = scratch
        .script(&launch(ID, "machine", b"sleep 0.5; printf kept; exit 0"))
        .replace("wait_job=true", "wait_job=false");
    let wrapped = elevated(script, Elevation::SudoNoninteractive);
    let running = record(scratch.run(&wrapped));
    assert_eq!(running.classify("machine"), State::Running);
    assert!(!scratch.0.join("jobs").join(ID).join("exit").exists());
    let read = elevated(scratch.script(&collect(ID)), Elevation::SudoNoninteractive);
    let finished = record(scratch.run(&read));
    assert_eq!(finished.classify("machine"), State::Finished);
    if let Record::Present { stdout, .. } = finished {
        assert_eq!(stdout, hex::encode("kept"));
    }
}

const PLACEMENT_INPUT: &[u8] = b"synthetic-placement-key\n\0\xff\n";

fn run_placement(scratch: &Scratch, script: &str, input: &[u8]) -> Output {
    let (reader, mut writer) = std::io::pipe().unwrap();
    writer.write_all(input).unwrap();
    drop(writer);
    Command::new("sh")
        .args(["-c", script])
        .current_dir(&scratch.0)
        .stdin(Stdio::from(reader))
        .output()
        .unwrap()
}

fn assert_no_placement_input(directory: &std::path::Path, input: &[u8]) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let entry = entry.unwrap();
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            assert_no_placement_input(&entry.path(), input);
        } else if kind.is_file() {
            let bytes = std::fs::read(entry.path()).unwrap();
            assert!(
                !bytes.windows(input.len()).any(|window| window == input),
                "job kept stdin in {}",
                entry.path().display()
            );
        }
    }
}

#[test]
fn poc_placement_input_is_not_spooled_when_runner_never_starts() {
    use std::os::unix::process::ExitStatusExt as _;

    for (fault, exit, signal) in [
        ("return 72", Some(1), None),
        ("kill -KILL \"$$\"", None, Some(9)),
    ] {
        let scratch = Scratch::new(false);
        let launch = scratch.script(&launch_with_input(
            ID,
            "machine",
            b"exit 0",
            Elevation::None,
            true,
        ));
        // Refuse to start the detached runner, or kill the launcher at that boundary.
        let output = run_placement(
            &scratch,
            &format!("setsid() {{ {fault}; }}\n{launch}"),
            PLACEMENT_INPUT,
        );
        assert_eq!(output.status.code(), exit);
        assert_eq!(output.status.signal(), signal);
        let job = scratch.0.join("jobs").join(ID);
        assert!(!job.join("started").exists());
        assert_no_placement_input(&job, PLACEMENT_INPUT);
    }
}

#[test]
fn poc_placement_input_reaches_only_its_destination() {
    let machine = "machine";
    let command = crate::store::ai_keys::command("secrets/key", PLACEMENT_INPUT.len())
        .replace("/var/lib/tau-web/secrets", "secrets");
    for (bytes, status) in [(PLACEMENT_INPUT, 0), (&PLACEMENT_INPUT[..15], 1)] {
        let scratch = Scratch::new(false);
        let launch = scratch.script(&launch_with_input(
            ID,
            machine,
            command.as_bytes(),
            Elevation::None,
            true,
        ));
        let launched = record(run_placement(&scratch, &launch, bytes));
        assert_eq!(launched.exit_status(), Some(status));
        if status == 0 {
            assert_eq!(std::fs::read(scratch.0.join("secrets/key")).unwrap(), bytes);
        }
        assert_no_placement_input(&scratch.0.join("jobs").join(ID), bytes);
        assert_eq!(record(scratch.run(&scratch.script(&collect(ID)))), launched);
    }
}
