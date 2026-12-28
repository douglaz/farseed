use super::*;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

fn key(byte: u8) -> PublicKey {
    PublicKey::from_bytes(&[byte; 32])
}

/// Runs a step's script with `home` as the login's home directory.
fn run(home: &Path, step: &Access) -> Listing {
    let output = edit(home, step, &key(1));
    assert!(output.status.success(), "{output:?}");
    parse(&output.stdout).unwrap()
}

/// Runs a step's script on `home`'s real file, for a session that signs in with `signer`.
fn edit(home: &Path, step: &Access, signer: &PublicKey) -> std::process::Output {
    Command::new("sh")
        .args(["-c", &step.command_as(signer).unwrap()])
        .env("HOME", home)
        .output()
        .unwrap()
}

fn home(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("farseed-devices-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join(".ssh")).unwrap();
    dir
}

const OTHER: &str = "ssh-rsa AAAAB3Nza operator@laptop\n# a note by hand\n\nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl backup";

#[test]
fn a_public_key_hashes_as_ssh_keygen_prints_it() {
    // `ssh-keygen -lf` on this line prints this fingerprint.
    let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
    let parsed = PublicKey::try_from(line.to_string()).unwrap();
    assert_eq!(
        parsed.fingerprint(),
        "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU"
    );
    assert_eq!(
        PublicKey::from_bytes(&[7; 32]).fingerprint(),
        key(7).fingerprint()
    );
    assert_ne!(key(7).fingerprint(), key(8).fingerprint());
    for bad in [
        "ssh-rsa AAAAB3Nza",
        "ssh-ed25519 AAAA",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'",
    ] {
        assert!(PublicKey::try_from(bad.to_string()).is_err(), "{bad}");
    }
}

#[test]
fn only_a_plain_label_is_ever_written_into_a_script() {
    for bad in [
        "",
        "Phone",
        "a b",
        "x'y",
        "a;b",
        "-lead",
        &"a".repeat(33),
        "a:b",
    ] {
        assert!(!valid_label(bad), "{bad}");
        assert!(
            Access::Revoke {
                label: bad.into(),
                keep: key(1),
            }
            .command_as(&key(1))
            .is_err()
        );
        assert!(
            Access::Add {
                label: bad.into(),
                key: key(1)
            }
            .command()
            .is_err()
        );
    }
    assert!(valid_label("laptop-2"));
}

#[test]
fn a_removal_runs_only_with_the_signing_key() {
    let revoke = Access::Revoke {
        label: "phone".into(),
        keep: key(1),
    };
    let remove = |fingerprint: &str| Access::Remove {
        label: "phone".into(),
        fingerprint: Some(fingerprint.into()),
    };
    assert!(revoke.command().is_err());
    assert!(remove(&key(2).fingerprint()).command().is_err());
    assert!(revoke.command_as(&key(1)).is_ok());
    assert!(remove(&key(2).fingerprint()).command_as(&key(1)).is_ok());
    // Only a fingerprint is ever written into the script.
    assert!(remove("SHA256:x';rm").command_as(&key(1)).is_err());
    assert!(Access::Read.command().is_ok());
}

#[test]
fn adding_and_removing_keeps_every_untagged_byte() {
    let dir = home("edit");
    let file = dir.join(".ssh/authorized_keys");
    std::fs::write(&file, OTHER).unwrap();
    let before = run(&dir, &Access::Read);
    assert_eq!(before.untagged, 4);
    assert!(before.tagged.is_empty());

    let added = run(
        &dir,
        &Access::Add {
            label: "phone".into(),
            key: key(1),
        },
    );
    assert!(added.has(&key(1).fingerprint()));
    let again = run(
        &dir,
        &Access::Add {
            label: "phone".into(),
            key: key(1),
        },
    );
    assert_eq!(again.tagged.len(), 1, "an existing line is not added twice");
    let laptop = run(
        &dir,
        &Access::Add {
            label: "laptop".into(),
            key: key(2),
        },
    );
    assert_eq!(laptop.tagged.len(), 2);
    assert_eq!(laptop.untagged, before.untagged);
    assert_eq!(laptop.untagged_sha256, before.untagged_sha256);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.ends_with(OTHER), "{text}");

    // A fingerprint removes only its own key's line under the label.
    let extra = Access::Add {
        label: "laptop".into(),
        key: key(4),
    };
    run(&dir, &extra);
    let one = run(&dir, &retire("laptop", &key(4)));
    assert!(one.has(&key(2).fingerprint()) && !one.holds(&key(4)));
    let all = Access::Revoke {
        label: "laptop".into(),
        keep: key(1),
    };
    let removed = run(&dir, &all);
    assert!(!removed.has(&key(2).fingerprint()));
    assert!(removed.has(&key(1).fingerprint()));
    assert_eq!(removed.untagged_sha256, before.untagged_sha256);
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(
        text,
        format!(
            "{} # farseed:phone:{}\n{OTHER}",
            key(1).as_str(),
            key(1).fingerprint()
        )
    );
    // A label that matches nothing changes nothing.
    run(
        &dir,
        &Access::Revoke {
            label: "tablet".into(),
            keep: key(1),
        },
    );
    run(&dir, &retire("laptop", &key(9)));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_missing_file_is_created_private_and_listed_empty() {
    let dir = home("missing");
    assert_eq!(run(&dir, &Access::Read).untagged, 0);
    let listing = run(
        &dir,
        &Access::Add {
            label: "phone".into(),
            key: key(3),
        },
    );
    assert_eq!(listing.untagged, 0);
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::metadata(dir.join(".ssh/authorized_keys"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_tag_whose_key_differs_is_never_a_working_key() {
    let forged = format!(
        "farseed-access untagged 0 {}\nfarseed-access tagged {} # farseed:phone:{}\nfarseed-access end 1\n",
        "0".repeat(64),
        key(1).as_str(),
        key(2).fingerprint()
    );
    let listing = parse(forged.as_bytes()).unwrap();
    assert!(!listing.has(&key(2).fingerprint()));
    assert!(!listing.has(&key(1).fingerprint()));
    assert!(parse(b"nothing listed").is_err());
}

#[test]
fn a_key_shows_its_last_sign_in_when_the_ssh_journal_can_be_read() {
    let home = home("signins");
    let bin = home.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let ours = key(7).fingerprint();
    let journal = format!(
        "2026-12-18T10:00:00+0000 lab sshd[10]: Accepted publickey for farseed from 127.0.0.1 port 40000 ssh2: ED25519 {ours}\n\
         2026-12-18T10:05:00+0000 lab sshd[11]: Failed publickey for farseed from 127.0.0.1 port 40001 ssh2: ED25519 {other}\n\
         2026-12-18T11:30:00+0000 lab sshd[12]: Accepted publickey for farseed from 127.0.0.1 port 40002 ssh2: ED25519 {ours}\n\
         2026-12-18T11:31:00+0000 lab sshd[13]: Accepted publickey for farseed from 127.0.0.1 port 40003 ssh2: RSA SHA256:abc\n",
        other = key(8).fingerprint(),
    );
    std::fs::write(home.join(".ssh/authorized_keys"), OTHER).unwrap();
    let script = bin.join("journalctl");
    std::fs::write(&script, format!("#!/bin/sh\ncat <<'END'\n{journal}END\n")).unwrap();
    std::fs::set_permissions(&script, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let output = Command::new("sh")
        .arg("-c")
        .arg(Access::Read.command().unwrap())
        .env("HOME", &home)
        .env("PATH", path)
        .output()
        .unwrap();
    let listing = parse(&output.stdout).unwrap();
    assert_eq!(
        listing.signins,
        BTreeMap::from([(ours, "2026-12-18T11:30:00+0000".to_string())])
    );
    // A line that is not a sign-in record is never read as one.
    let forged = parse(b"farseed-access untagged 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nfarseed-access end 0\nfarseed-access signin now; SHA256:x\n").unwrap();
    assert!(forged.signins.is_empty());
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn revocation_checks_every_line_before_removing_the_active_key() {
    let dir = home("keep");
    let file = dir.join(".ssh/authorized_keys");
    let own = key(4);
    let other = format!(
        "{} # farseed:phone:{}\n",
        key(9).as_str(),
        key(9).fingerprint()
    );
    let current = format!("{} # farseed:phone:{}\n", own.as_str(), own.fingerprint());
    let step = Access::Revoke {
        label: "phone".into(),
        keep: own.clone(),
    };
    for count in [1, MAX_TAGGED] {
        let original = format!("{}{current}{OTHER}", other.repeat(count));
        std::fs::write(&file, &original).unwrap();
        let exit = Command::new("sh")
            .args(["-c", &step.command_as(&own).unwrap()])
            .env("HOME", &dir)
            .status()
            .unwrap();
        assert_eq!(exit.code(), Some(4));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rotation_removal_refuses_to_remove_the_active_key_with_a_mismatched_tag() {
    let dir = home("rotation-mismatched-tag");
    let file = dir.join(".ssh/authorized_keys");
    let active = key(1);
    let abandoned = key(2);
    let tag = format!(" # farseed:phone:{}", abandoned.fingerprint());
    let original = format!(
        "{}{tag}\n{}{tag}\n{OTHER}",
        active.as_str(),
        abandoned.as_str()
    );
    std::fs::write(&file, &original).unwrap();
    let remove = |key: &PublicKey| edit(&dir, &retire("phone", key), &active);
    // The active key's line is kept, whatever its tag names.
    assert_eq!(remove(&active).status.code(), Some(4));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    let output = remove(&abandoned);
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        format!("{}{tag}\n{OTHER}", active.as_str())
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_rotation_readback_failure_leaves_the_original_file_in_place() {
    let dir = home("rotation-readback");
    let file = dir.join(".ssh/authorized_keys");
    let active = key(1);
    let abandoned = key(2);
    let entry =
        |key: &PublicKey| format!("{} # farseed:phone:{}\n", key.as_str(), key.fingerprint());
    let original = format!("{}{}{OTHER}", entry(&active), entry(&abandoned));
    std::fs::write(&file, &original).unwrap();
    let inode = std::fs::metadata(&file).unwrap().ino();
    // Inject an I/O error on the staged file's readback. All other operations use the real file.
    let output = editor(
        &dir,
        "import os\ndef fail_readback(event, args):\n    if event == 'open' and Path(str(args[0])).name.startswith('.farseed-') and args[2] & 3 == os.O_RDONLY:\n        raise OSError(errno.EIO, 'injected readback failure')\nsys.addaudithook(fail_readback)",
        &[
            "remove",
            "phone",
            &abandoned.fingerprint(),
            active.as_str(),
            MARK,
            "64",
        ],
        std::process::Stdio::piped(),
    );
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("injected readback failure"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Runs the editor directly as `python3`, with `hook` (Python source) installed as an audit hook
/// that may inject a failure. Everything else uses the real file.
fn editor(
    home: &Path,
    hook: &str,
    args: &[&str],
    stdout: std::process::Stdio,
) -> std::process::Output {
    editor_command(home, hook, args)
        .stdout(stdout)
        .output()
        .unwrap()
}

fn editor_command(home: &Path, hook: &str, args: &[&str]) -> Command {
    let harness = format!(
        "import errno\nimport runpy\nimport sys\nfrom pathlib import Path\n{hook}\nscript, *args = sys.argv[1:]\nsys.argv = [script, *args]\nrunpy.run_path(script, run_name='__main__')\n"
    );
    let mut command = Command::new("python3");
    command
        .args(["-c", &harness])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/poc/devices/authorized_keys.py"
        ))
        .args(args)
        .env("HOME", home);
    command
}

/// A rotation's cleanup step: `label`'s lines holding `key`, selected by the key on the line.
fn retire(label: &str, key: &PublicKey) -> Access {
    Access::Remove {
        label: label.into(),
        fingerprint: Some(key.fingerprint()),
    }
}

fn entry(label: &str, key: &PublicKey, tagged: &PublicKey) -> String {
    format!(
        "{} # farseed:{label}:{}\n",
        key.as_str(),
        tagged.fingerprint()
    )
}

fn staging_files(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir.join(".ssh"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with(".farseed-"))
        .collect()
}

#[test]
fn a_rotation_removal_keeps_another_devices_key_under_the_abandoned_tag() {
    let dir = home("rotation-other-device");
    let file = dir.join(".ssh/authorized_keys");
    let (active, abandoned, other_device) = (key(1), key(2), key(3));
    // The other device's only line carries the abandoned key's fingerprint in its tag.
    let original = format!(
        "{}{}{OTHER}",
        entry("laptop", &active, &active),
        entry("phone", &other_device, &abandoned)
    );
    std::fs::write(&file, &original).unwrap();
    let step = retire("phone", &abandoned);
    let output = edit(&dir, &step, &active);
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        original,
        "{output:?}"
    );
    assert!(output.status.success());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_revocation_refuses_the_whole_edit_when_a_tag_disagrees_with_its_key() {
    let dir = home("revoke-mismatched-tag");
    let file = dir.join(".ssh/authorized_keys");
    let active = key(1);
    let original = format!(
        "{}{}{}{OTHER}",
        entry("laptop", &active, &active),
        entry("phone", &key(5), &key(5)),
        entry("phone", &key(6), &key(7))
    );
    std::fs::write(&file, &original).unwrap();
    let step = Access::Revoke {
        label: "phone".into(),
        keep: active.clone(),
    };
    let output = edit(&dir, &step, &active);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    assert_eq!(output.status.code(), Some(6), "{output:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_mistagged_old_key_is_never_reported_as_removed() {
    let dir = home("retire-mistagged");
    let file = dir.join(".ssh/authorized_keys");
    let (new, old) = (key(1), key(2));
    // The old key still signs in, but its tag names another fingerprint.
    let original = format!(
        "{}{}{OTHER}",
        entry("phone", &new, &new),
        entry("phone", &old, &key(8))
    );
    std::fs::write(&file, &original).unwrap();
    let step = retire("phone", &old);
    let output = edit(&dir, &step, &new);
    let left = std::fs::read_to_string(&file).unwrap();
    // The whole edit is refused, and a listing shows the old key by the key on its line.
    assert_eq!(output.status.code(), Some(6), "{output:?}");
    assert_eq!(
        step.ending(
            output.status.code().map(|code| code as u32),
            false,
            &output.stdout
        ),
        Err(Problem::Mismatched)
    );
    assert_eq!(left, original);
    let listing = run(&dir, &Access::Read);
    assert!(listing.holds(&old) && !listing.has(&old.fingerprint()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_edit_keeps_the_files_mode_and_group() {
    let dir = home("metadata");
    let file = dir.join(".ssh/authorized_keys");
    std::fs::write(&file, OTHER).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o640)).unwrap();
    // A group this login belongs to other than its current one, when it has one.
    let primary = std::fs::metadata(&file).unwrap().gid();
    let groups = Command::new("id").arg("-G").output().unwrap().stdout;
    let group = String::from_utf8(groups)
        .unwrap()
        .split_whitespace()
        .filter_map(|gid| gid.parse::<u32>().ok())
        .find(|&gid| gid != primary);
    if let Some(gid) = group {
        std::os::unix::fs::chown(&file, None, Some(gid)).unwrap();
    }
    let before = std::fs::metadata(&file).unwrap();
    run(
        &dir,
        &Access::Add {
            label: "phone".into(),
            key: key(3),
        },
    );
    let after = std::fs::metadata(&file).unwrap();
    assert_ne!(after.ino(), before.ino(), "the file was replaced");
    assert_eq!(after.mode() & 0o7777, 0o640);
    assert_eq!((after.uid(), after.gid()), (before.uid(), before.gid()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_edit_that_cannot_keep_the_owner_leaves_the_original_file() {
    let dir = home("metadata-refused");
    let file = dir.join(".ssh/authorized_keys");
    std::fs::write(&file, OTHER).unwrap();
    let inode = std::fs::metadata(&file).unwrap().ino();
    let line = entry("phone", &key(3), &key(3));
    let output = editor(
        &dir,
        "def refuse(event, args):\n    if event == 'os.chown':\n        raise PermissionError(errno.EPERM, 'injected ownership failure')\nsys.addaudithook(refuse)",
        &["add", "phone", line.trim_end(), "", MARK, "64"],
        std::process::Stdio::piped(),
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    assert!(String::from_utf8_lossy(&output.stderr).contains("injected ownership failure"));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), OTHER);
    assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);
    assert!(staging_files(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_edit_whose_output_is_lost_after_the_rename_reports_an_uncertain_outcome() {
    let dir = home("lost-output");
    let file = dir.join(".ssh/authorized_keys");
    std::fs::write(&file, OTHER).unwrap();
    let line = entry("phone", &key(3), &key(3));
    let full = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = editor(
        &dir,
        "",
        &["add", "phone", line.trim_end(), "", MARK, "64"],
        full.into(),
    );
    // The edit landed: its status must say so, never a refusal (3) or a plain failure.
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        format!("{line}{OTHER}")
    );
    // Such an ending stays uncertain: a read afterwards only shows what the file holds then.
    let add = Access::Add {
        label: "phone".into(),
        key: key(3),
    };
    assert_eq!(
        add.ending(Some(7), false, b""),
        Err(Problem::Uncertain(None))
    );
    assert!(run(&dir, &Access::Read).has(&key(3).fingerprint()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_a_refusal_proves_that_an_edit_changed_nothing() {
    let edit = retire("phone", &key(2));
    let listed = format!("{MARK} untagged 0 {}\n{MARK} end 0\n", "0".repeat(64));
    assert!(edit.ending(Some(0), false, listed.as_bytes()).is_ok());
    assert!(matches!(
        edit.ending(Some(3), false, b""),
        Err(Problem::Refused(_))
    ));
    assert_eq!(edit.ending(Some(4), false, b""), Err(Problem::ActiveKey));
    assert!(matches!(
        edit.ending(Some(5), false, b""),
        Err(Problem::Refused(_))
    ));
    assert_eq!(edit.ending(Some(6), false, b""), Err(Problem::Mismatched));
    assert_eq!(
        edit.ending(Some(8), false, b""),
        Err(Problem::SignerMissing)
    );
    // A lost status or output, a crash, or a cut-short listing may follow the rename.
    for (status, truncated, output) in [
        (Some(7), false, b"".as_slice()),
        (Some(1), false, b""),
        (Some(120), false, b""),
        (None, false, b""),
        (Some(0), true, listed.as_bytes()),
        (Some(0), false, b"no listing"),
    ] {
        assert_eq!(
            edit.ending(status, truncated, output),
            Err(Problem::Uncertain(None))
        );
    }
    // A read changes nothing, so its failures are plain refusals.
    assert!(matches!(
        Access::Read.ending(None, false, b""),
        Err(Problem::Refused(_))
    ));
    assert!(matches!(
        Access::Read.ending(Some(6), false, b""),
        Err(Problem::Refused(_))
    ));
}

/// Holds the device-key lock on `home`'s `~/.ssh`, as a running edit does, until dropped.
fn hold_lock(home: &Path) -> std::fs::File {
    let directory = std::fs::File::open(home.join(".ssh")).unwrap();
    directory.lock().unwrap();
    directory
}

/// Polls `done` until it holds, for at most 20 seconds.
fn wait_until(what: &str, done: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !done() {
        assert!(std::time::Instant::now() < deadline, "{what}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// Whether a process is blocked waiting for the lock on `home`'s `~/.ssh`.
fn lock_waiter(home: &Path) -> bool {
    let inode = std::fs::metadata(home.join(".ssh"))
        .unwrap()
        .ino()
        .to_string();
    std::fs::read_to_string("/proc/locks")
        .unwrap()
        .lines()
        .any(|line| {
            line.contains("->")
                && line
                    .split_whitespace()
                    .any(|field| field.rsplit(':').next() == Some(&inode))
        })
}

/// Commits `text` as the editor does: a staged file renamed over the original.
fn replace(home: &Path, text: &str) {
    let staged = home.join(".ssh/.farseed-test");
    std::fs::write(&staged, text).unwrap();
    std::fs::rename(&staged, home.join(".ssh/authorized_keys")).unwrap();
}

#[test]
fn a_retirement_keeps_the_old_key_when_the_new_key_is_gone() {
    let dir = home("retire-signer-gone");
    let file = dir.join(".ssh/authorized_keys");
    let (old, new) = (key(2), key(1));
    // The new key signed in, then its line went before the edit took the lock.
    let original = format!("{}{OTHER}", entry("laptop", &old, &old));
    std::fs::write(&file, &original).unwrap();
    let output = edit(&dir, &retire("laptop", &old), &new);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    assert_eq!(output.status.code(), Some(8), "{output:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pairing_waits_for_a_device_key_edit_and_keeps_what_it_wrote() {
    let dir = home("pairing-lock");
    let file = dir.join(".ssh/authorized_keys");
    // The last line has no LF, so pairing replaces the file with a copy that starts with its key.
    std::fs::write(&file, OTHER).unwrap();
    let host_key = dir.join("host_key.pub");
    std::fs::write(&host_key, &OTHER[OTHER.rfind("ssh-ed25519").unwrap()..]).unwrap();
    let phone = entry("phone", &key(3), &key(3));
    let lock = hold_lock(&dir);
    let pairing = Command::new("sh")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/scripts/pair-machine.sh"
        ))
        .args(["--host", "lab.example", "--port", "22", "--host-key"])
        .arg(&host_key)
        .args(["--authorize", phone.trim_end()])
        .env("HOME", &dir)
        .env_remove("SSH_CONNECTION")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_until("pairing never waited for the lock", || lock_waiter(&dir));
    // The edit holding the lock commits a rotation's new line, then lets go.
    let rotated = format!("{}{OTHER}", entry("laptop", &key(4), &key(4)));
    replace(&dir, &rotated);
    drop(lock);
    let output = pairing.wait_with_output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        format!("{phone}{rotated}")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_rotation_never_inherits_or_acts_on_a_mistagged_line() {
    let dir = home("rotation-label");
    let file = dir.join(".ssh/authorized_keys");
    let (old, new) = (key(2), key(1));
    let label = |text: &str| {
        std::fs::write(&file, text).unwrap();
        run(&dir, &Access::Read).rotation_label(&old, &new, "device-own")
    };
    // The old key under another device's tag, or the new key under one: nothing is written.
    assert!(label(&format!("{}{OTHER}", entry("laptop", &old, &key(9)))).is_err());
    assert!(
        label(&format!(
            "{}{}",
            entry("phone", &old, &old),
            entry("laptop", &new, &key(9))
        ))
        .is_err()
    );
    // Only a line whose tag names its own key passes its label on.
    assert_eq!(
        label(&format!("{}{OTHER}", entry("phone", &old, &old))).unwrap(),
        "phone"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_refused_key_is_put_back_only_when_no_line_names_it() {
    let dir = home("put-back");
    let file = dir.join(".ssh/authorized_keys");
    let (old, new) = (key(1), key(2));
    let kept = format!("{}{OTHER}\n", entry("phone", &old, &old));
    let line = entry("phone", &new, &new);
    let step = Access::Add {
        label: "phone".into(),
        key: new.clone(),
    };
    let put_back = || {
        Command::new("sh")
            .args(["-c", &step.put_back_command().unwrap()])
            .env("HOME", &dir)
            .output()
            .unwrap()
    };
    // Restricted, turned into a comment or without its tag: that line's say is not undone.
    for there in [
        format!("from=\"192.0.2.1\" {line}"),
        format!("#{line}"),
        format!("{}\n", new.as_str()),
    ] {
        let before = format!("{kept}{there}");
        std::fs::write(&file, &before).unwrap();
        let output = put_back();
        assert!(matches!(
            step.ending(output.status.code().map(|code| code as u32), false, &output.stdout),
            Err(Problem::Refused(why)) if why == STILL_THERE
        ));
        assert_eq!(std::fs::read_to_string(&file).unwrap(), before);
    }
    std::fs::write(&file, &kept).unwrap();
    assert!(parse(&put_back().stdout).unwrap().has(&new.fingerprint()));
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        format!("{kept}{line}")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_rotation_removes_the_label_it_keeps_last() {
    let dir = home("removal-order");
    let (old, new) = (key(1), key(2));
    let lines = ["phone-b", "phone-a", "phone-c"].map(|label| entry(label, &old, &old));
    std::fs::write(dir.join(".ssh/authorized_keys"), lines.concat()).unwrap();
    let listing = run(&dir, &Access::Read);
    let order = listing.removal_order(&old);
    assert_eq!(order, ["phone-c", "phone-b", "phone-a"]);
    assert_eq!(
        listing.rotation_label(&old, &new, "device-own").unwrap(),
        order[2]
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_listing_cut_off_after_its_header_is_not_an_empty_list() {
    let header = format!("{MARK} untagged 0 {}\n", "0".repeat(64));
    assert!(parse(header.as_bytes()).is_err());
}

#[test]
fn a_failed_diagnostic_after_the_rename_still_reports_an_uncertain_edit() {
    let dir = home("diagnostic");
    std::fs::write(dir.join(".ssh/authorized_keys"), OTHER).unwrap();
    let line = entry("phone", &key(3), &key(3));
    // An ambiguous rename error, then a diagnostic whose first write fails.
    let hook = "class Flaky:\n    failed = False\n    def write(self, text):\n        if not Flaky.failed:\n            Flaky.failed = True\n            raise OSError(errno.EIO, 'injected diagnostic failure')\n        return sys.__stderr__.write(text)\n    def flush(self):\n        sys.__stderr__.flush()\nsys.stderr = Flaky()\ndef rename(event, args):\n    if event == 'os.rename':\n        raise OSError(errno.EIO, 'injected ambiguous rename')\nsys.addaudithook(rename)";
    let output = editor(
        &dir,
        hook,
        &["add", "phone", line.trim_end(), "", MARK, "64"],
        std::process::Stdio::piped(),
    );
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_read_waits_for_an_edit_that_holds_the_lock() {
    let dir = home("read-lock");
    std::fs::write(dir.join(".ssh/authorized_keys"), OTHER).unwrap();
    let lock = hold_lock(&dir);
    // The editor tries the lock again only once its first try was refused; that second try
    // leaves a mark.
    let hook = "tries = []\ndef mark(event, args):\n    if event == 'fcntl.flock':\n        tries.append(args)\n        if len(tries) == 2:\n            (Path.home() / 'refused').touch()\nsys.addaudithook(mark)";
    let read = editor_command(&dir, hook, &["read", "", "", "", MARK, "64"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    wait_until("the read never waited for the lock", || {
        dir.join("refused").exists()
    });
    replace(
        &dir,
        &format!("{}{OTHER}", entry("phone", &key(4), &key(4))),
    );
    drop(lock);
    let output = read.wait_with_output().unwrap();
    assert!(parse(&output.stdout).unwrap().holds(&key(4)), "{output:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_edit_whose_staged_mode_changed_leaves_the_original_file() {
    let dir = home("metadata-changed");
    let file = dir.join(".ssh/authorized_keys");
    std::fs::write(&file, OTHER).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o2640)).unwrap();
    let inode = std::fs::metadata(&file).unwrap().ino();
    // The kernel clears the set-group-ID bit of the staged file without an error.
    let hook = "import os\ndef clear(event, args):\n    if event == 'open' and Path(str(args[0])).name.startswith('.farseed-') and args[2] & 3 == os.O_RDONLY:\n        os.chmod(Path.home() / '.ssh' / Path(str(args[0])).name, 0o640)\nsys.addaudithook(clear)";
    let line = entry("phone", &key(3), &key(3));
    let output = editor(
        &dir,
        hook,
        &["add", "phone", line.trim_end(), "", MARK, "64"],
        std::process::Stdio::piped(),
    );
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let after = std::fs::metadata(&file).unwrap();
    assert_eq!((after.ino(), after.mode() & 0o7777), (inode, 0o2640));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), OTHER);
    assert!(staging_files(&dir).is_empty());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_uncertain_edit_is_never_sent_again() {
    let dir = home("uncertain-add");
    let file = dir.join(".ssh/authorized_keys");
    let original = format!("{}{OTHER}", entry("laptop", &key(1), &key(1)));
    std::fs::write(&file, &original).unwrap();
    let add = Access::Add {
        label: "phone".into(),
        key: key(3),
    };
    let sh = |step: &Access| edit(&dir, step, &key(1));
    let mut sent = Vec::new();
    let result = crate::store::block_on(once(add.clone(), |step| {
        sent.push(step.clone());
        let output = sh(&step);
        let ending = step.ending(
            output.status.code().map(|code| code as u32),
            false,
            &output.stdout,
        );
        std::future::ready(if sent.len() == 1 {
            // The add landed but its answer was lost, and another device then revoked the key.
            assert!(ending.is_ok());
            let revoke = Access::Revoke {
                label: "phone".into(),
                keep: key(1),
            };
            assert!(sh(&revoke).status.success());
            Err(Problem::Uncertain(None))
        } else {
            ending
        })
    }));
    // Only a read followed, so the revoked key stays revoked and the outcome stays uncertain.
    assert_eq!(sent, [add, Access::Read]);
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    let Err(Problem::Uncertain(Some(observed))) = result else {
        panic!("{result:?}");
    };
    assert!(!observed.holds(&key(3)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_signer_counts_only_as_sshd_reads_it() {
    let dir = home("signer");
    let file = dir.join(".ssh/authorized_keys");
    let signer = key(1);
    let blob = signer.as_str().split_once(' ').unwrap().1;
    let phone = entry("phone", &key(5), &key(5));
    let revoke = Access::Revoke {
        label: "phone".into(),
        keep: signer.clone(),
    };
    // The editor's exit status, and whether the file was left as it was.
    let attempt = |line: &str| {
        let original = format!("{line}\n{phone}");
        std::fs::write(&file, &original).unwrap();
        let output = edit(&dir, &revoke, &signer);
        let left = std::fs::read_to_string(&file).unwrap();
        assert!(left == original || left == format!("{line}\n"), "{left}");
        (output.status.code(), left == original)
    };
    // The key as `ssh-keygen` writes it, alone or after options that change neither the sign-in
    // nor what a step runs.
    for line in [
        format!("ssh-ed25519 {blob}"),
        format!("ssh-ed25519 {blob} written by hand"),
        format!("ssh-ed25519 {blob}\r"),
        format!(" \tssh-ed25519 {blob}"),
        format!("no-agent-forwarding,NO-X11-FORWARDING\tssh-ed25519 {blob} laptop"),
        // A step sends `exec` without a terminal or forwarding.
        format!("no-pty ssh-ed25519 {blob}"),
        format!("no-port-forwarding,no-pty ssh-ed25519 {blob} laptop"),
        format!("restrict,no-pty ssh-ed25519 {blob} laptop"),
        // Forwarding limits never touch `exec`.
        format!("PERMITOPEN=\"192.0.2.1:*\",permitopen=\"[2001:db8::1]:443\" ssh-ed25519 {blob}"),
        format!(
            "permitopen=\"{}:00022\" ssh-ed25519 {blob}",
            "h".repeat(255)
        ),
        format!("permitopen=\"a host:22\"\tssh-ed25519 {blob} laptop"),
        // The longest line that every sshd reads.
        format!("{:x<8190}", format!("ssh-ed25519 {blob} ")),
    ] {
        assert_eq!(attempt(&line), (Some(0), false), "{line}");
    }
    // The key only in a comment, or behind an option that can refuse the sign-in or change
    // what runs: nothing is removed.
    for line in [
        // An sshd before OpenSSH 7.8 can skip a line this long.
        format!("{:x<8191}", format!("ssh-ed25519 {blob} ")),
        // An sshd before OpenSSH 7.8 does not know the option and refuses the line.
        format!("permitlisten=\"8080\" ssh-ed25519 {blob}"),
        // Before 7.8, a zero byte could hide the next line, whichever line it is in.
        format!("# note\0\nssh-ed25519 {blob}"),
        format!("ssh-ed25519 {blob}\n# note\0"),
        format!("# ssh-ed25519 {blob}"),
        format!("ssh-rsa AAAAB3Nza ssh-ed25519 {blob}"),
        format!("{} ssh-ed25519 {blob}", key(6).as_str()),
        format!("from=\"192.0.2.9\" ssh-ed25519 {blob}"),
        format!("command=\"echo a b\" ssh-ed25519 {blob}"),
        format!("cert-authority ssh-ed25519 {blob}"),
        format!("no-agent-forwarding,expiry-time=\"20200101\" ssh-ed25519 {blob}"),
        format!("no-pty,from=\"192.0.2.9\" ssh-ed25519 {blob}"),
        format!("restrict,from=\"192.0.2.9\" ssh-ed25519 {blob}"),
        format!("restrict,command=\"echo\" ssh-ed25519 {blob}"),
        format!("restrict,expiry-time=\"20200101\" ssh-ed25519 {blob}"),
        // OpenSSH 7.2 refuses a tab around the key and a second space before it.
        format!("ssh-ed25519\t{blob}"),
        format!("ssh-ed25519  {blob}"),
        // Neither is base64 to sshd, but a lenient decoder reads the key.
        format!("ssh-ed25519 {blob}\r!"),
        format!("ssh-ed25519 {blob}= laptop"),
        format!("ssh-ed25519 {blob}\tlaptop"),
        // sshd refuses the whole line for a malformed forwarding limit. A service name, a sign or a
        // `host/port` form, which only some versions accept, is not counted.
        format!("permitopen=\"host\" ssh-ed25519 {blob}"),
        format!("permitopen=\"host:0\" ssh-ed25519 {blob}"),
        format!("restrict,permitopen=\"host:65536\" ssh-ed25519 {blob}"),
        format!("permitopen=\"[::1]x:22\" ssh-ed25519 {blob}"),
        format!("permitopen=host:22 ssh-ed25519 {blob}"),
        format!("permitopen=\"host:22 ssh-ed25519 {blob}"),
        format!("permitopen=\"host:22\"x ssh-ed25519 {blob}"),
        format!("permitopen=\"host:+22\" ssh-ed25519 {blob}"),
        format!("permitopen=\"host:22 \" ssh-ed25519 {blob}"),
        format!("permitopen=\"{}:22\" ssh-ed25519 {blob}", "h".repeat(256)),
        format!("permitopen=\"host:22\n\" ssh-ed25519 {blob}"),
        format!("permitopen=\"host:ssh\" ssh-ed25519 {blob}"),
        format!("permitopen=\"host:\u{662}\u{662}\" ssh-ed25519 {blob}"),
        format!("permitopen=\"host/22\" ssh-ed25519 {blob}"),
    ] {
        assert_eq!(attempt(&line), (Some(8), true), "{line}");
    }
    assert!(
        Problem::SignerMissing
            .text()
            .starts_with("No eligible signer entry was found")
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_read_lists_the_file_when_the_directory_can_only_be_searched() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let dir = home("search-only");
    let ssh = dir.join(".ssh");
    let file = ssh.join("authorized_keys");
    let signer = key(1);
    let original = format!(
        "{}{}{OTHER}",
        entry("laptop", &signer, &signer),
        entry("phone", &key(5), &key(5))
    );
    let revoke = Access::Revoke {
        label: "phone".into(),
        keep: signer.clone(),
    };
    // Each step runs with `.ssh` searchable but not readable, as sshd and 1.0.0 can read it.
    let locked = |step: &Access| {
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o100)).unwrap();
        assert!(std::fs::read_dir(&ssh).is_err());
        let output = edit(&dir, step, &signer);
        std::fs::set_permissions(&ssh, std::fs::Permissions::from_mode(0o700)).unwrap();
        output
    };
    std::fs::write(&file, &original).unwrap();
    let read = locked(&Access::Read);
    assert!(read.status.success(), "{read:?}");
    let listing = parse(&read.stdout).unwrap();
    assert!(listing.has(&signer.fingerprint()) && listing.has(&key(5).fingerprint()));
    assert_eq!(listing.untagged, 4);
    // An edit needs the lock on the directory: it refuses and changes nothing.
    assert_eq!(locked(&revoke).status.code(), Some(3));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    // A link to a regular file is read through; a link to nothing is refused; no entry is empty.
    std::fs::rename(&file, dir.join("keys")).unwrap();
    symlink(dir.join("keys"), &file).unwrap();
    let read = locked(&Access::Read);
    assert!(read.status.success(), "{read:?}");
    assert!(parse(&read.stdout).unwrap().has(&key(5).fingerprint()));
    std::fs::remove_file(dir.join("keys")).unwrap();
    assert_eq!(locked(&Access::Read).status.code(), Some(3));
    assert_eq!(edit(&dir, &Access::Read, &signer).status.code(), Some(3));
    std::fs::remove_file(&file).unwrap();
    let read = locked(&Access::Read);
    assert!(read.status.success(), "{read:?}");
    let listing = parse(&read.stdout).unwrap();
    assert!(listing.tagged.is_empty() && listing.untagged == 0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn an_edit_confirms_only_the_file_it_renamed() {
    let dir = home("after-rename");
    let file = dir.join(".ssh/authorized_keys");
    let signer = key(1);
    let original = format!(
        "{}{}{OTHER}",
        entry("laptop", &signer, &signer),
        entry("phone", &key(5), &key(5))
    );
    let revoke = ["remove", "phone", "", signer.as_str(), MARK, "64"];
    // Right after the rename, a writer that takes no lock (1.0.0's pairing) puts the revoked key
    // back with a file of its own, or into the renamed file itself, or removes the file.
    for (writer, left) in [
        (
            "(ssh / 'other').write_text(ORIGINAL)\n        os.rename(ssh / 'other', ssh / 'authorized_keys')",
            Some(original.as_str()),
        ),
        (
            "with open(ssh / 'authorized_keys', 'r+') as same:\n            same.write(ORIGINAL)",
            Some(original.as_str()),
        ),
        ("os.unlink(ssh / 'authorized_keys')", None),
    ] {
        std::fs::write(&file, &original).unwrap();
        let hook = format!(
            "import os\nORIGINAL = {original:?}\nstate = []\ndef swap(event, args):\n    if event == 'os.rename' and not state:\n        state.append('renamed')\n    elif event == 'open' and state == ['renamed'] and str(args[0]) == 'authorized_keys':\n        state.append('replaced')\n        ssh = Path.home() / '.ssh'\n        {writer}\nsys.addaudithook(swap)"
        );
        let output = editor(&dir, &hook, &revoke, std::process::Stdio::piped());
        // Uncertain, never a listing that reads as removed.
        assert_eq!(output.status.code(), Some(7), "{writer}: {output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(std::fs::read_to_string(&file).ok().as_deref(), left);
        assert!(staging_files(&dir).is_empty());
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_keys_shown_under_a_label_go_in_one_edit_or_none() {
    let dir = home("revoke-set");
    let file = dir.join(".ssh/authorized_keys");
    let signer = key(1);
    let shown = |keys: &[PublicKey]| Access::Remove {
        label: "phone".into(),
        fingerprint: Some(
            keys.iter()
                .map(PublicKey::fingerprint)
                .collect::<Vec<_>>()
                .join(","),
        ),
    };
    let laptop = entry("laptop", &signer, &signer);
    // The second key's other line has a tag naming another key, or the second key is the one this
    // session signs in with: the first key's line stays too, byte for byte.
    for (second, extra, status) in [
        (key(6), entry("phone", &key(6), &key(7)), 6),
        (signer.clone(), String::new(), 4),
    ] {
        let original = format!(
            "{laptop}{}{}{extra}{OTHER}",
            entry("phone", &key(5), &key(5)),
            entry("phone", &second, &second)
        );
        std::fs::write(&file, &original).unwrap();
        let inode = std::fs::metadata(&file).unwrap().ino();
        let output = edit(&dir, &shown(&[key(5), second]), &signer);
        assert_eq!(output.status.code(), Some(status), "{output:?}");
        assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
        assert_eq!(std::fs::metadata(&file).unwrap().ino(), inode);
        assert!(staging_files(&dir).is_empty());
    }
    // Otherwise every key shown goes in the same edit.
    let original = format!(
        "{laptop}{}{}{OTHER}",
        entry("phone", &key(5), &key(5)),
        entry("phone", &key(6), &key(6))
    );
    std::fs::write(&file, &original).unwrap();
    let listing = run(&dir, &shown(&[key(5), key(6)]));
    assert_eq!(listing.labelled("phone").count(), 0);
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        format!("{laptop}{OTHER}")
    );
    let _ = std::fs::remove_dir_all(&dir);
}
