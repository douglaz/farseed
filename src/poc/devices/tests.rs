use super::*;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

fn key(byte: u8) -> PublicKey {
    PublicKey::from_bytes(&[byte; 32])
}

/// Runs a step's script with `home` as the login's home directory.
fn run(home: &Path, step: &Access) -> Listing {
    let output = Command::new("sh")
        .arg("-c")
        .arg(step.command_as(&key(1)).unwrap())
        .env("HOME", home)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    parse(&output.stdout).unwrap()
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
                keep: key(1)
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
fn a_removal_runs_only_with_the_signing_key_and_never_by_tag() {
    let revoke = Access::Revoke {
        label: "phone".into(),
        keep: key(1),
    };
    assert!(revoke.command().is_err());
    assert!(Access::Retire { key: key(2) }.command().is_err());
    assert!(revoke.command_as(&key(1)).is_ok());
    assert!(Access::Read.command().is_ok());
    // A recorded removal by tag still reads, but never runs.
    let recorded: Access = serde_json::from_str(&format!(
        r#"{{"kind":"remove","label":"phone","fingerprint":"{}"}}"#,
        key(2).fingerprint()
    ))
    .unwrap();
    assert!(recorded.command_as(&key(1)).is_err());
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

    // Retiring a key removes only the lines that hold it.
    let extra = Access::Add {
        label: "laptop".into(),
        key: key(4),
    };
    run(&dir, &extra);
    let one = run(&dir, &Access::Retire { key: key(4) });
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
    run(&dir, &Access::Retire { key: key(9) });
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
        "farseed-access untagged 0 {}\nfarseed-access tagged {} # farseed:phone:{}\n",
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
    let forged = parse(b"farseed-access untagged 0 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\nfarseed-access signin now; SHA256:x\n").unwrap();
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
    let remove = |key: &PublicKey| {
        Command::new("sh")
            .args([
                "-c",
                &Access::Retire { key: key.clone() }
                    .command_as(&active)
                    .unwrap(),
            ])
            .env("HOME", &dir)
            .output()
            .unwrap()
    };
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
    // Inject an I/O error on the candidate readback. All other operations use the real file.
    let output = Command::new("python3")
        .args([
            "-c",
            r#"
import errno
from pathlib import Path
import runpy
import sys

script, *args = sys.argv[1:]
target = Path.home() / '.ssh' / 'authorized_keys'
original = target.stat()

def fail_readback(event, args):
    if event != 'open' or args[1] != 'r' or not isinstance(args[0], str):
        return
    path = Path(args[0])
    if path.parent == target.parent and (path.name.startswith('.farseed-') or
            path == target and path.stat().st_ino != original.st_ino):
        raise OSError(errno.EIO, 'injected readback failure')

sys.addaudithook(fail_readback)
sys.argv = [script, *args]
runpy.run_path(script, run_name='__main__')
"#,
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/poc/devices/authorized_keys.py"
            ),
            "retire",
            "",
            abandoned.as_str(),
            active.as_str(),
            MARK,
            "64",
        ])
        .env("HOME", &dir)
        .output()
        .unwrap();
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
    let harness = format!(
        "import errno\nimport runpy\nimport sys\nfrom pathlib import Path\n{hook}\nscript, *args = sys.argv[1:]\nsys.argv = [script, *args]\nrunpy.run_path(script, run_name='__main__')\n"
    );
    Command::new("python3")
        .args(["-c", &harness])
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/src/poc/devices/authorized_keys.py"
        ))
        .args(args)
        .env("HOME", home)
        .stdout(stdout)
        .output()
        .unwrap()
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
    let step = Access::Retire { key: abandoned };
    let output = Command::new("sh")
        .args(["-c", &step.command_as(&active).unwrap()])
        .env("HOME", &dir)
        .output()
        .unwrap();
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
    let output = Command::new("sh")
        .args(["-c", &step.command_as(&active).unwrap()])
        .env("HOME", &dir)
        .output()
        .unwrap();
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
    let step = Access::Retire { key: old.clone() };
    let output = Command::new("sh")
        .args(["-c", &step.command_as(&new).unwrap()])
        .env("HOME", &dir)
        .output()
        .unwrap();
    let left = std::fs::read_to_string(&file).unwrap();
    assert!(
        !(output.status.success() && left.contains(old.as_str())),
        "the removal succeeded but the old key is still on the server: {output:?}"
    );
    // The whole edit is refused, and a listing shows the old key by the key on its line.
    assert_eq!(output.status.code(), Some(6), "{output:?}");
    assert_eq!(
        step.ending(
            output.status.code().map(|code| code as u32),
            false,
            &output.stdout
        ),
        Ending::Mismatched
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
    // Such an ending is uncertain, and a fresh read settles it.
    let add = Access::Add {
        label: "phone".into(),
        key: key(3),
    };
    assert_eq!(add.ending(Some(7), false, b""), Ending::Uncertain);
    assert!(run(&dir, &Access::Read).has(&key(3).fingerprint()));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_a_refusal_proves_that_an_edit_changed_nothing() {
    let edit = Access::Retire { key: key(2) };
    let listed = format!("{MARK} untagged 0 {}\n", "0".repeat(64));
    assert!(matches!(
        edit.ending(Some(0), false, listed.as_bytes()),
        Ending::Listed(_)
    ));
    assert!(matches!(
        edit.ending(Some(3), false, b""),
        Ending::Refused(_)
    ));
    assert_eq!(edit.ending(Some(4), false, b""), Ending::ActiveKey);
    assert!(matches!(
        edit.ending(Some(5), false, b""),
        Ending::Refused(_)
    ));
    assert_eq!(edit.ending(Some(6), false, b""), Ending::Mismatched);
    // A lost status or output, a crash, or a cut-short listing may follow the rename.
    for (status, truncated, output) in [
        (Some(7), false, b"".as_slice()),
        (Some(1), false, b""),
        (Some(120), false, b""),
        (None, false, b""),
        (Some(0), true, listed.as_bytes()),
        (Some(0), false, b"no listing"),
    ] {
        assert_eq!(edit.ending(status, truncated, output), Ending::Uncertain);
    }
    // A read changes nothing, so its failures are plain refusals.
    assert!(matches!(
        Access::Read.ending(None, false, b""),
        Ending::Refused(_)
    ));
    assert!(matches!(
        Access::Read.ending(Some(6), false, b""),
        Ending::Refused(_)
    ));
}
