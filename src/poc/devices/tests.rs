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
        .arg(step.command(&key(1)).unwrap())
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
            Access::Remove {
                label: bad.into(),
                fingerprint: None
            }
            .command(&key(1))
            .is_err()
        );
        assert!(
            Access::Add {
                label: bad.into(),
                key: key(1)
            }
            .command(&key(1))
            .is_err()
        );
    }
    assert!(valid_label("laptop-2"));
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

    // A fingerprint removes only its own line under the label.
    let extra = Access::Add {
        label: "laptop".into(),
        key: key(4),
    };
    run(&dir, &extra);
    let one = Access::Remove {
        label: "laptop".into(),
        fingerprint: Some(key(4).fingerprint()),
    };
    let one = run(&dir, &one);
    assert!(one.has(&key(2).fingerprint()) && !one.has(&key(4).fingerprint()));
    let all = Access::Remove {
        label: "laptop".into(),
        fingerprint: None,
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
        &Access::Remove {
            label: "tablet".into(),
            fingerprint: None,
        },
    );
    let other = Access::Remove {
        label: "phone".into(),
        fingerprint: Some(key(9).fingerprint()),
    };
    run(&dir, &other);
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
        .arg(Access::Read.command(&key(1)).unwrap())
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
            .args(["-c", &step.command(&own).unwrap()])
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
    let step = Access::Remove {
        label: "phone".into(),
        fingerprint: Some(abandoned.fingerprint()),
    };
    let output = Command::new("sh")
        .args(["-c", &step.command(&active).unwrap()])
        .env("HOME", &dir)
        .output()
        .unwrap();
    assert_eq!(std::fs::read_to_string(&file).unwrap(), original);
    assert_eq!(output.status.code(), Some(4));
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
    if event != 'open' or args[1] != 'r':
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
            "remove",
            "phone",
            &abandoned.fingerprint(),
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
