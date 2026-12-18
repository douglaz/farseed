use super::*;
use std::path::Path;
use std::process::Command;

fn key(byte: u8) -> PublicKey {
    PublicKey::from_bytes(&[byte; 32])
}

/// Runs a step's script with `home` as the login's home directory.
fn run(home: &Path, step: &Access) -> Listing {
    let output = Command::new("sh")
        .arg("-c")
        .arg(step.command().unwrap())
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
            .command()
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
    // The hand-written lines are still the file's first bytes; only a final newline was added.
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(text.starts_with(&format!("{OTHER}\n")), "{text}");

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
            "{OTHER}\n{} # farseed:phone:{}\n",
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
