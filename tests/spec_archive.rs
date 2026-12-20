//! The source-archive check `build.rs` runs when there is no git (`spec_archive.rs`).
#![cfg(not(target_arch = "wasm32"))]

#[path = "../spec_archive.rs"]
mod spec_archive;

use spec_archive::{Manifest, hex, parse, sha256, verify};
use std::path::PathBuf;

#[test]
fn sha256_matches_the_standard_vectors() {
    use sha2::Digest;
    assert_eq!(
        hex(&sha256(b"")),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        hex(&sha256(b"abc")),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    for len in [55, 56, 63, 64, 65, 1000, 100_003] {
        let data: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        assert_eq!(
            hex(&sha256(&data)),
            hex(&sha2::Sha256::digest(&data)),
            "{len}"
        );
    }
}

fn tree(name: &str, files: &[(&str, &str)]) -> (PathBuf, Manifest) {
    let root = std::env::temp_dir().join(format!(
        "farseed-spec-archive-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    let mut listed = Vec::new();
    for (path, body) in files {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, body).unwrap();
        listed.push((path.to_string(), hex(&sha256(body.as_bytes()))));
    }
    listed.sort();
    let manifest = Manifest {
        commit: "a".repeat(40),
        files: listed,
    };
    (root, manifest)
}

#[test]
fn an_archive_spec_must_match_the_manifest_exactly() {
    let files = [
        ("bundle/a.toml", "a = 1\n"),
        ("docs/tenants/t/profile.md", "# t\n"),
    ];
    let (root, manifest) = tree("exact", &files);
    verify(&root, &manifest).unwrap();

    std::fs::write(root.join("bundle/a.toml"), "a = 2\n").unwrap();
    assert!(
        verify(&root, &manifest)
            .unwrap_err()
            .contains("differs from the pinned tree")
    );
    std::fs::write(root.join("bundle/a.toml"), "a = 1\n").unwrap();

    std::fs::write(root.join("bundle/extra.toml"), "").unwrap();
    assert!(
        verify(&root, &manifest)
            .unwrap_err()
            .contains("is not one of the files")
    );
    std::fs::remove_file(root.join("bundle/extra.toml")).unwrap();

    std::fs::remove_file(root.join("docs/tenants/t/profile.md")).unwrap();
    assert!(verify(&root, &manifest).unwrap_err().contains("listed in"));
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn the_manifest_grammar_is_strict() {
    let digest = "0".repeat(64);
    let commit = format!("commit {}\n", "b".repeat(40));
    let good = format!("# note\n{commit}{digest}  a/b\n{digest}  a/c\n");
    let manifest = parse(&good).unwrap();
    assert_eq!(manifest.files.len(), 2);
    for bad in [
        format!("{digest}  a/b\n"),
        commit.clone(),
        format!("{commit}{commit}{digest}  a\n"),
        format!("{commit}{digest}  a/c\n{digest}  a/b\n"),
        format!("{commit}{digest}  ../x\n"),
        format!("{commit}{digest}  /x\n"),
        format!("{commit}{} a\n", "0".repeat(64)),
        format!("{commit}{}  a\n", "0".repeat(63)),
    ] {
        assert!(parse(&bad).is_err(), "{bad:?}");
    }
}

/// The committed manifest against the real files it lists: a changed chapter, which no code
/// compiles in, and a tracker file put back are both refused.
#[test]
fn the_committed_manifest_refuses_a_changed_or_added_file() {
    let repository = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(repository.join("spec-tree.sha256")).unwrap();
    let manifest = parse(&text).unwrap();
    let (root, _) = tree("committed", &[]);
    for (path, _) in &manifest.files {
        let file = root.join(path);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::copy(repository.join("spec").join(path), file).unwrap();
    }
    verify(&root, &manifest).unwrap();

    let chapter = root.join("04-security-model.md");
    let original = std::fs::read(&chapter).unwrap();
    std::fs::write(&chapter, [&original[..], b"\n"].concat()).unwrap();
    let refusal = verify(&root, &manifest).unwrap_err();
    assert!(
        refusal.contains("spec/04-security-model.md differs"),
        "{refusal}"
    );
    std::fs::write(&chapter, original).unwrap();

    std::fs::create_dir(root.join(".beads")).unwrap();
    std::fs::write(root.join(".beads/issues.jsonl"), "").unwrap();
    let refusal = verify(&root, &manifest).unwrap_err();
    assert!(refusal.contains("spec/.beads/issues.jsonl"), "{refusal}");
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn the_committed_manifest_parses() {
    let text =
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/spec-tree.sha256")).unwrap();
    let manifest = parse(&text).unwrap();
    assert_eq!(manifest.commit, env!("TAU_SPEC_COMMIT"));
}
