//! The application comparisons retain the witness schemas their drivers implement.
//! The confinement workflow checks the current specification's complete emitted corpus.

use std::process::Command;

pub(crate) const REVISION: &str = "9086166b0ee62387da6440da059f5b89f01a0d8d";

pub(crate) fn read(file: &str) -> Vec<u8> {
    let object = format!("{REVISION}:{file}");
    let output = Command::new("git")
        .current_dir(concat!(env!("CARGO_MANIFEST_DIR"), "/spec"))
        .args(["show", &object])
        .output()
        .unwrap_or_else(|error| panic!("cannot read witness {object}: {error}"));
    assert!(
        output.status.success(),
        "cannot read witness {object}; fetch the specification history: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}
