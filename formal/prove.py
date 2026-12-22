"""Compile the product loops with supplied byte slices, without the application graph."""
import os
from pathlib import Path
import subprocess
import tempfile


def extract():
    source = Path("src/redaction.rs").read_text()
    marker = next(line for line in source.splitlines() if line.startswith("pub const MARKER:"))
    start = source.index("fn replace_matches(")
    end = source.index("\n}", source.index("fn credential_matches(", start)) + 2
    product = source[start:end]

    # Cut at the sort postcondition and the final scan. Keep the complete path
    # for the marker cases, including allocation, sorting and byte emission.
    merge = product.index("    let mut merged:", product.index("ranges.sort_unstable();"))
    emit = product.index("    let mut output", merge)
    scan = product.index("    if held.matches(&output", emit)
    stop = product.index("\n}", scan) + 2
    return "\n".join([
        marker, product,
        "fn merge_sorted(ranges: impl Iterator<Item=(usize,usize)>) -> Vec<(usize,usize)> {",
        product[merge:emit], "merged }",
        "fn finish(output: Vec<u8>, held: &Held) -> Result<Redacted,String> {",
        product[scan:stop], Path("formal/harness.rs").read_text(),
    ])


def verify(path, *options):
    return subprocess.run(["kani", "--output-format", "terse", *options, str(path)],
                          env=dict(os.environ, RUSTFLAGS="--edition=2024"),
                          capture_output=bool(options), text=True)


def controls(path, original):
    for rule, mutation, case, expected in [
        ("start < last.1", "start <= last.1", """
         let out = replace_matches(b"xy", vec![(0,1),(1,2)], &Held(&[])).unwrap();
         assert!(out.bytes.len() == 2 * MARKER.len(), "touching interval boundary");
         """, "touching interval boundary"),
        ("if held.matches(&output", "if false && held.matches(&output",
         'check(b"!x", &[b"x", b"!<"]);', "held bytes survived"),
    ]:
        path.write_text(original.replace(rule, mutation) +
                        "#[kani::proof]\n#[kani::unwind(14)]\nfn mutation() {" + case + "}\n")
        result = verify(path, "--harness", "mutation")
        if result.returncode != 1 or f'Failed Checks: "{expected}"' not in result.stdout:
            raise RuntimeError(f"missing failure for {rule}\n{result.stdout}\n{result.stderr}")
        print("control rejected", expected)


if __name__ == "__main__":
    if "0.68.0" not in subprocess.check_output(["kani", "--version"], text=True):
        raise RuntimeError("expected verifier 0.68.0")
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder, "proof.rs")
        original = extract()
        path.write_text(original)
        verify(path).check_returncode()
        controls(path, original)
