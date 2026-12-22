"""spec-tree.sha256 stays the pinned spec/ tree (scripts/spec-tree.py, spec_archive.rs), and the source
archive holds no working record (.gitattributes, scripts/source-archive.sh)."""
import io
import re
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/spec-tree.py"


def check(manifest):
    return subprocess.run([sys.executable, "-B", str(SCRIPT), "--check", "--manifest", str(manifest)],
                          capture_output=True, text=True)


class SpecTree(unittest.TestCase):
    def test_pin_contains_the_fixed_publisher_locator_amendment(self):
        channel = (ROOT / "spec/02-channel.md").read_text()
        self.assertTrue("**Fixed publisher locator.**" in channel, "CHN-19 amendment is missing")

    def test_committed_manifest_matches_the_pin(self):
        result = check(ROOT / "spec-tree.sha256")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_drifted_manifest_is_refused(self):
        text = (ROOT / "spec-tree.sha256").read_text()
        lines = text.splitlines(keepends=True)
        hashed = next(i for i, line in enumerate(lines) if "  " in line and not line.startswith("#"))
        digest = lines[hashed][:64]
        flipped = ("0" if digest[0] != "0" else "1") + digest[1:]
        with tempfile.TemporaryDirectory() as temporary:
            for name, changed in (("hash", text.replace(digest, flipped, 1)),
                                  ("missing file", "".join(lines[:hashed] + lines[hashed + 1:])),
                                  ("commit", text.replace("commit ", "commit 0" if "commit 0" not in text else "commit 1", 1)[:-1])):
                with self.subTest(name):
                    path = Path(temporary) / name
                    path.write_text(changed)
                    self.assertEqual(check(path).returncode, 1)


    def test_the_licence_statement_names_the_pin(self):
        pin = re.search(r"^commit ([0-9a-f]{40})$", (ROOT / "spec-tree.sha256").read_text(), re.M)[1]
        statement = (ROOT / "LICENSE-SPEC.md").read_text()
        self.assertIn(f"`{pin}`", statement)
        for text in re.findall(r"`(licenses/[^`]+)`", statement):
            self.assertTrue((ROOT / text).is_file(), text)

    def test_only_named_records_are_left_out(self):
        tree = set(subprocess.check_output(["git", "-C", str(ROOT / "spec"), "ls-tree", "-r", "--name-only", "HEAD"],
                                           text=True).splitlines())
        listed = set(re.findall(r"^[0-9a-f]{64}  (.+)$", (ROOT / "spec-tree.sha256").read_text(), re.M))
        self.assertLessEqual(listed, tree)
        self.assertIn(".beads/issues.jsonl", tree - listed)
        # Everything the build reads stays listed, so it stays checked.
        for name in tree:
            if name.startswith(("bundle/", "docs/tenants/", "docs/briefs/", "docs/adr/", "0")):
                self.assertIn(name, listed)
        self.assertIn("docs/design/delivery-declaration-v1.md", listed)


class SourceArchive(unittest.TestCase):
    def test_the_export_list_drops_records_and_keeps_the_build(self):
        data = subprocess.check_output(["git", "archive", "--worktree-attributes", "--format=tar", "HEAD"], cwd=ROOT)
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            names = {member.name for member in archive if member.isfile()}
        records = re.compile(r"(^|/)(\.beads|\.github|AGENTS\.md|\.git[a-z]+)(/|$)|^docs/(agents|internals)/|^scripts/(check-|test_|tracer)")
        self.assertEqual([name for name in names if records.search(name)], [])
        for name in ("Cargo.lock", "build.rs", "spec-tree.sha256", "LICENSE-MIT", "LICENSE-APACHE", "QUICKSTART.md",
                     "scripts/build-web.sh", "scripts/web_preparation.py", "scripts/voice_assets.py",
                     "scripts/release-origin.mjs", "scripts/third_party_notices.py", "licenses/musl.txt",
                     "packaging/docker/compose.yaml", "voice/espeak-ng/COPYING", "tracer/Cargo.toml"):
            self.assertIn(name, names)


if __name__ == "__main__":
    unittest.main()
