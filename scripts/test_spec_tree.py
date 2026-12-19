"""spec-tree.sha256 stays the pinned spec/ tree (scripts/spec-tree.py, spec_archive.rs)."""
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts/spec-tree.py"


def check(manifest):
    return subprocess.run([sys.executable, "-B", str(SCRIPT), "--check", "--manifest", str(manifest)],
                          capture_output=True, text=True)


class SpecTree(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
