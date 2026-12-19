"""The pairing command on the page fetches scripts/pair-machine.sh at a pinned commit and checks
its SHA-256 before running it: the pin has to name the script as it is now."""

from hashlib import sha256
from pathlib import Path
import re
import subprocess
import unittest


ROOT = Path(__file__).resolve().parent.parent
PAIRING = (ROOT / 'www/ui/pairing.js').read_text()
SCRIPT = (ROOT / 'scripts/pair-machine.sh').read_bytes()


def pin(field, width):
    match = re.search(rf"\b{field}: '([0-9a-f]{{{width}}})'", PAIRING)
    assert match, f'pairScriptPin.{field}'
    return match[1]


class PairScriptPin(unittest.TestCase):
    def test_the_checksum_is_the_script_as_it_is_now(self):
        self.assertEqual(pin('sha256', 64), sha256(SCRIPT).hexdigest(),
                         'scripts/pair-machine.sh changed: commit it, then update pairScriptPin in www/ui/pairing.js')

    def test_the_pinned_commit_holds_the_same_script(self):
        commit = pin('commit', 40)
        shown = subprocess.run(['git', '-C', str(ROOT), 'show', f'{commit}:scripts/pair-machine.sh'],
                               capture_output=True, check=False)
        if shown.returncode:
            # A shallow clone may not hold the pinned commit; the checksum above still binds the bytes.
            self.skipTest(f'{commit} is not in this clone')
        self.assertEqual(shown.stdout, SCRIPT, 'the pinned commit holds another version of the script')

    def test_the_command_runs_only_the_checked_download(self):
        self.assertIn("https://raw.githubusercontent.com/douglaz/farseed/${pairScriptPin.commit}/scripts/pair-machine.sh", PAIRING)
        self.assertIn("echo '${pairScriptPin.sha256}  farseed-pair.sh' | sha256sum -c - && sh farseed-pair.sh", PAIRING)


if __name__ == '__main__':
    unittest.main()
