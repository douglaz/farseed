"""The tracked-file scan finds each kind of leak, and this checkout has none."""
from pathlib import Path
import subprocess
import tempfile
import unittest

if __package__:
    from . import release_scan
else:
    import release_scan

ROOT = Path(__file__).resolve().parent.parent
# Each needle is assembled here so that this file stays clean itself.
NEEDLES = {
    'build-tool attribution': ['Co-' + 'Authored-By: Someone <someone@example.org>', 'Generated ' + 'with [a tool]', '\U0001F916'],
    'private IPv4 address': ['192.' + '168.7.20', '10.' + '1.2.3', '172.' + '16.0.9', '100.' + '101.5.6'],
    'tailnet host name': ['box.tail0a1b2c.' + 'ts.net'],
    'private key': ['-----BEGIN OPENSSH ' + 'PRIVATE KEY-----\n' + 'b3BlbnNzaC1rZXktdjEA' * 3],
    'access token': ['sk' + '-' + 'a1B2' * 8, 'ghp' + '_' + 'a1B2' * 9, 'AKIA' + 'ABCDEFGHIJKLMNOP'],
}
SAFE = ('127.0.0.1 192.0.2.10 203.0.113.7 198.51.100.4 0.0.0.0:443 8.8.8.8 1.10.0.0.1 version 10.2.3\n'
        'wss://<machine>.<tailnet>.ts.net/ /-----BEGIN PRIVATE KEY-----[\\s\\S]*?-----END/ sk-short\n')


class Scan(unittest.TestCase):
    def test_this_checkout_is_clean(self):
        self.assertEqual(release_scan.scan(ROOT), [])

    def test_each_needle_is_found_in_tracked_files_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.check_call(['git', 'init', '--quiet', str(root)])
            (root / 'safe.md').write_text(SAFE)
            (root / 'untracked.md').write_text(NEEDLES['tailnet host name'][0])
            expected = []
            for index, (what, needles) in enumerate(NEEDLES.items()):
                for number, needle in enumerate(needles):
                    name = f'file-{index}-{number}.txt'
                    (root / name).write_text('first line\n' + needle + ' end\n')
                    expected.append((name, 2, what))
            names = ['safe.md', *(name for name, _, _ in expected)]
            subprocess.check_call(['git', '-C', str(root), 'add', '--', *names])
            found = release_scan.scan(root)
            self.assertEqual([(name, line, what.split(':')[0]) for name, line, what in found], expected)
            for name, _, what in found:
                if what in ('private key', 'access token'):
                    continue
                self.assertIn(what.split(': ', 1)[1], (root / name).read_text())
            # A credential is named by its kind and place alone.
            secrets = [needle for kind in ('private key', 'access token') for needle in NEEDLES[kind]]
            self.assertFalse(any(secret.splitlines()[-1] in what for _, _, what in found for secret in secrets))

    def test_an_allowed_address_is_allowed_in_its_own_file_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            subprocess.check_call(['git', 'init', '--quiet', str(root)])
            name = 'src/local_network.rs'
            address = sorted(release_scan.ALLOWED[name])[0]
            for path in (root / name, root / 'elsewhere.txt'):
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(address + '\n')
            subprocess.check_call(['git', '-C', str(root), 'add', '--', name, 'elsewhere.txt'])
            self.assertEqual(release_scan.scan(root), [('elsewhere.txt', 1, 'private IPv4 address: ' + address)])


if __name__ == '__main__':
    unittest.main()
