"""The local-path check finds this machine's folders inside packed files and allows only the listed examples."""
import gzip
import importlib.util
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location('check_local_paths', ROOT / 'scripts/check-local-paths.py')
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

LOCAL = {b'/work/checkout': 'the checkout', b'/opt/packages': 'the Cargo home'}


class LocalPaths(unittest.TestCase):
    def scan(self, files):
        """The findings, without the folder names, for files written under a release directory."""
        with tempfile.TemporaryDirectory() as temporary:
            for name, data in files.items():
                path = Path(temporary, 'release', name)
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)
            _, findings = check.scan([str(Path(temporary, 'release'))], LOCAL)
            return [(name.split('/release/', 1)[1], what, count) for name, what, count in findings]

    def test_each_kind_is_found(self):
        self.assertEqual(self.scan({
            'clean': b'see /usr/share, /home, https://example.org/homepage and /cargo/registry\0',
            'module.wasm': b'\0/home/someone/.cargo/registry/src/lib.rs\0/Users/someone/x\0',
            'tool': b'/opt/packages/registry/a.rs\0/work/checkout/src/b.rs\0/work/checkout/c.rs',
        }), [('module.wasm', 'a home directory', 2), ('tool', 'the checkout', 2), ('tool', 'the Cargo home', 1)])

    def test_archives_and_sidecars_are_unpacked(self):
        leak = b'x /home/someone/y'
        packed = io.BytesIO()
        with tarfile.open(fileobj=packed, mode='w:gz') as archive:
            for name, data in (('served/a.js.gz', gzip.compress(leak)),
                               ('served/b.js.br', subprocess.run(['brotli', '-c'], input=leak, capture_output=True, check=True).stdout),
                               ('home/someone/c', b'')):
                member = tarfile.TarInfo(name)
                member.size = len(data)
                archive.addfile(member, io.BytesIO(data))
        self.assertLessEqual({
            ('web.tar.gz/served/a.js', 'a home directory', 1),
            ('web.tar.gz/served/b.js', 'a home directory', 1),
            ('web.tar.gz/home/someone/c', 'a home directory', 1)}, set(self.scan({'web.tar.gz': packed.getvalue()})))

    def test_only_the_listed_examples_are_allowed(self):
        name = 'templates/control-center/playbook.md'
        text = (ROOT / name).read_bytes()
        self.assertEqual(self.scan({name: text}), [])
        self.assertEqual(self.scan({name: text + b'/home/nixos'}), [(name, 'a home directory', 1)])
        self.assertEqual(self.scan({name: text.replace(b'/home/nixos/', b'/home/other/')}), [(name, 'a home directory', 1)])
        self.assertEqual(self.scan({'other.md': text}), [('other.md', 'a home directory', 2)])


if __name__ == '__main__':
    unittest.main()
