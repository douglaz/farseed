"""The offline advisory scan matches Cargo's version rules and fails on what applies."""
from pathlib import Path
import importlib.util
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location('check_advisories', HERE / 'check-advisories.py')
scan_module = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scan_module)

LOCK = '''version = 4

[[package]]
name = "demo"
version = "1.2.3"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "farseed-relay"
version = "1.0.0-rc.1"
'''


def advisory(ident, package, patched, unaffected=(), extra=''):
    return (f'```toml\n[advisory]\nid = "{ident}"\npackage = "{package}"\ndate = "2026-01-01"\n{extra}\n'
            f'[versions]\npatched = {list(patched)!r}\nunaffected = {list(unaffected)!r}\n```\n\n# {ident} title\n'
            ).replace("'", '"')


class Versions(unittest.TestCase):
    def test_cargo_requirements(self):
        v = lambda text: scan_module.parse_version(text)[0]
        cases = [('1.2.3', '>= 1.2.3', True), ('1.2.2', '>= 1.2.3', False), ('1.2.3', '< 1.2.3', False),
                 ('0.7.5', '^0.7.6', False), ('0.7.9', '^0.7.6', True), ('0.8.0', '^0.7.6', False),
                 ('0.0.3', '^0.0.3', True), ('0.0.4', '^0.0.3', False), ('1.9.0', '^1.2', True),
                 ('1.3.0', '~1.2', False), ('1.2.9', '~1.2.1', True), ('0.104.0-alpha.7', '>= 0.104.0-alpha.8', False),
                 ('0.103.16', '>= 0.103.16, < 0.104.0-alpha.1', True), ('1.0.0-rc.1', '< 1.0.0', True),
                 ('1.53.2', '>= 1.51.6, < 1.52.0', False)]
        for version, requirement, expected in cases:
            with self.subTest(version=version, requirement=requirement):
                self.assertEqual(scan_module.satisfies(v(version), requirement), expected)

    def test_affected_honours_patched_and_unaffected(self):
        self.assertTrue(scan_module.affected('1.0.154', {'patched': ['>= 1.0.157'], 'unaffected': ['< 1.0.131']}))
        self.assertFalse(scan_module.affected('1.0.130', {'patched': ['>= 1.0.157'], 'unaffected': ['< 1.0.131']}))
        self.assertFalse(scan_module.affected('1.0.157', {'patched': ['>= 1.0.157']}))


class Scan(unittest.TestCase):
    def run_scan(self, files, ignore=None):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            for name, text in files.items():
                path = root / 'db' / 'crates' / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            (root / 'Cargo.lock').write_text(LOCK)
            return scan_module.scan(root / 'db', root / 'Cargo.lock', ignore or {})

    def test_a_vulnerability_on_a_locked_version_fails(self):
        _, packages, failures, _, _ = self.run_scan({'demo/RUSTSEC-1.md': advisory('RUSTSEC-1', 'demo', ['>= 1.2.4'])})
        self.assertEqual(packages, 2)
        self.assertEqual(failures, ['RUSTSEC-1 demo 1.2.3: RUSTSEC-1 title'])

    def test_informational_withdrawn_patched_and_workspace_crates_pass(self):
        files = {
            'demo/RUSTSEC-2.md': advisory('RUSTSEC-2', 'demo', [], extra='informational = "unmaintained"'),
            'demo/RUSTSEC-3.md': advisory('RUSTSEC-3', 'demo', [], extra='withdrawn = "2026-01-02"'),
            'demo/RUSTSEC-4.md': advisory('RUSTSEC-4', 'demo', ['>= 1.2.0']),
            'farseed-relay/RUSTSEC-5.md': advisory('RUSTSEC-5', 'farseed-relay', ['>= 9.0.0']),
        }
        _, _, failures, notes, _ = self.run_scan(files)
        self.assertEqual(failures, [])
        self.assertEqual(len(notes), 2)

    def test_an_accepted_advisory_passes_and_a_stale_acceptance_fails(self):
        files = {'demo/RUSTSEC-1.md': advisory('RUSTSEC-1', 'demo', ['>= 1.2.4'])}
        _, _, failures, notes, stale = self.run_scan(files, {'RUSTSEC-1': 'reason', 'RUSTSEC-9': 'gone'})
        self.assertEqual(failures, [])
        self.assertIn('accepted', notes[0])
        self.assertEqual(stale, ['RUSTSEC-9'])

    def test_every_acceptance_has_a_reason(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'ignore.txt'
            path.write_text('RUSTSEC-1\n')
            with self.assertRaises(SystemExit):
                scan_module.ignored(path)
        self.assertTrue(all(scan_module.ignored(HERE / 'advisory-ignore.txt').values()))


if __name__ == '__main__':
    unittest.main()
