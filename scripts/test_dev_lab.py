"""Checks selected by the dev lab quick gate."""

import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parent.parent
MODULE = importlib.util.spec_from_file_location('dev_lab', ROOT / 'scripts/dev-lab.py')
lab = importlib.util.module_from_spec(MODULE)
MODULE.loader.exec_module(lab)
KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
ROTATED = KEY[:-1] + 'A'


class QuickSelection(unittest.TestCase):
    def test_requires_the_exact_quick_selector(self):
        result = subprocess.run(['node', 'scripts/check-serve-options.mjs', '--quik'], cwd=ROOT,
                                env=dict(os.environ, CHROME=''), capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertIn('[--quick]', result.stderr)


class DevLab(unittest.TestCase):
    def test_start_forwards_its_options(self):
        options = lab.parse_args(['start', '--no-build', '--live-www', '--extra-page-origin=https://localhost:8443',
                                  '--public-page-origin=https://page.example.test',
                                  '--public-provider-origin=https://provider.example.test:8443',
                                  '--public-relay-url=wss://page.example.test/relay/'])
        command = lab.serve_command(2222, KEY, Path('out'), options)
        self.assertEqual(command, ['scripts/reproduce-local.sh', 'serve', '--machine-ssh', '127.0.0.1:2222',
                                   '--machine-host-key', KEY, '--machine-user', 'farseed',
                                   '--authorized-key-out', 'out', '--credit', '--custom-offer',
                                   '--no-build', '--live-www', '--extra-page-origin=https://localhost:8443',
                                   '--public-page-origin=https://page.example.test',
                                   '--public-provider-origin=https://provider.example.test:8443',
                                   '--public-relay-url=wss://page.example.test/relay/'])
        with patch('sys.stderr'), self.assertRaises(SystemExit) as failed:
            lab.parse_args(['smoke', '--public-page-origin=https://page.example.test'])
        self.assertEqual(failed.exception.code, 2)

    def test_fault_refuses_unknown_operations(self):
        with patch('sys.stderr'), self.assertRaises(SystemExit) as failed:
            lab.parse_args(['fault', 'example', 'stop'])
        self.assertEqual(failed.exception.code, 2)

    def test_host_key_and_port_are_strict(self):
        self.assertEqual(lab.public_key(KEY + ' generated\n', host=True), KEY)
        self.assertEqual(lab.ssh_port('127.0.0.1:2222\n'), 2222)
        for text in (KEY + '\n' + KEY, KEY[:-1], KEY.replace('ssh-ed25519 ', 'ssh-rsa '), 'ssh-ed25519 AAAA'):
            with self.subTest(text=text), self.assertRaises(lab.LabError):
                lab.public_key(text, host=True)
        for publication in ('0.0.0.0:2222', '127.0.0.1:65536', '127.0.0.1:2222\n[::]:2222'):
            with self.subTest(publication=publication), self.assertRaises(lab.LabError):
                lab.ssh_port(publication)

    def test_key_handoff_waits_installs_once_and_accepts_rotation(self):
        with tempfile.TemporaryDirectory() as temporary, patch.object(lab, 'docker') as docker:
            path = Path(temporary) / 'key'
            self.assertIsNone(lab.sync_key('lab', path, None))
            docker.assert_not_called()
            path.write_text(KEY + '\n')
            current = lab.sync_key('lab', path, None)
            self.assertEqual(current, KEY)
            docker.assert_called_once_with('exec', '-i', 'lab', lab.CONTROL, 'install-key', input=KEY + '\n')
            self.assertEqual(lab.sync_key('lab', path, current), KEY)
            self.assertEqual(docker.call_count, 1)
            replacement = path.with_suffix('.new')
            replacement.write_text(ROTATED + '\n')
            replacement.replace(path)
            self.assertEqual(lab.sync_key('lab', path, current), ROTATED)
            path.write_text(ROTATED + ' extra\n')
            with self.assertRaises(lab.LabError):
                lab.sync_key('lab', path, ROTATED)
            path.write_text(ROTATED + ' ' * 512 + '\nunexpected\n')
            with self.assertRaisesRegex(lab.LabError, 'exceeds 512 bytes'):
                lab.sync_key('lab', path, ROTATED)
            self.assertEqual(docker.call_count, 2)
