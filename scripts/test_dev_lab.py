"""Checks selected by the dev lab quick gate."""

import importlib.util
import json
import os
from pathlib import Path
import runpy
import subprocess
import sys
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

    def test_fault_takes_a_known_service(self):
        self.assertEqual(lab.parse_args(['fault', 'lab', 'break-config']).service, 'demo-harness')
        self.assertEqual(lab.parse_args(['fault', 'lab', 'break-service', 'hermes']).service, 'hermes')
        with patch('sys.stderr'), self.assertRaises(SystemExit) as failed:
            lab.parse_args(['fault', 'lab', 'break-config', 'sshd'])
        self.assertEqual(failed.exception.code, 2)

    def test_break_binary_takes_bundle_tools_and_service_faults_take_services(self):
        self.assertEqual(lab.parse_args(['fault', 'lab', 'break-binary', 'codex']).service, 'codex')
        self.assertEqual(lab.parse_args(['fault', 'lab', 'restore-check', 'antigravity']).service, 'antigravity')
        self.assertEqual(lab.parse_args(['fault', 'lab', 'wipe-config', 'claude-code']).service, 'claude-code')
        for arguments in (['break-binary'], ['break-binary', 'demo-harness'], ['break-config', 'codex'],
                          ['break-service', 'claude-code'], ['wipe-config'], ['wipe-config', 'demo-harness']):
            with self.subTest(arguments=arguments), patch('sys.stderr'), self.assertRaises(SystemExit) as failed:
                lab.parse_args(['fault', 'lab', *arguments])
            self.assertEqual(failed.exception.code, 2)

    def test_each_mode_selects_its_distribution(self):
        for mode in ('start', 'smoke', 'prepare'):
            self.assertEqual(lab.parse_args([mode]).distro, 'debian')
            for distro in ('debian', 'ubuntu', 'arch'):
                self.assertEqual(lab.parse_args([mode, '--distro', distro]).distro, distro)
        with patch('sys.stderr'), self.assertRaises(SystemExit) as failed:
            lab.parse_args(['smoke', '--distro', 'fedora'])
        self.assertEqual(failed.exception.code, 2)
        with patch.object(lab, 'docker', return_value=subprocess.CompletedProcess([], 0)) as docker:
            tags = [lab.ensure_image(False, distro) for distro in lab.DISTROS]
        self.assertEqual(tags, [lab.IMAGE, f'{lab.IMAGE}-ubuntu', f'{lab.IMAGE}-arch'])
        self.assertEqual([call.args[-1] for call in docker.call_args_list], tags)

    def test_image_tag_follows_the_build_context(self):
        with tempfile.TemporaryDirectory() as temporary:
            context = Path(temporary)
            (context / 'Dockerfile').write_text('FROM scratch\n')
            first = lab.image_tag(context)
            self.assertRegex(first, r'^farseed-dev-lab:src-[0-9a-f]{12}$')
            self.assertEqual(lab.image_tag(context), first)
            (context / 'probe').write_text('changed\n')
            self.assertNotEqual(lab.image_tag(context), first)
        self.assertEqual(lab.IMAGE, lab.image_tag())


PROBE_SPEC = importlib.util.spec_from_loader('probe', loader=None)
probe = importlib.util.module_from_spec(PROBE_SPEC)
exec(compile((ROOT / 'scripts/dev-lab/probe').read_text(), 'probe', 'exec'), probe.__dict__)


class Probe(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        home = Path(self.temporary.name)
        tools = {command: (name, version, home / path.relative_to(probe.HOME))
                 for command, (name, version, path) in probe.TOOLS.items()}
        patcher = patch.dict(probe.TOOLS, tools)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.home = home

    def run_probe(self, *argv):
        with patch('sys.stdout') as out, patch('sys.stderr'):
            code = probe.main(list(argv))
        return code, ''.join(call.args[0] for call in out.write.call_args_list)

    def test_version_lines_name_each_tool(self):
        for command in ('hermes', 'openclaw', 'claude', 'codex', 'agy', 't3'):
            code, output = self.run_probe(f'/usr/local/bin/{command}', '--version')
            self.assertEqual(code, 0)
            self.assertRegex(output, rf'^{command} \d+\.\d+(\.\d+)? \(.+, offline lab probe\)\n$')
        self.assertEqual(self.run_probe('/usr/local/bin/hermes', 'install')[0], 2)
        self.assertEqual(self.run_probe('/usr/local/bin/curl', '--version')[0], 2)

    def test_health_checks_read_the_settings(self):
        config = self.home / '.hermes/config.yaml'
        self.assertEqual(self.run_probe('hermes', 'config', 'check')[0], 1, 'missing settings')
        config.parent.mkdir(parents=True)
        config.write_text('model: farseed-lab\n')
        self.assertEqual(self.run_probe('hermes', 'config', 'check')[0], 0)
        config.write_text('model: invalid\n')
        self.assertEqual(self.run_probe('hermes', 'config', 'check')[0], 1)
        settings = self.home / '.openclaw/openclaw.json'
        settings.parent.mkdir(parents=True)
        settings.write_text('{"gateway": {"mode": "local", "bind": "loopback"}}')
        self.assertEqual(self.run_probe('openclaw', 'config', 'validate')[0], 0)
        settings.write_text('{"gateway": {"bind": "loopback"}}')
        self.assertEqual(self.run_probe('openclaw', 'gateway', 'run')[0], 1, 'local mode is required')
        settings.write_text('{"gateway": "invalid"}')
        self.assertEqual(self.run_probe('openclaw', 'config', 'validate')[0], 1)
        self.assertEqual(self.run_probe('openclaw', 'gateway', 'run')[0], 1, 'a broken gateway exits')

    def test_updates_keep_user_settings_and_roll_back(self):
        with patch.object(sys, 'dont_write_bytecode', True):
            installer = runpy.run_path(str(ROOT / 'scripts/dev-lab/farseed-lab-install'))
        shared = installer['Tool'].install.__globals__
        shared['probe'].HOME = self.home
        for command, (name, version, path) in probe.TOOLS.items():
            shared['probe'].TOOLS[command] = (name, version, path)
        shared['ROOT'] = self.home / 'root'
        shared['systemctl'] = lambda *words: 1  # The service is not running.
        settings = self.home / '.openclaw/openclaw.json'
        settings.parent.mkdir()
        original = '{"user": "kept", "gateway": {"port": 19000}}'
        settings.write_text(original)
        tool = installer['Tool']('openclaw', 'arch')
        with patch('shutil.chown'):
            tool.install()
            merged = settings.read_text()
            self.assertEqual(json.loads(merged), {'user': 'kept', 'gateway': {'port': 19000, 'mode': 'local', 'bind': 'loopback'}})
            self.assertEqual([copy.read_text() for copy in installer['backups'](settings)], [original])
            tool.install()
            tool.install()
            self.assertEqual([copy.read_text() for copy in installer['backups'](settings)], [original, merged])
            with self.assertRaisesRegex(installer['Rejected'], 'rolled back'):
                tool.install('config')
            self.assertEqual(settings.read_text(), merged)
            settings.write_text('{"gateway": "invalid"}')
            shared['systemctl'] = lambda *words: 0
            tool.repair()
            self.assertEqual(settings.read_text(), merged, 'repair restores the newest valid backup')
        self.assertTrue((self.home / 'root/usr/bin/openclaw').exists())

    def test_lab_shell_scripts_parse(self):
        for name in ('lab-control', 'systemctl', 'systemd-run', 'journalctl', 'df', 'gateway-run', 'gateway-check', 'distro-profile', 'packages', 'internet'):
            path = ROOT / 'scripts/dev-lab' / name
            shell = 'bash' if path.read_text().startswith('#!/bin/bash') else 'sh'
            result = subprocess.run([shell, '-n', str(path)], capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, f'{name}: {result.stderr}')
