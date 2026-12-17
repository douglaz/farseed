#!/usr/bin/env python3
"""Serve options of scripts/reproduce-local.sh that are refused before any listener starts.

Run in the web development shell (node is required): python3 -B -m unittest discover -s scripts -p test_reproduce_local.py
"""
import importlib.util
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
ENTRY = ROOT / 'scripts/reproduce-local.sh'
SOURCE = importlib.util.spec_from_file_location('reproduce_local', ENTRY.with_suffix('.py'))
runner = importlib.util.module_from_spec(SOURCE)
SOURCE.loader.exec_module(runner)
BANNER = 'SYNTHETIC: provider, invoice, payment, model and identities'
# An Ed25519 public key blob of the right shape; serve never connects with it.
HOST_KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl'
TARGET = Path(os.environ.get('CARGO_TARGET_DIR') or ROOT / 'target')
if not TARGET.is_absolute():
    TARGET = ROOT / TARGET
BUILT = (TARGET / 'debug/tracer').is_file() and (ROOT / 'dist/tracer/pkg/tau_web_bg.wasm').is_file()
BUILD_ENV = dict(os.environ, TAU_POC_TRACER=str(TARGET / 'debug/tracer'))


def serve(*arguments, env=None, cwd=ROOT):
    return subprocess.run([str(ENTRY), *arguments], cwd=cwd, env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True, timeout=300)


class RefusedOptions(unittest.TestCase):
    def refused(self, message, *arguments):
        result = serve('serve', *arguments)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn(message, result.stdout)
        self.assertIn('Usage: scripts/reproduce-local.sh [serve', result.stdout)
        # Refused before the stack: no banner, no build, no listener.
        self.assertNotIn(BANNER, result.stdout)
        self.assertNotIn('Fixture listeners', result.stdout)

    def test_unknown_and_repeated_options(self):
        self.refused('unknown serve option "--machine-sshh"', '--machine-sshh', '127.0.0.1:2222')
        self.refused('unknown serve option "--verbose"', '--verbose')
        self.refused('unknown serve option "extra"', 'extra')
        self.refused('--no-build given twice', '--no-build', '--no-build')
        self.refused('--no-build takes no value', '--no-build=yes')
        self.refused('--authorized-key-out needs a value', '--authorized-key-out')
        # A forgotten value never swallows the next option.
        self.refused('--authorized-key-out needs a value', '--authorized-key-out', '--no-build')
        self.refused('--machine-ssh needs a value', '--machine-ssh', '--machine-host-key', HOST_KEY)

    def test_options_outside_serve_are_refused(self):
        for arguments in (('--no-build',), ('check', '--no-build'), ('--machine-ssh', '127.0.0.1:2222'),
                          ('--live-www',), ('check', '--live-www')):
            with self.subTest(arguments=arguments):
                result = serve(*arguments)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn('Usage: scripts/reproduce-local.sh [serve', result.stdout)
                self.assertNotIn(BANNER, result.stdout)

    def test_machine_endpoint_must_be_loopback(self):
        for endpoint in ('10.0.0.5:22', '192.0.2.10:22', '0.0.0.0:2222', '127.0.0.2:2222', 'localhost:2222',
                         '::1:2222', '[::]:2222', '[::ffff:127.0.0.1]:2222', '127.0.0.1', '127.0.0.1:0',
                         '127.0.0.1:65536', '127.0.0.1:02222', '127.0.0.1:+22', 'example.org:22'):
            with self.subTest(endpoint=endpoint):
                self.refused('--machine-ssh must be 127.0.0.1:PORT or [::1]:PORT', '--machine-ssh', endpoint,
                             '--machine-host-key', HOST_KEY)

    def test_machine_needs_a_host_key_and_the_key_must_be_ed25519(self):
        self.refused('--machine-ssh needs --machine-host-key', '--machine-ssh', '127.0.0.1:2222')
        for key in ('ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ', HOST_KEY + ' root@machine', HOST_KEY.split()[1],
                    'ssh-ed25519', 'ssh-ed25519 AAAA', 'ssh-ed25519  ' + HOST_KEY.split()[1],
                    'ssh-ed25519 ' + HOST_KEY.split()[1][:-4]):
            with self.subTest(key=key):
                result = serve('serve', '--machine-ssh', '127.0.0.1:2222', '--machine-host-key', key)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn('--machine-host-key', result.stdout)
                self.assertNotIn(BANNER, result.stdout)

    def test_machine_only_options_need_the_machine(self):
        self.refused('--machine-host-key applies only with --machine-ssh', '--machine-host-key', HOST_KEY)
        self.refused('--machine-user applies only with --machine-ssh', '--machine-user', 'arch')

    def test_machine_user_follows_the_page_rule(self):
        for user in ('Arch', '1arch', 'a' * 33, 'ar ch', 'root@x', ''):
            with self.subTest(user=user):
                self.refused('--machine-user must be', '--machine-ssh', '127.0.0.1:2222', '--machine-host-key',
                             HOST_KEY, '--machine-user', user)

    def test_authorized_key_out_needs_an_existing_folder_and_a_file_name(self):
        with tempfile.TemporaryDirectory() as temporary:
            self.refused('does not exist', '--authorized-key-out', str(Path(temporary) / 'missing/key'))
            self.refused('is a folder', '--authorized-key-out', temporary)

    def test_accepted_options_are_normalized_by_the_shared_parser(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = subprocess.run(['node', str(ROOT / 'scripts/serve-options.mjs'), '--machine-ssh', '[::1]:2222',
                                     f'--machine-host-key={HOST_KEY}', '--authorized-key-out', 'key', '--no-build'],
                                    cwd=temporary, stdout=subprocess.PIPE, text=True, check=True)
            self.assertEqual(result.stdout.strip(), (
                '{"machine_ssh":"[::1]:2222","machine_host_key":"%s","machine_user":"arch",'
                '"authorized_key_out":"%s","no_build":true,"credit":false,"custom_offer":false,'
                '"extra_page_origin":null,"live_www":false}' % (HOST_KEY, Path(temporary).resolve() / 'key')))

    def test_credit_custom_offer_and_extra_origin_are_normalized(self):
        result = subprocess.run(['node', str(ROOT / 'scripts/serve-options.mjs'), '--credit', '--custom-offer',
                                 '--extra-page-origin=http://[::1]:8080'],
                                stdout=subprocess.PIPE, text=True, check=True)
        self.assertEqual(result.stdout.strip(), (
            '{"machine_ssh":null,"machine_host_key":null,"machine_user":"arch","authorized_key_out":null,'
            '"no_build":false,"credit":true,"custom_offer":true,"extra_page_origin":"http://[::1]:8080","live_www":false}'))


class CreditAndOfferOptions(unittest.TestCase):
    refused = RefusedOptions.refused

    def test_flags_take_no_value_and_are_given_once(self):
        for flag in ('--credit', '--custom-offer', '--live-www'):
            with self.subTest(flag=flag):
                self.refused(f'{flag} given twice', flag, flag)
                self.refused(f'{flag} takes no value', f'{flag}=yes')
                self.refused('unknown serve option "yes"', flag, 'yes')

    def test_public_endpoints_refused_before_launch(self):
        for flag, values in (
            ('--public-page-origin', ('http://page.example.test', 'https://page.example.test/', 'https://page.example.test:0')),
            ('--public-provider-origin', ('https://name@provider.example.test', 'https://provider.example.test?')),
            ('--public-relay-url', ('https://relay.example.test/', 'wss://relay.example.test', 'wss://relay.example.test/#')),
        ):
            for value in values:
                with self.subTest(flag=flag, value=value):
                    self.refused('needs a canonical', f'{flag}={value}')
        result = serve('--public-page-origin=https://page.example.test')
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertNotIn(BANNER, result.stdout)

    def test_extra_page_origin_needs_one_value(self):
        self.refused('--extra-page-origin needs a value', '--extra-page-origin')
        self.refused('--extra-page-origin needs a value', '--extra-page-origin', '--credit')
        self.refused('--extra-page-origin given twice', '--extra-page-origin', 'https://127.0.0.1:8443',
                     '--extra-page-origin', 'https://127.0.0.1:8444')

    def test_extra_page_origin_must_be_a_loopback_origin_as_sent(self):
        for origin in ('https://example.org:8443', 'https://10.0.0.5:8443', 'https://127.0.0.2:8443',
                       'https://0.0.0.0:8443', 'https://[::]:8443', 'https://127.0.0.1', 'https://127.0.0.1:443',
                       'http://127.0.0.1:80', 'https://127.0.0.1:0', 'https://127.0.0.1:65536', 'https://127.0.0.1:08443',
                       'https://127.0.0.1:8443/', 'https://127.0.0.1:8443/path', 'ftp://127.0.0.1:8443',
                       'https://user@127.0.0.1:8443', 'HTTPS://127.0.0.1:8443', 'https://LOCALHOST:8443',
                       '127.0.0.1:8443', ''):
            with self.subTest(origin=origin):
                self.refused('--extra-page-origin must be http:// or https://', '--extra-page-origin', origin)


class NoBuild(unittest.TestCase):
    def test_missing_outputs_are_refused_before_the_stack(self):
        with tempfile.TemporaryDirectory() as temporary:
            result = serve('serve', '--no-build', env=dict(os.environ, CARGO_TARGET_DIR=temporary))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('FAIL --no-build: build outputs missing: ', result.stdout)
        self.assertIn('run without --no-build to build', result.stdout)
        self.assertNotIn('Fixture listeners', result.stdout)

    def stale(self, message, env=None, *options):
        result = serve('serve', '--no-build', *options, env=env)
        self.assertEqual(result.returncode, 1, result.stdout)
        failure = next((line for line in result.stdout.splitlines() if line.startswith('FAIL --no-build: ')), '')
        self.assertIn(message, failure, result.stdout)
        self.assertNotIn('Fixture listeners', result.stdout)

    @unittest.skipUnless(BUILT, 'needs the built tracer and dist/tracer')
    def test_outputs_no_serve_build_recorded_are_refused(self):
        # The same tracer, from a target folder no serve build recorded.
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / 'debug').mkdir()
            (Path(temporary) / 'debug/tracer').symlink_to(TARGET / 'debug/tracer')
            self.stale('no serve build recorded these outputs', env=dict(os.environ, CARGO_TARGET_DIR=temporary))

    def test_live_www_refuses_changed_package(self):
        # The live package remains current through edits in www/ alone.
        if reason := runner.stale_build(BUILD_ENV, live_www=True):
            self.skipTest(f'needs a current live package: {reason}')
        bundle = ROOT / 'dist/tracer/pkg/tau_web.js'
        original = bundle.read_bytes()
        try:
            bundle.write_bytes(original + b'\n')
            self.stale('the build outputs differ from the recorded serve build', None, '--live-www')
        finally:
            bundle.write_bytes(original)


class RecordedNoBuild(unittest.TestCase):
    stale = NoBuild.stale

    @classmethod
    def setUpClass(cls):
        # check-serve-options.mjs records a current build in CI. A previous local build
        # can still exist after a source edit, so check it before changing any files.
        if reason := runner.stale_build(BUILD_ENV):
            raise unittest.SkipTest(f'needs a current serve build: {reason}')

    def test_a_new_source_file_makes_the_outputs_stale(self):
        live_current = runner.stale_build(BUILD_ENV, live_www=True) is None
        descriptor, name = tempfile.mkstemp(prefix='serve-no-build-', suffix='.txt', dir=ROOT)
        try:
            os.write(descriptor, b'a source file the tracer was not built from\n')
            os.close(descriptor)
            self.stale('was not built from the current sources')
            if live_current:
                self.stale('build inputs outside www/ have changed', None, '--live-www')
        finally:
            # mkstemp created this exact path; nothing else is removed.
            os.unlink(name)

    def test_a_changed_web_file_makes_the_outputs_stale(self):
        # Same sources, fresh times: only the recorded bytes can tell.
        bundle = ROOT / 'dist/tracer/boot.js'
        original = bundle.read_bytes()
        try:
            bundle.write_bytes(original + b'\n')
            self.stale('the build outputs differ from the recorded serve build')
        finally:
            bundle.write_bytes(original)

    def test_a_host_key_the_page_refuses_stops_serve_before_the_stack(self):
        # Correct framing, but the all-zero point is a small-order key the page refuses.
        weak = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
        result = serve('serve', '--no-build', '--machine-ssh', '127.0.0.1:2222', '--machine-host-key', weak)
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn('serve: --machine-host-key is not an Ed25519 host key the page accepts', result.stdout)
        self.assertNotIn('Fixture listeners', result.stdout)


if __name__ == '__main__':
    unittest.main()
