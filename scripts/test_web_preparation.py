#!/usr/bin/env python3
"""Build/publication regression controls; compiled controls are recorded separately."""
import errno
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

if __package__:
    from . import web_preparation as preparation
else:
    import web_preparation as preparation

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = '{"name": "Farseed", "display": "standalone", "icons": [{"src": "icon.svg"}]}'
ICON = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 8 8"><rect width="8" height="8"/></svg>'


class AppShell(unittest.TestCase):
    def test_fixture_asset_types(self):
        command = """import {fixtureAssetType} from './scripts/live-www.mjs';
console.log(JSON.stringify(process.argv.slice(1).map(fixtureAssetType)));
"""
        names = ['app.webmanifest', 'icon.svg', 'apple-touch-icon.png', 'unrelated.png', 'nested/icon.svg']
        types = subprocess.check_output(['node', '--input-type=module', '-e', command, *names], cwd=ROOT)
        self.assertEqual(json.loads(types), ['application/manifest+json', 'image/svg+xml', 'image/png', None, None])

    def test_install_metadata_uses_local_icons(self):
        page = (ROOT / 'www/index.html').read_text()
        manifest = json.loads((ROOT / 'www/app.webmanifest').read_text())
        self.assertIn('<link rel="manifest" href="app.webmanifest">', page)
        self.assertIn('<link rel="apple-touch-icon" sizes="180x180" href="apple-touch-icon.png">', page)
        self.assertEqual({(icon['src'], icon['type']) for icon in manifest['icons']}, {('icon.svg', 'image/svg+xml')})
        png = (ROOT / 'www/apple-touch-icon.png').read_bytes()
        self.assertEqual(png[:16], b'\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR')
        self.assertEqual(struct.unpack('>II', png[16:24]), (180, 180))


class PinWatch(unittest.TestCase):
    def test_soft_reset_rechecks_pin_in_ordinary_linked_and_packed_repositories(self):
        # Compile the real build script against disposable refs and the local
        # specification. No checkout or ref in the source repository is changed.
        with tempfile.TemporaryDirectory() as temporary:
            scratch = Path(temporary)
            environment = dict(os.environ, CARGO_TARGET_DIR=str(scratch / 'target'))

            def git(root, *arguments):
                return subprocess.check_output(
                    ['git', '-c', 'user.name=Allan Douglas', '-c',
                     'user.email=allandouglas@gmail.com', '-C', str(root), *arguments],
                    env=environment, stderr=subprocess.STDOUT, text=True).strip()

            def clone_spec(root):
                git(root, 'clone', '--shared', '--separate-git-dir',
                    str(scratch / ('spec-git-' + root.name)), str(ROOT / 'spec'), 'spec')
                git(root / 'spec', 'checkout', '--detach', pin)

            pin = git(ROOT / 'spec', 'rev-parse', 'HEAD')
            for mode in ('ordinary', 'linked', 'packed'):
                with self.subTest(mode=mode):
                    repository = scratch / mode
                    repository.mkdir()
                    git(repository, 'init', '-b', 'main')
                    (repository / 'Cargo.toml').write_text(
                        '[workspace]\n[package]\nname="pin-watch"\nversion="0.0.0"\n'
                        'edition="2024"\n[build-dependencies]\ntoml="1"\n')
                    (repository / 'src').mkdir()
                    (repository / 'src/lib.rs').write_text('')
                    for name in ('src/bundle', 'src/poc', 'templates/control-center',
                                 'crates/tau-web-lean/src/generated'):
                        (repository / name).mkdir(parents=True)
                    for name in ('build.rs', 'session_gate.rs', 'spec_archive.rs', 'spec-tree.sha256', 'Cargo.lock',
                                 'src/bundle/timing.toml', 'src/poc/template_blocks.rs',
                                 'templates/control-center/playbook.md',
                                 'crates/tau-web-lean/src/generated/allocation.rs',
                                 'crates/tau-web-lean/src/generated/dispatch.rs',
                                 'crates/tau-web-lean/src/generated/pins.rs'):
                        shutil.copyfile(ROOT / name, repository / name)
                    clone_spec(repository)
                    different_pin = git(repository / 'spec', 'commit-tree', 'HEAD^{tree}',
                                        '-p', pin, '-m', 'Different specification pin')
                    git(repository, 'add', 'Cargo.toml', 'Cargo.lock', 'src', 'build.rs',
                        'session_gate.rs', 'spec_archive.rs', 'spec-tree.sha256', 'templates', 'crates', 'spec')
                    git(repository, 'commit', '-m', 'Pin watch fixture')
                    original = git(repository, 'rev-parse', 'HEAD')
                    git(repository, 'update-index', '--cacheinfo', f'160000,{different_pin},spec')
                    tree = git(repository, 'write-tree')
                    changed = git(repository, 'commit-tree', tree, '-p', original,
                                  '-m', 'Different specification pin')
                    git(repository, 'reset', '--mixed', original)
                    root = repository
                    if mode == 'linked':
                        root = scratch / 'linked-checkout'
                        git(repository, 'worktree', 'add', '-b', 'linked', str(root), original)
                        (root / 'spec').rmdir()
                        clone_spec(root)
                    if mode == 'packed':
                        git(repository, 'pack-refs', '--all', '--prune')

                    def build(expected):
                        result = subprocess.run(['cargo', 'build', '--offline'], cwd=root,
                                                env=environment, capture_output=True, text=True)
                        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
                        return result.stdout + result.stderr

                    build(0)
                    git(root, 'reset', '--soft', changed)
                    self.assertIn('spec/ is checked out at', build(101))
                    git(root, 'reset', '--soft', original)
                    build(0)
                    # Cargo supports both package-hash/out and package/hash/out layouts.
                    generated = list((scratch / 'target').glob('debug/build/pin-watch*/**/out/pinned.rs'))
                    self.assertTrue(generated)
                    timestamps = {path: path.stat().st_mtime_ns for path in generated}
                    build(0)
                    self.assertEqual({path: path.stat().st_mtime_ns for path in generated}, timestamps,
                                     'unchanged repository must retain the warm build')
                    if mode == 'ordinary':
                        for module in ('allocation', 'dispatch', 'pins'):
                            generated = root / f'crates/tau-web-lean/src/generated/{module}.rs'
                            recorded = generated.read_text()
                            constant = f'{module.upper()}_SOURCE_SHA256: &str = "'
                            self.assertIn(constant, recorded)
                            generated.write_text(recorded.replace(constant, constant + '0', 1))
                            self.assertIn(f'run `scripts/regenerate-lean-{module}.sh`', build(101))
                            generated.write_text(recorded)
                        build(0)


class WasmImportGuard(unittest.TestCase):
    """`check-wasm-budget.mjs` refuses any import tuple the baseline artifact did not have."""

    @staticmethod
    def module(*imports):
        def leb(n):
            out = bytearray()
            while True:
                byte, n = n & 0x7f, n >> 7
                out.append(byte | (0x80 if n else 0))
                if not n:
                    return bytes(out)

        def name(text):
            return leb(len(text.encode())) + text.encode()

        types = b'\x01\x60\x00\x00'  # one function type, no parameters and no results
        body = leb(len(imports)) + b''.join(name(m) + name(n) + b'\x00\x00' for m, n in imports)
        return b'\x00asm\x01\x00\x00\x00\x01' + leb(len(types)) + types + b'\x02' + leb(len(body)) + body

    def check(self, *imports):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'synthetic.wasm'
            path.write_bytes(self.module(*imports))
            return subprocess.run(['node', 'scripts/check-wasm-budget.mjs', str(path)], cwd=ROOT,
                                  capture_output=True, text=True)

    def test_an_import_beyond_the_baseline_fails_even_in_the_bindgen_namespace(self):
        budget = json.loads((ROOT / 'scripts/wasm-size-budget.json').read_text())
        module, name, kind = budget['baseline_imports'][0]
        self.assertEqual((module, kind), ('./tau_web_bg.js', 'function'))
        passing = self.check((module, name))
        self.assertEqual(passing.returncode, 0, passing.stdout + passing.stderr)
        for imports in ([(module, name), (module, name)], [(module, name), (module, '__wbg_extra_0123456789abcdef')]):
            with self.subTest(imports=imports):
                result = self.check(*imports)
                self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                self.assertIn(f'absent from the baseline at {budget["baseline_commit"]}: '
                              f'{imports[-1][0]}.{imports[-1][1]} (function)', result.stderr)


class RustFlags(unittest.TestCase):
    """Real Cargo, with each place it reads flags from."""

    def flags(self, root, target=None, **changes):
        unset = ('RUSTFLAGS', 'CARGO_ENCODED_RUSTFLAGS', 'CARGO_HOME', 'CARGO_BUILD_RUSTFLAGS',
                 'CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUSTFLAGS')
        environment = {name: value for name, value in os.environ.items() if name not in unset} | changes
        with patch.dict(os.environ, environment, clear=True):
            return preparation.rust_flags(root, target or root / 'target').split('\x1f')

    def test_flags_in_force_stay_in_force(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary).resolve()
            (root / '.cargo').mkdir()
            config = root / '.cargo/config.toml'
            build = '[build]\nrustflags = ["--cfg", "from_build"]\n'
            triple = '[target.wasm32-unknown-unknown]\nrustflags = ["--cfg", "from_triple"]\n'
            matched = "[target.'cfg(target_family = \"wasm\")']\nrustflags = [\"--cfg\", \"from_cfg\"]\n"
            for text, changes, expected in (
                    ('', {}, []),
                    (build, {}, ['from_build']),
                    (build + triple + matched, {}, ['from_triple', 'from_cfg']),
                    (build, {'CARGO_BUILD_RUSTFLAGS': '--cfg from_variable'}, ['from_build', 'from_variable']),
                    (build + triple, {'RUSTFLAGS': '--cfg one  --cfg two'}, ['one', 'two']),
                    (build, {'RUSTFLAGS': '--cfg one', 'CARGO_ENCODED_RUSTFLAGS': '--cfg\x1fkey="a b"'}, ['key="a b"'])):
                with self.subTest(text=text, changes=changes):
                    config.write_text(text)
                    found = self.flags(root, **changes)
                    split = next(i for i, flag in enumerate(found) if flag.startswith('--remap-path-prefix='))
                    self.assertEqual(found[:split:2], ['--cfg'] * len(expected))
                    self.assertCountEqual(found[1:split:2], expected)
                    self.assertTrue(all(flag.startswith('--remap-path-prefix=') for flag in found[split:]))

    def test_cargo_home_set_unset_and_a_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            base = Path(temporary).resolve()
            root, home, link = base / 'checkout', base / 'cargo-home', base / 'link'
            root.mkdir()
            home.mkdir()
            link.symlink_to(home)
            remap = '--remap-path-prefix={}={}'.format
            self.assertIn(remap(Path.home() / '.cargo', '/cargo'), self.flags(root))
            self.assertIn(remap(home, '/cargo'), self.flags(root, CARGO_HOME=str(home)))
            through = self.flags(root, CARGO_HOME=str(link))
            self.assertIn(remap(link, '/cargo'), through)
            self.assertIn(remap(home, '/cargo'), through)
            # rustc applies the last match, so a folder inside another one comes after it.
            inside = self.flags(root, CARGO_HOME=str(root / 'home'))
            self.assertLess(inside.index(remap(root, '/farseed')), inside.index(remap(root / 'home', '/cargo')))


class Preparation(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        for name in ('scripts', 'www', 'bin', 'spec'):
            (self.root / name).mkdir()
        (self.root / 'spec-tree.sha256').write_text('')
        for name in ('web_preparation.py', 'build-web.sh'):
            shutil.copyfile(ROOT / 'scripts' / name, self.root / 'scripts' / name)
        (self.root / 'Cargo.lock').write_text('name = "wasm-bindgen"\nversion = "0.2.127"\n')
        for name in ('index.html', 'boot.js', 'worker.js'):
            (self.root / 'www' / name).write_text('await fetch(wasmUrl);' if name == 'worker.js' else name)
        (self.root / 'www/ui').mkdir()
        (self.root / 'www/ui/workspace.js').write_text('export {};')
        (self.root / 'www/ui/goals.js').write_text('export {};')
        (self.root / 'www/ui/connect.js').write_text('export {};')
        (self.root / 'www/ui/voice.js').write_text('export {};')
        (self.root / 'www/ui/pairing.js').write_text('export {};')
        (self.root / 'www/ui/diagnostics.js').write_text('export {};')
        (self.root / 'www/ui/provider.js').write_text('export {};')
        (self.root / 'www/ui/rented.js').write_text('export {};')
        (self.root / 'www/ui/recipes.js').write_text('export const recipes = [];')
        (self.root / 'www/styles.css').write_text('body {}')
        (self.root / 'www/app.webmanifest').write_text(MANIFEST)
        (self.root / 'www/icon.svg').write_text(ICON)
        shutil.copyfile(ROOT / 'www/apple-touch-icon.png', self.root / 'www/apple-touch-icon.png')
        (self.root / 'www/poc-defaults.json').write_text('{}')
        (self.root / 'www/ui/alias.js').symlink_to('workspace.js')
        self.program('cargo', '''
import os, pathlib, sys
if os.environ.get('FAIL_CARGO'): raise SystemExit(23)
args=sys.argv[1:]
if '--manifest-path' in args:
    # The flags probe: Cargo reports the flags in force.
    pathlib.Path(args[args.index('--manifest-path')+1]).with_name('flags').write_text('')
    raise SystemExit(0)
assert '=/cargo' in os.environ['CARGO_ENCODED_RUSTFLAGS']
assert args[:7] == ['build','--locked','--release','-p','tau-web','--target','wasm32-unknown-unknown']
variant='tracer' if '--features' in args else 'served'
target=pathlib.Path(args[args.index('--target-dir')+1])
assert target.name==variant
options=['--features','tracer'] if variant=='tracer' else ['--config','profile.release.package.tau-web.opt-level="z"']
assert args[9:]==options
path=target/'wasm32-unknown-unknown/release/tau_web.wasm'
path.parent.mkdir(parents=True,exist_ok=True)
path.write_text(variant)
''')
        self.program('wasm-bindgen', '''
import os, pathlib, sys, time
if sys.argv[1:]==['--version']:
    print('wasm-bindgen '+os.environ.get('CLI_VERSION','0.2.127')); raise SystemExit(0)
out=pathlib.Path(sys.argv[sys.argv.index('--out-dir')+1]); out.mkdir()
variant=pathlib.Path(sys.argv[-1]).read_text()
(out/'tau_web_bg.wasm').write_text(variant)
if os.environ.get('PAUSE'):
    marker=pathlib.Path(os.environ['PAUSE']); marker.write_text(str(os.getpid()))
    while not marker.with_suffix('.release').exists(): time.sleep(.01)
if os.environ.get('FAIL_BINDGEN'): raise SystemExit(29)
(out/'tau_web.js').write_text(variant)
''')
        self.program('wasm-opt', '''
import os, pathlib, shutil, sys
if os.environ.get('FAIL_OPT'): raise SystemExit(31)
output = sys.argv.index('-o')
shutil.copyfile(sys.argv[output-1], sys.argv[output+1])
''')
        self.env = dict(os.environ, PATH=str(self.root / 'bin') + os.pathsep + os.environ['PATH'])
        self.env.pop('CARGO_TARGET_DIR', None)
        self.env.pop(preparation.LOCK_FD, None)
        self.children = []

    def tearDown(self):
        for child in self.children:
            if child.poll() is None:
                child.kill()
            child.communicate(timeout=10)
        self.temporary.cleanup()

    def program(self, name, text):
        path = self.root / 'bin' / name
        path.write_text('#!' + sys.executable + '\n' + text)
        path.chmod(0o755)

    def start(self, variant='served', **changes):
        child = subprocess.Popen(['bash', 'scripts/build-web.sh', variant], cwd=self.root,
                                 env=self.env | changes, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.children.append(child)
        return child

    def finish(self, child, expected=0):
        out, err = child.communicate(timeout=15)
        self.assertEqual(child.returncode, expected, err.decode())
        records = [json.loads(line.removeprefix('TRACER_BUILD_TIMING '))
                   for line in out.decode().splitlines() if line.startswith('TRACER_BUILD_TIMING ')]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]['exit'], expected)
        self.assertLessEqual(records[0]['start_ns'], records[0]['end_ns'])
        return out.decode(), err.decode()

    def wait_marker(self, marker):
        deadline = time.monotonic() + 10
        while not marker.exists():
            if time.monotonic() > deadline: self.fail('preparation did not reach bindgen')
            time.sleep(.01)

    def bundle(self, variant):
        root = self.root / 'dist' / variant
        self.assertFalse(root.is_symlink())
        self.assertEqual(root.stat().st_mode & 0o777, root.parent.stat().st_mode & 0o777)
        self.assertEqual((root / 'pkg/tau_web_bg.wasm').read_text(), variant)
        self.assertEqual((root / 'pkg/tau_web.js').read_text(), variant)
        for name in ('index.html', 'boot.js'):
            self.assertEqual((root / name).read_text(), name)
        for name, content in (('ui/workspace.js', b'export {};'), ('ui/pairing.js', b'export {};'),
                              ('ui/recipes.js', b'export const recipes = [];'), ('styles.css', b'body {}'),
                              ('app.webmanifest', MANIFEST.encode()), ('icon.svg', ICON.encode())):
            self.assertEqual((root / name).read_bytes(), content)
            self.assertEqual(gzip.decompress((root / (name + '.gz')).read_bytes()), content)
            self.assertTrue((root / (name + '.br')).is_file())
        self.assertEqual((root / 'apple-touch-icon.png').read_bytes(), (ROOT / 'www/apple-touch-icon.png').read_bytes())
        for suffix in ('.br', '.gz'):
            self.assertFalse((root / ('apple-touch-icon.png' + suffix)).exists())
        self.assertFalse((root / 'poc-defaults.json').exists())
        self.assertFalse((root / 'ui/alias.js').exists())
        fetch = 'await fetch(wasmUrl, {redirect: "error"});' if variant == 'tracer' else 'await fetch(wasmUrl);'
        self.assertEqual((root / 'worker.js').read_text(), fetch)

    def test_default_relative_and_absolute_roots_consume_requested_variant(self):
        for target in (None, 'custom relative', str(self.root / 'absolute target')):
            with self.subTest(target=target):
                changes = {} if target is None else {'CARGO_TARGET_DIR': target}
                for variant in ('served', 'tracer', 'served', 'tracer'):
                    self.finish(self.start(variant, **changes))
                    self.bundle(variant)
                outer = self.root / (target or 'target')
                self.assertTrue((outer / 'web/served/wasm32-unknown-unknown/release/tau_web.wasm').is_file())
                self.assertFalse((outer / 'debug').exists())

    def test_sidecars_are_complete_and_the_same_on_every_build(self):
        def sidecars():
            root = self.root / 'dist/served'
            return {str(path.relative_to(root)): path.read_bytes()
                    for path in sorted(root.rglob('*')) if path.suffix in ('.br', '.gz')}

        self.finish(self.start())
        first = sidecars()
        sources = {'index.html', 'boot.js', 'worker.js', 'styles.css', 'app.webmanifest', 'icon.svg', 'ui/workspace.js',
                   'ui/goals.js', 'ui/pairing.js', 'ui/provider.js', 'ui/recipes.js', 'ui/rented.js', 'ui/connect.js', 'ui/voice.js', 'ui/diagnostics.js', 'pkg/tau_web.js', 'pkg/tau_web_bg.wasm'}
        self.assertEqual(set(first), {name + suffix for name in sources for suffix in ('.br', '.gz')})
        for name, data in first.items():
            if name.endswith('.gz'):
                # No stored name and a zero time: the bytes depend on the content alone.
                self.assertEqual((data[3], data[4:8]), (0, bytes(4)), name)
        # A later build from sources with new timestamps publishes the same bytes.
        for path in (self.root / 'www').rglob('*'):
            if path.is_file() and not path.is_symlink():
                os.utime(path, (1, 1))
        self.finish(self.start())
        self.assertEqual(sidecars(), first)

    def test_fixed_publisher_relay_build(self):
        shutil.copyfile(ROOT / 'www/boot.js', self.root / 'www/boot.js')
        built = self.root / 'dist/served/boot.js'
        out, _ = self.finish(self.start())
        self.assertIn('Publisher relay locator: absent', out)
        check = ['node', str(ROOT / 'scripts/check-paid-renting.mjs'), str(built)]
        subprocess.run(check, check=True)

        name = 'bundle/relay-locator.toml'
        locator = self.root / 'spec' / name
        locator.parent.mkdir(parents=True)
        manifest = self.root / 'spec-tree.sha256'

        def pin(url, operator, extra=''):
            source = f'url = {json.dumps(url)}\noperator = {json.dumps(operator)}\n{extra}'.encode()
            locator.write_bytes(source)
            manifest.write_text(f'{hashlib.sha256(source).hexdigest()}  {name}\n')

        url, operator = 'wss://publisher.example:8443/', 'Example "Relay" Operator'
        pin(url, operator)
        out, _ = self.finish(self.start())
        self.assertIn('Publisher relay locator: included', out)
        subprocess.run([*check, url, operator], check=True)
        for scenario in ('saved-direct', 'manual-renewal', 'deployment-key', 'handover',
                         'saved-with-deployment-key', 'handover-capacity', 'handover-retry',
                         'project-renewal', 'project-handover', 'handover-hold', 'same-url-manual-renewal',
                         'ordered-project-renewal', 'retry-unlock', 'capacity-timeout',
                         'recorded-on-status', 'pass-expiry-renewal', 'domain-rollover',
                         'stalled-delivery-recovery', 'renewal-cancel-guard', 'renewal-lost-record',
                         'renewal-repair-retry', 'renewal-full-replacement', 'renewal-full-ended',
                         'renewal-background',
                         'saved-pass-alert', 'stalled-handover-alert', 'rollover-handover', 'renewal-blocked'):
            with self.subTest(scenario=scenario):
                subprocess.run([*check, url, operator, scenario], check=True)
        configured = built.read_bytes()
        self.assertEqual(gzip.decompress(built.with_suffix('.js.gz').read_bytes()), configured)

        for canonical in ('wss://[2001:db8::1]:8443/', 'wss://publisher.example./'):
            with self.subTest(canonical=canonical):
                pin(canonical, operator)
                out, _ = self.finish(self.start())
                self.assertIn('Publisher relay locator: included', out)
                self.assertIn(json.dumps(canonical).encode(), built.read_bytes())
        pin(url, operator)
        self.finish(self.start())

        for bad_url, bad_operator, extra in [
            ('ws://publisher.example/', operator, ''),
            ('wss://publisher.example/relay/', operator, ''),
            ('wss://publisher.example/%2e%2e/', operator, ''),
            ('wss://publisher.example@elsewhere.example/', operator, ''),
            ('wss://publisher.example/?q=1', operator, ''),
            ('wss://publisher.example/#relay', operator, ''),
            ('wss://publisher.example:443/', operator, ''),
            ('wss://publisher.example:65536/', operator, ''),
            ('wss://0x7f000001/', operator, ''),
            (url, '  ', ''),
            (url, 'Example\nRelay', ''),
            (url, operator, 'other = "another value"\n'),
            (url, operator, 'operator = "duplicate"\n'),
        ]:
            with self.subTest(url=bad_url, operator=bad_operator, extra=extra):
                pin(bad_url, bad_operator, extra)
                _, err = self.finish(self.start(), expected=1)
                self.assertIn(name, err)
                self.assertEqual(built.read_bytes(), configured)
        pin(url, operator)
        locator.write_text(f'url = "wss://other.example/"\noperator = "{operator}"\n')
        _, err = self.finish(self.start(), expected=1)
        self.assertIn('must match the pinned specification manifest', err)

    def test_publisher_relay_manifest_distinguishes_missing_from_unlisted(self):
        manifest = self.root / 'spec-tree.sha256'
        locator = self.root / 'spec' / preparation.LOCATOR
        self.assertIsNone(preparation.publisher_relay(locator, manifest))
        manifest.write_text(f'{"0" * 64}  {preparation.LOCATOR}\n')
        with self.assertRaisesRegex(ValueError, 'locator file is missing'):
            preparation.publisher_relay(locator, manifest)

    def test_checksums_list_every_published_file(self):
        self.finish(self.start())
        root = self.root / 'dist/served'
        listed = {}
        for line in (root / 'SHA256SUMS').read_text().splitlines():
            digest, name = line.split('  ', 1)
            listed[name] = digest
        published = sorted(path.relative_to(root).as_posix() for path in root.rglob('*')
                           if path.is_file() and path.name != 'SHA256SUMS')
        self.assertEqual(list(listed), published)
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((root / name).read_bytes()).hexdigest(), digest, name)
        first = (root / 'SHA256SUMS').read_bytes()
        self.finish(self.start())
        self.assertEqual((root / 'SHA256SUMS').read_bytes(), first)

    def test_failure_status_and_previous_complete_output(self):
        self.finish(self.start())
        for settings, code in (({'FAIL_CARGO': '1'}, 23), ({'FAIL_BINDGEN': '1'}, 29),
                               ({'FAIL_OPT': '1'}, 31),
                               ({'CLI_VERSION': '0.0.0'}, 1)):
            self.finish(self.start(**settings), code)
            self.bundle('served')
        self.finish(self.start('tracer', FAIL_BINDGEN='1'), 29)
        self.assertFalse((self.root / 'dist/tracer').exists())
        self.finish(self.start('tracer'))
        self.bundle('tracer')

    def test_same_and_cross_variant_overlap_waits_before_consumption(self):
        for variant in ('served', 'tracer'):
            with self.subTest(variant=variant):
                self.finish(self.start())
                marker = self.root / ('pause-' + variant)
                first = self.start(PAUSE=str(marker))
                self.wait_marker(marker)
                second = self.start(variant)
                time.sleep(.15)
                self.assertIsNone(second.poll())
                self.bundle('served')
                marker.with_suffix('.release').touch()
                self.finish(first)
                self.finish(second)
                self.bundle(variant)

    def test_interruption_does_not_publish_partial_and_recovers(self):
        self.finish(self.start())
        for signum, expected in ((signal.SIGTERM, 143), (signal.SIGKILL, -9)):
            marker = self.root / ('interrupt-' + str(signum))
            child = self.start(PAUSE=str(marker))
            self.wait_marker(marker)
            child.send_signal(signum)
            if signum == signal.SIGKILL:
                # The binding child survives a killed parent and must retain
                # both locks until it has finished consuming the wasm.
                successor = self.start('tracer')
                time.sleep(.15)
                self.assertIsNone(successor.poll())
                self.bundle('served')
                marker.with_suffix('.release').touch()
                child.communicate(timeout=15)
                self.assertEqual(child.returncode, expected)
                self.finish(successor)
            else:
                self.finish(child, expected)
            self.bundle('served')
            self.finish(self.start())
            self.bundle('served')

    def test_shared_target_consumption_lock_across_different_destinations(self):
        marker = self.root / 'shared-pause'
        first = self.start(PAUSE=str(marker), CARGO_TARGET_DIR=str(self.root / 'shared'))
        self.wait_marker(marker)
        other = self.root / 'other'
        other.mkdir()
        for name in ('scripts', 'www'):
            shutil.copytree(self.root / name, other / name, symlinks=True)
        for name in ('Cargo.lock', 'spec-tree.sha256'):
            shutil.copyfile(self.root / name, other / name)
        child = subprocess.Popen(['bash', 'scripts/build-web.sh', 'served'], cwd=other,
                                 env=self.env | {'CARGO_TARGET_DIR': str(self.root / 'shared')},
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.children.append(child)
        time.sleep(.15)
        self.assertIsNone(child.poll())
        self.assertFalse((other / 'dist/served').exists())
        marker.with_suffix('.release').touch()
        self.finish(first)
        self.finish(child)

    def test_driver_descriptor_holds_publication_until_consumer_finishes(self):
        with preparation.preparation_lock(self.root) as lock:
            child = subprocess.Popen(['bash', 'scripts/build-web.sh', 'served'], cwd=self.root,
                                     env=self.env | {preparation.LOCK_FD: str(lock)}, pass_fds=(lock,),
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.children.append(child)
            self.finish(child)
            competitor = self.start('tracer')
            time.sleep(.15)
            self.assertIsNone(competitor.poll())
            self.bundle('served')
        self.finish(competitor)
        self.bundle('tracer')

    def test_copy_and_publication_failure_preserve_destination(self):
        self.finish(self.start())
        with patch.dict(os.environ, self.env, clear=True), preparation.preparation_lock(self.root) as lock:
            with patch.object(preparation.shutil, 'copyfile', side_effect=OSError('copy failed')):
                with self.assertRaisesRegex(OSError, 'copy failed'):
                    preparation.build(self.root, 'served', lock, None)
            self.bundle('served')
            with patch.object(preparation.ctypes, 'CDLL') as library:
                library.return_value.renameat2.return_value = -1
                with patch.object(preparation.ctypes, 'get_errno', return_value=errno.EIO):
                    with self.assertRaises(OSError): preparation.build(self.root, 'served', lock, None)
            self.bundle('served')
        for name in ('index.html', 'styles.css', 'app.webmanifest', 'icon.svg', 'apple-touch-icon.png', 'ui/workspace.js', 'ui/goals.js',
                     'ui/pairing.js', 'ui/provider.js', 'ui/recipes.js', 'ui/rented.js', 'ui/connect.js', 'ui/voice.js', 'ui/diagnostics.js'):
            with self.subTest(missing=name):
                source = self.root / 'www' / name
                content = source.read_bytes()
                source.unlink()
                try:
                    self.finish(self.start(), 1)
                    self.assertEqual((self.root / 'dist/served' / name).read_bytes(), content)
                finally:
                    source.write_bytes(content)

    def test_foreign_inherited_descriptor_refused(self):
        with (self.root / 'foreign').open('w') as foreign:
            child = subprocess.Popen(['bash', 'scripts/build-web.sh', 'served'], cwd=self.root,
                                     env=self.env | {preparation.LOCK_FD: str(foreign.fileno())},
                                     pass_fds=(foreign.fileno(),), stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.children.append(child)
            self.finish(child, 1)
        self.assertFalse((self.root / 'dist/served').exists())

    def test_driver_preparation_clock_includes_wait_for_artifacts(self):
        marker = self.root / 'driver-clock'
        program = r'''
import importlib.util, json, sys
from pathlib import Path
from unittest.mock import Mock
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
spec = importlib.util.spec_from_file_location('driver', Path(sys.argv[1])/'tracer-driver.py')
driver = importlib.util.module_from_spec(spec)
spec.loader.exec_module(driver)
driver.ROOT = Path(sys.argv[2])
driver.admit = lambda *_: {}
clock = driver.time.monotonic_ns
def started():
    value = clock()
    (driver.ROOT/'driver-clock').write_text(str(value))
    return value
driver.time.monotonic_ns = started
def prepared(diagnostic, arguments, mode, selected, lock, start):
    print(json.dumps({'elapsed_ns': clock()-start}), flush=True)
    return 0
driver.run_prepared = prepared
driver.sys.argv = ['tracer.sh', 'full']
raise SystemExit(driver.run(Mock()))
'''
        with preparation.preparation_lock(self.root):
            child = subprocess.Popen([sys.executable, '-B', '-c', program,
                                      str(ROOT / 'scripts'), str(self.root)],
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            self.children.append(child)
            self.wait_marker(marker)
            time.sleep(.2)
            self.assertIsNone(child.poll())
        out, err = child.communicate(timeout=15)
        self.assertEqual(child.returncode, 0, err.decode())
        self.assertGreaterEqual(json.loads(out)['elapsed_ns'], 100_000_000)


if __name__ == '__main__':
    unittest.main()
