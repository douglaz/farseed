"""Run the loopback fixtures and own their processes, including detached SSH jobs."""

import ctypes
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from tracer_identity import file_hash, source_paths, tree_hash


ROOT = Path(__file__).resolve().parent.parent
BANNER = 'SYNTHETIC: provider, invoice, payment, model and identities'
USAGE = ('Usage: scripts/reproduce-local.sh [serve [--machine-ssh HOST:PORT --machine-host-key "ssh-ed25519 <base64>"'
         ' [--machine-user NAME]] [--authorized-key-out FILE] [--credit] [--custom-offer]'
         ' [--extra-page-origin ORIGIN] [--public-page-origin ORIGIN] [--public-provider-origin ORIGIN]'
         ' [--public-relay-url URL] [--no-build] [--live-www]]')
PACKAGE_OUTPUTS = ('pkg/tau_web.js', 'pkg/tau_web_bg.wasm')
WEB_OUTPUTS = ('index.html', 'boot.js', 'worker.js', *PACKAGE_OUTPUTS)
shutdown_signal = None
SCENARIOS = (
    ('A — purchase, setup and delivery', [('check-provisioning.mjs', 'fixed')]),
    ('B — interruption and reopen', [('check-poc-page.mjs', 'resume-reload'),
                                    ('check-poc-page.mjs', 'resume-freeze')]),
    ('C — invoice response cut off after headers and purchase recovery',
     [('check-provisioning.mjs', 'lost-invoice-quote-reload')]),
)


class Interrupted(Exception):
    pass


def interrupt(signum, _frame):
    global shutdown_signal
    # Do not raise from a signal handler while starting or reaping children.
    if shutdown_signal is None:
        shutdown_signal = signum


def reap_descendants():
    # The subreaper adopts descendants even when they create a new process group.
    # Inspect and signal only this runner's own children and adopted orphans.
    children = Path(f'/proc/self/task/{os.getpid()}/children')
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            return
        if pid:
            continue
        for pid in children.read_text().split():
            try:
                os.kill(int(pid), signal.SIGKILL)
            except ProcessLookupError:
                pass
        time.sleep(0.05)


def run(command, env):
    if shutdown_signal is not None:
        raise Interrupted
    child = None
    try:
        child = subprocess.Popen(command, cwd=ROOT, env=env, start_new_session=True)
        while shutdown_signal is None:
            try:
                return child.wait(timeout=0.2)
            except subprocess.TimeoutExpired:
                pass
        raise Interrupted
    finally:
        if child is not None and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        reap_descendants()


def live_source():
    www = ROOT / 'www'
    return tree_hash(ROOT, [path for path in source_paths(ROOT) if not path.is_relative_to(www)], source=True)


def build_record(env, live_www=False):
    """Hash the build outputs with the applicable current source identity."""
    tracer = Path(env['TAU_POC_TRACER'])
    if live_www:
        source = live_source()
    else:
        check = subprocess.run([str(tracer), 'source-current', str(ROOT)], cwd=ROOT, env=env, timeout=300,
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        if check.returncode:
            return None
        source = check.stdout.strip()
    web = ROOT / 'dist/tracer'
    outputs = web / 'pkg' if live_www else web
    return {'source': source,
            'tracer': file_hash(tracer),
            'web': {str(path.relative_to(web)): file_hash(path)
                    for path in sorted(outputs.rglob('*')) if path.is_file() or path.is_symlink()}}


def record_path(env, live_www=False):
    name = 'reproduce-local-live-www.json' if live_www else 'reproduce-local-serve.json'
    return Path(env['TAU_POC_TRACER']).parent.parent / name


def write_record(path, record):
    temporary = path.with_name(f'.{path.name}.{os.getpid()}')
    temporary.write_text(json.dumps(record, sort_keys=True) + '\n')
    temporary.replace(path)


def record_build(env, before):
    """After a serve build, record its outputs for a later --no-build."""
    try:
        record = build_record(env)
        if record is None:
            print('Build outputs not recorded for --no-build: the sources changed during the build', flush=True)
            return
        write_record(record_path(env), record)
        if before is not None and before == live_source():
            package = {name: digest for name, digest in record['web'].items() if name.startswith('pkg/')}
            write_record(record_path(env, live_www=True), {**record, 'source': before, 'web': package})
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f'Build outputs not recorded for --no-build ({error})', flush=True)


def stale_build(env, live_www=False):
    """Why the build outputs cannot be used without a build, or None when they are current.

    Current means: an earlier `serve` build recorded these outputs, the tracer reports that it
    was compiled from the source set now in the checkout, and the tracer and every file of
    dist/tracer are byte for byte the recorded ones. Anything else is stale.
    """
    tracer = Path(env['TAU_POC_TRACER'])
    web = ROOT / 'dist/tracer'
    outputs = PACKAGE_OUTPUTS if live_www else WEB_OUTPUTS
    missing = [str(path) for path in [tracer, *(web / name for name in outputs)] if not path.is_file()]
    if missing:
        return 'build outputs missing: ' + ', '.join(missing)
    try:
        recorded = json.loads(record_path(env, live_www).read_text())
    except (OSError, ValueError):
        return 'no serve build recorded these outputs'
    current = build_record(env, live_www)
    if current is None:
        return f'{tracer} was not built from the current sources'
    if live_www and isinstance(recorded, dict) and current['source'] != recorded.get('source'):
        return 'build inputs outside www/ have changed since the tracer was compiled'
    if current != recorded:
        return 'the build outputs differ from the recorded serve build'
    return None


def serve_arguments(options):
    arguments = []
    if options['machine_ssh']:
        arguments += ['--machine-ssh', options['machine_ssh'], '--machine-host-key', options['machine_host_key'],
                      '--machine-user', options['machine_user']]
    if options['authorized_key_out']:
        arguments += ['--authorized-key-out', options['authorized_key_out']]
    if options['credit']:
        arguments += ['--credit']
    if options['custom_offer']:
        arguments += ['--custom-offer']
    for name in ('extra_page_origin', 'public_page_origin', 'public_provider_origin', 'public_relay_url'):
        if options.get(name):
            arguments += ['--' + name.replace('_', '-'), options[name]]
    if options['live_www']:
        arguments.append('--live-www')
    return arguments


def drive(mode, env, options=None):
    if options and options['no_build']:
        try:
            reason = stale_build(env, options['live_www'])
        except (OSError, ValueError, subprocess.SubprocessError) as error:
            reason = f'cannot check the build outputs ({error})'
        if reason:
            print(f'FAIL --no-build: {reason}; run without --no-build to build', flush=True)
            return 1
        print('Serve option --no-build: build skipped; ' +
              ('the recorded tracer and pkg/ match the build inputs outside www/'
               if options['live_www'] else
               'the tracer matches the current source identity and the tracer and dist/tracer are the ones '
               'a serve build recorded'), flush=True)
    else:
        before = None
        if mode == 'serve':
            try:
                before = live_source()
            except (OSError, ValueError, subprocess.SubprocessError) as error:
                print(f'Cannot record live-www build inputs ({error})', flush=True)
        for command in (['cargo', 'build', '--offline', '--locked', '-p', 'tracer'],
                        ['scripts/build-web.sh', 'tracer']):
            if run(command, env):
                print('FAIL fixture build', flush=True)
                if mode == 'check':
                    for label, _ in SCENARIOS:
                        print(f'FAIL {label} (fixture build failed before launch)', flush=True)
                return 1
        if mode == 'serve':
            record_build(env, before)
    if mode == 'serve':
        code = run(['node', 'scripts/check-provisioning.mjs', 'serve', *serve_arguments(options)], env)
        return code if code >= 0 else 128 - code

    failed = False
    for label, cases in SCENARIOS:
        print(label, flush=True)
        case_failed = False
        for driver, case in cases:
            if case == 'resume-reload':
                print('  resume-reload: recover the interrupted command after reopening', flush=True)
            elif case == 'resume-freeze':
                print('  resume-freeze: recover a cut-off request after freeze and wake', flush=True)
            case_failed |= run(['node', f'scripts/{driver}', case], env) != 0
        print(f'{"FAIL" if case_failed else "PASS"} {label}', flush=True)
        failed |= case_failed
    return int(failed)


def serve_options(arguments):
    """Check serve's options with the fixture server's own parser, before any build or listener."""
    try:
        checked = subprocess.run(['node', str(ROOT / 'scripts/serve-options.mjs'), *arguments],
                                 stdout=subprocess.PIPE, text=True, timeout=60)
    except (OSError, subprocess.SubprocessError) as error:
        print(f'serve: cannot check the options ({error})', file=sys.stderr)
        return None
    return json.loads(checked.stdout) if checked.returncode == 0 else None


def main():
    arguments = sys.argv[1:]
    if arguments and arguments[0] != 'serve':
        print(USAGE, file=sys.stderr)
        return 2
    mode = 'serve' if arguments else 'check'
    options = serve_options(arguments[1:]) if mode == 'serve' else None
    if mode == 'serve' and options is None:
        print(USAGE, file=sys.stderr)
        return 2
    result = 1
    print(BANNER, flush=True)
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        # Linux PR_SET_CHILD_SUBREAPER.
        if libc.prctl(36, 1, 0, 0, 0):
            raise OSError(ctypes.get_errno(), 'cannot adopt detached fixture children')
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, interrupt)
        with tempfile.TemporaryDirectory(prefix='farseed-local-') as temporary:
            print(f'Fixture run {temporary}', flush=True)
            target = ROOT / (os.environ.get('CARGO_TARGET_DIR') or 'target')
            env = dict(os.environ, CARGO_NET_OFFLINE='true', TMPDIR=temporary,
                       XDG_CONFIG_HOME=f'{temporary}/config', XDG_CACHE_HOME=f'{temporary}/cache',
                       TAU_POC_TRACER=str(target / 'debug/tracer'), TAU_LOCAL_REPRODUCTION='1')
            if mode == 'check' and not env.get('CHROME'):
                raise ValueError('enter the pinned web development shell before running this check')
            if options and options['machine_ssh']:
                print(f'SSH commands go to the machine at {options["machine_ssh"]}; '
                      'the fixture directory runs none.', flush=True)
            else:
                print('SSH payloads, in the fixture directory:', flush=True)
                print((ROOT / 'tracer/testdata/reproduction-setup.sh').read_text().rstrip(), flush=True)
                for command in ("ss -H -n -l -t -u", "systemctl is-active -- 'fixture-service'.service",
                                "systemctl is-enabled -- 'fixture-service'.service",
                                'while [ ! -f continue ]; do sleep 0.1; done; printf installed'):
                    print(command, flush=True)
                print('the restore point listing and save for the bundle tools, with a home in the fixture directory',
                      flush=True)
            result = drive(mode, env, options)
    except Interrupted:
        pass
    except (OSError, ValueError) as error:
        print(f'FAIL fixture runner: {error}', file=sys.stderr, flush=True)
    finally:
        if shutdown_signal is not None:
            result = 128 + shutdown_signal
            print('Interrupted; fixture resources released.', flush=True)
        if mode == 'check':
            print('PASS overall' if result == 0 else 'FAIL overall', flush=True)
        print(BANNER, flush=True)
    return result


if __name__ == '__main__':
    sys.exit(main())
