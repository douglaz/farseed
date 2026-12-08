"""Run the loopback fixtures and own their processes, including detached SSH jobs."""

import ctypes
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parent.parent
BANNER = 'SYNTHETIC: provider, invoice, payment, model and identities'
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


def drive(mode, env):
    for command in (['cargo', 'build', '--offline', '--locked', '-p', 'tracer'],
                    ['scripts/build-web.sh', 'tracer']):
        if run(command, env):
            print('FAIL fixture build', flush=True)
            if mode == 'check':
                for label, _ in SCENARIOS:
                    print(f'FAIL {label} (fixture build failed before launch)', flush=True)
            return 1
    if mode == 'serve':
        code = run(['node', 'scripts/check-provisioning.mjs', 'serve'], env)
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


def main():
    if sys.argv[1:] not in ([], ['serve']):
        print('Usage: scripts/reproduce-local.sh [serve]', file=sys.stderr)
        return 2
    mode = sys.argv[1] if len(sys.argv) == 2 else 'check'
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
            print('SSH payloads, in the fixture directory:', flush=True)
            print((ROOT / 'tracer/testdata/reproduction-setup.sh').read_text().rstrip(), flush=True)
            for command in ("ss -H -n -l -t -u", "systemctl is-active -- 'fixture-service'.service",
                            "systemctl is-enabled -- 'fixture-service'.service",
                            'while [ ! -f continue ]; do sleep 0.1; done; printf installed'):
                print(command, flush=True)
            result = drive(mode, env)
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
