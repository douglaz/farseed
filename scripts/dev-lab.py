"""Own a local SSH target and connect it to the purchase fixture."""

import argparse
import base64
import hashlib
from contextlib import ExitStack, contextmanager, suppress
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import signal
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4


ROOT = Path(__file__).resolve().parent.parent
DOCKER = ('docker', '--host', 'unix:///var/run/docker.sock')


def image_tag(directory=ROOT / 'scripts/dev-lab', distro='debian'):
    """The lab image's tag, named after its build context and distribution, so a stale image is
    never reused."""
    digest = hashlib.sha256()
    for path in sorted(directory.iterdir()):
        digest.update(path.name.encode() + b'\0' + path.read_bytes() + b'\0')
    return f'farseed-dev-lab:src-{digest.hexdigest()[:12]}' + ('' if distro == 'debian' else f'-{distro}')


DISTROS = ('debian', 'ubuntu', 'arch')
IMAGE = image_tag()
LABEL = 'org.farseed.dev-lab'
CONTROL = '/usr/local/bin/lab-control'
# How the machine starts: it turns itself off when the lab holding its input is gone, even when it was killed.
HOLD = f'exec 3<&0; (cat <&3 >/dev/null; kill 1) & exec 3<&- </dev/null {CONTROL} boot'
FAULT_ACTIONS = ('break-config', 'break-service', 'break-binary', 'wipe-config', 'restore-check', 'status')
FAULT_SERVICES = ('demo-harness', 'hermes', 'openclaw')
BUNDLE = ('hermes', 'openclaw', 'claude-code', 'codex', 'antigravity', 't3code')
BUNDLE_COMMANDS = ('hermes', 'openclaw', 'claude', 'codex', 'agy', 't3')
ORIGIN_OPTIONS = ('extra_page_origin', 'public_page_origin', 'public_provider_origin', 'public_relay_url')
ED25519 = bytes.fromhex('0000000b7373682d6564323535313900000020')
stop_signal = 0


class LabError(Exception):
    pass


def interrupt(signum, _frame):
    global stop_signal
    stop_signal = stop_signal or signum


def fault_targets(kind):
    """The services and tools a fault action applies to."""
    if kind in ('break-config', 'break-service'):
        return FAULT_SERVICES
    return BUNDLE if kind in ('break-binary', 'wipe-config') else (*FAULT_SERVICES, *BUNDLE[2:])


def parse_args(arguments):
    parser = argparse.ArgumentParser(prog='scripts/dev-lab.sh', allow_abbrev=False)
    modes = parser.add_subparsers(dest='mode', required=True)
    start = modes.add_parser('start', allow_abbrev=False, help='Start the local page and SSH target')
    start.add_argument('--no-build', action='store_true')
    start.add_argument('--live-www', action='store_true')
    for name in ORIGIN_OPTIONS:
        start.add_argument('--' + name.replace('_', '-'))
    fault = modes.add_parser('fault', allow_abbrev=False, help='Change or inspect the target')
    fault.add_argument('container')
    fault.add_argument('kind', choices=FAULT_ACTIONS)
    fault.add_argument('service', nargs='?', default='demo-harness', choices=fault_targets('status'))
    smoke = modes.add_parser('smoke', allow_abbrev=False, help='Check the cached lab with loopback traffic')
    prepare = modes.add_parser('prepare', allow_abbrev=False, help='Build the image when missing and print its tag')
    for mode in (start, smoke, prepare):
        mode.add_argument('--distro', choices=DISTROS, default='debian', help='The target distribution')
    args = parser.parse_args(arguments)
    if args.mode == 'fault' and args.service not in fault_targets(args.kind):
        fault.error(f'{args.kind} takes one of: {", ".join(fault_targets(args.kind))}')
    return args


def public_key(text, *, host=False):
    lines = text.splitlines()
    fields = lines[0].split() if len(lines) == 1 else []
    if len(fields) not in ((2, 3) if host else (2,)) or fields[0] != 'ssh-ed25519':
        raise LabError('expected one Ed25519 public key')
    try:
        blob = base64.b64decode(fields[1], validate=True)
    except ValueError:
        raise LabError('invalid Ed25519 public key') from None
    if len(blob) != len(ED25519) + 32 or not blob.startswith(ED25519) or base64.b64encode(blob).decode() != fields[1]:
        raise LabError('invalid Ed25519 public key')
    return ' '.join(fields[:2])


def docker(*arguments, input=None, check=True):
    result = subprocess.run([*DOCKER, *arguments], input=input, text=True, capture_output=True,
                            start_new_session=True, timeout=25)
    if check and result.returncode:
        raise LabError(f'Docker {arguments[0]} failed ({result.returncode}): {result.stderr.strip()}')
    return result


def owned_containers():
    return docker('ps', '--all', '--filter', f'label={LABEL}=1', '--format', '{{.Names}}').stdout.splitlines()


def stop_if_requested():
    if stop_signal:
        raise InterruptedError


@contextmanager
def process(command, **kwargs):
    stop_if_requested()
    with subprocess.Popen(command, cwd=ROOT, start_new_session=True, **kwargs) as child:
        try:
            yield child
        finally:
            if child.poll() is None:
                with suppress(ProcessLookupError):
                    os.killpg(child.pid, signal.SIGTERM)
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    with suppress(ProcessLookupError):
                        os.killpg(child.pid, signal.SIGKILL)
                    child.wait()


def ensure_image(build, distro='debian'):
    image = image_tag(distro=distro)
    if docker('image', 'inspect', '--format', '{{.Id}}', image, check=False).returncode == 0:
        return image
    if not build:
        raise LabError(f'local image {image} missing; prepare it with scripts/dev-lab.sh prepare --distro {distro}')
    # Build output goes to stderr: prepare's stdout is the tag alone.
    with process([*DOCKER, 'build', '--tag', image, '--build-arg', f'DISTRO={distro}', 'scripts/dev-lab'],
                 stdout=sys.stderr) as child:
        while True:
            stop_if_requested()
            try:
                status = child.wait(timeout=0.2)
                break
            except subprocess.TimeoutExpired:
                continue
        if status:
            raise LabError(f'Docker build exited {status}')
    return image


def ssh_port(publication):
    match = re.fullmatch(r'127\.0\.0\.1:([1-9][0-9]{0,4})\n?', publication)
    if not match or int(match[1]) > 65535:
        raise LabError('Docker did not publish exactly one loopback SSH port')
    return int(match[1])


def wait_for_ssh(port):
    deadline = time.monotonic() + 20
    while time.monotonic() < deadline:
        stop_if_requested()
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=0.5) as peer:
                if peer.makefile('rb').readline(256).startswith(b'SSH-2.0-'):
                    return
        except OSError:
            pass
        time.sleep(0.15)
    raise LabError('SSH target did not become ready')


@contextmanager
def container(build, distro='debian'):
    image = ensure_image(build, distro)
    stop_if_requested()
    name = f'farseed-dev-lab-{uuid4().hex[:12]}'
    holder = None
    said = tempfile.TemporaryFile()
    try:
        holder = subprocess.Popen([*DOCKER, 'run', '--interactive', '--sig-proxy=false', '--rm', '--init', '--pull', 'never',
                                   '--dns', '127.0.0.1', '--label', f'{LABEL}=1', '--name', name, '--publish', '127.0.0.1::22',
                                   '--entrypoint', 'sh', image, '-c', HOLD], stdin=subprocess.PIPE,
                                  stdout=subprocess.DEVNULL, stderr=said, start_new_session=True)
        deadline = time.monotonic() + 30
        while not (started := docker('port', name, '22/tcp', check=False)).stdout:
            stop_if_requested()
            if holder.poll() is not None or time.monotonic() > deadline:
                said.seek(0)
                raise LabError(f'the lab machine did not start: {said.read(2000).decode(errors="replace")}')
            time.sleep(0.1)
        port = ssh_port(started.stdout)
        wait_for_ssh(port)
        key = public_key(docker('exec', name, 'cat', '/run/dev-lab/host_key.pub').stdout, host=True)
        yield name, port, key
    finally:
        if name in owned_containers():
            docker('stop', '--time', '3', name, check=False)
            if name in owned_containers():
                docker('rm', '--force', name, check=False)
        if holder:
            holder.communicate()
        said.close()
        if name in owned_containers():
            raise LabError(f'could not remove {name}')


def sync_key(name, path, previous):
    try:
        with path.open('rb') as stream:
            data = stream.read(513)
            if len(data) > 512:
                raise LabError('public key handoff exceeds 512 bytes')
            key = public_key(data.decode('ascii'))
    except FileNotFoundError:
        return previous
    except UnicodeError:
        raise LabError('expected an ASCII Ed25519 public key') from None
    if key != previous:
        docker('exec', '-i', name, CONTROL, 'install-key', input=key + '\n')
    return key


def origin_arguments(options):
    return [f'--{name.replace("_", "-")}={value}' for name in ORIGIN_OPTIONS
            if (value := getattr(options, name, None)) is not None]


def serve_command(port, key, path, options):
    command = ['scripts/reproduce-local.sh', 'serve', '--machine-ssh', f'127.0.0.1:{port}',
               '--machine-host-key', key, '--machine-user', 'farseed',
               '--authorized-key-out', str(path), '--credit', '--custom-offer']
    if options.mode == 'start':
        if options.no_build:
            command.append('--no-build')
        if options.live_www:
            command.append('--live-www')
        command.extend(origin_arguments(options))
    return command


def print_summary(name, page, pins, directory, addresses, options):
    command = [os.environ.get('CHROME') or 'chromium', f'--user-data-dir={directory / "browser"}',
               f'--ignore-certificate-errors-spki-list={",".join(pins)}', '--disable-background-networking',
               '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1',
               f'--proxy-server={page}', '--disable-quic', '--disable-features=MediaRouter', page]
    print(f'Page {page}\nBrowser {shlex.join(command)}\nContainer {name}', flush=True)
    for service, advertised in (('page', options.public_page_origin), ('provider', options.public_provider_origin),
                                ('relay', options.public_relay_url)):
        if advertised:
            print(f'Proxy {advertised} to {addresses[service]}', flush=True)
    for action in FAULT_ACTIONS:
        print(f'  scripts/dev-lab.sh fault {name} {action} {"|".join(fault_targets(action))}', flush=True)


def serve(name, port, key, path, options, installed, day2=False):
    smoke = options.mode == 'smoke'
    details = {}
    prefixes = {'Fixture listeners ': json.loads, 'Fixture settings ': json.loads,
                'Local certificate public-key pins ': lambda value: value.split(','),
                'Synthetic inference key ': str, 'Fixture SSH server on this computer ': json.loads}
    with ExitStack() as stack:
        child = stack.enter_context(process(serve_command(port, key, path, options),
                                            env=dict(os.environ, TAU_DEV_LAB='1'),
                                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE))
        with selectors.DefaultSelector() as output:
            output.register(child.stdout, selectors.EVENT_READ)
            pending = b''
            browser = None
            browser_result = None
            deadline = time.monotonic() + 1800
            while True:
                stop_if_requested()
                if time.monotonic() > deadline and (smoke or 'Local certificate public-key pins ' not in details):
                    raise LabError('fixture did not finish before its deadline')
                installed = sync_key(name, path, installed)
                if browser is not None and browser_result is None and browser.poll() is not None:
                    browser_result = browser.returncode
                    if browser_result:
                        raise LabError(f'browser smoke exited {browser_result}')
                    child.terminate()
                if not output.select(timeout=0.2):
                    continue
                data = os.read(child.stdout.fileno(), 65536)
                if not data:
                    break
                *lines, pending = (pending + data).split(b'\n')
                for raw in lines:
                    line = raw.decode('utf8', errors='replace')
                    for prefix, parse in prefixes.items():
                        if line.startswith(prefix):
                            details[prefix] = parse(line[len(prefix):])
                            break
                    if line.startswith(('FAIL ', 'Serve option --no-build:')):
                        print(line, flush=True)
                    if line.startswith('Local certificate public-key pins '):
                        page = details['Fixture listeners ']['page']
                        pins = details['Local certificate public-key pins ']
                        if smoke:
                            check = ['scripts/check-m3-day2.mjs', '--browser'] if day2 else [
                                'scripts/check-serve-options.mjs', '--dev-lab-smoke']
                            browser = stack.enter_context(process(['node', *check], stdin=subprocess.PIPE, text=True))
                            json.dump({'addresses': details['Fixture listeners '], 'pins': pins,
                                       'settings': details['Fixture settings '],
                                       'inference': details['Synthetic inference key '], 'key': key,
                                       'container': name}, browser.stdin)
                            browser.stdin.close()
                        else:
                            print_summary(name, page, pins, path.parent, details['Fixture listeners '], options)
        code = child.wait(timeout=10)
        if smoke:
            expected = {'connections': 0, 'commands': 0}
            observed = details.get('Fixture SSH server on this computer ', {})
            dials = observed.get('relay_dials', [])
            if (code != 143 or browser_result != 0 or any(observed.get(k) != v for k, v in expected.items())
                    or not dials or set(dials) != {f'127.0.0.1:{port}'}):
                raise LabError('the fixture did not report verified relay use and clean shutdown')
            print('PASS local relay reached only the lab target', flush=True)
            return 0
        return code if code >= 0 else 128 - code


def pinned_ssh(name, port, key, directory, path):
    identity = directory / 'ssh'
    subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', str(identity)],
                   check=True, timeout=10)
    output = public_key(identity.with_suffix('.pub').read_text(), host=True)
    path.write_text(output + '\n')
    sync_key(name, path, None)
    known = directory / 'known-hosts'
    known.write_text(f'[127.0.0.1]:{port} {key}\n')
    subprocess.run(['ssh', '-F', '/dev/null', '-p', str(port), '-i', str(identity),
                    '-o', 'BatchMode=yes', '-o', 'IdentitiesOnly=yes', '-o', 'IdentityAgent=none',
                    '-o', 'StrictHostKeyChecking=yes', '-o', 'HostKeyAlgorithms=ssh-ed25519',
                    '-o', f'UserKnownHostsFile={known}', '-o', 'GlobalKnownHostsFile=/dev/null',
                    'farseed@127.0.0.1',
                    'test "$(id -un)" = farseed && test "$(sudo -n id -u)" = 0 && '
                    'test "$(stat -c "%a %U" ~/.ssh)" = "700 farseed" && '
                    'test "$(stat -c "%a %U" ~/.ssh/authorized_keys)" = "600 farseed"'],
                   check=True, timeout=15)
    print('PASS pinned Ed25519 SSH, authorized key permissions and sudo -n', flush=True)
    return output


def smoke_faults(name, service='demo-harness'):
    active = ('exec', name, 'systemctl', 'is-active', f'{service}.service')
    docker(*active)
    for kind in ('break-config', 'break-service'):
        docker('exec', name, CONTROL, kind, service)
        failed = docker(*active, check=False)
        if (failed.returncode, failed.stdout.strip()) != (3, 'inactive'):
            raise LabError(f'{kind} did not fail the {service} health check')
        docker('exec', name, CONTROL, 'restore-check', service)
        docker(*active)
        print(f'PASS {kind} failed {service} health and restore-check recovered it', flush=True)


def wait_for_service(name, service):
    deadline = time.monotonic() + 20
    while True:
        stop_if_requested()
        result = docker('exec', name, 'systemctl', 'is-active', f'{service}.service', check=False)
        if result.returncode == 0:
            return
        if result.returncode != 3 or time.monotonic() >= deadline:
            raise LabError(f'{service}.service did not become active: {result.stdout}{result.stderr}')
        time.sleep(0.2)


def smoke_bundle(name, distro):
    """The offline bundle probes: install, version and health checks, gateways and their faults."""
    identity = docker('exec', name, 'sh', '-c', '. /etc/os-release && echo "$ID"').stdout.strip()
    managers = docker('exec', name, 'sh', '-c', 'for name in apt-get dpkg pacman; do command -v $name; done', check=False).stdout.split()
    expected = ['/usr/bin/pacman'] if distro == 'arch' else ['/usr/bin/apt-get', '/usr/bin/dpkg']
    if identity != distro or managers != expected:
        raise LabError(f'the {distro} lab reports {identity} with {managers}')
    for command in BUNDLE_COMMANDS:
        if docker('exec', name, 'sh', '-c', f'command -v {command}', check=False).returncode == 0:
            raise LabError(f'{command} exists before the install')
    for service in ('hermes', 'openclaw', 't3code'):
        if docker('exec', name, 'systemctl', 'is-active', f'{service}.service', check=False).returncode != 3:
            raise LabError(f'{service}.service is active before the install')
    docker('exec', name, 'farseed-lab-install', *BUNDLE)
    docker('exec', name, 'sh', '-c', "printf 'model: kept\\n' > /home/farseed/.hermes/config.yaml")
    docker('exec', name, 'farseed-lab-install', 'hermes')
    if docker('exec', name, 'cat', '/home/farseed/.hermes/config.yaml').stdout != 'model: kept\n':
        raise LabError('a reinstall replaced existing Hermes settings')
    for command in BUNDLE_COMMANDS:
        version = docker('exec', name, command, '--version').stdout
        if not re.fullmatch(rf'{command} [0-9]+\.[0-9]+(?:\.[0-9]+)? \(.+, offline lab probe\)\n', version):
            raise LabError(f'unexpected {command} --version output')
    for service in ('hermes', 'openclaw', 't3code'):
        docker('exec', name, 'systemctl', 'enable', '--now', f'{service}.service')
        wait_for_service(name, service)
    print('PASS offline bundle probes installed, kept settings and passed their checks', flush=True)
    smoke_faults(name, 'hermes')
    docker('exec', name, CONTROL, 'break-binary', 'codex')
    if docker('exec', name, 'codex', '--version', check=False).returncode == 0:
        raise LabError('break-binary left codex working')
    docker('exec', name, CONTROL, 'restore-check', 'codex')
    print('PASS break-binary removed codex and restore-check recovered it', flush=True)
    smoke_backup(name)


def smoke_backup(name):
    """A settings backup, a tool whose settings are wiped, and the restore that brings them back."""
    settings = ('exec', name, 'cat', '/home/farseed/.hermes/config.yaml')
    kept = docker(*settings).stdout
    backup = docker('exec', name, 'farseed-lab-install', '--backup').stdout.strip()
    if not re.fullmatch(r'/home/farseed/\.farseed/backups/\d{8}T\d{6}Z', backup):
        raise LabError('unexpected settings backup name')
    if docker('exec', name, 'stat', '-c', '%U %a', backup).stdout.strip() != 'farseed 700':
        raise LabError('the settings backup is readable by others')
    docker('exec', name, CONTROL, 'wipe-config', 'hermes')
    if docker(*settings, check=False).returncode == 0:
        raise LabError('wipe-config left the Hermes settings')
    docker('exec', name, 'farseed-lab-install', '--restore', 'latest')
    if docker(*settings).stdout != kept:
        raise LabError('the restore did not bring back the Hermes settings')
    wait_for_service(name, 'hermes')
    # The restore first kept the settings it was about to replace, under a name of its own.
    listed = docker('exec', name, 'farseed-lab-install', '--backups').stdout.split()
    if len(listed) != 2 or listed[0] != backup or not re.fullmatch(re.escape(backup[:-16]) + r'\d{8}T\d{6}Z-before-restore', listed[1]):
        raise LabError('the restore did not keep the current settings first')
    # A failed validation must restore existing files and remove files copied by the failed attempt.
    invalid = '20000101T000000Z'
    docker('exec', name, 'su', 'farseed', '-c',
           'dir="$HOME/.farseed/backups/$1/.hermes"; mkdir -p "$dir" && '
           'printf "model: invalid\\n" > "$dir/config.yaml" && touch "$dir/introduced"',
           'settings', invalid)
    rejected = docker('exec', name, 'farseed-lab-install', '--restore', invalid, 'hermes', check=False)
    if rejected.returncode != 1 or 'rolled back' not in rejected.stderr or docker(*settings).stdout != kept:
        raise LabError('a rejected restore did not put the original settings back')
    docker('exec', name, 'test', '!', '-e', '/home/farseed/.hermes/introduced')
    wait_for_service(name, 'hermes')
    print('PASS a settings backup outlived wipe-config and its restore brought Hermes back', flush=True)


def main(arguments):
    args = parse_args(arguments)
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, interrupt)
    try:
        if args.mode == 'fault':
            if args.container not in owned_containers():
                raise LabError('specify a running dev-lab container')
            result = docker('exec', args.container, CONTROL, args.kind, args.service, check=False)
            print(result.stdout, end='')
            print(result.stderr, end='', file=sys.stderr)
            return result.returncode
        if args.mode == 'prepare':
            print(ensure_image(True, args.distro))
            return 0
        smoke = args.mode == 'smoke'
        day2 = smoke and os.environ.get('TAU_DEV_LAB_DAY2') == '1'
        if not smoke and (origins := origin_arguments(args)):
            checked = subprocess.run(['node', 'scripts/serve-options.mjs', *origins],
                                     cwd=ROOT, stdout=subprocess.DEVNULL, timeout=10)
            if checked.returncode:
                return checked.returncode
        with tempfile.TemporaryDirectory(prefix='farseed-lab-') as temp, container(build=not smoke or day2, distro=args.distro) as target:
            name, port, key = target
            directory = Path(temp)
            path = directory / 'authorized-key.pub'
            installed = pinned_ssh(name, port, key, directory, path) if smoke and not day2 else None
            result = serve(name, port, key, path, args, installed, day2)
            if smoke and not day2:
                smoke_faults(name)
                smoke_bundle(name, args.distro)
        if smoke:
            print('PASS disposable container removed (0 sat)', flush=True)
        return result
    except InterruptedError:
        return 128 + stop_signal
    except (LabError, OSError, subprocess.SubprocessError) as error:
        print(f'FAIL dev lab: {error}', file=sys.stderr, flush=True)
        return 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
