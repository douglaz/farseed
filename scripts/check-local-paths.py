#!/usr/bin/env python3
"""Published files hold no path of the machine that built them.

Usage: python3 scripts/check-local-paths.py PATH... Each PATH is a file or a directory. Archives and
compressed files are unpacked in memory, at any depth. A finding is a home directory, this checkout,
its Cargo home or its Cargo target directory. It is printed as `file: what (count)`, never as the path
itself, and the exit status is then 1.
"""
from collections import Counter
import gzip
import io
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile

HOME = re.compile(rb'/(?:home|Users)/[A-Za-z0-9._-]+(?:/[A-Za-z0-9._/-]*)?')
# Example paths in text that Farseed carries, by file: each exact path, as often as listed. None is
# from a build. The playbook, generated from the Control center's own sources, names the NixOS
# image's login user, and the web module holds the playbook.
PLAYBOOK = {b'/home/nixos/wireguard.conf': 1, b'/home/nixos': 1}
ALLOWED = {
    'served/pkg/tau_web_bg.wasm': PLAYBOOK,
    'tracer/pkg/tau_web_bg.wasm': PLAYBOOK,
    'templates/control-center/playbook.md': PLAYBOOK,
    'src/poc/restore_points.rs': {b'/home/farseed/.labagent': 1},  # a lab machine in a test
    # A test's own folder and a process line in a test.
    'src/poc/standard_setup.rs': {b'/home/.local/bin/codex': 2, b'/home/x/.local/bin/hermes': 1},
    'tests/vectors/pacman-c8ccc368.conf': {b'/home/custompkgs': 1},  # Arch's own pacman.conf
    # The relay's macOS service account, named by its Directory Services record; it has no home there.
    'docs/install.md': {b'/Users/_farseedrelay': 5},
}


def local_paths():
    """This build's own directories, as given and resolved, by what they are."""
    root = Path(__file__).resolve().parent.parent
    found = {}
    for what, path in (('this home directory', Path.home()),
                       ('the Cargo home', root / (os.environ.get('CARGO_HOME') or Path.home() / '.cargo')),
                       ('the Cargo target directory', root / (os.environ.get('CARGO_TARGET_DIR') or 'target')),
                       ('the checkout', root)):
        for form in (path, path.resolve()):
            # "/" and "/root" are ordinary text, not evidence of a build.
            if len(form.parts) > 2:
                found[os.fsencode(form)] = what
    return found


def contents(name, data):
    """(name, bytes) for a file and for everything packed inside it."""
    yield name, data
    if name.endswith(('.tar.gz', '.tgz')):
        with tarfile.open(fileobj=io.BytesIO(data)) as archive:
            for member in archive:
                inside = f'{name}/{member.name}'
                yield inside, os.fsencode(f'/{member.name}\n{member.linkname}\n{member.uname}\n{member.gname}')
                if member.isfile():
                    yield from contents(inside, archive.extractfile(member).read())
    elif name.endswith('.gz'):
        yield from contents(name[:-3], gzip.decompress(data))
    elif name.endswith('.br'):
        yield from contents(name[:-3], subprocess.run([os.environ.get('BROTLI', 'brotli'), '-dc'], input=data,
                                                      stdout=subprocess.PIPE, check=True).stdout)


def scan(paths, local):
    """(files read, findings): each finding is (file, what, count)."""
    files, findings = 0, []
    for top in map(Path, paths):
        entries = sorted(path for path in top.rglob('*') if path.is_file()) if top.is_dir() else [top]
        if not entries:
            raise ValueError(f'{top} holds no file')
        for path in entries:
            for name, data in contents(path.as_posix(), path.read_bytes()):
                files += 1
                allowed = next((paths for suffix, paths in ALLOWED.items() if name.endswith('/' + suffix)), {})
                homes = Counter(HOME.findall(data)) - Counter(allowed)
                found = Counter({'a home directory': homes.total()})
                for prefix, what in local.items():
                    found[what] += data.count(prefix)
                findings += [(name, what, count) for what, count in found.items() if count]
    return files, findings


def main():
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    files, findings = scan(sys.argv[1:], local_paths())
    for name, what, count in findings:
        print(f'{name}: {what} ({count})')
    print(f'local-path check: {files} file(s) read, {len(findings)} finding(s)')
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
