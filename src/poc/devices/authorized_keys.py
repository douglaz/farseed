# Run as the SSH login user. Split only on LF and keep the original bytes of every
# line, including a final line without LF.
import base64
import fcntl
import hashlib
import os
from pathlib import Path
import re
import sys
import tempfile

operation, label, value, active_key, mark, limit = sys.argv[1:]
directory = Path.home() / '.ssh'
path = directory / 'authorized_keys'
tag = re.compile(
    rb'(ssh-ed25519 [A-Za-z0-9+/]{68}) # farseed:([a-z0-9][a-z0-9-]{0,31}):'
    rb'(SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048])'
)


def split(data):
    lines = data.split(b'\n')
    return [line + b'\n' for line in lines[:-1]] + ([lines[-1]] if lines[-1] else [])


def classify(line):
    match = tag.fullmatch(line.removesuffix(b'\n'))
    if match and base64.b64decode(match[1].split(b' ')[1]).startswith(
            b'\0\0\0\x0bssh-ed25519\0\0\0\x20'):
        return match
    return None


def read():
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return b''


def change(before):
    lines = split(before)
    if operation == 'add':
        entry = value.encode()
        if any(line.removesuffix(b'\n') == entry for line in lines):
            return before
        if before and not before.endswith(b'\n'):
            return entry + b'\n' + before
        return before + entry + b'\n'

    if not active_key:
        sys.exit(3)
    kept = []
    for line in lines:
        match = classify(line)
        if match and match[2] == label.encode() and (not value or match[3] == value.encode()):
            # A classified line uses the canonical public key encoding. Its tag can lie.
            if match[1] == active_key.encode():
                sys.exit(4)
        else:
            kept.append(line)
    return b''.join(kept)


def listing(data):
    tagged, untagged = [], []
    for line in split(data):
        (tagged if classify(line) else untagged).append(line)
    if len(tagged) > int(limit):
        sys.exit(5)
    return tagged, untagged


os.umask(0o077)
if operation == 'read':
    data = read()
else:
    directory.mkdir(mode=0o700, exist_ok=True)
    lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    fcntl.flock(lock, fcntl.LOCK_EX)
    before = read()
    data = change(before)
    listing(data)
    if data != before:
        out = tempfile.NamedTemporaryFile(dir=directory, prefix='.farseed-', delete=False)
        temp = Path(out.name)
        try:
            with out:
                out.write(data)
                out.flush()
                os.fsync(out.fileno())
            # Verify the very file that will be renamed. The rename is the commit point.
            if temp.read_bytes() != data:
                sys.exit(3)
            if path.is_symlink() or read() != before:
                sys.exit(3)
            temp.replace(path)
        except BaseException:
            temp.unlink(missing_ok=True)
            raise

tagged, untagged = listing(data)
print(mark, 'untagged', len(untagged), hashlib.sha256(b''.join(untagged)).hexdigest())
for line in tagged:
    print(mark, 'tagged', line.removesuffix(b'\n').decode('ascii'))
