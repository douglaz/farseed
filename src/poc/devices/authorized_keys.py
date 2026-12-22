# Run as the SSH login user. Split only on LF and keep the original bytes of every
# line, including a final line without LF.
#
# Exit status: 0 the file is listed; 3 refused, and the file was not replaced; 4 the edit
# would remove the key this session signs in with; 5 too many tagged lines; 6 a line the
# edit selected names another key in its tag; 7 the file may have been replaced, but that
# was not confirmed. Any other status after an edit is just as uncertain as 7.
import base64
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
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


def fingerprint(key):
    digest = hashlib.sha256(base64.b64decode(key.split(b' ')[1])).digest()
    return b'SHA256:' + base64.b64encode(digest).rstrip(b'=')


def change(before):
    lines = split(before)
    if operation == 'add':
        entry = value.encode()
        if any(line.removesuffix(b'\n') == entry for line in lines):
            return before
        if before and not before.endswith(b'\n'):
            return entry + b'\n' + before
        return before + entry + b'\n'

    # `revoke` selects every line tagged with the label; `retire` every tagged line that holds
    # the key `value`, whatever its tag says. A classified line uses the canonical public key
    # encoding, so keys compare as bytes. A tag can lie: the edit is refused if it would remove
    # the session's own key or a line whose tag names another key.
    if not active_key or not (operation == 'revoke' and label and not value
                              or operation == 'retire' and value):
        sys.exit(3)
    kept = []
    for line in lines:
        match = classify(line)
        if match and (match[2] == label.encode() if operation == 'revoke'
                      else match[1] == value.encode()):
            if match[1] == active_key.encode():
                sys.exit(4)
            if match[3] != fingerprint(match[1]):
                sys.exit(6)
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


def current():
    """The file's bytes and status, opened without following a link. A missing file is empty."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return b'', None
    with os.fdopen(fd, 'rb') as file:
        status = os.fstat(file.fileno())
        if not stat.S_ISREG(status.st_mode):
            raise OSError('authorized_keys is not a regular file')
        return file.read(), status


def identity(status):
    return status and (status.st_dev, status.st_ino, status.st_mode, status.st_uid, status.st_gid)


def discard(temp):
    # A cleanup failure is reported on its own and never replaces the error that caused it.
    try:
        temp.unlink(missing_ok=True)
    except OSError as error:
        print('farseed: could not remove', temp, error, file=sys.stderr)


def commit(data, before, original):
    """Replaces the file with `data`. Every failure before the rename leaves it untouched."""
    out = tempfile.NamedTemporaryFile(dir=directory, prefix='.farseed-', delete=False)
    temp = Path(out.name)
    try:
        with out:
            out.write(data)
            out.flush()
            if original:
                # The replacement keeps the original's owner, group and mode, or nothing changes.
                os.fchown(out.fileno(), original.st_uid, original.st_gid)
                os.fchmod(out.fileno(), stat.S_IMODE(original.st_mode))
            os.fsync(out.fileno())
        # Verify the very file that will be renamed.
        if temp.read_bytes() != data:
            raise OSError('the staged file did not read back')
        again, status = current()
        if again != before or identity(status) != identity(original):
            raise OSError('authorized_keys changed during the edit')
    except BaseException:
        discard(temp)
        raise
    # The rename is the commit point: from here on, a failure leaves the outcome uncertain.
    try:
        temp.replace(path)
        os.fsync(lock)
    except BaseException as error:
        print('farseed: the edit may have been applied:', repr(error), file=sys.stderr)
        discard(temp)
        sys.exit(7)


os.umask(0o077)
changed = False
if operation == 'read':
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        data = b''
else:
    try:
        directory.mkdir(mode=0o700, exist_ok=True)
        lock = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        fcntl.flock(lock, fcntl.LOCK_EX)
        before, original = current()
        data = change(before)
        listing(data)
        if data != before:
            commit(data, before, original)
            changed = True
    except Exception as error:
        print('farseed: nothing was changed:', repr(error), file=sys.stderr)
        sys.exit(3)

tagged, untagged = listing(data)
try:
    print(mark, 'untagged', len(untagged), hashlib.sha256(b''.join(untagged)).hexdigest())
    for line in tagged:
        print(mark, 'tagged', line.removesuffix(b'\n').decode('ascii'))
    sys.stdout.flush()
except OSError:
    # Exit now: a second flush at shutdown would replace the status.
    sys.stderr.flush()
    os._exit(7 if changed else 3)
