# Run as the SSH login user. Split only on LF and keep the original bytes of every
# line, including a final line without LF. Every step holds a lock on ~/.ssh, which
# pair-machine.sh takes too, and names files only inside that locked directory.
#
# Exit status: 0 the file is listed, ending with its count of tagged lines, and after an edit
# the file at the name was read back as the one written, then it and its directory synced; 3
# refused, and the file was not replaced; 4 the edit would remove the key this session signs in
# with; 5 too many tagged lines; 6 a line the edit selected names another key in its tag; 7 the
# file may have been replaced, but that was not confirmed; 8 the edit would leave no line with the
# key this session signs in with. Any other status after an edit is just as uncertain as 7.
import base64
import fcntl
import hashlib
import os
import re
import stat
import sys
import time

operation, label, value, active_key, mark, limit = sys.argv[1:]
NAME = 'authorized_keys'
tag = re.compile(
    rb'(ssh-ed25519 [A-Za-z0-9+/]{68}) # farseed:([a-z0-9][a-z0-9-]{0,31}):'
    rb'(SHA256:[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048])'
)


def note(*words):
    """A diagnostic on stderr. It is best-effort and never changes the exit status."""
    try:
        print('farseed:', *words, file=sys.stderr, flush=True)
    except Exception:
        pass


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


# Options that change neither the sign-in nor the commands a step runs. A step sends `exec`
# without a terminal, forwarding or `~/.ssh/rc`, so `no-pty` and `restrict`, which turns those off,
# leave it working.
HARMLESS = {b'agent-forwarding', b'no-agent-forwarding', b'port-forwarding', b'no-port-forwarding',
            b'x11-forwarding', b'no-x11-forwarding', b'user-rc', b'no-user-rc', b'pty', b'no-pty',
            b'restrict'}


def blob(text):
    """The Ed25519 key at the start of `text`, as sshd reads one: the type, spaces or tabs, then
    base64 up to the next space or tab. None if there is none."""
    match = re.match(rb'ssh-ed25519[ \t]+([^ \t]+)', text)
    try:
        return match and base64.b64decode(re.sub(rb'\s', b'', match[1]), validate=True)
    except ValueError:
        return None


def signs_in(line):
    """Whether `line` lets the session's key sign in and run a step, read as sshd reads it: a key
    at the start, or one after an options field. A comment never counts, nor does an option that
    can refuse the sign-in or change what runs (a source address, a forced command, an expiry, a
    certificate authority). A quote in the options field belongs to such an option's value, so
    ending the field at the first space or tab never counts a line sshd would not."""
    text = line.lstrip(b' \t')
    if text.startswith(b'#'):
        return False
    key, options = blob(text), []
    if key is None:
        field, rest = re.match(rb'([^ \t]*)[ \t]*(.*)', text, re.S).groups()
        options, key = field.lower().split(b','), blob(rest)
    return key is not None and key == blob(active_key.encode()) and HARMLESS.issuperset(options)


def change(before):
    lines = split(before)
    if operation == 'add':
        entry = value.encode()
        if any(line.removesuffix(b'\n') == entry for line in lines):
            return before
        if before and not before.endswith(b'\n'):
            return entry + b'\n' + before
        return before + entry + b'\n'

    # `remove` selects the lines tagged with the label and, given fingerprints (separated by
    # commas), only those whose key, read from the line itself, has one of them. Every selected
    # line is checked before anything is written, and the file is replaced once or not at all. A
    # tag can lie: the edit is refused if it would remove the session's own key (a classified line
    # holds the canonical encoding, so keys compare as bytes) or a line whose tag names another
    # key, or leave no line that lets the session's key sign in.
    if operation != 'remove' or not label or not active_key:
        sys.exit(3)
    wanted = set(value.encode().split(b','))

    def selected(match):
        return match[2] == label.encode() and (not value or fingerprint(match[1]) in wanted)

    kept = []
    for line in lines:
        match = classify(line)
        if match and selected(match):
            if match[1] == active_key.encode():
                sys.exit(4)
            if match[3] != fingerprint(match[1]):
                sys.exit(6)
        else:
            kept.append(line)
    if len(kept) < len(lines) and not any(signs_in(line) for line in kept):
        sys.exit(8)
    return b''.join(kept)


def listing(data):
    tagged, untagged = [], []
    for line in split(data):
        (tagged if classify(line) else untagged).append(line)
    if len(tagged) > int(limit):
        sys.exit(5)
    return tagged, untagged


def locked(edit):
    """~/.ssh, opened and locked: exclusively for an edit, which creates it if missing. A read
    of a login without it has nothing to lock."""
    directory = os.path.join(os.path.expanduser('~'), '.ssh')
    if edit:
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            pass
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    except FileNotFoundError:
        if edit:
            raise
        return None
    deadline = time.monotonic() + 20
    while True:
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if edit else fcntl.LOCK_SH) | fcntl.LOCK_NB)
            return fd
        except BlockingIOError:
            if time.monotonic() > deadline:
                raise OSError('another key edit holds the lock')
            time.sleep(0.1)


def read(name):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=lock)
    with os.fdopen(fd, 'rb') as file:
        status = os.fstat(file.fileno())
        if not stat.S_ISREG(status.st_mode):
            raise OSError(name + ' is not a regular file')
        return file.read(), status


def current():
    """The file's bytes and status, opened without following a link. A missing file is empty."""
    if lock is None:
        return b'', None
    try:
        return read(NAME)
    except FileNotFoundError:
        return b'', None


def identity(status):
    return status and (status.st_dev, status.st_ino, status.st_mode, status.st_uid, status.st_gid)


def owner(status):
    return status.st_uid, status.st_gid, stat.S_IMODE(status.st_mode)


def discard(temp):
    # A cleanup failure is reported on its own and never replaces the error that caused it.
    try:
        os.unlink(temp, dir_fd=lock)
    except FileNotFoundError:
        pass
    except OSError as error:
        note('could not remove', temp, repr(error))


def sync(staged=None, data=None):
    """Makes the file's bytes and its directory entry durable. After a rename, `staged` is the
    renamed file's status: a writer outside the lock can replace or remove the file at the name, so
    it is reopened through the locked directory and must be that file, holding `data`."""
    try:
        fd = os.open(NAME, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=lock)
    except FileNotFoundError:
        if staged:
            raise OSError('authorized_keys was gone after the rename')
        os.fsync(lock)
        return
    with os.fdopen(fd, 'rb') as file:
        if staged:
            status = os.fstat(file.fileno())
            if (status.st_dev, status.st_ino) != (staged.st_dev, staged.st_ino):
                raise OSError('authorized_keys was replaced after the rename')
            if file.read() != data:
                raise OSError('authorized_keys changed after the rename')
        os.fsync(file.fileno())
    os.fsync(lock)


def commit(data, before, original):
    """Replaces the file with `data`. Every failure before the rename leaves it untouched."""
    temp = '.farseed-' + os.urandom(8).hex()
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=lock)
    try:
        with os.fdopen(fd, 'wb') as out:
            out.write(data)
            out.flush()
            if original:
                # The replacement keeps the original's owner, group and mode, or nothing changes.
                os.fchown(out.fileno(), original.st_uid, original.st_gid)
                os.fchmod(out.fileno(), stat.S_IMODE(original.st_mode))
            os.fsync(out.fileno())
            # Verify the very file that will be renamed: its bytes, then its owner, group and
            # mode, which the kernel can change without an error (a cleared set-group-ID bit).
            if read(temp)[0] != data:
                raise OSError('the staged file did not read back')
            staged = os.fstat(out.fileno())
            if owner(staged) != (owner(original) if original else (os.geteuid(), staged.st_gid, 0o600)):
                raise OSError('the staged file did not keep the owner, group and mode')
        again, status = current()
        if again != before or identity(status) != identity(original):
            raise OSError('authorized_keys changed during the edit')
    except BaseException:
        discard(temp)
        raise
    # The rename is the commit point: from here on, any failure leaves the outcome uncertain,
    # including a file at the name that is not the one renamed, or not with its bytes.
    try:
        os.rename(temp, NAME, src_dir_fd=lock, dst_dir_fd=lock)
        sync(staged, data)
    except BaseException as error:
        note('the edit may have been applied:', repr(error))
        discard(temp)
        os._exit(7)


os.umask(0o077)
edit = operation != 'read'
changed = False
try:
    lock = locked(edit)
    before, original = current()
    data = change(before) if edit else before
    listing(data)
    if data != before:
        commit(data, before, original)
        changed = True
    elif edit:
        # Nothing to change, as when the line to add is already there or no line is selected:
        # what the file holds now is made durable before it is listed.
        sync()
except Exception as error:
    note('nothing was changed:', repr(error))
    sys.exit(3)

tagged, untagged = listing(data)
try:
    print(mark, 'untagged', len(untagged), hashlib.sha256(b''.join(untagged)).hexdigest())
    for line in tagged:
        print(mark, 'tagged', line.removesuffix(b'\n').decode('ascii'))
    print(mark, 'end', len(tagged))
    sys.stdout.flush()
except OSError:
    # Exit now: a second flush at shutdown would replace the status.
    os._exit(7 if changed else 3)
