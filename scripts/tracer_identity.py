"""Source inventory and byte identities for the local checks."""

import hashlib
import os
import subprocess


def file_hash(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tree_hash(root, paths, source=False):
    digest = hashlib.sha256(b"tau-tracer-tree-v2\0")
    for path in sorted(set(paths)):
        digest.update(os.fsencode(path.relative_to(root)))
        digest.update(b"\0")
        if source and not path.is_symlink() and not path.exists():
            digest.update(b"absent\0")
            continue
        if path.is_symlink() or not path.is_file():
            raise ValueError("nonregular identity input")
        data = path.read_bytes()
        digest.update(b"file\0")
        digest.update(len(data).to_bytes(8, "little"))
        digest.update((path.stat().st_mode & 0o777).to_bytes(4, "little"))
        digest.update(data)
    return digest.hexdigest()


def source_paths(root):
    paths = []
    environment = {k: v for k, v in os.environ.items() if not k.startswith("GIT")}
    for arguments in [["--cached", "--recurse-submodules"], ["--others", "--exclude-standard"]]:
        names = subprocess.check_output(["git", "--no-replace-objects", "-c", "core.fsmonitor=false", "ls-files", "-z", *arguments], cwd=root, env=environment).split(b"\0")
        for raw in filter(None, names):
            name = os.fsdecode(raw)
            if name.startswith(".beads/"):
                continue
            path = root / name
            if name == "spec" and path.is_dir():
                paths.extend(source_paths(path))
            else:
                paths.append(path)
    return paths
