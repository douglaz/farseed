#!/usr/bin/env python3
"""Writes spec-tree.sha256: the pinned spec/ commit and the SHA-256 of each file a release carries.

A release source archive has no git, so build.rs checks spec/ against this file instead of the
submodule (spec_archive.rs): it holds exactly these files, unchanged. scripts/source-archive.sh packs
them from this list. A checkout's build refuses a manifest naming another commit.

  python3 scripts/spec-tree.py            rewrite spec-tree.sha256 from the pinned submodule
  python3 scripts/spec-tree.py --check    exit 1 unless spec-tree.sha256 matches it
  python3 scripts/spec-tree.py --check --manifest PATH
"""
import argparse
import fnmatch
import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HEADER = ("# The pinned spec/ commit and the SHA-256 of each of its files a source archive carries.\n"
          "# Written by scripts/spec-tree.py; build.rs checks an archive's spec/ against it.\n")
# Working records, evidence and tools of the specification's own repository: no build reads them.
# Every other file is listed, so one added by a later pin is carried and checked by default.
LEFT_OUT = (".beads/*", ".github/*", ".gitignore", "AGENTS.md", "TASKS.md", "flake.lock", "flake.nix", "lean-01.md",
            "prototypes/*", "tools/*", "docs/agents/*", "docs/archive/*", "docs/findings/*", "docs/review/*",
            "docs/design/*.json", "docs/design/*.py", "docs/design/20??-*")
# Formal modules whose extracted Rust is hash-checked by build.rs stay in the archive.
KEPT = tuple(f"tools/formal/TauWeb/{module}.lean" for module in ("Allocation", "Dispatch", "Pins"))


def git(*arguments, cwd=ROOT):
    return subprocess.check_output(["git", *arguments], cwd=cwd, text=True).strip()


def expected():
    entry = git("ls-tree", "HEAD", "spec").split()
    if len(entry) < 3 or entry[1] != "commit":
        raise SystemExit("HEAD records no spec/ submodule")
    pin = entry[2]
    spec = ROOT / "spec"
    if git("rev-parse", "HEAD", cwd=spec) != pin:
        raise SystemExit(f"spec/ is not checked out at the pin {pin}: run `git submodule update --init`")
    if git("status", "--porcelain", cwd=spec):
        raise SystemExit("spec/ has changes: the manifest is written from the pinned tree only")
    names = sorted(name for name in git("ls-tree", "-r", "--name-only", "HEAD", cwd=spec).splitlines() if name)
    lines = [HEADER, f"commit {pin}\n"]
    for name in names:
        if name not in KEPT and any(fnmatch.fnmatchcase(name, pattern) for pattern in LEFT_OUT):
            continue
        lines.append(f"{hashlib.sha256((spec / name).read_bytes()).hexdigest()}  {name}\n")
    return "".join(lines)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--manifest", default=str(ROOT / "spec-tree.sha256"))
    options = parser.parse_args()
    text = expected()
    path = Path(options.manifest)
    if options.check:
        if not path.is_file() or path.read_text() != text:
            print(f"{path.name} does not match the pinned spec/ tree: run `python3 scripts/spec-tree.py`",
                  file=sys.stderr)
            return 1
        print(f"{path.name} matches the pinned spec/ tree")
        return 0
    path.write_text(text)
    print(f"wrote {path.name}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
