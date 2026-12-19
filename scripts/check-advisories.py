#!/usr/bin/env python3
"""Scan Cargo.lock against a pinned snapshot of the RustSec advisory database, offline.

    python3 -B scripts/check-advisories.py --db DIR [--lock Cargo.lock]

DIR is a checkout or extract of github.com/rustsec/advisory-db at the commit in
scripts/advisory-db.pin (CI fetches exactly that commit; the release gate keeps a local copy).
Nothing is fetched here. A vulnerability advisory that applies to a locked crate version fails
the scan unless scripts/advisory-ignore.txt lists its id with a reason; informational advisories
(unmaintained, unsound, notice) and withdrawn ones are printed and never fail it.
"""
import argparse
import pathlib
import re
import sys
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent


def parse_version(text):
    """(major, minor, patch, pre) with pre as a tuple; a release sorts after its prereleases."""
    match = re.fullmatch(r"(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?", text.strip())
    if not match:
        raise ValueError(f"not a version: {text!r}")
    major, minor, patch, pre = match.groups()
    pre_key = (1,) if pre is None else (0,) + tuple(
        (0, int(part), "") if part.isdigit() else (1, 0, part) for part in pre.split("."))
    return (int(major), int(minor or 0), int(patch or 0), pre_key), (minor is not None, patch is not None)


def compare(a, b):
    return (a > b) - (a < b)


def satisfies_one(version, requirement):
    """One comparator: >=, >, <=, <, =, ^, ~ or a bare version (Cargo's caret)."""
    requirement = requirement.strip()
    match = re.fullmatch(r"(>=|<=|>|<|=|\^|~)?\s*(.+)", requirement)
    op, text = match.groups()
    target, (has_minor, has_patch) = parse_version(text)
    order = compare(version, target)
    if op == ">=":
        return order >= 0
    if op == ">":
        return order > 0
    if op == "<=":
        return order <= 0
    if op == "<":
        return order < 0
    if op == "=":
        return order == 0
    major, minor, patch, _ = target
    if op == "~":
        upper = (major, minor + 1, 0, (0,)) if has_minor else (major + 1, 0, 0, (0,))
        return order >= 0 and compare(version, upper) < 0
    # Caret (the default): the leftmost non-zero component stays the same.
    if major > 0 or not has_minor:
        upper = (major + 1, 0, 0, (0,))
    elif minor > 0 or not has_patch:
        upper = (0, minor + 1, 0, (0,))
    else:
        upper = (0, 0, patch + 1, (0,))
    return order >= 0 and compare(version, upper) < 0


def satisfies(version, requirement):
    """A comma-separated requirement: every comparator holds."""
    return all(satisfies_one(version, part) for part in requirement.split(",") if part.strip())


def affected(version_text, versions):
    version, _ = parse_version(version_text)
    if any(satisfies(version, req) for req in versions.get("unaffected", [])):
        return False
    return not any(satisfies(version, req) for req in versions.get("patched", []))


def advisories(db):
    crates = pathlib.Path(db) / "crates"
    if not crates.is_dir():
        raise SystemExit(f"{db}: no crates/ directory; is this the advisory database?")
    for path in sorted(crates.glob("*/*.md")):
        text = path.read_text(encoding="utf-8")
        match = re.match(r"```toml\n(.*?)\n```", text, re.S)
        if not match:
            raise SystemExit(f"{path}: no TOML front matter")
        advisory = tomllib.loads(match.group(1))
        heading = re.search(r"^# (.+)$", text[match.end():], re.M)
        advisory["advisory"].setdefault("title", heading.group(1).strip() if heading else path.stem)
        yield path, advisory


def locked(lock):
    data = tomllib.loads(pathlib.Path(lock).read_text(encoding="utf-8"))
    return [(p["name"], p["version"], "source" in p) for p in data.get("package", [])]


def ignored(path):
    entries = {}
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            ident, _, reason = line.partition(" ")
            if not reason.strip():
                raise SystemExit(f"{path}: {ident} has no reason")
            entries[ident] = reason.strip()
    return entries


def scan(db, lock, ignore):
    packages = locked(lock)
    by_name = {}
    for name, version, registry in packages:
        if registry:  # a crate of this workspace is not in the advisory database
            by_name.setdefault(name, []).append(version)
    failures, notes, used = [], [], set()
    count = 0
    for path, advisory in advisories(db):
        count += 1
        meta = advisory["advisory"]
        name = meta["package"]
        for version in by_name.get(name, []):
            if not affected(version, advisory.get("versions", {})):
                continue
            ident = meta["id"]
            line = f"{ident} {name} {version}: {meta['title']}"
            if meta.get("withdrawn"):
                notes.append(f"withdrawn {line}")
            elif meta.get("informational"):
                notes.append(f"{meta['informational']} {line}")
            elif ident in ignore:
                used.add(ident)
                notes.append(f"accepted {line} ({ignore[ident]})")
            else:
                failures.append(line)
    stale = sorted(set(ignore) - used)
    return count, len(packages), failures, notes, stale


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--db", required=True)
    parser.add_argument("--lock", default=str(ROOT / "Cargo.lock"))
    parser.add_argument("--ignore", default=str(ROOT / "scripts" / "advisory-ignore.txt"))
    args = parser.parse_args()
    pin = (ROOT / "scripts" / "advisory-db.pin").read_text(encoding="utf-8").split()[0]
    count, packages, failures, notes, stale = scan(args.db, args.lock, ignored(pathlib.Path(args.ignore)))
    print(f"advisory snapshot {pin}: {count} advisories, {packages} locked packages")
    for note in notes:
        print(f"note: {note}")
    for ident in stale:
        print(f"FAIL: {ident} is accepted in advisory-ignore.txt but no longer applies; remove it")
    for failure in failures:
        print(f"FAIL: {failure}")
    if failures or stale:
        return 1
    print("PASS: no locked crate version has an open vulnerability advisory")
    return 0


if __name__ == "__main__":
    sys.exit(main())
