#!/usr/bin/env python3
"""Write the licence notices that travel with the relay binary and the web app.

    python3 -B scripts/third_party_notices.py            write both files
    python3 -B scripts/third_party_notices.py --check    fail when a committed file is out of date

relay/THIRD-PARTY-NOTICES.txt is compiled into the relay (`farseed-relay licenses`), and
www/THIRD-PARTY-NOTICES.txt is served beside the page. Each names every crate Cargo links into that
program, from `cargo tree`, with the licence files of the crate's own package. A crate that names a
licence but packages no text gets the standard text from another linked crate. A crate with
neither fails. The inputs are Cargo.lock and licenses/, so the same commit gives the same files.
"""
import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LICENCE_FILE = re.compile(r"(?i)^(un)?(licen[sc]e|copying|copyright|notice)([-_.].*)?$")
# The relay runs on every host docs/install.md names; the app is one wasm32 module.
PROGRAMS = {
    "relay/THIRD-PARTY-NOTICES.txt": (
        "farseed-relay", ("x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl", "x86_64-unknown-linux-gnu",
                          "aarch64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-apple-darwin"),
        (("The Rust standard library", "rust-std.txt"), ("musl, in the static Linux binaries", "musl.txt"))),
    "www/THIRD-PARTY-NOTICES.txt": (
        "tau-web", ("wasm32-unknown-unknown",), (("The Rust standard library", "rust-std.txt"),)),
}
RULE = "=" * 78


def cargo(*arguments):
    return subprocess.run([os.environ.get("CARGO", "cargo"), *arguments], cwd=ROOT, check=True,
                          stdout=subprocess.PIPE, text=True).stdout


def linked(package, targets):
    """(name, version) of every crate linked into `package`, without build or proc-macro crates."""
    found = set()
    for target in targets:
        for line in cargo("tree", "--locked", "--package", package, "--target", target, "--edges",
                          "normal,no-proc-macro", "--prefix", "none", "--format", "{p}").splitlines():
            name, version = line.split()[:2]
            found.add((name, version.removeprefix("v")))
    return sorted(found)


def licence_texts(directory):
    """The licence files a crate packages, at its top and beside code it vendors."""
    paths = [path for path in Path(directory).rglob("*") if path.is_file() and LICENCE_FILE.match(path.name)]
    texts = []
    for path in sorted(paths, key=lambda path: path.relative_to(directory).as_posix()):
        text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
        texts.append((path.relative_to(directory).as_posix(), "\n".join(line.rstrip() for line in text.split("\n")).strip("\n")))
    return texts


def standard_texts(packages):
    """Licence texts that name no holder, for a crate that packages none."""
    found = {}
    for package in packages:
        for name, text in licence_texts(package["directory"]):
            if re.fullmatch(r"(?i)license-apache(\.(md|txt))?", name) and "[yyyy] [name of copyright owner]" in text:
                found.setdefault("Apache-2.0", text)
            elif name == "UNLICENSE":
                found.setdefault("Unlicense", text)
    return found


def notices(title, packages, extras):
    """One text: the programs' crates, then each distinct licence text with the crates it covers."""
    standard = standard_texts(packages)
    users, order = {}, []

    def add(text, user):
        key = " ".join(text.split())
        if key not in users:
            users[key] = []
            order.append((key, text))
        if user not in users[key]:
            users[key].append(user)

    for package in packages:
        label = f"{package['name']} {package['version']}"
        texts = [text for _, text in licence_texts(package["directory"])]
        if not texts:
            options = re.split(r" OR |/", package["license"] or "")
            chosen = next((name for name in options if name in standard), None)
            if chosen is None:
                raise ValueError(f"{label}: no licence file, and no standard text for {package['license']!r}")
            texts = [standard[chosen]]
            holders = ", ".join(re.sub(r"\s*<[^>]*>?", "", author) for author in package["authors"])
            label += f" (its package has no licence file; authors: {holders or 'the project at ' + str(package['repository'])})"
        for text in texts:
            add(text, label)
    lines = [title, "", "Farseed itself is licensed under MIT or Apache-2.0, at your option; both texts come first.",
             "It includes the third-party code listed here, each part under the licence its authors chose.",
             "Written by scripts/third_party_notices.py from Cargo.lock.", ""]
    lines += [f"  {package['name']} {package['version']}: {package['license']}" for package in packages]
    lines += [f"  {name}" for name, _ in extras]
    for name in ("LICENSE-MIT", "LICENSE-APACHE"):
        lines += ["", RULE, f"Farseed, {name}", RULE, "", (ROOT / name).read_text().strip("\n")]
    for name, file in extras:
        lines += ["", RULE, name, RULE, "", (ROOT / "licenses" / file).read_text().strip("\n")]
    for key, text in order:
        lines += ["", RULE, *(f"{user}" for user in users[key]), RULE, "", text]
    return "\n".join(lines) + "\n"


def generate():
    metadata = json.loads(cargo("metadata", "--locked", "--format-version", "1"))
    known = {(package["name"], package["version"]): package for package in metadata["packages"]}
    result = {}
    for output, (program, targets, extras) in PROGRAMS.items():
        crates = [known[crate] for crate in linked(program, targets)]
        packages = [{**package, "directory": Path(package["manifest_path"]).parent} for package in crates if package["source"]]
        result[output] = notices(f"Licence notices for {program} and the code in it", packages, extras)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true")
    check = parser.parse_args().check
    failed = False
    for output, text in generate().items():
        path = ROOT / output
        if not check:
            path.write_text(text, encoding="utf-8")
            print(f"wrote {output} ({len(text.encode())} bytes)")
        elif not path.is_file() or path.read_text(encoding="utf-8") != text:
            failed = True
            print(f"FAIL: {output} is out of date; run python3 -B scripts/third_party_notices.py")
        else:
            print(f"PASS: {output} is current")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
