#!/usr/bin/env python3
"""Prepare the two web variants without replacing a reader's inputs."""
import contextlib
import ctypes
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import tomllib


LOCK_FD = "TAU_WEB_PREPARATION_FD"


@contextlib.contextmanager
def preparation_lock(root, inherited=False):
    """The driver retains this lock through validation and all artifact reads.

    A build child duplicates the same open description. Never LOCK_UN here:
    closing the last descriptor releases ownership, including after a kill.
    """
    path = root / "dist/.web-preparation.lock"
    path.parent.mkdir(parents=True, exist_ok=True)
    if inherited and LOCK_FD in os.environ:
        fd = os.dup(int(os.environ[LOCK_FD]))
        if (os.fstat(fd).st_dev, os.fstat(fd).st_ino) != (path.stat().st_dev, path.stat().st_ino):
            os.close(fd)
            raise ValueError("web preparation lock descriptor differs from destination")
    else:
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o666)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield fd
    finally:
        os.close(fd)


def publish(stage, destination):
    """One rename publishes the entire ordinary directory, even on replacement.

    Linux renameat2 exchange leaves the previous complete output at stage. A
    failure before the exchange preserves it at destination. A killed process
    can leave a hidden staging directory, never a partial active bundle.
    """
    if not destination.exists():
        os.rename(stage, destination)
        return
    if destination.is_symlink() or not destination.is_dir():
        raise ValueError("web destination must be an ordinary directory")
    libc = ctypes.CDLL(None, use_errno=True)
    exchange = libc.renameat2
    exchange.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    exchange.restype = ctypes.c_int
    if exchange(-100, os.fsencode(stage), -100, os.fsencode(destination), 2):
        error = ctypes.get_errno()
        raise OSError(error, os.strerror(error), str(destination))


def command(arguments, descriptors=(), environment=None):
    # Reap an interrupted child before releasing its consumption lock.
    with subprocess.Popen(arguments, pass_fds=descriptors, env=environment) as child:
        try:
            code = child.wait()
        except BaseException:
            with contextlib.suppress(ProcessLookupError):
                child.terminate()
            child.wait()
            raise
    if code:
        raise subprocess.CalledProcessError(code, arguments)


def rust_flags(root, target):
    """The Rust flags Cargo would use here, then neutral names for this machine's folders.

    Panic messages hold source paths. Without this the module names the builder's home and differs
    between machines. Cargo reads flags from one place only (CARGO_ENCODED_RUSTFLAGS, RUSTFLAGS, the
    target's settings or the build's), so setting one can drop another: a build script reports what
    Cargo settled on, and the remaps follow it. rustc applies the last prefix that matches.
    """
    with tempfile.TemporaryDirectory() as temporary:
        probe = Path(temporary)
        (probe / "src").mkdir()
        (probe / "src/lib.rs").write_text("")
        (probe / "Cargo.toml").write_text('[workspace]\n[package]\nname = "flags"\nversion = "0.0.0"\nedition = "2024"\n')
        (probe / "build.rs").write_text(
            'fn main() { std::fs::write("flags", std::env::var("CARGO_ENCODED_RUSTFLAGS").unwrap()).unwrap() }\n')
        # Run from the checkout: Cargo finds its configuration from the current directory.
        subprocess.run(["cargo", "build", "--quiet", "--offline", "--target", "wasm32-unknown-unknown",
                        "--manifest-path", str(probe / "Cargo.toml"), "--target-dir", str(probe / "target")],
                       cwd=root, check=True)
        flags = (probe / "flags").read_text()
    home = root / (os.environ.get("CARGO_HOME") or Path.home() / ".cargo")
    names = {}
    for path, name in ((root, "/farseed"), (target, "/farseed/target"), (home, "/cargo")):
        names[str(path)] = names[str(path.resolve())] = name
    remaps = [f"--remap-path-prefix={path}={name}" for path, name in sorted(names.items(), key=lambda item: len(item[0]))]
    return "\x1f".join([*filter(None, [flags]), *remaps])


def copy_assets(source, stage):
    for path in sorted(source.rglob("*")):
        relative = path.relative_to(source)
        if (any(part.startswith(".") for part in relative.parts) or relative.parts[0] == "pkg" or
                path.name == "poc-defaults.json" or path.is_symlink() or not path.is_file()):
            continue
        destination = stage / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(path, destination)
    for name in ("index.html", "boot.js", "worker.js", "styles.css", "app.webmanifest", "icon.svg", "apple-touch-icon.png",
                 "ui/workspace.js",
                 "ui/goals.js", "ui/pairing.js", "ui/provider.js", "ui/recipes.js", "ui/rented.js", "ui/connect.js", "ui/voice.js", "ui/diagnostics.js"):
        if not (stage / name).is_file():
            raise ValueError(f"missing required web asset: {name}")


LOCATOR = "bundle/relay-locator.toml"
WSS_ORIGIN = """
const value = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
const url = URL.canParse(value) ? new URL(value) : null;
process.exitCode = url?.protocol === 'wss:' && value === url.origin + '/' ? 0 : 1;
"""


def publisher_relay(path, manifest):
    """Read the optional fixed publisher locator (CHN-19 amendment)."""
    entries = manifest.read_text().splitlines()
    try:
        source = path.read_bytes()
    except FileNotFoundError:
        if path.is_symlink() or any(line.endswith(f"  {LOCATOR}") for line in entries):
            raise ValueError(f"{LOCATOR}: locator file is missing")
        return None
    entry = f"{hashlib.sha256(source).hexdigest()}  {LOCATOR}"
    if entry not in entries:
        raise ValueError(f"{LOCATOR}: locator must match the pinned specification manifest")
    try:
        locator = tomllib.loads(source.decode("utf-8"))
    except ValueError:
        raise ValueError(f"{LOCATOR}: expected valid UTF-8 TOML") from None
    if set(locator) != {"url", "operator"} or not all(isinstance(value, str) for value in locator.values()):
        raise ValueError(f"{LOCATOR}: expected exactly two strings, url and operator")
    url, operator = locator["url"], locator["operator"]
    # WIR-14 binds the exact WHATWG origin, including its trailing slash.
    origin = subprocess.run(
        ["node", "-e", WSS_ORIGIN], input=json.dumps(url), text=True,
        check=False, capture_output=True,
    )
    if origin.returncode:
        raise ValueError(f"{LOCATOR}: url must be a canonical wss:// origin ending in /")
    if not operator.strip() or len(operator.encode()) > 120 or re.search(r"[\x00-\x1f\x7f-\x9f]", operator):
        raise ValueError(f"{LOCATOR}: operator must be a nonempty name of at most 120 UTF-8 bytes without controls")
    return locator


CHECKSUMS = "SHA256SUMS"


def write_checksums(stage):
    """`sha256sum -c` input for every published file, sorted by path; deployment settings are
    added later and are not listed."""
    lines = []
    for path in sorted(stage.rglob("*"), key=lambda path: path.relative_to(stage).as_posix()):
        relative = path.relative_to(stage).as_posix()
        if not path.is_file() or relative == CHECKSUMS:
            continue
        lines.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {relative}\n")
    (stage / CHECKSUMS).write_text("".join(lines))


def build(root, variant, lock, locator):
    optimizer = shutil.which(os.environ.get("WASM_OPT", "wasm-opt"))
    brotli = shutil.which(os.environ.get("BROTLI", "brotli"))
    gzip = shutil.which("gzip")
    if not optimizer or not brotli or not gzip:
        raise ValueError("web preparation requires wasm-opt, brotli and gzip")
    locked = re.search(r'^name = "wasm-bindgen"\nversion = "([^"]+)"',
                       (root / "Cargo.lock").read_text(), re.MULTILINE).group(1)
    cli = subprocess.check_output(["wasm-bindgen", "--version"], text=True).split()[1]
    if cli != locked:
        raise ValueError(f"wasm-bindgen CLI is {cli}, Cargo.lock pins the crate at {locked}")
    target = Path(os.environ.get("CARGO_TARGET_DIR") or "target")
    if not target.is_absolute():
        target = root / target
    flags = rust_flags(root, target)
    target = target / "web" / variant
    target.mkdir(parents=True, exist_ok=True)
    # Cargo's own lock ends when cargo exits. Extend protection through bindgen
    # for worktrees sharing an explicit Cargo target root.
    with (target / ".web-consumption.lock").open("a") as consumption:
        fcntl.flock(consumption, fcntl.LOCK_EX)
        features = ["--features", "tracer"] if variant == "tracer" else []
        profile = (
            ["--config", 'profile.release.package.tau-web.opt-level="z"']
            if variant == "served"
            else []
        )
        command(["cargo", "build", "--locked", "--release", "-p", "tau-web",
                 "--target", "wasm32-unknown-unknown", "--target-dir", str(target),
                 *features, *profile],
                (lock, consumption.fileno()), os.environ | {"CARGO_ENCODED_RUSTFLAGS": flags})
        with tempfile.TemporaryDirectory(prefix=f".{variant}-", dir=root / "dist") as temporary:
            # Keep generation private, but publish a directory with mkdir's
            # normal umask-derived permissions rather than tempfile's 0700.
            stage = Path(temporary) / "bundle"
            stage.mkdir()
            command(["wasm-bindgen", "--target", "web", "--no-typescript", "--out-dir",
                     str(stage / "pkg"), str(target / "wasm32-unknown-unknown/release/tau_web.wasm")],
                    (lock, consumption.fileno()))
            wasm = stage / "pkg/tau_web_bg.wasm"
            optimized = stage / "pkg/tau_web_bg.optimized.wasm"
            # Repeat the size passes while they shrink the module, then group related bodies for gzip.
            served_passes = ["--converge", "--reorder-functions-by-name"] if variant == "served" else []
            command([optimizer, "-Oz", "--enable-bulk-memory", "--enable-nontrapping-float-to-int",
                     "--enable-sign-ext", "--enable-mutable-globals", "--enable-multivalue",
                     "--enable-reference-types", *served_passes, str(wasm), "-o", str(optimized)],
                    (lock, consumption.fileno()))
            optimized.replace(wasm)
            copy_assets(root / "www", stage)
            if locator is not None:
                boot_path = stage / "boot.js"
                boot = boot_path.read_text(encoding="utf-8")
                original = "const publisherRelay = null;"
                if boot.count(original) != 1:
                    raise ValueError("expected one publisher relay declaration in boot.js")
                boot_path.write_text(
                    boot.replace(original, f"const publisherRelay = {json.dumps(locator, sort_keys=True)};"),
                    encoding="utf-8")
            if variant == "tracer":
                worker_path = stage / "worker.js"
                worker = worker_path.read_text()
                original = "await fetch(wasmUrl);"
                if worker.count(original) != 1:
                    raise ValueError("expected one worker WASM fetch to protect from fixture redirects")
                worker_path.write_text(worker.replace(original, 'await fetch(wasmUrl, {redirect: "error"});'))
            # Sidecars are part of the published bundle and its file manifest.
            # Deployment defaults are supplied later and must never get stale sidecars.
            for path in sorted(stage.rglob("*")):
                if (not path.is_file() or path.name == "poc-defaults.json" or
                        path.suffix not in (".html", ".js", ".css", ".json", ".wasm", ".svg", ".webmanifest", ".txt")):
                    continue
                command([brotli, "-q", "11", "-f", "-o", str(path) + ".br", str(path)],
                        (lock, consumption.fileno()))
                with Path(str(path) + ".gz").open("wb") as compressed:
                    subprocess.run([gzip, "-9", "-n", "-c", str(path)], stdout=compressed,
                                   check=True, pass_fds=(lock, consumption.fileno()))
            write_checksums(stage)
            publish(stage, root / "dist" / variant)
    print("Publisher relay locator: " + ("included" if locator is not None else "absent (project relay unavailable)"))
    print(f"built dist/{variant}")


def main():
    if len(sys.argv) != 2 or sys.argv[1] not in ("served", "tracer"):
        print("usage: scripts/build-web.sh served|tracer", file=sys.stderr)
        return 2
    variant = sys.argv[1]
    started = time.monotonic_ns()
    code = 1
    def interrupted(signum, _frame):
        raise SystemExit(128 + signum)
    previous = {sig: signal.signal(sig, interrupted) for sig in (signal.SIGINT, signal.SIGTERM)}
    try:
        root = Path(__file__).resolve().parent.parent
        with preparation_lock(root, inherited=True) as lock:
            # CHN-19 requires a conforming publisher-default build to select one mode and, in
            # fixed mode, this locator file. Pins without the file still build for
            # local verification and report the project relay as unavailable.
            locator = publisher_relay(root / "spec" / LOCATOR, root / "spec-tree.sha256")
            build(root, variant, lock, locator)
        code = 0
    except subprocess.CalledProcessError as error:
        code = error.returncode if error.returncode >= 0 else 128 - error.returncode
    except (OSError, ValueError, AttributeError) as error:
        print(f"web preparation failed: {error}", file=sys.stderr)
    except SystemExit as error:
        code = error.code
    finally:
        for sig, handler in previous.items():
            signal.signal(sig, handler)
        print("TRACER_BUILD_TIMING " + json.dumps({
            "schema": 1, "phase": "prepare_" + variant,
            "start_ns": started, "end_ns": time.monotonic_ns(), "exit": code,
        }), flush=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
