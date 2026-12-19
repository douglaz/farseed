"""Place the pinned third-party voice files in dist/voice/, served under /voice/.

Every file in voice/assets.json is taken from a local directory (--from, or FARSEED_VOICE_DIR,
for the lab and the CI cache) when one holds a file of that size and SHA-256, and otherwise
downloaded from its pinned HTTPS URL. Nothing is written unless the size and hash match.

Usage: python3 scripts/voice_assets.py [--from DIR]... [--out DIR] [--offline]
"""
import argparse
import base64
import hashlib
import io
import json
import os
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
NOTICES = ("README.md", "espeak-ng/SOURCE.md", "espeak-ng/COPYING")
CHUNK = 1 << 20


def load_manifest(path):
    manifest = json.loads(Path(path).read_text())
    if manifest.get("schema") != 1:
        raise ValueError("voice/assets.json: unknown schema")
    seen = set()
    for item in manifest["files"]:
        path = item["path"]
        if path in seen or path.startswith("/") or ".." in path.split("/") or not all(p for p in path.split("/")):
            raise ValueError(f"voice/assets.json: bad or repeated path {path!r}")
        seen.add(path)
        if len(item["sha256"]) != 64 or any(c not in "0123456789abcdef" for c in item["sha256"]):
            raise ValueError(f"voice/assets.json: bad sha256 for {path}")
        if not isinstance(item["size"], int) or item["size"] <= 0:
            raise ValueError(f"voice/assets.json: bad size for {path}")
        component = manifest["components"][item["component"]]
        if "member" in item:
            if "archive" not in component:
                raise ValueError(f"voice/assets.json: {path} names a member but {item['component']} has no archive")
            url = component["archive"]["url"]
        else:
            url = item["url"]
        if not url.startswith("https://"):
            raise ValueError(f"voice/assets.json: {path} must come from an https:// URL")
    for lang, voice in manifest["voices"].items():
        for key in ("model", "config", "card"):
            if voice[key] not in seen:
                raise ValueError(f"voice/assets.json: voice {lang} names {voice[key]}, which is not a file")
        if not voice.get("license"):
            raise ValueError(f"voice/assets.json: voice {lang} has no license")
    return manifest


def digest(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as source:
        while block := source.read(CHUNK):
            hasher.update(block)
    return hasher.hexdigest()


def matches(path, item):
    return path.is_file() and path.stat().st_size == item["size"] and digest(path) == item["sha256"]


def local_index(directories):
    """Files in the override directories by size: only same-size candidates are hashed."""
    by_size = {}
    for directory in directories:
        for path in sorted(Path(directory).rglob("*")):
            if path.is_file() and not path.is_symlink():
                by_size.setdefault(path.stat().st_size, []).append(path)
    return by_size


def download(url, limit):
    if not url.startswith("https://"):
        raise ValueError(f"refusing a non-HTTPS URL: {url}")
    request = urllib.request.Request(url, headers={"User-Agent": "farseed-voice-assets"})
    with urllib.request.urlopen(request, timeout=120) as response:
        if not response.geturl().startswith("https://"):
            raise ValueError(f"{url} redirected off HTTPS")
        data = bytearray()
        while block := response.read(CHUNK):
            data += block
            if len(data) > limit:
                raise ValueError(f"{url} is larger than expected")
    return bytes(data)


def archive_bytes(component, archives):
    archive = component["archive"]
    url = archive["url"]
    if url not in archives:
        data = download(url, 512 << 20)
        if "sha256" in archive and hashlib.sha256(data).hexdigest() != archive["sha256"]:
            raise ValueError(f"{url}: SHA-256 mismatch")
        if "integrity" in archive:
            algorithm, expected = archive["integrity"].split("-", 1)
            if base64.b64encode(hashlib.new(algorithm, data).digest()).decode() != expected:
                raise ValueError(f"{url}: integrity mismatch")
        archives[url] = data
    return archives[url]


def fetch(item, manifest, index, archives, offline):
    for candidate in index.get(item["size"], []):
        if digest(candidate) == item["sha256"]:
            return candidate.read_bytes(), f"local {candidate}"
    if offline:
        raise ValueError(f"{item['path']}: not in the local directories and --offline was given")
    component = manifest["components"][item["component"]]
    if "member" in item:
        data = archive_bytes(component, archives)
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
            member = tar.getmember(item["member"])
            if not member.isfile() or member.size != item["size"]:
                raise ValueError(f"{item['path']}: {item['member']} is not the expected file")
            body = tar.extractfile(member).read()
        source = component["archive"]["url"]
    else:
        body = download(item["url"], item["size"])
        source = item["url"]
    if len(body) != item["size"] or hashlib.sha256(body).hexdigest() != item["sha256"]:
        raise ValueError(f"{item['path']}: size or SHA-256 mismatch from {source}")
    return body, source


def served_manifest(manifest):
    """What the speech workers read: each file's path, size and hash, and the voices."""
    return {
        "schema": 1,
        "files": [{key: item[key] for key in ("path", "sha256", "size", "group")} for item in manifest["files"]],
        "voices": manifest["voices"],
        "licenses": {name: {"version": c["version"], "license": c["license"], "upstream": c["upstream"]}
                     for name, c in manifest["components"].items()},
    }


def place(manifest_path, out, directories, offline=False, notices=ROOT / "voice"):
    manifest = load_manifest(manifest_path)
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    index = local_index(directories)
    archives = {}
    for item in manifest["files"]:
        target = out / item["path"]
        if matches(target, item):
            continue
        body, source = fetch(item, manifest, index, archives, offline)
        target.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=target.parent, delete=False) as temporary:
            temporary.write(body)
        os.replace(temporary.name, target)
        print(f"placed /voice/{item['path']} ({item['size']} bytes) from {source}")
    for name in NOTICES:
        target = out / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(Path(notices) / name, target)
    (out / "manifest.json").write_text(json.dumps(served_manifest(manifest), indent=1) + "\n")
    expected = {item["path"] for item in manifest["files"]} | set(NOTICES) | {"manifest.json"}
    stray = sorted(str(p.relative_to(out)) for p in out.rglob("*") if p.is_file() and str(p.relative_to(out)) not in expected)
    for name in stray:
        (out / name).unlink()
        print(f"removed stray /voice/{name}")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--from", dest="directories", action="append", default=[], metavar="DIR")
    parser.add_argument("--out", default=str(ROOT / "dist" / "voice"))
    parser.add_argument("--offline", action="store_true")
    arguments = parser.parse_args()
    directories = arguments.directories + [d for d in os.environ.get("FARSEED_VOICE_DIR", "").split(os.pathsep) if d]
    try:
        place(ROOT / "voice" / "assets.json", arguments.out, directories, arguments.offline)
    except (OSError, ValueError, KeyError, tarfile.TarError) as error:
        print(f"voice assets: {error}", file=sys.stderr)
        return 1
    print(f"voice assets ready in {arguments.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
