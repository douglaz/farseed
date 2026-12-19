"""The voice fetch step: pinned files only, from a local directory or an archive member."""
import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import voice_assets  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def entry(path, body, **source):
    return {"path": path, "component": "part", "group": "speech", "sha256": hashlib.sha256(body).hexdigest(),
            "size": len(body), **(source or {"url": f"https://example.org/{path}"})}


class VoiceAssets(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.notices = self.root / "notices"
        for name in voice_assets.NOTICES:
            (self.notices / name).parent.mkdir(parents=True, exist_ok=True)
            (self.notices / name).write_text(name)
        self.model, self.config, self.card = b"model bytes", b"{}", b"card"

    def tearDown(self):
        self.temporary.cleanup()

    def manifest(self, files, archive=None):
        component = {"version": "1", "license": "MIT", "upstream": "https://example.org", **({"archive": archive} if archive else {})}
        value = {"schema": 1, "components": {"part": component}, "files": files,
                 "voices": {"en": {"model": "m.onnx", "config": "m.json", "card": "m.card", "license": "CC0"}}}
        path = self.root / "assets.json"
        path.write_text(json.dumps(value))
        return path

    def voice_files(self):
        return [entry("m.onnx", self.model), entry("m.json", self.config), entry("m.card", self.card)]

    def test_the_repository_manifest_is_valid(self):
        manifest = voice_assets.load_manifest(ROOT / "voice" / "assets.json")
        self.assertEqual(set(manifest["voices"]), {"en", "es", "pt"})
        for name in voice_assets.NOTICES:
            self.assertTrue((ROOT / "voice" / name).is_file(), name)

    def test_local_files_are_taken_by_hash_and_strays_removed(self):
        local = self.root / "local" / "deep"
        local.mkdir(parents=True)
        for name, body in (("a", self.model), ("b", self.config), ("c", self.card), ("decoy", b"x" * len(self.model))):
            (local / name).write_bytes(body)
        out = self.root / "out"
        (out / "old").mkdir(parents=True)
        (out / "old" / "stray.bin").write_bytes(b"stray")
        with mock.patch.object(voice_assets, "download", side_effect=AssertionError("no download")):
            voice_assets.place(self.manifest(self.voice_files()), out, [self.root / "local"], notices=self.notices)
        self.assertEqual((out / "m.onnx").read_bytes(), self.model)
        self.assertFalse((out / "old" / "stray.bin").exists())
        served = json.loads((out / "manifest.json").read_text())
        self.assertEqual([item["path"] for item in served["files"]], ["m.onnx", "m.json", "m.card"])

    def test_a_download_that_does_not_match_writes_nothing(self):
        with mock.patch.object(voice_assets, "download", return_value=b"tampered!!!"):
            with self.assertRaisesRegex(ValueError, "mismatch"):
                voice_assets.place(self.manifest(self.voice_files()), self.root / "out", [], notices=self.notices)
        self.assertFalse((self.root / "out" / "m.onnx").exists())
        with self.assertRaisesRegex(ValueError, "--offline"):
            voice_assets.place(self.manifest(self.voice_files()), self.root / "out", [], offline=True, notices=self.notices)

    def test_archive_members_are_checked_against_the_archive_hash(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as tar:
            for name, body in (("package/m.onnx", self.model), ("package/m.json", self.config), ("package/m.card", self.card)):
                info = tarfile.TarInfo(name)
                info.size = len(body)
                tar.addfile(info, io.BytesIO(body))
        data = buffer.getvalue()
        archive = {"url": "https://example.org/p.tgz", "sha256": hashlib.sha256(data).hexdigest()}
        files = [entry(path, body, member="package/" + path) for path, body in (("m.onnx", self.model), ("m.json", self.config), ("m.card", self.card))]
        with mock.patch.object(voice_assets, "download", return_value=data) as fetched:
            voice_assets.place(self.manifest(files, archive), self.root / "out", [], notices=self.notices)
        self.assertEqual(fetched.call_count, 1, "the archive is downloaded once")
        self.assertEqual((self.root / "out" / "m.json").read_bytes(), self.config)
        with mock.patch.object(voice_assets, "download", return_value=data + b"\0"):
            with self.assertRaisesRegex(ValueError, "SHA-256 mismatch"):
                voice_assets.place(self.manifest(files, archive), self.root / "again", [], notices=self.notices)

    def test_espeak_trim_keeps_the_shipped_dictionaries_only(self):
        listed = [("/d/phontab", b"P" * 3), ("/d/en_dict", b"E" * 4), ("/d/ru_dict", b"R" * 9), ("/d/lang/roa/pt", b"L")]
        data, entries, offset = b"", [], 0
        for name, body in listed:
            entries.append(f'{{filename:"{name}",start:{offset},end:{offset + len(body)}}}')
            data, offset = data + body, offset + len(body)
        script = f'a;loadPackage({{files:[{",".join(entries)}],remote_package_size:{len(data)}}});b'.encode()
        out = voice_assets.espeak_trim({"espeak-ng.js": script, "espeak-ng.data": data}, ["en"])
        self.assertEqual(out["espeak-ng.data"], b"PPPEEEEL")
        self.assertEqual(out["espeak-ng.js"].decode(), 'a;loadPackage({files:[{filename:"/d/phontab",start:0,end:3},'
                         '{filename:"/d/en_dict",start:3,end:7},{filename:"/d/lang/roa/pt",start:7,end:8}],remote_package_size:8});b')
        with self.assertRaisesRegex(ValueError, "has no"):
            voice_assets.espeak_trim({"espeak-ng.js": script, "espeak-ng.data": data}, ["en", "es"])

    def test_bad_manifests_are_refused(self):
        bad = [entry("../escape", self.model)] + self.voice_files()[1:]
        with self.assertRaisesRegex(ValueError, "bad or repeated path"):
            voice_assets.load_manifest(self.manifest(bad))
        plain = [entry("m.onnx", self.model, url="http://example.org/m.onnx")] + self.voice_files()[1:]
        with self.assertRaisesRegex(ValueError, "https://"):
            voice_assets.load_manifest(self.manifest(plain))
        with self.assertRaisesRegex(ValueError, "not a file"):
            voice_assets.load_manifest(self.manifest(self.voice_files()[:2]))


if __name__ == "__main__":
    unittest.main()
