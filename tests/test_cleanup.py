"""Use only generated fixtures. No scan of a real user profile or system drive."""
from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime
import hashlib
from io import StringIO
import json
import os
from pathlib import Path
import sys
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

PLUGIN = Path(__file__).resolve().parents[1] / "plugins/windows-disk-cleanup"
sys.path.insert(0, str(PLUGIN / "skills/disk-cleanup/scripts"))

import cleanup
import safety

if os.name == "nt":
    import recycle
    import winops


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


@unittest.skipUnless(os.name == "nt", "Windows 10/11")
class CleanupTest(unittest.TestCase):
    def setUp(self):
        arena = tempfile.TemporaryDirectory()
        self.addCleanup(arena.cleanup)
        self.sandbox = Path(arena.name).resolve()
        self.src = self.sandbox / "Downloads"
        self.src.mkdir()
        self.out = self.sandbox / "review"
        self.manifest = self.out / "plan.json"

    def file(self, name, data=b"test"):
        path = self.src / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def invoke(self, *args, code=0):
        stdout, stderr = StringIO(), StringIO()
        with redirect_stdout(stdout), redirect_stderr(stderr):
            result = cleanup.main(list(map(str, args)))
        self.assertEqual(result, code, (stdout.getvalue(), stderr.getvalue()))
        if stdout.getvalue():
            return json.loads(stdout.getvalue())

    def plan(self, *extra, mode="permanent", profile="downloads"):
        result = self.invoke("plan", "--profile", profile, "--root", self.src,
                             "--mode", mode, "--out", self.out, *extra)
        self.digest = result["sha256"]
        self.assertEqual(self.digest, sha(self.manifest))
        return read(self.manifest)["items"]

    def apply(self, *ids, code=0):
        return self.invoke("apply", self.manifest, "--confirm", self.digest, "--out",
                           self.sandbox / "result", *ids, code=code)

    def test_audit_only(self):
        self.file("Demo.exe")
        self.file("lib/abc.zip")
        summary = self.invoke("audit", "--root", self.src, "--out", self.out, "--match", "DEMO")
        self.assertEqual((summary["matches"], summary["logical_bytes"]), (1, 8))
        self.assertEqual(read(self.out / "summary.json")["largest_directories"][0]["files"], 2)
        self.assertTrue((self.src / "Demo.exe").exists())
        self.assertFalse(self.manifest.exists())

    def test_stale_write_alone_does_not_count(self):
        p = self.file("old.zip")
        os.utime(p, (1e9, 1e9))
        self.assertEqual(self.plan("--years", "2"), [])
        old = SimpleNamespace(st_birthtime=1, st_atime=1, st_mtime=1)
        self.assertTrue(safety.aged(old, safety.cutoff_for(2)))
        self.assertEqual(datetime.fromtimestamp(safety.cutoff_for(2)).year, datetime.now().year - 2)

    def test_selection_and_new_files(self):
        keep = [self.file("保留内容/part.rar"), self.file("音源库/sound.zip"),
                self.file("plugins/instrument.vstpreset"), self.file("foo.ini"),
                self.file("draft.flp"), self.file("Samples/sample.bin"), self.file("setup.sys")]
        first, second = self.file("A.zip"), self.file("B.zip")
        rows = self.plan("--protect", self.src / "保留内容")
        self.assertEqual([r["relative"] for r in rows], ["A.zip", "B.zip"])
        keep.append(self.file("C.zip"))
        summary = self.apply("--ids", 2)
        self.assertEqual(summary["verified_bytes"], 4)
        self.assertFalse(second.exists())
        self.assertTrue(first.exists() and all(p.read_bytes() == b"test" for p in keep))

    def test_modified_manifest(self):
        p = self.file("a.bin")
        self.plan()
        self.manifest.write_bytes(self.manifest.read_bytes() + b" ")
        self.apply("--all", code=1)
        self.assertTrue(p.exists())

    def test_protect_must_resolve(self):
        p = self.file("CustomKit/private.zip")
        self.invoke("plan", "--root", self.src, "--profile", "downloads", "--protect",
                    self.src / "CustomKits", "--out", self.out, code=1)
        self.assertFalse(self.manifest.exists())
        self.assertTrue(p.exists())
        self.assertEqual(self.plan("--protect", p), [])

    def test_presets_and_review(self):
        for ext in ("nkm", "cpr", "sf3", "nksf", "sfz", "fxp", "fst", "vstpreset"):
            self.file("OtherPack/session." + ext)
        self.file("demo.msi")
        self.assertEqual([r["category"] for r in self.plan()], ["program-or-installer"])
        review = (self.out / "review.txt").read_text(encoding="utf-8")
        self.assertIn(self.digest, review)
        self.assertIn("demo.msi", review)
        self.assertNotIn("OtherPack", review)

    def test_invalid_selection(self):
        p = self.file("a.bin")
        self.plan()
        self.apply("--ids", 1, 2, code=1)
        self.apply("--ids", 1, 1, code=1)
        self.assertTrue(p.exists())
        self.assertFalse((self.sandbox / "result").exists())

    def test_traversal_even_with_new_hash(self):
        outside = self.sandbox / "outside.zip"
        outside.write_bytes(b"test")
        self.file("ok.zip")
        self.plan()
        doc = read(self.manifest)
        doc["items"][0]["relative"] = r"..\outside.zip"
        self.manifest.write_text(json.dumps(doc), encoding="utf-8")
        self.digest = sha(self.manifest)
        self.apply("--all", code=1)
        self.assertTrue(outside.exists())

    def test_same_length_same_mtime_rewrite(self):
        p = self.file("a.bin")
        self.plan()
        st = p.stat()
        p.write_bytes(b"XXXX")
        os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns))
        result = self.apply("--all", code=2)
        self.assertEqual(result["counts"], {"skipped": 1})
        self.assertEqual(p.read_bytes(), b"XXXX")

    def test_busy_and_links(self):
        p = self.file("busy.txt")
        self.file("orig.txt")
        os.link(self.src / "orig.txt", self.src / "link.txt")
        self.assertEqual(len(self.plan()), 1)
        with p.open("rb"):
            result = self.apply("--all", code=2)
        self.assertEqual(result["counts"], {"skipped": 1})
        self.assertTrue(p.exists())

    def test_changed_parent(self):
        p = self.file("folder/a.zip")
        self.plan()
        outside = self.sandbox / "untouched"
        outside.mkdir()
        target = outside / p.name
        target.write_bytes(b"test")
        old = p.parent
        old.rename(self.src / "previous")
        # The junction stays inside the generated fixture.
        import _winapi
        _winapi.CreateJunction(str(outside), str(old))
        self.assertTrue(old.is_junction())
        self.apply("--all", code=2)
        self.assertTrue(target.exists())
        self.assertTrue((self.src / "previous/a.zip").exists())

    def test_root_replaced(self):
        p = self.file("archive.7z")
        self.plan()
        self.src.rename(self.sandbox / "original")
        self.file("archive.7z")
        self.apply("--all", code=1)
        self.assertTrue(p.exists())

    def test_path_rejections(self):
        for p in [r"..\Downloads", r"\\server\share", r"\\?\C:\Windows", r"C:\Downloads\x:stream",
                  r"C:\Downloads\..", r"C:\Downloads\CON.txt", r"C:\Downloads\a."]:
            with self.subTest(p=p), self.assertRaises(ValueError):
                safety.local(p)
        for parent in ("Windows", "Program Files", "DriverStore", "OneDrive"):
            p = self.sandbox / parent / "Downloads"
            p.mkdir(parents=True)
            with self.assertRaises(ValueError):
                safety.scope(p, "downloads")

    def test_in_use_process(self):
        import ctypes
        name = ctypes.create_unicode_buffer(32768)
        ctypes.windll.kernel32.GetModuleFileNameW(None, name, len(name))
        with self.assertRaises(ValueError):
            winops.check_idle((Path(name.value).stem.casefold(),))

    def test_features_require_explicit_mode_and_confirmation(self):
        self.file("x.zip")
        result = self.invoke("plan", "--profile", "downloads", "--root", self.src, "--out", self.out)
        self.assertEqual(result["mode"], "recycle")
        with redirect_stderr(StringIO()), self.assertRaises(SystemExit):
            cleanup.main(["apply", str(self.manifest), "--out", str(self.sandbox / "x"), "--all"])
        self.invoke("purge", self.manifest, "--confirm", result["sha256"], "--all", "--out",
                    self.sandbox / "purge", code=1)
        self.assertTrue((self.src / "x.zip").exists())

    def test_qq_allowlist(self):
        self.src = self.sandbox / "QQMusicCache"
        self.file("downloadproxyNew/a/cache.bin")
        self.file("WebkitCache2/42/Cache/data_0")
        for name in ("WebkitCache2/42/Cookies", "WebkitCache2/42/Local Storage/db.bin",
                     "downloadproxyNew/playlist.db", "songs/keep.flac", "QQMusic.exe"):
            self.file(name)
        self.assertCountEqual([i["category"] for i in self.plan(profile="qqmusic")],
                              ["qq-playback", "qq-web-cache"])

    def test_diagnostics_minidump_check(self):
        self.src = self.sandbox / "CrashDumps"
        self.file("demo.exe.23.dmp", b"MDMP123")
        self.file("bad.exe.99.dmp", b"NOPE")
        self.file("other.log")
        later = time.time() + 40 * 86400
        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.sandbox)}), patch("time.time", return_value=later):
            self.assertEqual([r["relative"] for r in self.plan(profile="diagnostics")], ["demo.exe.23.dmp"])

    def test_chromium_allowlist(self):
        self.src = self.sandbox / "Google/Chrome/User Data"
        self.file("Default/Cache/Cache_Data/data_0")
        self.file("Default/Cache/Cache_Data/unknown.db")
        self.file("Default/Service Worker/Cache/Cache_Data/index")
        self.file("Default/Code Cache/js/0123456789abcdea_0")
        self.file("Default/Cookies")
        later = time.time() + 7200
        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.sandbox)}), patch("time.time", return_value=later):
            rows = self.plan(profile="web")
            self.assertEqual(len(rows), 2)

    def test_recycle_failure_never_permanently_deletes(self):
        p, q = self.file("x.bin"), self.file("y.bin")
        self.plan(mode="recycle")
        with patch.object(recycle, "send", side_effect=OSError("unavailable")) as send:
            result = self.apply("--all", code=2)
        self.assertEqual(send.call_count, 1)
        self.assertEqual(result["counts"], {"review": 1, "skipped": 1})
        self.assertTrue(p.exists() and q.exists())
        self.assertFalse((self.sandbox / "result/receipt.json").exists())

    def test_receipt_scope(self):
        self.file("a.bin")
        self.file("b.bin")
        self.file("c.bin")
        self.plan(mode="recycle")
        with patch.object(recycle, "send", return_value={"payload": "synthetic"}):
            summary = self.apply("--ids", 1, 3)
        receipt = self.sandbox / "result/receipt.json"
        self.assertEqual(sha(receipt), summary["receipt_sha256"])
        self.assertEqual([i["id"] for i in read(receipt)["items"]], [1, 3])
        with patch.object(recycle, "purge", return_value={"index_remains": True, "unrelated_missing": 0}) as op:
            self.invoke("purge", receipt, "--confirm", sha(receipt), "--ids", 2, "--out",
                        self.sandbox / "bad", code=1)
            result = self.invoke("purge", receipt, "--confirm", sha(receipt), "--ids", 3,
                                 "--out", self.sandbox / "selected")
        self.assertEqual(op.call_count, 1)
        self.assertEqual(op.call_args.args[0].name, "c.bin")
        self.assertEqual(result["index_remaining"], 1)


if __name__ == "__main__":
    unittest.main()
