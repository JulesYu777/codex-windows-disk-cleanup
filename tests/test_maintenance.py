"""Synthetic tests. Never use actual application directories as migration sources."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "plugins/windows-disk-cleanup/skills/disk-cleanup/scripts"
sys.path.insert(0, str(SCRIPTS))
import cleanup

if os.name == "nt":
    import _winapi
    import migrate


def read(p):
    return json.loads(p.read_bytes())


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


class Fixture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name).resolve()

    def call(self, func, args, expected=0):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            result = func(list(map(str, args)))
        self.assertEqual(result, expected, (err.getvalue(), out.getvalue()))
        if out.getvalue():
            return json.loads(out.getvalue())


@unittest.skipUnless(os.name == "nt", "Windows only")
class Maintenance(Fixture):
    def setUp(self):
        super().setUp()
        self.root = self.base / "Downloads"
        self.root.mkdir()
        for name in ("A.zip", "B.zip", "C.zip"):
            (self.root / name).write_bytes(b"fixture")

    def test_compatibility_reports(self):
        nested = self.root / "nested"
        nested.mkdir()
        (nested / "extra.txt").write_bytes(b"extra")
        outside = self.base / "outside"
        outside.mkdir()
        (outside / "excluded.bin").write_bytes(b"not part of source")
        _winapi.CreateJunction(str(outside), str(self.root / "junction"))
        out = self.base / "audit"
        cmd = [sys.executable, "-X", "utf8", str(SCRIPTS / "measure_tree.py"),
               "--root", str(self.root), "--output", str(out)]
        proc = subprocess.run(cmd, capture_output=True, check=True)
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["files"], 4)
        self.assertEqual(summary["visible_logical_bytes"], 26)
        self.assertEqual(summary["top_subdirectories"][0]["path"], str(nested))
        self.assertEqual(read(out / "directories.json")[0]["files"], 4)
        self.assertEqual(len(read(out / "files-top50.json")), 4)
        self.assertEqual(read(out / "errors.json"), [])
        self.assertEqual(read(out / "reparse-skipped.json"), [str(self.root / "junction")])
        self.assertEqual(read(out / "baseline.json")["root"], str(self.root))
        self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)

    def test_inaccessible_subtree(self):
        sub = self.root / "not-readable"
        sub.mkdir()
        scan = os.scandir

        def controlled(path):
            if path == sub:
                raise PermissionError("test denial")
            return scan(path)
        out = self.base / "audit"
        with patch("audit.os.scandir", side_effect=controlled):
            self.call(cleanup.main, ["audit", "--root", self.root, "--out", out])
        dirs = read(out / "directories.json")
        self.assertEqual([d["errors_in_subtree"] for d in dirs], [1, 1])
        self.assertIn("test denial", read(out / "errors.json")[0]["error"])

    def test_interruption_is_not_replayed(self):
        review, run = self.base / "review", self.base / "run"
        self.call(cleanup.main, ["plan", "--root", self.root, "--profile", "downloads",
                                 "--mode", "permanent", "--out", review])
        plan = review / "plan.json"
        self.assertEqual(read(plan)["items"][0]["grade"], "B")
        self.call(cleanup.main, ["apply", plan, "--confirm", digest(plan), "--ids", 1, 3, "--out", run])
        self.assertTrue((run / "report.md").exists())
        # Simulate a torn write for ID 3 and an unrecorded operation for ID 2.
        journal = run / "actions.jsonl"
        journal.write_bytes(journal.read_bytes().splitlines(keepends=True)[0] + b'{"id":')
        baseline = read(run / "baseline.json")
        baseline["ids"] = [1, 2, 3]
        (run / "baseline.json").write_text(json.dumps(baseline), encoding="utf-8")
        out = self.base / "check"
        result = self.call(cleanup.main, ["reconcile", plan, "--confirm", digest(plan),
                                          "--run", run, "--out", out], 2)
        self.assertEqual(result["counts"], {"deleted": 1, "pending": 1, "review": 1})
        self.assertTrue(result["incomplete_last_record"])
        self.assertEqual((self.root / "B.zip").read_bytes(), b"fixture")


@unittest.skipUnless(os.name == "nt", "Windows only")
class Migration(Fixture):
    def setUp(self):
        super().setUp()
        local = self.base / "Local"
        self.source = local / "TestApp"
        self.dest = self.base / "copied"
        self.owner = "fixture-app-7135.exe"
        (self.source / "empty").mkdir(parents=True)
        (self.source / "测试.txt").write_bytes(b"hello")
        (self.source / "file.ini").write_bytes(b"other")
        env = patch.dict(os.environ, {"LOCALAPPDATA": str(local)})
        env.start()
        self.addCleanup(env.stop)

    def stage(self, stage, previous=None, expected=0, *, out=None, flag=False):
        args = [stage, "--out", self.base / (out or stage)]
        if previous:
            state = self.base / previous / "state.json"
            args += [state, "--confirm", digest(state)]
        else:
            args += ["--source", self.source, "--target", self.dest, "--owner", self.owner]
        if flag:
            args.append("--delete-verified-backup")
        return self.call(migrate.main, args, expected)

    def test_switch_and_restore(self):
        self.stage("plan")
        self.stage("copy", "plan")
        self.assertTrue((self.dest / "empty").is_dir())
        self.stage("verify", "plan")
        r = self.stage("switch", "verify")
        self.assertTrue(self.source.is_junction())
        self.assertTrue(Path(r["backup"]).is_dir())
        self.stage("check", "switch")
        self.stage("rollback", "check")
        self.assertFalse(self.source.is_junction())
        self.assertEqual((self.source / "测试.txt").read_bytes(), b"hello")
        self.assertEqual((self.dest / "测试.txt").read_bytes(), b"hello")

    def test_reject_overlapping_and_existing_targets(self):
        self.dest = self.source / "nested"
        self.stage("plan", expected=1)
        self.dest = self.base / "existing"
        self.dest.mkdir()
        self.stage("plan", expected=1, out="existing-plan")
        self.assertFalse(self.source.is_junction())

    def test_owner_active(self):
        with patch.object(migrate, "check_idle", side_effect=ValueError("active")):
            self.stage("plan", expected=1)
        self.assertFalse(self.dest.exists())

    def test_links_and_data_streams_refused(self):
        folder = self.base / "outside"
        folder.mkdir()
        link = self.source / "link"
        _winapi.CreateJunction(str(folder), str(link))
        self.stage("plan", expected=1)
        link.rmdir()
        with open(str(self.source / "file.ini") + ":test", "wb") as f:
            f.write(b"extra")
        self.stage("plan", expected=1, out="streams")

    def test_source_change_prevents_copy(self):
        self.stage("plan")
        (self.source / "file.ini").write_bytes(b"new")
        self.stage("copy", "plan", 1)
        self.assertFalse(self.dest.exists())

    def test_changed_target_prevents_switch(self):
        self.stage("plan")
        self.stage("copy", "plan")
        (self.dest / "extra").mkdir()
        self.stage("switch", "copy", 1)
        self.assertFalse(self.source.is_junction())

    def test_junction_failure_restores_original(self):
        self.stage("plan")
        self.stage("copy", "plan")
        with patch.object(_winapi, "CreateJunction", side_effect=OSError("test failure")):
            self.stage("switch", "copy", 1)
        self.assertTrue((self.source / "file.ini").is_file())
        self.assertFalse(self.source.is_junction())
        self.assertTrue((self.dest / "file.ini").is_file())

    def test_post_switch_edits_block_rollback_and_deletion(self):
        self.stage("plan")
        self.stage("copy", "plan")
        r = self.stage("switch", "copy")
        self.stage("check", "switch")
        (self.source / "file.ini").write_bytes(b"newer")
        self.stage("rollback", "check", 1)
        self.stage("retire", "check", 1, flag=True)
        self.assertTrue(self.source.is_junction())
        self.assertEqual((Path(r["backup"]) / "file.ini").read_bytes(), b"other")
        self.assertEqual((self.dest / "file.ini").read_bytes(), b"newer")

    def test_retire_only_after_verification(self):
        self.stage("plan")
        self.stage("copy", "plan")
        r = self.stage("switch", "copy")
        self.stage("retire", "switch", 1, flag=True, out="too-early")
        self.assertTrue(Path(r["backup"]).exists())
        self.stage("check", "switch")
        result = self.stage("retire", "check", flag=True)
        self.assertEqual(result["retained_directories"], [])
        self.assertFalse(Path(r["backup"]).exists())
        self.assertTrue(self.source.is_junction())
        self.assertEqual((self.source / "file.ini").read_bytes(), b"other")
        self.assertTrue((self.dest / "empty").is_dir())
