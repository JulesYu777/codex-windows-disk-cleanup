"""Staged moves of ordinary, closed Windows app data. Every stage is explicit."""
from __future__ import annotations

import argparse
import ctypes as c
import json
import msvcrt
import os
from pathlib import Path
import re
import shutil
import sys
import uuid

from audit import line, report_dir, timestamp, walk
from cleanup import load, save
from safety import fingerprint, identity, inspect, local, require, sensitive
from winops import check_idle, exclusive, missing

REJECT = {"windows", "microsoft", "packages", "temp", "programs", "credentials",
          "connecteddevicesplatform", "comms", "application data", "crypto"}
BINARIES = {".exe", ".dll", ".sys", ".msi", ".msix", ".com", ".scr", ".efi"}
KERNEL = c.WinDLL("kernel32", use_last_error=True)


def ntfs(path):
    result = c.create_unicode_buffer(64)
    ok = KERNEL.GetVolumeInformationW(path.anchor, None, 0, None, None, None, result, len(result))
    require(ok and result.value == "NTFS", "local NTFS required")


def no_streams(path, directory=False):
    class Stream(c.Structure):
        _fields_ = [("size", c.c_int64), ("name", c.c_wchar * 296)]

    stream = Stream()
    first = KERNEL.FindFirstStreamW
    first.restype = c.c_void_p
    h = first(str(path), 0, c.byref(stream), 0)
    if h == c.c_void_p(-1).value:
        if directory and c.get_last_error() == 38:  # Directory with no data streams
            return
        raise c.WinError(c.get_last_error())
    try:
        require(not directory and stream.name == "::$DATA", "unexpected data stream")
        more = KERNEL.FindNextStreamW(c.c_void_p(h), c.byref(stream))
        require(not more and c.get_last_error() == 38, "additional or unreadable streams")
    finally:
        KERNEL.FindClose(c.c_void_p(h))


def boundaries(source, dest, owners):
    require(owners and all(re.fullmatch(r"[\w. -]+", x) for x in owners), "provide process names")
    check_idle(owners)
    for p in (source, dest):
        require(p != p.parent and not sensitive(p), "protected location")
        inspect(p.parent)
        ntfs(p)
    require(not dest.is_relative_to(source) and not source.is_relative_to(dest), "overlapping paths")
    areas = [local(os.environ[k]) for k in ("LOCALAPPDATA", "APPDATA")]
    require(any(source != a and source.is_relative_to(a) and
                source.relative_to(a).parts[0].casefold() not in REJECT for a in areas),
            "choose a specific application data folder under Local or Roaming")
    for key in ("SystemRoot", "ProgramData", "ProgramFiles", "ProgramFiles(x86)", "USERPROFILE"):
        if os.getenv(key):
            directory = Path(os.environ[key])
            require(dest != directory and (key == "USERPROFILE" or not dest.is_relative_to(directory)),
                    "protected destination")
    require(not any(dest == a or dest in a.parents for a in areas), "profile root")


def snapshot(root, owners):
    """No partial inventory: any unreadable, special, linked or changing item stops the run."""
    top = identity(inspect(root))
    dirs, files = {}, {}

    def fail(p, reason):
        raise ValueError(f"cannot inventory {p}: {reason}")

    def folder(p, count, size, errors):
        st = inspect(p)
        require(not st.st_file_attributes & (0x4000 | 0x800 | 7), "special directory")
        no_streams(p, directory=True)
        dirs[str(p.relative_to(root))] = identity(st)

    for p, _ in walk(root, lambda p: False, fail, folder):
        if len(files) % 1000 == 0:
            check_idle(owners)
            if files:
                print("Checked", len(files), "files", file=sys.stderr, flush=True)
        require(p.suffix.casefold() not in BINARIES, "installation component found")
        st = inspect(p, file=True)
        require(not st.st_file_attributes & (0x4000 | 0x800 | 0x200), "encrypted, compressed or sparse file")
        no_streams(p)
        info = fingerprint(p)
        exclusive(p, info)
        files[str(p.relative_to(root))] = info
    require(dirs["."] == top, "root replaced")
    check_idle(owners)
    return {"directories": dirs, "files": files}


def equal_contents(left, right):
    require(left["directories"].keys() == right["directories"].keys(), "directory set differs")
    require(left["files"].keys() == right["files"].keys(), "file set differs")
    for rel, item in left["files"].items():
        copy = right["files"][rel]
        require((item["sha256"], item["signature"][-2:]) == (copy["sha256"], copy["signature"][-2:]),
                "content or modified time differs: " + rel)


def check_route(source, dest):
    inspect(dest)
    require(source.is_junction() and source.resolve(strict=True) == dest, "junction target mismatch")


def switch(source, dest, backup, owners):
    import _winapi

    check_idle(owners)
    require(missing(backup), "backup path occupied")
    source.rename(backup)
    try:
        require(missing(source), "source was recreated")
        _winapi.CreateJunction(str(dest), str(source))
    except BaseException:
        if missing(source):
            backup.rename(source)
        raise
    check_route(source, dest)
    name = ".route-" + uuid.uuid4().hex
    marker = os.urandom(32)
    with (source / name).open("xb") as f:
        f.write(marker)
    probe = dest / name
    info = fingerprint(probe)
    require(info["bytes"] == len(marker) and probe.read_bytes() == marker, "routing probe failed")
    exclusive(probe, info, delete=True)
    require(missing(probe), "probe remains")
    check_route(source, dest)


def copy_tree(source, dest, snapshot_data, owners):
    total = sum(i["bytes"] for i in snapshot_data["files"].values())
    require(shutil.disk_usage(dest.parent).free > total, "insufficient capacity")
    dest.mkdir()
    for rel in sorted(snapshot_data["directories"], key=lambda x: len(Path(x).parts)):
        if rel != ".":
            inspect((dest / rel).parent)
            (dest / rel).mkdir()
    for i, (rel, info) in enumerate(snapshot_data["files"].items()):
        if i % 100 == 0:
            check_idle(owners)
        if i and i % 1000 == 0:
            print("Copied", i, "files", file=sys.stderr, flush=True)
        src, dst = source / rel, dest / rel
        st = inspect(src, file=True)
        inspect(dst.parent)
        with src.open("rb") as origin, dst.open("xb") as target:
            shutil.copyfileobj(origin, target, 1024 * 1024)
            target.flush()
            # FILETIME counts 100 ns ticks since 1601. Set times on our open handle.
            handle = c.c_void_p(msvcrt.get_osfhandle(target.fileno()))
            write_time = c.c_uint64(info["signature"][-1] // 100 + 116444736000000000)
            access_time = c.c_uint64(st.st_atime_ns // 100 + 116444736000000000)
            if not KERNEL.SetFileTime(handle, None, c.byref(access_time), c.byref(write_time)):
                raise c.WinError(c.get_last_error())


def retire(source, dest, backup, doc, log):
    """Only the renamed, byte-verified original is eligible. Never traverse the junction."""
    original = doc["original"]
    for rel, item in original["files"].items():
        old, current = backup / rel, dest / rel
        try:
            check_idle(doc["owners"])
            check_route(source, dest)
            require(identity(inspect(backup)) == original["directories"]["."], "backup replaced")
            require(identity(inspect(dest)) == doc["copy"]["directories"]["."], "destination replaced")
            require(fingerprint(current) == doc["copy"]["files"][rel], "target file changed")
            require(fingerprint(old) == item, "backup file changed")
            no_streams(old)
            exclusive(old, item, delete=True)
            require(missing(old), "backup removal unverified")
        except (OSError, ValueError) as exc:
            line(log, {"relative": rel, "status": "review", "reason": str(exc)})
            raise
        line(log, {"relative": rel, "status": "deleted", "bytes": item["bytes"]})
        log.flush()
    remaining = []
    for rel in sorted(original["directories"], key=lambda x: len(Path(x).parts), reverse=True):
        folder = backup / rel
        try:
            require(identity(inspect(folder)) == original["directories"][rel], "directory replaced")
            no_streams(folder, directory=True)
            folder.rmdir()  # Empty directories only
        except OSError as exc:
            remaining.append(rel)
            line(log, {"relative": rel, "status": "retained-directory", "reason": str(exc)})
    check_route(source, dest)
    require(snapshot(dest, doc["owners"]) == doc["copy"], "target changed after retirement")
    return remaining


def run(args):
    stage = args.stage
    if stage == "plan":
        source, dest = local(args.source), local(args.target)
        owners = sorted({p.casefold().removesuffix(".exe") for p in args.owner})
        suffix = uuid.uuid4().hex
        doc = {"format": "app-data-v1", "source": str(source), "target": str(dest),
               "owners": owners, "key": suffix}
    else:
        doc = load(local(args.manifest), args.confirm)
        require(doc["format"] == "app-data-v1" and re.fullmatch("[a-f0-9]{32}", doc["key"]),
                "invalid migration manifest")
        source, dest, owners = local(doc["source"]), local(doc["target"]), doc["owners"]
    boundaries(source, dest, owners)
    backup = source.with_name(source.name + ".before-" + doc["key"])
    require(not dest.is_relative_to(backup) and not backup.is_relative_to(dest), "backup conflict")
    parents = [identity(inspect(p.parent)) for p in (source, dest)]
    if stage != "plan":
        require(parents == doc["parents"], "parent changed")
    output = local(args.out)
    require(all(not output.is_relative_to(p) for p in (source, dest, backup)), "reports inside data")
    out = report_dir(output)
    event = {"time": timestamp(), "stage": stage, "source": str(source), "target": str(dest),
             "backup": str(backup), "source_free": shutil.disk_usage(source.parent).free,
             "target_free": shutil.disk_usage(dest.parent).free}
    if stage != "plan":
        event["input_sha256"] = args.confirm
    save(out / "baseline.json", event)
    try:
        if stage == "plan":
            require(missing(dest) and missing(backup), "target or backup already exists")
            original = snapshot(source, owners)
            require(original["files"], "no files to relocate")
            doc.update(parents=parents, original=original, phase="planned")
        elif stage in ("copy", "verify", "switch"):
            require(missing(backup), "backup already exists; inspect the previous run")
            require(snapshot(source, owners) == doc["original"], "source changed")
            if stage == "copy":
                require(doc["phase"] == "planned" and missing(dest), "fresh target required")
                copy_tree(source, dest, doc["original"], owners)
            target = snapshot(dest, owners)
            equal_contents(doc["original"], target)
            require(snapshot(source, owners) == doc["original"], "source changed during copy")
            if stage == "switch":
                require(doc["phase"] == "verified" and doc["copy"] == target, "verified copy required")
                switch(source, dest, backup, owners)
                require(snapshot(backup, owners) == doc["original"], "backup changed")
                require(snapshot(dest, owners) == target, "destination changed after switch")
                doc["phase"] = "routed"
            else:
                doc.update(copy=target, phase="verified")
        elif stage in ("check", "rollback", "retire"):
            require(doc["phase"] in ("verified", "routed", "checked"), "verified receipt required")
            require(snapshot(backup, owners) == doc["original"], "backup changed")
            require(snapshot(dest, owners) == doc["copy"], "target changed; preserve both versions")
            equal_contents(doc["original"], doc["copy"])
            if stage == "retire":
                require(doc["phase"] == "checked" and args.delete_verified_backup,
                        "checked state and separate backup deletion approval required")
                check_route(source, dest)
                with (out / "actions.jsonl").open("x", encoding="utf-8") as log:
                    doc["retained_directories"] = retire(source, dest, backup, doc, log)
                doc["phase"] = "retired"
            elif stage == "check":
                check_route(source, dest)
                require(doc["phase"] in ("routed", "checked"), "no successful routing probe on record")
                doc["phase"] = "checked"
            else:
                if not missing(source):
                    check_idle(owners)
                    check_route(source, dest)
                    source.rmdir()  # Verified NTFS junction only. Never recurse.
                require(missing(source), "source was recreated")
                backup.rename(source)
                require(snapshot(source, owners) == doc["original"], "restored data changed")
                doc["phase"] = "restored"
        records = doc["original"]["files"]
        result = {"stage": stage, "phase": doc["phase"], "files": len(records),
                  "bytes": sum(item["bytes"] for item in records.values()),
                  "backup": str(backup), "time": timestamp(),
                  "source_free": shutil.disk_usage(source.parent).free,
                  "target_free": shutil.disk_usage(dest.parent).free}
        if stage == "retire":
            result["retained_directories"] = doc["retained_directories"]
        result["sha256"] = save(out / "state.json", doc)
        save(out / "result.json", result)
        print(json.dumps(result, ensure_ascii=False))
    except (OSError, ValueError, KeyError, TypeError) as exc:
        save(out / "error.json", {"at": timestamp(), "stage": stage, "error": str(exc)})
        raise


def main(argv=None):
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="stage", required=True)
    for stage in ("plan", "copy", "verify", "switch", "check", "rollback", "retire"):
        cmd = commands.add_parser(stage, allow_abbrev=False)
        cmd.add_argument("--out", required=True)
        if stage == "plan":
            cmd.add_argument("--source", required=True)
            cmd.add_argument("--target", required=True)
            cmd.add_argument("--owner", required=True, action="append", help="process filename, repeatable")
        else:
            cmd.add_argument("manifest", help="state.json from the preceding stage")
            cmd.add_argument("--confirm", required=True)
            if stage == "retire":
                cmd.add_argument("--delete-verified-backup", required=True, action="store_true")
    try:
        run(cli.parse_args(argv))
        return 0
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print("Stopped:", exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
