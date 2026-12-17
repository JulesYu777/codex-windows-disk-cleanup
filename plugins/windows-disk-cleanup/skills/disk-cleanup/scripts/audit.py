"""Stream metadata. Accumulate directory totals once, largest entries with bounded memory."""
from __future__ import annotations

from collections import Counter
from contextlib import ExitStack
from datetime import datetime, timezone
import heapq
import json
import os
import platform
from pathlib import Path
import shutil
import stat
import sys

from safety import REMOTE, aged, cutoff_for, inspect, local, require, sensitive

PROGRAM = {".exe", ".msi", ".msix", ".bat", ".cmd", ".appx"}


def timestamp():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def line(f, obj):
    f.write(json.dumps(obj, ensure_ascii=False, allow_nan=False) + "\n")


def report_dir(target, root=None):
    dest = local(target)
    inspect(dest.parent)
    require(not sensitive(dest), "choose a private report directory outside protected paths")
    if root is not None:
        require(not dest.is_relative_to(root), "save plans outside the target tree")
    dest.mkdir(exist_ok=False)
    inspect(dest)
    return dest


def walk(root, skip, issue, directory=None):
    """Depth-first iterator. Never follow reparse points, including junctions."""
    errors = 0

    def record(path, reason):
        nonlocal errors
        if reason not in ("reparse/offline", "excluded"):
            errors += 1
        issue(path, reason)

    def visit(path):
        count = size = 0
        prior = errors
        try:
            if path.lstat().st_file_attributes & REMOTE:
                record(path, "reparse/offline")
                return 0, 0
            with os.scandir(path) as entries:
                for entry in entries:
                    p = Path(entry.path)
                    if skip(p):
                        record(p, "excluded")
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if st.st_file_attributes & REMOTE:
                            record(p, "reparse/offline")
                        elif stat.S_ISDIR(st.st_mode):
                            if len(p.parts) - len(root.parts) >= 256:
                                record(p, "depth-limit")
                                continue
                            files, total = yield from visit(p)
                            count += files
                            size += total
                        elif stat.S_ISREG(st.st_mode):
                            count += 1
                            size += st.st_size
                            yield p, st
                        else:
                            record(p, "special")
                    except OSError as exc:
                        record(p, str(exc))
        except OSError as exc:
            record(path, str(exc))
        if directory:
            directory(path, count, size, errors - prior)
        return count, size

    yield from visit(root)


def utc(epoch):
    try:
        return datetime.fromtimestamp(epoch, timezone.utc).isoformat()
    except (OSError, OverflowError, ValueError):
        return None


def write_json(path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, ensure_ascii=False, indent=2)


def audit(args):
    root = local(args.root)
    inspect(root)
    cutoff = cutoff_for(args.years)
    out = report_dir(args.out)
    names = [s.casefold() for s in args.match if s.strip()]
    dirs, files, errors, skipped = [], [], [], []
    counts = Counter()
    data = {"root": str(root), "start": timestamp(), "usage": shutil.disk_usage(root)._asdict(),
            "start_utc": datetime.now(timezone.utc).isoformat(), "platform": platform.platform(),
            "cutoff": datetime.fromtimestamp(cutoff).isoformat(), "match": names}
    write_json(out / "baseline.json", data)

    def ranked(heap, n, row):
        if len(heap) < n:
            heapq.heappush(heap, row)
        else:
            heapq.heappushpop(heap, row)

    with ExitStack() as stack:
        def output(name):
            return stack.enter_context((out / (name + ".jsonl")).open("x", encoding="utf-8"))
        issues, old, hits = output("coverage"), output("old"), output("matches")

        def issue(p, reason):
            counts["skipped_or_inaccessible"] += 1
            if reason == "reparse/offline":
                skipped.append(str(p))
            elif reason != "excluded":
                errors.append({"path": str(p), "error": reason})
            line(issues, {"path": str(p), "reason": reason})

        def matches(p, size, kind):
            if names and any(n in p.name.casefold() for n in names):
                counts["matches"] += 1
                line(hits, {"path": str(p), "bytes": size, "kind": kind})

        def directory(p, count, size, missed):
            dirs.append({"path": str(p), "bytes": size, "files": count,
                         "errors_in_subtree": missed})
            matches(p, size, "directory")

        for p, st in walk(root, lambda p: p == out, issue, directory):
            counts["files"] += 1
            counts["logical_bytes"] += st.st_size
            ranked(files, 50, (st.st_size, str(p), st.st_mtime))
            if counts["files"] % 50000 == 0:
                print("Scanned", counts["files"], "files", file=sys.stderr, flush=True)
            matches(p, st.st_size, "file")
            if st.st_mtime < cutoff:
                counts["old_write"] += 1
            if aged(st, cutoff):
                program = p.suffix.casefold() in PROGRAM
                counts["old_all_three"] += 1
                counts["old_bytes"] += st.st_size
                counts["old_program_candidates"] += int(program)
                line(old, {"path": str(p), "bytes": st.st_size, "program_hint": program,
                           "created": st.st_birthtime, "modified": st.st_mtime, "accessed": st.st_atime})

    dirs.sort(key=lambda d: d["bytes"], reverse=True)
    biggest = [{"path": p, "bytes": b, "modified_utc": utc(t)}
               for b, p, t in sorted(files, reverse=True)]
    write_json(out / "directories.json", dirs)
    write_json(out / "files-top50.json", biggest)
    write_json(out / "errors.json", errors)
    write_json(out / "reparse-skipped.json", skipped)
    data.update(end=timestamp(), end_utc=datetime.now(timezone.utc).isoformat(), counts=dict(counts),
                volume_total_bytes=data["usage"]["total"], volume_free_bytes_before=data["usage"]["free"],
                visible_logical_bytes=counts["logical_bytes"], files=counts["files"],
                errors=len(errors), reparse_points_skipped=len(skipped),
                limitations="Metadata only. Hard links count per path. Inaccessible areas are unknown.",
                largest_directories=dirs[:30],
                top_subdirectories=[d for d in dirs if d["path"] != str(root)][:30],
                largest_files=biggest)
    write_json(out / "summary.json", data)
    print(json.dumps({"out": str(out), **counts}, ensure_ascii=False))
    return 0
