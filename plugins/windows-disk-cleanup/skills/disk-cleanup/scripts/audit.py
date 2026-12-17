"""Stream metadata. Accumulate directory totals once, largest entries with bounded memory."""
from __future__ import annotations

from collections import Counter
from contextlib import ExitStack
from datetime import datetime
import heapq
import json
import os
from pathlib import Path
import shutil
import stat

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
    def visit(path):
        count = size = 0
        try:
            if path.lstat().st_file_attributes & REMOTE:
                issue(path, "reparse/offline")
                return 0, 0
            with os.scandir(path) as entries:
                for entry in entries:
                    p = Path(entry.path)
                    if skip(p):
                        issue(p, "excluded")
                        continue
                    try:
                        st = entry.stat(follow_symlinks=False)
                        if st.st_file_attributes & REMOTE:
                            issue(p, "reparse/offline")
                        elif stat.S_ISDIR(st.st_mode):
                            if len(p.parts) - len(root.parts) >= 256:
                                issue(p, "depth-limit")
                                continue
                            files, total = yield from visit(p)
                            count += files
                            size += total
                        elif stat.S_ISREG(st.st_mode):
                            count += 1
                            size += st.st_size
                            yield p, st
                        else:
                            issue(p, "special")
                    except OSError as exc:
                        issue(p, str(exc))
        except OSError as exc:
            issue(path, str(exc))
        if directory:
            directory(path, count, size)
        return count, size

    yield from visit(root)


def audit(args):
    root = local(args.root)
    inspect(root)
    cutoff = cutoff_for(args.years)
    out = report_dir(args.out)
    names = [s.casefold() for s in args.match if s.strip()]
    dirs, files = [], []
    counts = Counter()
    data = {"root": str(root), "start": timestamp(), "usage": shutil.disk_usage(root)._asdict(),
            "cutoff": datetime.fromtimestamp(cutoff).isoformat(), "match": names}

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
            line(issues, {"path": str(p), "reason": reason})

        def matches(p, size, kind):
            if names and any(n in p.name.casefold() for n in names):
                counts["matches"] += 1
                line(hits, {"path": str(p), "bytes": size, "kind": kind})

        def directory(p, count, size):
            ranked(dirs, 30, (size, str(p), count))
            matches(p, size, "directory")

        for p, st in walk(root, lambda p: p == out, issue, directory):
            counts["files"] += 1
            counts["logical_bytes"] += st.st_size
            ranked(files, 50, (st.st_size, str(p)))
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

    data.update(end=timestamp(), counts=dict(counts),
                largest_directories=[{"path": p, "bytes": b, "files": n}
                                     for b, p, n in sorted(dirs, reverse=True)],
                largest_files=[{"path": p, "bytes": b} for b, p in sorted(files, reverse=True)])
    with (out / "summary.json").open("x", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    print(json.dumps({"out": str(out), **counts}, ensure_ascii=False))
    return 0
