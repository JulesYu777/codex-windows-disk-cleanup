"""Windows disk cleanup. audit/plan are read-only on the input. No implicit apply."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import sys

from audit import audit, line, report_dir, timestamp, walk
from safety import (PROFILES, category, cutoff_for, fingerprint, identity, inspect, local,
                    require, scope, sensitive, signature)


def save(dest, obj):
    raw = (json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()
    with dest.open("xb") as stream:
        stream.write(raw)
    return hashlib.sha256(raw).hexdigest()


def impact(group):
    if group in {"web-cache", "old-temp", "qq-temp", "qq-web-cache", "qq-covers", "qq-lyrics"}:
        return "A", "Rebuildable cache or temporary data. Allow time to regenerate."
    if group in {"driver-package", "program-or-installer", "download"}:
        return "B", "Local download. Check parts, personal files and the original source."
    if group in {"qq-app-cache", "qq-playback"}:
        return "B", "Cached media or application data. May require downloading again."
    return "B", "Historical or residual data. Deleted diagnostics may not be reproducible."


def load(path, digest):
    inspect(path, file=True)
    raw = path.read_bytes()
    require(hashlib.sha256(raw).hexdigest() == digest, "digest mismatch; stop and review")
    return json.loads(raw)


def protections(root, requested):
    result = []
    for name in requested:
        p = local(name)
        require(p.is_relative_to(root), "exclusion outside root")
        # A typo here can silently turn preserved files into candidates.
        inspect(p, file=not p.is_dir())
        result.append(p)
    return result


def plan(args):
    root = local(args.root)
    owners = scope(root, args.profile)
    protected = protections(root, args.protect)
    cutoff = cutoff_for(args.years)
    out = report_dir(args.out, root)
    header = {"format": 1, "type": "plan", "time": timestamp(), "root": str(root),
              "root_identity": identity(inspect(root)), "profile": args.profile,
              "owners": list(owners), "mode": args.mode, "years": args.years,
              "protected": [str(p) for p in protected]}
    rows, counts = [], Counter()

    def skip(p):
        return sensitive(p) or any(p.is_relative_to(d) for d in protected)

    with (out / "excluded.jsonl").open("x", encoding="utf-8") as log:
        def issue(p, reason):
            counts["excluded_or_unreadable"] += 1
            line(log, {"path": str(p), "reason": reason})

        for p, _ in walk(root, skip, issue):
            try:
                st = p.lstat()
                group = category(root, p, st, args.profile, protected, cutoff)
                if not group:
                    counts["other"] += 1
                    continue
                item = fingerprint(p)
                require(item["signature"] == signature(st), "changed while planning")
                grade, effect = impact(group)
                rows.append({"relative": str(p.relative_to(root)), "category": group,
                             "grade": grade, "impact": effect, **item})
            except (ValueError, OSError) as exc:
                issue(p, str(exc))

    rows.sort(key=lambda item: item["relative"].casefold())
    for i, row in enumerate(rows, 1):
        row["id"] = i
    require(identity(inspect(root)) == header["root_identity"], "root changed")
    digest = save(out / "plan.json", {**header, "items": rows})
    with (out / "review.txt").open("x", encoding="utf-8") as review:
        review.write(f"Root  {root}\nMode  {args.mode}\nProfile  {args.profile}\n"
                     f"Files  {len(rows)}\nBytes  {sum(r['bytes'] for r in rows)}\n"
                     f"SHA-256 (plan.json)  {digest}\n")
        for path in protected:
            review.write(f"Protected  {path}\n")
        for group in sorted({row["category"] for row in rows}):
            grade, effect = impact(group)
            review.write(f"{grade}  {group}  {effect}\n")
        review.write("\nID\tCategory\tBytes\tRelative path (JSON string)\n")
        for row in rows:
            relative = json.dumps(row["relative"], ensure_ascii=False)
            review.write(f"{row['id']}\t{row['category']}\t{row['bytes']}\t{relative}\n")
    print(json.dumps({"plan": str(out / "plan.json"), "sha256": digest, "count": len(rows),
                      "mode": args.mode, "bytes": sum(r["bytes"] for r in rows),
                      "categories": dict(Counter(r["category"] for r in rows)), **counts},
                     ensure_ascii=False))
    return 0


def selected(doc, args):
    rows = doc["items"]
    require(rows, "empty plan")
    ids = [row["id"] for row in rows]
    require(all(type(n) is int and n > 0 for n in ids) and len(set(ids)) == len(ids), "invalid IDs")
    if args.all:
        return rows
    wanted = set(args.ids)
    require(len(wanted) == len(args.ids) and wanted <= set(ids), "duplicate or unknown ID")
    return [row for row in rows if row["id"] in wanted]


def target(root, item, protected):
    rel = Path(item["relative"])
    require(not rel.anchor and ".." not in rel.parts and rel.parts, "invalid relative path")
    p = local(root / rel)
    require(p.is_relative_to(root) and not sensitive(p) and not any(
        p.is_relative_to(d) for d in protected), "protected or out of scope")
    return p


def execute(args):
    import recycle
    import winops

    purge = args.command == "purge"
    doc = load(local(args.manifest), args.confirm)
    require(doc["format"] == 1 and doc["type"] == ("receipt" if purge else "plan"),
            "wrong manifest type")
    mode = doc["mode"]
    require(mode in {"recycle", "permanent"} and (not purge or mode == "recycle"), "invalid mode")
    root = local(doc["root"])
    owners = scope(root, doc["profile"])
    require(list(owners) == doc["owners"] and identity(inspect(root)) == doc["root_identity"],
            "root or owner changed")
    protected = protections(root, doc["protected"])
    rows = selected(doc, args)
    targets = [target(root, row, protected) for row in rows]
    require(len(set(targets)) == len(targets), "duplicate target")
    if not purge:
        winops.check_idle(owners)
    out = report_dir(args.out, root)
    results, receipts = [], []
    before = shutil.disk_usage(root).free
    abort = None
    start = timestamp()
    save(out / "baseline.json", {"start": start, "free_before": before, "root": str(root),
         "action": "purge" if purge else mode, "source_sha256": args.confirm,
         "ids": [row["id"] for row in rows]})
    with (out / "actions.jsonl").open("x", encoding="utf-8") as log:
        for i, (p, item) in enumerate(zip(targets, rows)):
            result = {"id": item["id"], "relative": item["relative"], "bytes": item["bytes"]}
            started = False
            try:
                require(not abort, "batch stopped: " + (abort or ""))
                require(identity(inspect(root)) == doc["root_identity"], "root replaced")
                if purge:
                    started = True
                    result.update(recycle.purge(p, item))
                    result["status"] = "purged"
                    if result["unrelated_missing"]:
                        abort = "other Shell entries changed; review"
                else:
                    if i % 32 == 0:
                        winops.check_idle(owners)
                    st = inspect(p, file=True)
                    require(signature(st) == item["signature"], "file changed since plan")
                    # Reading a file for a hash may itself update last access time.
                    group = category(root, p, st, doc["profile"], protected, None)
                    require(group and group == item["category"], "profile mismatch")
                    if mode == "recycle":
                        started = True
                        saved = recycle.send(p, item)
                        receipts.append({**item, "recycled": saved})
                        result["status"] = "recycled"
                        result["recycled"] = saved
                    else:
                        winops.exclusive(p, item, delete=True)
                        started = True
                        require(winops.missing(p), "original removal unverified")
                        result["status"] = "deleted"
            except (OSError, ValueError, KeyError, TypeError) as exc:
                result.update(status="review" if started else "skipped", reason=str(exc))
                if started:
                    abort = "operation unverified"
            line(log, result)
            log.flush()
            results.append(result)

    summary = {"start": start, "end": timestamp(), "source_sha256": args.confirm,
               "action": "purge" if purge else mode, "out": str(out),
               "counts": dict(Counter(r["status"] for r in results)),
               "verified_bytes": sum(r["bytes"] for r in results
                                     if r["status"] in {"deleted", "recycled", "purged"}),
               "index_remaining": sum(bool(r.get("index_remains")) for r in results),
               "free_before": before, "free_after": shutil.disk_usage(root).free,
               "halt_reason": abort}
    summary["free_delta"] = summary["free_after"] - before
    if receipts:
        verified = {**doc, "type": "receipt", "items": receipts, "source_sha256": args.confirm,
                    "completed": timestamp()}
        summary["receipt_sha256"] = save(out / "receipt.json", verified)
    save(out / "summary.json", summary)
    from recovery import report
    report(out, summary, results)
    print(json.dumps(summary, ensure_ascii=False))
    return 2 if abort or any(r["status"] in {"skipped", "review"} for r in results) else 0


def parser():
    from recovery import reconcile
    cli = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = cli.add_subparsers(dest="command", required=True)
    check = commands.add_parser("reconcile", allow_abbrev=False, help="Inspect an interrupted run; never retry")
    check.set_defaults(fn=reconcile)
    check.add_argument("manifest")
    check.add_argument("--confirm", required=True)
    check.add_argument("--run", required=True)
    check.add_argument("--out", required=True)
    for name, fn in (("audit", audit), ("plan", plan), ("apply", execute), ("purge", execute)):
        cmd = commands.add_parser(name, allow_abbrev=False)
        cmd.set_defaults(fn=fn)
        cmd.add_argument("--out", required=True, help="New report directory under an existing parent")
        if name in ("audit", "plan"):
            cmd.add_argument("--root", required=True, help="Absolute local directory")
            cmd.add_argument("--years", type=int, default=2 if name == "audit" else None,
                             help="Filter on creation, write and access ages (audit default 2)")
            if name == "audit":
                cmd.add_argument("--match", action="append", default=[], help="Literal name fragment")
            else:
                cmd.add_argument("--profile", required=True, choices=PROFILES)
                cmd.add_argument("--mode", choices=("recycle", "permanent"), default="recycle")
                cmd.add_argument("--protect", action="append", default=[], help="Absolute exclusion")
        else:
            cmd.add_argument("manifest", help="Absolute plan.json or receipt.json")
            cmd.add_argument("--confirm", required=True, help="Reviewed SHA-256 (64 lowercase hex digits)")
            which = cmd.add_mutually_exclusive_group(required=True)
            which.add_argument("--ids", type=int, nargs="+")
            which.add_argument("--all", action="store_true", help="All IDs in this manifest only")
    return cli


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        require(os.name == "nt" and sys.version_info >= (3, 12), "Windows and Python 3.12+ required")
        return args.fn(args)
    except (ValueError, OSError, KeyError, TypeError) as exc:
        print("Stopped:", exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
