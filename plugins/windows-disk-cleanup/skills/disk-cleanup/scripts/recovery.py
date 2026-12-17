"""Inspect journaled actions against current files. This module never replays mutations."""
from collections import Counter
import json
import shutil

from audit import line, report_dir, timestamp, write_json
from safety import fingerprint, identity, inspect, local, require, scope


def report(out, summary, results):
    volume = summary['free_delta'] / 2**30
    rows = [f"# 磁盘操作记录 · {summary['action']}", "",
            f"从 {summary['start']} 至 {summary['end']}，目标卷可用空间净变化 {volume:+.3f} GiB。",
            "移入回收站的大小未必马上转为可用空间。后台读写也会影响净变化。", "",
            "| 结果 | 文件数 | 逻辑字节数 |", "|---|---:|---:|"]
    for name, count in sorted(summary['counts'].items()):
        size = sum(r['bytes'] for r in results if r['status'] == name)
        rows.append(f"| {name} | {count} | {size:,} |")
    rows += ["", f"尚存索引记录 {summary.get('index_remaining', 0)} 条。",
             "逐项状态和原因见同目录的 JSONL。未完成或无法证明的操作需另行核对。"]
    with (out / "report.md").open("x", encoding="utf-8") as f:
        f.write("\n".join(rows) + "\n")


def reconcile(args):
    from cleanup import load, protections, target
    from recycle import index_for, receipt
    from winops import missing

    doc = load(local(args.manifest), args.confirm)
    root = local(doc["root"])
    scope(root, doc["profile"])
    require(identity(inspect(root)) == doc["root_identity"], "root changed")
    protected = protections(root, doc["protected"])
    run = local(args.run)
    inspect(run / "baseline.json", file=True)
    baseline = json.loads((run / "baseline.json").read_bytes())
    action = "purge" if doc["type"] == "receipt" else doc["mode"]
    require(baseline["source_sha256"] == args.confirm and baseline["root"] == str(root)
            and baseline["action"] == action, "wrong journal or manifest")
    entries = {r["id"]: r for r in doc["items"]}
    ids = baseline["ids"]
    require(ids and len(set(ids)) == len(ids) and set(ids) <= entries.keys(), "invalid selection")
    journal = run / "actions.jsonl"
    logged = {}
    partial = False
    if not missing(journal):
        inspect(journal, file=True)
        with journal.open("rb") as f:
            for raw in f:
                if not raw.endswith(b"\n"):
                    partial = True
                    break
                record = json.loads(raw)
                i = record["id"]
                require(i not in logged and i in entries and entries[i]["relative"] == record["relative"]
                        and record["bytes"] == entries[i]["bytes"], "journal entry mismatch")
                logged[i] = record
    require(logged.keys() <= set(ids), "unexpected action outside selection")
    out = report_dir(args.out, root)
    results = []
    with (out / "reconciled.jsonl").open("x", encoding="utf-8") as log:
        for i in ids:
            item = entries[i]
            p = target(root, item, protected)
            previous = logged.get(i, {})
            prior = previous.get("status", "unrecorded")
            result = {"id": i, "relative": item["relative"], "bytes": item["bytes"],
                      "previous": prior, "status": "review"}
            try:
                if action == "purge":
                    payload = local(item["recycled"]["payload"])
                    index = index_for(payload)
                    require(payload.drive == root.drive, "wrong volume")
                    inspect(payload.parent)
                    if prior == "purged" and missing(payload):
                        result.update(status="purged", index_remains=not missing(index))
                else:
                    inspect(p.parent)
                    if missing(p):
                        if prior == "deleted" and action == "permanent":
                            result["status"] = "deleted"
                        elif prior == "recycled" and action == "recycle":
                            saved = previous["recycled"]
                            require(receipt(local(saved["payload"]), p, item) == saved, "receipt changed")
                            result["status"] = "recycled"
                    elif prior in ("skipped", "unrecorded"):
                        current = fingerprint(p)
                        if all(current[k] == item[k] for k in current):
                            result["status"] = "skipped" if prior == "skipped" else "pending"
                if result["status"] == "review":
                    result["reason"] = "observations do not prove completion"
            except (OSError, ValueError, KeyError) as exc:
                result["reason"] = str(exc)
            line(log, result)
            results.append(result)
    summary = {"action": action, "start": baseline["start"], "end": timestamp(),
               "source_sha256": args.confirm, "incomplete_last_record": partial,
               "counts": dict(Counter(r["status"] for r in results)),
               "index_remaining": sum(bool(r.get("index_remains")) for r in results),
               "free_delta": shutil.disk_usage(root).free - baseline["free_before"]}
    write_json(out / "summary.json", summary)
    report(out, summary, results)
    print(json.dumps(summary))
    return 2 if partial or {"review", "pending", "skipped"} & summary["counts"].keys() else 0
