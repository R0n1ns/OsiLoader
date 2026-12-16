"""Derive summary CSV, JSON and plots only from verified samples."""

from collections import defaultdict
import csv
import html
import json
import math
from pathlib import Path
import statistics
import sys


def summarize(rows):
    groups = defaultdict(list)
    for row in rows:
        key = tuple(
            row[k] for k in ("engine", "nodes", "mib", "bps", "parallel", "scenario")
        )
        groups[key].append(row)
    summary = {}
    for key, group in groups.items():
        valid = [x for x in group if not x["error"] and x["digest"] == x["expected"]]
        values = sorted(x["seconds"] for x in valid)
        hits = sum(x["hits"] for x in valid)
        lookups = hits + sum(x["misses"] for x in valid)
        out = dict(zip(("engine", "nodes", "mib", "bps", "parallel", "scenario"), key))
        out.update(
            samples=len(values),
            error_rate=1 - len(values) / len(group),
            hit_rate=hits / lookups if lookups else None,
            median=None,
            p95=None,
            minimum=None,
            maximum=None,
            upstream=None,
            speedup=None,
            saved_percent=None,
        )
        if values:
            out.update(
                median=statistics.median(values),
                p95=values[math.ceil(0.95 * len(values)) - 1],
                minimum=values[0],
                maximum=values[-1],
                upstream=statistics.mean(r["upstream_bytes"] for r in valid),
            )
        summary[key] = out
    for key, r in summary.items():
        direct = summary.get(key[:-1] + ("Direct",))
        if not direct or not r["median"] or not direct["median"]:
            continue
        r["speedup"] = direct["median"] / r["median"]
        if direct["upstream"]:
            r["saved_percent"] = 100 * (1 - r["upstream"] / direct["upstream"])
    return list(summary.values())


def report(directory):
    if (directory / "batches").exists():
        rows = [
            row
            for batch in sorted((directory / "batches").glob("*.json"))
            for row in json.loads(batch.read_text())
        ]
        rows.sort(key=lambda r: r["started"])
    else:
        rows = [
            json.loads(line)
            for line in (directory / "samples.jsonl").read_text().splitlines()
        ]
    if not rows:
        raise ValueError("no finished batches")
    for row in rows:
        row.setdefault("storage", "default")
    stats = summarize(rows)
    for name, data in (("samples", rows), ("summary", stats)):
        (directory / (name + ".json")).write_text(json.dumps(data, indent=2))
        with (directory / (name + ".csv")).open("w", newline="") as out:
            w = csv.DictWriter(out, fieldnames=data[0].keys())
            w.writeheader()
            w.writerows(data)
    blocks = []
    colors = {
        "Direct": "#64748b",
        "Cold": "#d97706",
        "Local": "#059669",
        "Peer": "#2563eb",
    }
    for field, title in [
        ("median", "Медиана pull, с"),
        ("saved_percent", "Экономия трафика, %"),
    ]:
        values = [x for x in stats if x[field] is not None]
        scale = max([abs(x[field]) for x in values] + [0.001])
        blocks.append(f"<h2>{title}</h2>")
        for r in sorted(
            values,
            key=lambda x: (
                x["engine"],
                x["bps"],
                x["nodes"],
                x["parallel"],
                x["mib"],
                x["scenario"],
            ),
        ):
            label = "{engine} · {nodes} уз. · {mib} MiB · {bps} B/s · ×{parallel} · {scenario}".format(
                **r
            )
            width = abs(r[field]) / scale * 100
            blocks.append(
                f'<div><span>{html.escape(label)}</span><aside><i style="width:{width}%;background:{colors[r["scenario"]]}"></i></aside><b>{r[field]:.3f}</b><small>n={r["samples"]}</small></div>'
            )
    (directory / "charts.html").write_text(
        """<!doctype html><meta charset="utf-8"><title>osiServ</title>
<style>body{font:15px system-ui;color:#17233a;margin:4%;font-variant-numeric:tabular-nums}div{display:grid;grid-template-columns:30em 1fr 6em 5em;gap:12px;padding:6px;border-bottom:1px solid #eee}aside{background:#f4f6fb}i{display:block;height:100%}b{text-align:right}</style>
<h1>osiServ · измерения</h1><p>0 B/s означает отсутствие лимита. × — число одновременных запросов к одному движку.</p>"""
        + "".join(blocks),
        encoding="utf-8",
    )


if __name__ == "__main__":
    report(Path(sys.argv[1]))
