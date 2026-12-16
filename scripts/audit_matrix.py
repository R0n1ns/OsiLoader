"""Verify stage 16 against the full test plan, even for a partial run."""

import argparse
from itertools import product
import json
import math
from pathlib import Path
import sys

from bench_report import summarize
from matrix import checkpoint, completed, selected, valid_source


FIELDS = ("engine", "nodes", "mib", "bps", "parallel", "iteration")


def measurements(path, case):
    rows = json.loads(path.read_text())
    if not rows or any(
        tuple(r[k] for k in FIELDS) != case
        or not math.isfinite(r["seconds"])
        or r["seconds"] <= 0
        or not valid_source(
            r["scenario"],
            r["compressed_bytes"],
            r["upstream_bytes"],
            r["registry_bytes"],
            r["peer_bytes"],
            r["hits"],
        )
        for r in rows
    ):
        raise ValueError(f"invalid measurements: {path}")
    return rows


def verify_repeats(out, repeat, profile):
    key = tuple(profile[k] for k in FIELDS[:-1])
    _, nodes, _, rate, parallel = key
    if nodes != 3 or parallel <= 1 or rate != 10485760:
        raise ValueError("expected limited concurrent profile")
    original = json.loads((out / "environment.json").read_text())
    actual = json.loads((repeat / "environment.json").read_text())
    for field in (
        "docker",
        "podman",
        "cpu_model",
        "cas",
        "tls",
        "pull_timeout_seconds",
    ):
        if actual[field] != original[field]:
            raise ValueError(f"changed environment: {field}")
    if actual["client_filesystem"] != "tmpfs":
        raise ValueError("expected isolated client storage")
    reference = measurements(checkpoint(out, *key, 1), (*key, 1))[0]
    paths = [checkpoint(repeat, *key, i) for i in range(1, 4)]
    if set(paths) != set((repeat / "batches").glob("*.json")):
        raise ValueError("expected exactly three repeat batches")
    results = []
    for i, path in enumerate(paths, 1):
        rows = measurements(path, (*key, i))
        completed(
            path, reference["expected"], parallel, ["Direct", "Cold", "Local", "Peer"]
        )
        for row in rows:
            if row["storage"] != reference.get("storage", "default"):
                raise ValueError("changed driver")
            size = reference["compressed_bytes"]
            if row["compressed_bytes"] != size or size <= 0:
                raise ValueError("changed layer size")
        stats = {r["scenario"]: r for r in summarize(rows)}
        if stats["Peer"]["speedup"] <= 1:
            raise ValueError(f"no acceleration: {path}")
        results.append((stats["Direct"]["median"], stats["Peer"]["median"]))
    return results


def plan():
    for engine, nodes, mib, rate in product(
        ("docker", "podman"), (1, 3, 5), (10, 100, 500, 1000), (0, 10485760)
    ):
        for iteration in range(1, 11):
            yield engine, nodes, mib, rate, 1, iteration
        if nodes == 3 and mib in (100, 500):
            for parallel in (5, 10, 25):
                yield engine, nodes, mib, rate, parallel, 1


def audit(out, compact=False):
    remaining = set((out / "batches").glob("*.json"))
    rows = []
    digests = {}
    storage = {}
    missing = []
    for case in plan():
        path = checkpoint(out, *case)
        if path not in remaining:
            if selected(case[1], case[2], case[3], compact):
                missing.append(path.name)
            continue
        remaining.remove(path)
        batch = measurements(path, case)
        _, nodes, mib, _, parallel, _ = case
        profile = (case[0], mib, parallel)
        for row in batch:
            driver = row.get("storage", "default")
            if storage.setdefault(profile, driver) != driver:
                raise ValueError(f"inconsistent storage: {path}")
        expected = digests.setdefault(mib, batch[0]["expected"])
        scenarios = ["Direct", "Cold", "Local"]
        if nodes > 1:
            scenarios.append("Peer")
        completed(path, expected, parallel, scenarios)
        rows.extend(batch)
    if remaining:
        raise ValueError(f"unexpected checkpoint: {min(remaining)}")
    slow = [
        r
        for r in summarize(rows)
        if r["scenario"] == "Peer"
        and r["bps"]
        and r["speedup"] <= 1
        and (r["parallel"] > 1 or r["samples"] == 10)
    ]
    return len(rows), missing, slow


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("out", type=Path)
    parser.add_argument("--compact", action="store_true")
    parser.add_argument("--rechecks", type=Path)
    args = parser.parse_args()
    count, missing, slow = audit(args.out, args.compact)
    print(f"pulls={count} missing_batches={len(missing)} slow_profiles={len(slow)}")
    for profile in slow:
        print(json.dumps(profile))
        if args.rechecks:
            print(verify_repeats(args.out, args.rechecks / profile["engine"], profile))
    sys.exit(int(bool(missing or (slow and not args.rechecks))))
