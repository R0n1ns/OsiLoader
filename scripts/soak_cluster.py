"""Exercise a disposable three-node Compose project under sustained probes."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import secrets
import statistics
import subprocess
import time

import check_cluster as check
import cluster


NODES = ("node-01", "node-02", "node-03")
PORTS = dict(zip(NODES, range(3)))
GAUGES = (
    "go_goroutines",
    "go_memstats_heap_alloc_bytes",
    "process_resident_memory_bytes",
    "process_start_time_seconds",
    "osiserv_members",
    "osiserv_cache_bytes",
    "osiserv_integrity_errors_total",
)
PEER = 'osiserv_received_bytes_total{source="peer"}'
UPSTREAM = 'osiserv_received_bytes_total{source="registry"}'


def repo(node, path="corp/team/demo"):
    return f"https://127.0.0.1:{15001 + PORTS[node]}/v2/{path}"


def gauges(node):
    body, _ = check.request(
        f"http://127.0.0.1:{19001 + PORTS[node]}/metrics", timeout=5
    )
    values = {}
    for line in body.decode().splitlines():
        if line.startswith("#"):
            continue
        key, value, *_ = line.split()
        if key in (*GAUGES, PEER, UPSTREAM):
            values[key] = float(value)
    if not all(key in values for key in (*GAUGES, PEER, UPSTREAM)):
        raise RuntimeError(f"missing metrics on {node}")
    return values


def wait_for(predicate, description, timeout=90):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            if predicate():
                return
        except (OSError, RuntimeError):
            pass
        time.sleep(1)
    raise RuntimeError(f"timed out waiting for {description}")


def members(nodes):
    wait_for(
        lambda: all(gauges(n)["osiserv_members"] == len(nodes) for n in nodes),
        f"membership of {len(nodes)} nodes",
    )


def verify_blob(url, key):
    try:
        body, headers = check.request(url, "tester", timeout=10)
    except TimeoutError as err:
        raise RuntimeError(f"timed out fetching blob: {url}") from err
    if check.digest(body) != key or headers.get("Docker-Content-Digest") != key:
        raise RuntimeError(f"blob digest mismatch: {url}")
    return len(body)


def probe(node, objects, manifest, offline=False):
    base = repo(node)
    key = max(objects, key=lambda d: len(objects[d]))
    request = check.request
    request(base + "/blobs/" + key, expected=401, timeout=10)
    request(
        repo(node, "corp/other/demo") + "/blobs/" + key,
        "tester",
        expected=403,
        timeout=10,
    )
    ref = check.digest(manifest) if offline else "v1"
    if request(base + "/manifests/" + ref, "tester", timeout=10)[0] != manifest:
        raise RuntimeError(f"manifest mismatch on {node}")
    for d in objects:
        verify_blob(base + "/blobs/" + d, d)


def seed(path, objects, manifest):
    check.seed(f"https://127.0.0.1:15544/v2/team/{path}", objects, manifest)


def growth(samples):
    """Compare medians within each process lifetime after dropping startup samples."""
    groups = {}
    for row in samples:
        key = (row["node"], row["process_start_time_seconds"])
        groups.setdefault(key, []).append(row)
    result = []
    for (node, started), rows in groups.items():
        if len(rows) < 14:
            continue
        medians = {}
        for key in GAUGES[:3]:
            a = statistics.median(r[key] for r in rows[3:8])
            b = statistics.median(r[key] for r in rows[-5:])
            medians[key] = [a, b]
        result.append(
            dict(node=node, started=started, samples=len(rows), medians=medians)
        )
    return result


def run(duration, interval, emit):
    check.ready(3)
    binary = Path(".work/hello").read_bytes()
    objects, manifest = check.fixture(binary)
    seed("demo", objects, manifest)
    extra, extra_manifest = check.fixture(binary + b"osiserv soak peer transfer")
    seed("soak", extra, extra_manifest)
    for node in NODES[:2]:
        if (
            check.request(repo(node, "corp/team/soak") + "/manifests/v1", "tester")[0]
            != extra_manifest
        ):
            raise RuntimeError("cold fixture manifest mismatch")
    key = max(extra, key=lambda d: len(extra[d]))
    _, proof = check.request(
        repo(NODES[1], "corp/team/soak") + "/blobs/" + key, "tester", method="HEAD"
    )
    if proof.get("Docker-Content-Digest") != key or int(proof["Content-Length"]) != len(
        extra[key]
    ):
        raise RuntimeError("cold fixture proof mismatch")
    verify_blob(repo(NODES[0], "corp/team/soak") + "/blobs/" + key, key)
    for node in NODES:
        probe(node, objects, manifest)

    start = time.monotonic()
    samples = []

    def log(kind, **fields):
        emit({"elapsed": round(time.monotonic() - start, 3), "kind": kind, **fields})

    def round_of_probes(pool, nodes, offline=False):
        def one(node):
            probe(node, objects, manifest, offline)
            return dict(node=node, **gauges(node))

        for row in pool.map(one, nodes):
            if row["osiserv_integrity_errors_total"] != 0:
                raise RuntimeError(f"unexpected integrity error: {row['node']}")
            samples.append(row)
            log("sample", offline=offline, **row)

    def node_failure(pool, victim):
        survivors = [node for node in NODES if node != victim]
        cluster.compose("kill", "-s", "SIGKILL", victim)
        log("failure", service=victim, action="SIGKILL")
        try:
            members(survivors)
            round_of_probes(pool, survivors)
        finally:
            cluster.compose("start", victim)
        members(NODES)
        log("recovered", service=victim)

    def registry_failure(pool):
        cluster.compose("stop", "corp")
        log("failure", service="corp", action="stop")
        try:
            node = NODES[1]
            before = gauges(node)
            size = verify_blob(repo(node, "corp/team/soak") + "/blobs/" + key, key)
            after = gauges(node)
            if (
                after[PEER] - before[PEER] != size
                or after[UPSTREAM] != before[UPSTREAM]
            ):
                raise RuntimeError("cold fetch did not use only the peer")
            check.request(
                repo(node) + "/manifests/v1", "tester", expected=502, timeout=10
            )
            check.request(
                repo(node, "corp/team/other") + "/blobs/" + key,
                "tester",
                expected=502,
                timeout=10,
            )
            round_of_probes(pool, NODES, offline=True)
            log("offline_verified", peer_bytes=size, registry_bytes=0)
        finally:
            cluster.compose("start", "corp")
        wait_for(
            lambda: check.request("https://127.0.0.1:15444/v2/", "robot", timeout=5)[0],
            "private registry",
        )
        log("recovered", service="corp")

    with ThreadPoolExecutor(max_workers=3) as pool:
        faults = iter(
            [
                (duration / 6, lambda: node_failure(pool, NODES[1])),
                (duration / 2, lambda: registry_failure(pool)),
                (duration * 5 / 6, lambda: node_failure(pool, NODES[0])),
            ]
        )
        next_fault = next(faults, None)
        while True:
            elapsed = time.monotonic() - start
            if next_fault and elapsed >= next_fault[0]:
                next_fault[1]()
                next_fault = next(faults, None)
            round_of_probes(pool, NODES)
            if next_fault is None and time.monotonic() - start >= duration:
                break
            time.sleep(interval)
    log("complete", samples=len(samples), growth=growth(samples))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--duration", type=int, default=3600)
    parser.add_argument("--interval", type=int, default=15)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.duration < 1 or args.interval < 1 or tuple(cluster.NODES) != NODES:
        parser.error("requires three nodes and positive duration and interval")
    os.umask(0o077)
    suffix = "-soak-" + secrets.token_hex(5)
    cluster.SUFFIX = suffix
    cluster.LAB = check.LAB = Path(".work") / ("cluster" + suffix)
    with args.output.open("x", encoding="utf-8", buffering=1) as output:

        def emit(row):
            print(json.dumps(row, allow_nan=False), file=output)

        cluster.generate()
        try:
            cluster.compose("up", "-d")
            run(args.duration, args.interval, emit)
        except Exception:
            try:
                cluster.compose("logs", "--tail", "30", *NODES, "corp")
            except subprocess.CalledProcessError:
                pass
            raise
        finally:
            cluster.compose("down", "-v")


if __name__ == "__main__":
    main()
