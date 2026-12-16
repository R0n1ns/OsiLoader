"""Run in a dedicated Linux lab. The controller does not prune existing images or volumes."""

import argparse
import contextlib
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import secrets
import subprocess
import tarfile
import tempfile
import time
import sys

import cluster
import check_cluster as check
from bench_report import report


def command(*args, env=None, secret=None):
    return subprocess.run(
        args,
        env=env,
        input=secret,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        timeout=300,
    ).stdout.strip()


def sha(f):
    h = hashlib.sha256()
    f.seek(0)
    while block := f.read(1024 * 1024):
        h.update(block)
    f.seek(0)
    return "sha256:" + h.hexdigest()


class Payload:
    def __init__(self):
        self.counter = 0

    def read(self, n):
        self.counter += 1
        return hashlib.shake_256(str(self.counter).encode()).digest(n)


def publish(mib):
    base = "https://127.0.0.1:15543/v2/team/demo"
    with tempfile.TemporaryFile() as raw, tempfile.TemporaryFile() as packed:
        with tarfile.open(fileobj=raw, mode="w") as archive:
            binary = Path(".work/hello").read_bytes()
            info = tarfile.TarInfo("hello")
            info.size = len(binary)
            info.mode = 0o755
            archive.addfile(info, io.BytesIO(binary))
            data = tarfile.TarInfo("payload")
            data.size = mib * 1024**2 - len(binary) - 2048
            archive.addfile(data, Payload())
        diff = sha(raw)
        with gzip.GzipFile(
            fileobj=packed, mode="wb", mtime=0, compresslevel=0
        ) as writer:
            while block := raw.read(1024**2):
                writer.write(block)
        size = packed.tell()
        key = sha(packed)
        raw.truncate(0)
        config = json.dumps(
            {
                "architecture": {"x86_64": "amd64", "aarch64": "arm64"}[
                    platform.machine()
                ],
                "os": "linux",
                "config": {"Cmd": ["/hello"]},
                "rootfs": {"type": "layers", "diff_ids": [diff]},
                "history": [{"created_by": "osiserv benchmark"}],
            }
        ).encode()
        manifest = json.dumps(
            {
                "schemaVersion": 2,
                "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
                "config": {
                    "mediaType": "application/vnd.docker.container.image.v1+json",
                    "digest": check.digest(config),
                    "size": len(config),
                },
                "layers": [
                    {
                        "mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip",
                        "digest": key,
                        "size": size,
                    }
                ],
            }
        ).encode()
        check.seed(
            base, {check.digest(config): config, key: packed}, manifest, timeout=300
        )
        return check.digest(manifest), size + len(config)


def wait_docker(daemon, sock, env, timeout=90):
    deadline = time.monotonic() + timeout
    while (remaining := deadline - time.monotonic()) > 0:
        if daemon.poll() is not None:
            raise RuntimeError("test daemon stopped")
        if sock.exists():
            try:
                status = subprocess.run(
                    ["docker", "info"],
                    env=env,
                    timeout=min(remaining, 15),
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
                if status.returncode == 0:
                    return
            except subprocess.TimeoutExpired:
                pass
        time.sleep(0.25)
    raise RuntimeError("test daemon not ready")


@contextlib.contextmanager
def engine_session(engine, storage):
    with tempfile.TemporaryDirectory(prefix="osi-client-") as root:
        env = dict(
            os.environ,
            SSL_CERT_FILE=str((cluster.LAB / "ca.crt").resolve()),
            DOCKER_CONFIG=root,
            REGISTRY_AUTH_FILE=root + "/auth.json",
        )
        if engine == "podman":
            Path(env["REGISTRY_AUTH_FILE"]).write_text('{"auths":{}}')
            wrapper = Path(root) / "podman"
            podman = command("which", "podman")
            wrapper.write_text(
                '#!/bin/sh\nexec "$BENCH_PODMAN" --root "$DOCKER_CONFIG/storage" --runroot "$DOCKER_CONFIG/run" "$@"\n'
            )
            wrapper.chmod(0o700)
            env["BENCH_PODMAN"] = podman
            env["PATH"] = root + ":" + env["PATH"]
            yield env
            return
        env["DOCKER_HOST"] = "unix://" + root + "/client.sock"
        with open(root + "/daemon.log", "wb") as log:
            daemon = subprocess.Popen(
                [
                    "dockerd",
                    *([] if storage == "default" else ["--storage-driver=" + storage]),
                    "--bridge=none",
                    "--iptables=false",
                    "--ip6tables=false",
                    "--data-root",
                    root + "/data",
                    "--exec-root",
                    root + "/exec",
                    "--pidfile",
                    root + "/pid",
                    "-H",
                    env["DOCKER_HOST"],
                ],
                env=env,
                stdout=log,
                stderr=log,
            )
            try:
                wait_docker(daemon, Path(root) / "client.sock", env)
                yield env
            finally:
                daemon.terminate()
                daemon.wait(timeout=60)


def metrics(port):
    data = check.request(f"http://127.0.0.1:{port}/metrics")[0]
    return {
        k: int(float(v))
        for k, v in (
            line.split()[:2]
            for line in data.decode().splitlines()
            if line.startswith("osiserv_")
        )
    }


def benchmark_config(config):
    for port in (5443, 5444):
        if config.count(f"listen {port} ssl;") != 1:
            raise ValueError(f"missing or duplicate listener: {port}")
    return config.replace(
        "listen 5443 ssl;",
        "listen 5443 ssl; proxy_read_timeout 300s; send_timeout 300s;",
    ).replace("listen 5444 ssl;", "listen 5444 ssl; proxy_read_timeout 300s;")


def prepare(nodes, rate, lab):
    cluster.NODES = [f"node-{i + 1:02d}" for i in range(nodes)]
    cluster.LAB = check.LAB = lab
    os.environ["UPSTREAM_BPS"] = str(rate)
    cluster.generate()
    path = lab / "compose.yaml"
    spec = json.loads(path.read_text())
    for name in cluster.NODES:
        svc = spec["services"][name]
        svc["volumes"].remove(name + ":/data")
        svc["tmpfs"] = ["/data:uid=65532,gid=65532,mode=0700,size=1600m"]
    log = lab / "traffic.log"
    log.touch()
    spec["services"]["hub"]["volumes"].append("./traffic.log:/var/log/traffic.log")
    conf = lab / "hub.conf"
    conf.write_text(
        """log_format bench '$request_method $uri $status $body_bytes_sent';
access_log /var/log/traffic.log bench;
"""
        + benchmark_config(conf.read_text())
    )
    path.write_text(json.dumps(spec))
    return ["docker", "compose", "-p", "osiserv-bench-" + lab.name, "-f", str(path)]


def traffic(lines):
    blobs = metadata = 0
    for line in lines:
        method, path, status, n = line.split()
        if method != "GET":
            continue
        if "/blobs/" in path and status in ("200", "206"):
            blobs += int(n)
        else:
            metadata += int(n)
    return blobs, metadata


def valid_source(scenario, size, upstream, registry, peer, hits):
    if size <= 0 or min(upstream, registry, peer, hits) < 0:
        return False
    return {
        "Direct": upstream >= size,
        "Cold": upstream >= size and registry >= size and peer == 0,
        "Local": not upstream and hits > 0 and not peer and not registry,
        "Peer": not upstream and peer >= size and not registry,
    }[scenario]


def checkpoint(out, engine, nodes, mib, rate, parallel, iteration):
    return (
        out / "batches" / f"{engine}-{nodes}-{mib}-{rate}-{parallel}-{iteration}.json"
    )


def commit_batch(path, rows):
    pending = path.with_suffix(".pending")
    with pending.open("w") as stream:
        json.dump(rows, stream)
        stream.flush()
        os.fsync(stream.fileno())
    pending.replace(path)


def completed(path, expected, parallel, scenarios):
    if not path.exists():
        return False
    rows = json.loads(path.read_text())
    actual = {
        (row["scenario"], row["client"])
        for row in rows
        if row["digest"] == expected
        and row["expected"] == expected
        and not row["error"]
    }
    wanted = {(scenario, i) for scenario in scenarios for i in range(parallel)}
    if actual != wanted or len(rows) != len(wanted):
        raise ValueError(f"inconsistent checkpoint: {path}")
    return True


def sample(
    engine, scenario, nodes, mib, rate, parallel, iteration, expected, size, out
):
    direct = scenario == "Direct"
    node = 1 if scenario == "Peer" else 0
    host = "127.0.0.1:" + str(15443 if direct else 15001 + node)
    name = host + ("/team/demo:v1" if direct else "/hub/team/demo:v1")
    port = 19001 + node
    # Keep one storage backend across all scenarios and rates of this profile.
    storage = (
        "overlay2" if (engine, mib, parallel) == ("docker", 500, 25) else "default"
    )
    with engine_session(engine, storage) as env:
        if not direct:
            command(
                engine,
                "login",
                "-u",
                "tester",
                "--password-stdin",
                host,
                env=env,
                secret=(cluster.LAB / "tester.password").read_text() + "\n",
            )
        before = metrics(port)
        with (cluster.LAB / "traffic.log").open() as log:
            log.seek(0, 2)
            start = time.time()
            rows = json.loads(
                subprocess.check_output(
                    [
                        ".work/bench",
                        "-engine",
                        engine,
                        "-image",
                        name,
                        "-digest",
                        expected,
                        "-parallel",
                        str(parallel),
                    ],
                    env=env,
                    timeout=930,
                )
            )
            after = metrics(port)
            upstream, meta = traffic(log.readlines())

    def change(key):
        return after.get(key, 0) - before.get(key, 0)

    peer = change('osiserv_received_bytes_total{source="peer"}')
    registry = change('osiserv_received_bytes_total{source="registry"}')
    hits = change('osiserv_cache_requests_total{result="hit"}')
    misses = change('osiserv_cache_requests_total{result="miss"}')
    valid = valid_source(scenario, size, upstream, registry, peer, hits)
    with (out / "attempts.jsonl").open("a") as stream:
        for index, row in enumerate(rows):
            if not valid and not row["error"]:
                row["error"] = "source"
            row.update(
                engine=engine,
                storage=storage,
                scenario=scenario,
                nodes=nodes,
                mib=mib,
                bps=rate,
                parallel=parallel,
                iteration=iteration,
                client=index,
                started=start,
                expected=expected,
                compressed_bytes=size,
                upstream_bytes=upstream,
                metadata_bytes=meta,
                peer_bytes=peer,
                registry_bytes=registry,
                hits=hits,
                misses=misses,
            )
            stream.write(json.dumps(row) + "\n")
    print(
        engine,
        nodes,
        mib,
        rate,
        parallel,
        scenario,
        iteration,
        round(rows[0]["seconds"], 3),
        upstream,
        peer,
        rows[0]["error"],
        flush=True,
    )
    if any(row["error"] for row in rows):
        raise RuntimeError("invalid batch; see attempts.jsonl")
    return rows


def check_stop(out):
    if (out / "STOP").exists():
        print("Paused at batch boundary. Remove STOP to resume.", flush=True)
        raise SystemExit(2)


def await_inventory():
    # A snapshot can supersede an event before Apply increments events_total.
    # Allow one full sync interval, then verify the actual transfer in sample().
    for _ in range(10):
        if metrics(19002).get("osiserv_events_total", 0) >= 2:
            return
        time.sleep(0.1)
    print("Waiting for periodic inventory sync", flush=True)
    time.sleep(31)


def selected(nodes, mib, rate, compact):
    return not compact or nodes != 5 or (mib in (10, 100) and rate == 10485760)


def run(args, out, compact=False):
    if list((out / "batches").glob("*.json")):
        report(out)
    for nodes in args.nodes:
        for rate in args.rates:
            sizes = [m for m in args.sizes if selected(nodes, m, rate, compact)]
            if not sizes:
                continue
            check_stop(out)
            lab = Path(".work") / ("trial-" + secrets.token_hex(5))
            compose = prepare(nodes, rate, lab)
            try:
                command(*compose, "up", "-d")
                check.ready(nodes)
                for mib in sizes:
                    check_stop(out)
                    expected, size = publish(mib)
                    for engine in args.engines:
                        for parallel in args.parallel:
                            if parallel > 1 and (nodes != 3 or mib not in (100, 500)):
                                continue
                            for iteration in range(
                                1,
                                1
                                + (
                                    args.repeats
                                    if parallel == 1
                                    else args.burst_repeats
                                ),
                            ):
                                scenarios = ["Direct", "Cold", "Local"] + (
                                    ["Peer"] if nodes > 1 else []
                                )
                                path = checkpoint(
                                    out, engine, nodes, mib, rate, parallel, iteration
                                )
                                if completed(path, expected, parallel, scenarios):
                                    continue
                                check_stop(out)
                                batch = []
                                command(*compose, "restart", *cluster.NODES)
                                check.ready(nodes)
                                if any(
                                    metrics(19001 + i)["osiserv_cache_bytes"]
                                    for i in range(nodes)
                                ):
                                    raise RuntimeError("unclean cache")
                                for scenario in scenarios:
                                    if scenario == "Peer":
                                        await_inventory()
                                    batch.extend(
                                        sample(
                                            engine,
                                            scenario,
                                            nodes,
                                            mib,
                                            rate,
                                            parallel,
                                            iteration,
                                            expected,
                                            size,
                                            out,
                                        )
                                    )
                                commit_batch(path, batch)
                                report(out)
                                check_stop(out)
            finally:
                # The project name and volumes belong only to this random trial.
                command(*compose, "down", "-v")


if __name__ == "__main__":
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--nodes", type=int, nargs="+", default=[1, 3, 5])
    parser.add_argument("--sizes", type=int, nargs="+", default=[10, 100, 500, 1000])
    parser.add_argument("--rates", type=int, nargs="+", default=[0, 10485760])
    parser.add_argument(
        "--engines",
        choices=["docker", "podman"],
        nargs="+",
        default=["docker", "podman"],
    )
    parser.add_argument("--parallel", type=int, nargs="+", default=[1, 5, 10, 25])
    parser.add_argument("--repeats", type=int, default=10)
    parser.add_argument("--burst-repeats", type=int, default=1)
    parser.add_argument("--compact", action="store_true", help="limit five-node trials")
    parser.add_argument(
        "--only-five", action="store_true", help="resume five-node trials only"
    )
    args = parser.parse_args()
    if args.repeats < 1 or args.burst_repeats < 1:
        parser.error("repeats must be positive")
    client_fs = command("stat", "-f", "-c", "%T", tempfile.gettempdir())
    compact = vars(args).pop("compact")
    only_five = vars(args).pop("only_five")
    args.out.mkdir(parents=True, exist_ok=True)
    (args.out / "batches").mkdir(exist_ok=True)
    previous = args.out / "environment.json"
    if previous.exists():
        config = json.loads(previous.read_text())
        config["parameters"].setdefault("burst_repeats", 1)
        if config.get("client_filesystem", config["filesystem"]) != client_fs:
            raise ValueError("use a new directory for changed client storage")
        if config["parameters"] != json.loads(json.dumps(vars(args), default=str)):
            raise ValueError("use a new directory for changed parameters")
        if only_five:
            if 5 not in args.nodes:
                parser.error("five nodes were not configured")
            args.nodes = [5]
        run(args, args.out, compact)
        sys.exit(0)
    if only_five:
        parser.error("--only-five requires a previous run")
    (args.out / "environment.json").write_text(
        json.dumps(
            {
                "host": platform.platform(),
                "client_filesystem": client_fs,
                "filesystem": command(
                    "stat", "-f", "-c", "%T", str(cluster.LAB.parent)
                ),
                "cpu_model": next(
                    (
                        line.split(":", 1)[1].strip()
                        for line in Path("/proc/cpuinfo").read_text().splitlines()
                        if line.startswith("model name")
                    ),
                    platform.processor(),
                ),
                "cas": "tmpfs per node",
                "pull_timeout_seconds": 900,
                "cpu": platform.processor(),
                "logical": os.cpu_count(),
                "memory": Path("/proc/meminfo").read_text().splitlines()[0],
                "docker": command(
                    "docker", "version", "--format", "{{.Server.Version}}"
                ),
                "podman": command("podman", "--version"),
                "tls": True,
                "parameters": vars(args),
            },
            default=str,
            indent=2,
        )
    )
    run(args, args.out, compact)
