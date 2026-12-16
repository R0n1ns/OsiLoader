import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from subprocess import TimeoutExpired

from matrix import (
    traffic,
    checkpoint,
    commit_batch,
    completed,
    benchmark_config,
    check_stop,
    wait_docker,
    selected,
    await_inventory,
)
from bench_report import summarize, report
from audit_matrix import audit, plan, verify_repeats


class MatrixTest(unittest.TestCase):
    def test_controlled_repeats(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root)
            repeat = out / "docker"
            env = dict(
                docker="1",
                podman="2",
                cpu_model="test",
                cas="tmpfs",
                tls=True,
                pull_timeout_seconds=900,
                client_filesystem="tmpfs",
            )
            for directory in (out, repeat):
                (directory / "batches").mkdir(parents=True)
                (directory / "environment.json").write_text(json.dumps(env))
            key = ("docker", 3, 100, 10485760, 5)
            profile = dict(engine="docker", nodes=3, mib=100, bps=10485760, parallel=5)

            def verify():
                return verify_repeats(out, repeat, profile)

            for i in range(1, 4):
                rows = [
                    dict(
                        **profile,
                        iteration=i,
                        scenario=s,
                        client=k,
                        digest="d",
                        expected="d",
                        error="",
                        compressed_bytes=10,
                        upstream_bytes=10 if s in ("Direct", "Cold") else 0,
                        peer_bytes=10 if s == "Peer" else 0,
                        registry_bytes=10 if s == "Cold" else 0,
                        hits=int(s == "Local"),
                        misses=0,
                        storage="default",
                        seconds=2 if s == "Direct" else 1,
                    )
                    for s in ("Direct", "Cold", "Local", "Peer")
                    for k in range(5)
                ]
                if i == 1:
                    commit_batch(checkpoint(out, *key, i), rows)
                path = checkpoint(repeat, *key, i)
                commit_batch(path, rows)
                if i < 3:
                    with self.assertRaises(ValueError):
                        verify()
            self.assertEqual(verify(), [(2, 1)] * 3)
            for change in (
                dict(storage="other"),
                dict(digest="bad"),
                dict(upstream_bytes=1),
            ):
                commit_batch(path, rows[:-1] + [dict(rows[-1], **change)])
                with self.assertRaises(ValueError):
                    verify()
            commit_batch(path, [dict(r, seconds=2) for r in rows])
            with self.assertRaisesRegex(ValueError, "acceleration"):
                verify()

    @patch("matrix.time.sleep")
    @patch("matrix.metrics")
    def test_inventory_sync(self, metrics, sleep):
        metrics.return_value = {"osiserv_events_total": 2}
        await_inventory()
        sleep.assert_not_called()
        metrics.return_value = {"osiserv_events_total": 1}
        await_inventory()
        sleep.assert_called_with(31)

    @patch("matrix.subprocess.run")
    def test_wait_docker(self, run):
        daemon = Mock()
        daemon.poll.return_value = None
        run.side_effect = [TimeoutExpired("docker", 15), Mock(returncode=0)]
        wait_docker(daemon, Path(__file__), {})
        self.assertEqual(run.call_count, 2)
        with self.assertRaisesRegex(RuntimeError, "not ready"):
            wait_docker(daemon, Path(__file__), {}, timeout=0)
        daemon.poll.return_value = 1
        with self.assertRaisesRegex(RuntimeError, "stopped"):
            wait_docker(daemon, Path(__file__), {})

    def test_stop_preserves_checkpoint(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root)
            (out / "batches").mkdir()
            path = checkpoint(out, "docker", 1, 10, 0, 1, 1)
            rows = [
                dict(scenario="Direct", client=0, digest="d", expected="d", error="")
            ]
            commit_batch(path, rows)
            marker = out / "STOP"
            marker.touch()
            with self.assertRaises(SystemExit) as exc:
                check_stop(out)
            self.assertEqual(exc.exception.code, 2)
            marker.unlink()
            check_stop(out)
            self.assertTrue(completed(path, "d", 1, ["Direct"]))

    def test_listener_timeouts(self):
        pull, seed = benchmark_config("listen 5443 ssl;\nlisten 5444 ssl;").splitlines()
        self.assertIn("send_timeout 300s;", pull)
        self.assertIn("proxy_read_timeout 300s;", pull)
        self.assertIn("proxy_read_timeout 300s;", seed)
        with self.assertRaises(ValueError):
            benchmark_config("listen 5444 ssl;")

    def test_matrix_totals(self):
        cases = set(plan())
        self.assertEqual(len(cases), 504)
        self.assertEqual(sum(c[4] * (3 + (c[1] > 1)) for c in cases), 3040)
        compact = {c for c in cases if selected(c[1], c[2], c[3], True)}
        self.assertEqual(len(compact), 384)
        self.assertEqual(sum(c[4] * (3 + (c[1] > 1)) for c in compact), 2560)
        self.assertEqual(
            {(c[2], c[3]) for c in compact if c[1] == 5},
            {(10, 10485760), (100, 10485760)},
        )
        self.assertTrue(all(c in compact for c in cases if c[1] in (1, 3)))

    def test_audit(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root)
            (out / "batches").mkdir()
            case = ("docker", 3, 100, 10485760, 5, 1)
            path = checkpoint(out, *case)
            rows = [
                dict(
                    engine="docker",
                    nodes=3,
                    mib=100,
                    bps=10485760,
                    parallel=5,
                    iteration=1,
                    scenario=s,
                    client=i,
                    expected="d",
                    digest="d",
                    error="",
                    hits=int(s == "Local"),
                    misses=0,
                    compressed_bytes=1,
                    upstream_bytes=int(s in ("Direct", "Cold")),
                    registry_bytes=int(s == "Cold"),
                    peer_bytes=int(s == "Peer"),
                    seconds=2 if s == "Direct" else 1,
                )
                for s in ("Direct", "Cold", "Local", "Peer")
                for i in range(5)
            ]
            commit_batch(path, rows)
            count, missing, slow = audit(out)
            self.assertEqual((count, len(missing), slow), (20, 503, []))
            self.assertEqual(len(audit(out, compact=True)[1]), 383)
            for row in rows:
                row["seconds"] = 1
            commit_batch(path, rows)
            self.assertEqual(len(audit(out)[2]), 1)
            rows[0]["storage"] = "overlay2"
            commit_batch(path, rows)
            with self.assertRaisesRegex(ValueError, "storage"):
                audit(out)
            del rows[0]["storage"]
            rows[0]["iteration"] = 2
            commit_batch(path, rows)
            with self.assertRaises(ValueError):
                audit(out)

    def test_resume(self):
        with tempfile.TemporaryDirectory() as root:
            out = Path(root)
            (out / "batches").mkdir()
            path = checkpoint(out, "docker", 3, 10, 0, 1, 1)
            scenarios = ["Direct", "Cold", "Local", "Peer"]
            rows = [
                dict(scenario=s, client=0, digest="d", expected="d", error="")
                for s in scenarios
            ]
            path.with_suffix(".pending").write_text("[")
            self.assertFalse(completed(path, "d", 1, scenarios))
            commit_batch(path, rows)
            self.assertTrue(completed(path, "d", 1, scenarios))
            with self.assertRaises(ValueError):
                completed(path, "other", 1, scenarios)
            commit_batch(path, rows[:-1])
            with self.assertRaises(ValueError):
                completed(path, "d", 1, scenarios)

    def test_journal(self):
        self.assertEqual(
            traffic(
                [
                    "GET /v2/app/blobs/sha256:x 200 15",
                    "HEAD /v2/app/blobs/sha256:x 200 0",
                    "GET /v2/app/manifests/v1 200 3",
                    "GET /v2/app/blobs/sha256:x 206 4",
                ]
            ),
            (19, 3),
        )

    def test_summary(self):
        base = dict(
            engine="docker",
            nodes=3,
            mib=10,
            bps=0,
            parallel=1,
            error="",
            digest="d",
            expected="d",
            hits=0,
            misses=0,
            upstream_bytes=10,
            seconds=4,
            scenario="Direct",
        )
        rows = [
            base,
            dict(base, seconds=6),
            dict(base, error="pull"),
            dict(base, digest="wrong"),
            dict(base, seconds=2, scenario="Peer", upstream_bytes=0, misses=1),
        ]
        direct, peer = summarize(rows)
        self.assertEqual(direct["median"], 5)
        self.assertEqual(direct["p95"], 6)
        self.assertEqual(direct["error_rate"], 0.5)
        self.assertIsNone(direct["hit_rate"])
        self.assertEqual(peer["hit_rate"], 0)
        self.assertEqual(peer["speedup"], 2.5)
        self.assertEqual(peer["saved_percent"], 100)
        self.assertIsNone(summarize(rows[-1:])[0]["speedup"])
        with tempfile.TemporaryDirectory() as root:
            out = Path(root)
            (out / "samples.jsonl").write_text(
                "".join(json.dumps(r) + "\n" for r in rows)
            )
            report(out)
            self.assertEqual(
                json.loads((out / "summary.json").read_text()), [direct, peer]
            )
            self.assertTrue((out / "samples.csv").exists())
            self.assertIn("Peer", (out / "charts.html").read_text(encoding="utf-8"))
