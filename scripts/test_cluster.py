import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import cluster
from check_cluster import fixture, digest


class LabTests(unittest.TestCase):
    def test_isolation(self):
        with tempfile.TemporaryDirectory() as root:
            lab = Path(root) / "lab"
            with patch.object(cluster, "LAB", lab):
                cluster.generate()
                secret = (lab / "robot.password").read_text()
                self.assertEqual(lab.stat().st_mode & 0o077, 0)
                data = (lab / "compose.yaml").read_text()
                self.assertNotIn(secret, data)
                services = json.loads(data)["services"]
                for node in cluster.NODES:
                    volumes = services[node]["volumes"]
                    self.assertIn(node + ":/data", volumes)
                    self.assertFalse(any("writer" in v for v in volumes))
                    for port in services[node]["ports"]:
                        self.assertTrue(port.startswith("127.0.0.1:"))
                for alias in cluster.ALIASES:
                    self.assertNotIn("ports", services[alias + "-store"])
                cluster.generate()
                self.assertEqual((lab / "robot.password").read_text(), secret)
                lab.chmod(0o755)
                with self.assertRaises(PermissionError):
                    cluster.generate()

    def test_fixture(self):
        objects, manifest = fixture(b"demo")
        self.assertEqual((objects, manifest), fixture(b"demo"))
        for key, body in objects.items():
            self.assertEqual(digest(body), key)
            self.assertIn(key.encode(), manifest)

    def test_invalid_settings(self):
        with patch.object(cluster, "NODES", []):
            with self.assertRaises(ValueError):
                cluster.generate()
        with patch.dict("os.environ", UPSTREAM_BPS="-1"):
            with self.assertRaises(ValueError):
                cluster.generate()
