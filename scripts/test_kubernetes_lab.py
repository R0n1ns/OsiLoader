import subprocess
import tempfile
import tomllib
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from kubernetes_lab import (
    ENDPOINT,
    HOSTS,
    Lab,
    deployment,
    hosts_toml,
    proxy_config,
    run,
)


class KubernetesLabTest(unittest.TestCase):
    def test_namespace_uses_only_verified_local_https(self):
        config = tomllib.loads(hosts_toml().decode())
        url = f"https://{ENDPOINT}"
        self.assertEqual(
            config,
            {
                "server": url,
                "host": {
                    url: {"ca": HOSTS + "/ca.crt", "capabilities": ["pull", "resolve"]}
                },
            },
        )

    def test_cache_identity_and_volume_follow_worker(self):
        addresses = {
            "cache-1": "172.20.0.4",
            "cache-2": "172.20.0.5",
            "cache-3": "172.20.0.6",
        }
        cfg = proxy_config("cache-2", addresses, "registry")
        self.assertEqual(cfg["proxy"]["listen"], ENDPOINT)
        self.assertEqual(cfg["admin"]["listen"], "127.0.0.1:19090")
        self.assertEqual(cfg["node"]["id"], "cache-2")
        self.assertEqual(set(cfg["peer"]["nodes"]), {"cache-1", "cache-3"})
        self.assertEqual(cfg["peer"]["listen"], "172.20.0.5:17443")
        resource = deployment(
            "cache-2", "kind-worker2", "osiserv:lab", "/var/lib/cache-test"
        )
        spec = resource["spec"]["template"]["spec"]
        self.assertTrue(spec["hostNetwork"])
        self.assertFalse(spec["automountServiceAccountToken"])
        self.assertEqual(
            spec["nodeSelector"], {"kubernetes.io/hostname": "kind-worker2"}
        )
        self.assertEqual(resource["spec"]["strategy"]["type"], "Recreate")
        self.assertEqual(spec["volumes"][0]["secret"]["secretName"], "cache-2")
        self.assertEqual(spec["volumes"][1]["hostPath"]["path"], "/var/lib/cache-test")

    def test_unowned_paths_are_not_removed(self):
        with tempfile.TemporaryDirectory() as work:
            lab = Lab(SimpleNamespace(kubeconfig="lab.conf", cluster="lab"), Path(work))
            lab.workers = {"cache-1": "worker", "cache-2": "other"}
            lab.hosts_owned = ["cache-1"]
            with patch.object(lab, "exec") as command, patch.object(
                lab, "k"
            ) as kubectl:
                lab.close()
            self.assertTrue(
                all(call.args[0] == "cache-1" for call in command.call_args_list)
            )
            kubectl.assert_not_called()

    def test_timeout_does_not_log_command_credentials(self):
        with patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired(["secret"], 1)
        ):
            with self.assertRaisesRegex(RuntimeError, "^docker timed out$"):
                run("docker", "secret")
