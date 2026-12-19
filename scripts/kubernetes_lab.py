"""Verify containerd CRI and Kubernetes on a disposable three-worker kind cluster."""

import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import subprocess
import tempfile
import time
import tomllib
import urllib.error

import bcrypt
from cryptography.hazmat.primitives import serialization

from check_cluster import digest, fixture, request, seed
from cluster import issue

ENDPOINT = "127.0.0.1:15000"
CERTS_DIR = "/etc/containerd/certs.d"
HOSTS = CERTS_DIR + "/" + ENDPOINT
ADMIN = "http://127.0.0.1:19090"
PEER_PORT = 17443
GOSSIP_PORT = 17946
OUTPUT = "osiServ pull successful"


def run(*args, data=None, check=True, timeout=120):
    try:
        result = subprocess.run(args, input=data, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{args[0]} timed out") from None
    if check and result.returncode:
        raise RuntimeError(
            f"{args[0]} returned {result.returncode}: {result.stderr.decode(errors='replace').strip()}"
        )
    return result


def eventually(description, condition, timeout=120):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if result := condition():
            return result
        time.sleep(1)
    raise RuntimeError(f"timed out waiting for {description}")


def expect(condition, message):
    if not condition:
        raise RuntimeError(message)


def encoded(data):
    return base64.b64encode(data).decode()


def certificate(pair):
    return pair[0].public_bytes(serialization.Encoding.PEM)


def private_key(pair):
    return pair[1].private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def hosts_toml():
    url = f"https://{ENDPOINT}"
    return (
        f'server = "{url}"\n[host."{url}"]\n'
        f'  capabilities = ["pull", "resolve"]\n  ca = "{HOSTS}/ca.crt"\n'
    ).encode()


def proxy_config(name, addresses, registry):
    ip = addresses[name]
    neighbors = {key: value for key, value in addresses.items() if key != name}
    return {
        "node": {"id": name},
        "shutdown_timeout": "10s",
        "admin": {"listen": "127.0.0.1:19090"},
        "gossip": {
            "bind": f"{ip}:{GOSSIP_PORT}",
            "secret_file": "/config/gossip",
            "seeds": [f"{addr}:{GOSSIP_PORT}" for addr in neighbors.values()],
        },
        "peer": {
            "listen": f"{ip}:{PEER_PORT}",
            "ca_file": "/config/peer-ca.crt",
            "cert_file": "/config/peer.crt",
            "key_file": "/config/peer.key",
            "nodes": {key: f"{addr}:{PEER_PORT}" for key, addr in neighbors.items()},
        },
        "proxy": {
            "listen": ENDPOINT,
            "storage": "/data",
            "quota_bytes": 1 << 30,
            "users_file": "/config/users",
            "acl_file": "/config/acl",
            "cert_file": "/config/server.crt",
            "key_file": "/config/server.key",
            "registries": {
                "corp": {
                    "endpoint": f"https://{registry}:5000",
                    "ca_file": "/config/upstream-ca.crt",
                    "credentials_file": "/config/reader.json",
                }
            },
        },
    }


def deployment(name, worker, image, disk):
    labels = {"app": name}
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {"name": name},
        "spec": {
            "replicas": 1,
            "strategy": {"type": "Recreate"},
            "selector": {"matchLabels": labels},
            "template": {
                "metadata": {"labels": labels},
                "spec": {
                    "hostNetwork": True,
                    "dnsPolicy": "Default",
                    "automountServiceAccountToken": False,
                    "nodeSelector": {"kubernetes.io/hostname": worker},
                    "securityContext": {
                        "runAsNonRoot": True,
                        "runAsUser": 65532,
                        "runAsGroup": 65532,
                        "seccompProfile": {"type": "RuntimeDefault"},
                    },
                    "containers": [
                        {
                            "name": "cache",
                            "image": image,
                            "imagePullPolicy": "Never",
                            "securityContext": {
                                "allowPrivilegeEscalation": False,
                                "readOnlyRootFilesystem": True,
                                "capabilities": {"drop": ["ALL"]},
                            },
                            "readinessProbe": {
                                "httpGet": {
                                    "host": "127.0.0.1",
                                    "port": 19090,
                                    "path": "/readyz",
                                },
                                "periodSeconds": 2,
                            },
                            "volumeMounts": [
                                {
                                    "name": "config",
                                    "mountPath": "/config",
                                    "readOnly": True,
                                },
                                {"name": "cache", "mountPath": "/data"},
                            ],
                        }
                    ],
                    "volumes": [
                        {"name": "config", "secret": {"secretName": name}},
                        {
                            "name": "cache",
                            "hostPath": {"path": disk, "type": "Directory"},
                        },
                    ],
                },
            },
        },
    }


class Lab:
    def __init__(self, args, folder):
        self.args = args
        self.folder = folder
        self.namespace = "osiserv-" + secrets.token_hex(4)
        self.disk = "/var/lib/" + self.namespace
        self.registry = self.namespace + "-registry"
        self.kubectl = (
            "kubectl",
            "--kubeconfig",
            args.kubeconfig,
            "--context",
            "kind-" + args.cluster,
        )
        self.workers = {}
        self.hosts_owned = []
        self.certs_dirs_owned = []
        self.disks_owned = []
        self.namespace_owned = False
        self.registry_owned = False
        self.worker_to_restore = None
        self.password = secrets.token_hex(18)

    def k(self, *args, **kwargs):
        return run(*self.kubectl, "-n", self.namespace, *args, **kwargs)

    def exec(self, name, *args, **kwargs):
        return run("docker", "exec", "-i", self.workers[name], *args, **kwargs)

    def apply(self, obj):
        self.k("apply", "-f", "-", data=json.dumps(obj).encode())

    def secret(self, name, files, kind="Opaque"):
        self.apply(
            {
                "apiVersion": "v1",
                "kind": "Secret",
                "metadata": {"name": name},
                "type": kind,
                "data": {key: encoded(value) for key, value in files.items()},
            }
        )

    def nodes(self):
        kind_nodes = set(
            run("kind", "get", "nodes", "--name", self.args.cluster)
            .stdout.decode()
            .split()
        )
        nodes = json.loads(self.k("get", "nodes", "-o", "json").stdout)["items"]
        expect(
            kind_nodes == {node["metadata"]["name"] for node in nodes},
            "kubeconfig does not match the kind cluster",
        )
        workers = [
            node
            for node in nodes
            if "node-role.kubernetes.io/control-plane" not in node["metadata"]["labels"]
        ]
        expect(len(workers) == 3, "the lab requires exactly three kind workers")
        addresses = {}
        for i, node in enumerate(
            sorted(workers, key=lambda n: n["metadata"]["name"]), 1
        ):
            name = f"cache-{i}"
            self.workers[name] = node["metadata"]["name"]
            addresses[name] = next(
                a["address"]
                for a in node["status"]["addresses"]
                if a["type"] == "InternalIP"
            )
            info = node["status"]["nodeInfo"]
            expect(
                info["containerRuntimeVersion"].startswith("containerd://2."),
                "containerd 2.x required",
            )
            expect(
                info["architecture"] == self.args.arch,
                "fixture architecture differs from worker",
            )
            self.exec(name, "crictl", "version")
            runtime = tomllib.loads(
                self.exec(name, "containerd", "config", "dump").stdout.decode()
            )
            config = runtime["plugins"]["io.containerd.cri.v1.images"]["registry"]
            expect(
                config["config_path"] == CERTS_DIR,
                "containerd registry config_path is not set",
            )
            print(
                f'{name} {info["kubeletVersion"]} {info["containerRuntimeVersion"]}',
                flush=True,
            )
        return addresses

    def registry_fixture(self, upstream_ca, objects, manifest):
        tls = issue(self.registry, upstream_ca, [self.registry, "localhost"])
        reader, writer = secrets.token_hex(18), secrets.token_hex(18)
        files = {
            "server.crt": certificate(tls),
            "server.key": private_key(tls),
            "users": b"\n".join(
                user.encode()
                + b":"
                + bcrypt.hashpw(password.encode(), bcrypt.gensalt())
                for user, password in {"reader": reader, "writer": writer}.items()
            )
            + b"\n",
        }
        run(
            "docker",
            "create",
            "--name",
            self.registry,
            "--network",
            "kind",
            "-p",
            "127.0.0.1::5000",
            "-e",
            "REGISTRY_HTTP_TLS_CERTIFICATE=/lab/server.crt",
            "-e",
            "REGISTRY_HTTP_TLS_KEY=/lab/server.key",
            "-e",
            "REGISTRY_AUTH=htpasswd",
            "-e",
            "REGISTRY_AUTH_HTPASSWD_REALM=osiserv-lab",
            "-e",
            "REGISTRY_AUTH_HTPASSWD_PATH=/lab/users",
            "-e",
            "REGISTRY_HTTP_RELATIVEURLS=true",
            "registry:2",
        )
        self.registry_owned = True
        source = self.folder / "registry"
        source.mkdir()
        for name, value in files.items():
            (source / name).write_bytes(value)
        run("docker", "cp", str(source), self.registry + ":/lab")
        run("docker", "start", self.registry)
        port = run("docker", "port", self.registry, "5000/tcp").stdout.decode().strip()
        (self.folder / "ca.crt").write_bytes(certificate(upstream_ca))
        (self.folder / "writer.password").write_text(writer, encoding="utf-8")
        uri = f"https://{port}/v2/"

        def healthy():
            try:
                request(uri, expected=401, timeout=3, lab=self.folder)
                return True
            except urllib.error.URLError:
                return False

        eventually("the HTTPS fixture", healthy)
        for repo in ["team/demo", "denied/demo"]:
            seed(uri + repo, objects, manifest, lab=self.folder)
        return json.dumps({"username": "reader", "password": reader}).encode()

    def deploy(self, objects, manifest):
        addresses = self.nodes()
        run(
            "kind",
            "load",
            "docker-image",
            self.args.image,
            "--name",
            self.args.cluster,
            timeout=240,
        )
        proxy_ca, peer_ca, upstream_ca = [
            issue(label) for label in ["proxy CA", "peer CA", "upstream CA"]
        ]
        reader = self.registry_fixture(upstream_ca, objects, manifest)
        self.k("create", "namespace", self.namespace)
        self.namespace_owned = True
        self.secret(
            "pull",
            {
                ".dockerconfigjson": json.dumps(
                    {
                        "auths": {
                            ENDPOINT: {
                                "auth": encoded(("tester:" + self.password).encode())
                            }
                        }
                    }
                ).encode()
            },
            "kubernetes.io/dockerconfigjson",
        )
        gossip = encoded(secrets.token_bytes(32)).encode()
        users = (
            b"tester:"
            + bcrypt.hashpw(self.password.encode(), bcrypt.gensalt(rounds=10))
            + b"\n"
        )
        for name, worker in self.workers.items():
            server = issue(name, proxy_ca, ["localhost"])
            peer = issue(name, peer_ca, [name], client=True)
            if (
                self.exec(name, "test", "!", "-e", CERTS_DIR, check=False).returncode
                == 0
            ):
                self.exec(name, "mkdir", CERTS_DIR)
                self.certs_dirs_owned.append(name)
            self.exec(name, "mkdir", HOSTS)
            self.hosts_owned.append(name)
            self.write(name, HOSTS + "/hosts.toml", hosts_toml())
            self.write(name, HOSTS + "/ca.crt", certificate(proxy_ca))
            self.exec(
                name,
                "install",
                "-d",
                "-m",
                "0700",
                "-o",
                "65532",
                "-g",
                "65532",
                self.disk,
            )
            self.disks_owned.append(name)
            self.secret(
                name,
                {
                    "node.json": json.dumps(
                        proxy_config(name, addresses, self.registry)
                    ).encode(),
                    "gossip": gossip,
                    "users": users,
                    "acl": b"users: {tester: {pull: ['corp/team/*']}}",
                    "server.crt": certificate(server),
                    "server.key": private_key(server),
                    "peer.crt": certificate(peer),
                    "peer.key": private_key(peer),
                    "peer-ca.crt": certificate(peer_ca),
                    "upstream-ca.crt": certificate(upstream_ca),
                    "reader.json": reader,
                },
            )
            self.apply(deployment(name, worker, self.args.image, self.disk))
        for name in self.workers:
            self.k("rollout", "status", f"deployment/{name}", "--timeout=110s")
        self.members(3, self.workers)
        return certificate(proxy_ca), certificate(upstream_ca)

    def write(self, name, path, data):
        self.exec(name, "sh", "-c", 'cat > "$1"', "sh", path, data=data)

    def metrics(self, name):
        body = self.exec(
            name, "curl", "-fsS", "--max-time", "3", ADMIN + "/metrics"
        ).stdout.decode()
        return {
            key: float(value)
            for key, value in (
                line.rsplit(" ", 1)
                for line in body.splitlines()
                if not line.startswith("#")
            )
        }

    def members(self, count, names):
        eventually(
            f"{count} visible cache members",
            lambda: all(
                self.metrics(name)["osiserv_members"] == count for name in names
            ),
        )

    def pull(self, name, ref, error=None):
        result = self.exec(
            name,
            "crictl",
            "pull",
            "--creds",
            "tester:" + self.password,
            ref,
            check=False,
        )
        if error is None:
            expect(
                result.returncode == 0,
                "CRI pull failed: " + result.stderr.decode(errors="replace"),
            )
            self.image(name, ref)
        else:
            expect(
                result.returncode and error in result.stderr.decode(errors="replace"),
                f"CRI did not report {error}: "
                + result.stderr.decode(errors="replace"),
            )
            expect(
                self.exec(name, "crictl", "inspecti", ref, check=False).returncode,
                "rejected image exists in CRI",
            )

    def image(self, node, ref):
        status = json.loads(self.exec(node, "crictl", "inspecti", ref).stdout)["status"]
        expect(
            ref in status["repoDigests"], "CRI reported a different repository digest"
        )
        return status["id"]

    def blob(self, node, key, *, head=False):
        authorization = f'user = "tester:{self.password}"\n'
        return self.exec(
            node,
            "curl",
            "-fsS",
            "--max-time",
            "20",
            "--config",
            "-",
            "--cacert",
            HOSTS + "/ca.crt",
            *(["--head"] if head else []),
            f"https://{ENDPOINT}/v2/corp/team/demo/blobs/{key}",
            data=authorization.encode(),
        ).stdout

    def pod(self, node, name, ref):
        self.apply(
            {
                "apiVersion": "v1",
                "kind": "Pod",
                "metadata": {"name": name},
                "spec": {
                    "restartPolicy": "Never",
                    "automountServiceAccountToken": False,
                    "nodeSelector": {"kubernetes.io/hostname": self.workers[node]},
                    "imagePullSecrets": [{"name": "pull"}],
                    "containers": [
                        {"name": "hello", "image": ref, "imagePullPolicy": "Always"}
                    ],
                },
            }
        )
        self.k(
            "wait",
            f"pod/{name}",
            "--for=jsonpath={.status.phase}=Succeeded",
            "--timeout=110s",
        )
        pod = json.loads(self.k("get", "pod", name, "-o", "json").stdout)
        expect(
            pod["spec"]["nodeName"] == self.workers[node], "Pod ran on the wrong worker"
        )
        image_id = pod["status"]["containerStatuses"][0]["imageID"]
        expect(
            any(
                image_id.endswith(suffix)
                for suffix in [ref.partition("@")[2], self.image(node, ref)]
            ),
            "Pod reported a different image",
        )
        expect(
            self.k("logs", name).stdout.decode().strip() == OUTPUT,
            "Pod did not run the fixture",
        )
        print(f"Pod {name} Succeeded on {self.workers[node]} {ref}", flush=True)

    def verify(self, objects, manifest):
        ref = f"{ENDPOINT}/corp/team/demo@{digest(manifest)}"
        denied = f"{ENDPOINT}/corp/denied/demo@{digest(manifest)}"
        expected = sum(map(len, objects.values()))
        registry = 'osiserv_received_bytes_total{source="registry"}'
        peer = 'osiserv_received_bytes_total{source="peer"}'
        sent = 'osiserv_sent_bytes_total{destination="peer"}'
        ca, wrong_ca = self.deploy(objects, manifest)
        a, b, c = self.workers
        self.write(c, HOSTS + "/ca.crt", wrong_ca)
        self.pull(c, ref, "certificate signed by unknown authority")
        self.write(c, HOSTS + "/ca.crt", ca)
        self.pull(c, denied, "403 Forbidden")
        print("wrong CA and denied repository rejected by CRI", flush=True)
        self.pull(a, ref)
        expect(
            self.metrics(a)[registry] == expected,
            "cold CRI pull did not account for all upstream bytes",
        )
        print(f"CRI {ref} cold registry={expected}", flush=True)
        eventually(
            "the first owner's gossip on the second worker",
            lambda: self.metrics(b)["osiserv_events_total"] >= len(objects),
        )
        self.pod(b, "peer-pull", ref)
        expect(
            self.metrics(b)[peer] == expected
            and self.metrics(b)[registry] == 0
            and self.metrics(a)[sent] == expected,
            "second worker did not pull all bytes from first peer",
        )
        print(f"second worker peer={expected} registry=0", flush=True)

        old = json.loads(self.k("get", "pods", "-l", f"app={a}", "-o", "json").stdout)[
            "items"
        ][0]
        self.worker_to_restore = self.workers[a]
        run("docker", "kill", self.worker_to_restore)
        self.members(2, (b, c))
        eventually(
            "the failed worker to leave Ready",
            lambda: self.k(
                "get",
                "node",
                self.workers[a],
                '-o=jsonpath={.status.conditions[?(@.type=="Ready")].status}',
            ).stdout.strip()
            != b"True",
        )
        self.pod(c, "pull-after-loss", ref)
        expect(
            self.metrics(c)[peer] == expected
            and self.metrics(c)[registry] == 0
            and self.metrics(b)[sent] == expected,
            "third worker did not use the surviving peer",
        )
        print(
            f"after stopping worker {self.workers[a]}: surviving peer={expected} registry=0",
            flush=True,
        )

        run("docker", "start", self.worker_to_restore)
        self.worker_to_restore = None
        self.k(
            "wait", f"node/{self.workers[a]}", "--for=condition=Ready", "--timeout=110s"
        )
        eventually(
            "the restarted proxy to become ready",
            lambda: self.exec(
                a,
                "curl",
                "-fsS",
                "--max-time",
                "3",
                ADMIN + "/readyz",
                check=False,
            ).returncode
            == 0,
        )
        # A crash invalidates offline authorization proofs. Reconfirm them while
        # the source is available, then exercise a separate graceful recreation.
        for key in objects:
            self.blob(a, key, head=True)
        self.k("scale", f"deployment/{a}", "--replicas=0")
        eventually(
            "the old cache Pod to disappear",
            lambda: not self.k(
                "get",
                "pods",
                "-l",
                f"app={a}",
                "-o",
                "name",
            ).stdout.strip(),
        )

        for key in objects:
            hex_digest = key.partition(":")[2]
            output = self.exec(
                a,
                "sha256sum",
                f"{self.disk}/blobs/sha256/{hex_digest[:2]}/{hex_digest}",
            ).stdout
            expect(
                output.decode().split()[0] == hex_digest,
                "digest differs on the persisted volume",
            )
        run("docker", "stop", self.registry)
        self.k("scale", f"deployment/{a}", "--replicas=1")
        self.k("rollout", "status", f"deployment/{a}", "--timeout=110s")
        self.members(3, self.workers)
        new = json.loads(self.k("get", "pods", "-l", f"app={a}", "-o", "json").stdout)[
            "items"
        ][0]
        expect(
            old["metadata"]["uid"] != new["metadata"]["uid"],
            "cache Pod was not recreated",
        )
        for key in objects:
            expect(
                digest(self.blob(a, key)) == key,
                "recreated cache did not serve persistent verified data",
            )
        metrics = self.metrics(a)
        expect(
            metrics[peer] == metrics[registry] == 0
            and metrics['osiserv_cache_requests_total{result="hit"}'] == len(objects),
            "recreated cache did not use the volume with upstream stopped",
        )
        print(
            f"{a} recreated, membership=3, persistent bytes={expected}, received=0",
            flush=True,
        )

    def close(self):
        errors = []

        def cleanup(action, *args, **kwargs):
            try:
                action(*args, **kwargs)
            except (OSError, RuntimeError, subprocess.SubprocessError) as error:
                errors.append(error)

        if self.worker_to_restore:
            cleanup(run, "docker", "start", self.worker_to_restore)
        if self.namespace_owned:
            cleanup(
                self.k,
                "delete",
                "namespace",
                self.namespace,
                "--wait=true",
                "--timeout=100s",
            )
        for name in self.hosts_owned:
            cleanup(
                self.exec,
                name,
                "rm",
                "-f",
                "--",
                HOSTS + "/hosts.toml",
                HOSTS + "/ca.crt",
            )
            cleanup(self.exec, name, "rmdir", HOSTS)
            cleanup(self.exec, name, "test", "!", "-e", HOSTS)
        for name in self.certs_dirs_owned:
            cleanup(self.exec, name, "rmdir", CERTS_DIR)
        for name in self.disks_owned:
            cleanup(
                self.exec,
                name,
                "sh",
                "-ec",
                'test "$(realpath "$1")" = "$1"; rm -rf -- "$1"; test ! -e "$1"',
                "sh",
                self.disk,
            )
        if self.registry_owned:
            cleanup(run, "docker", "rm", "-fv", self.registry)
        if errors:
            raise ExceptionGroup("failed to clean up Kubernetes lab resources", errors)
        print(
            "lab namespace, runtime trust, cache volumes and upstream removed",
            flush=True,
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cluster", required=True, help="name of a dedicated three-worker kind cluster"
    )
    parser.add_argument(
        "--kubeconfig", required=True, help="isolated kubeconfig for the kind cluster"
    )
    parser.add_argument("--image", default="osiserv:lab")
    parser.add_argument("--hello", type=Path, default=Path(".work/hello"))
    parser.add_argument("--arch", choices=("amd64", "arm64"), default="amd64")
    args = parser.parse_args()
    os.umask(0o077)
    objects, manifest = fixture(args.hello.read_bytes(), args.arch)
    with tempfile.TemporaryDirectory(prefix="osiserv-kube-") as directory:
        lab = Lab(args, Path(directory))
        try:
            lab.verify(objects, manifest)
        finally:
            lab.close()


if __name__ == "__main__":
    main()
