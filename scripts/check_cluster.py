"""Check the lab via verified HTTPS and optionally run both container engines."""

import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import ssl
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from cluster import LAB, ALIASES


def digest(body):
    return "sha256:" + hashlib.sha256(body).hexdigest()


def fixture(binary, architecture=None):
    layer = io.BytesIO()
    with tarfile.open(fileobj=layer, mode="w") as archive:
        info = tarfile.TarInfo("hello")
        info.size = len(binary)
        info.mode = 0o755
        archive.addfile(info, io.BytesIO(binary))
    raw = layer.getvalue()
    packed = gzip.compress(raw, mtime=0)
    config = json.dumps(
        {
            "architecture": architecture
            or {
                "x86_64": "amd64",
                "amd64": "amd64",
                "aarch64": "arm64",
                "arm64": "arm64",
            }[platform.machine().lower()],
            "os": "linux",
            "config": {"Cmd": ["/hello"]},
            "rootfs": {"type": "layers", "diff_ids": [digest(raw)]},
            "history": [{"created_by": "osiserv lab"}],
        }
    ).encode()

    def desc(body, media):
        return {
            "mediaType": "application/vnd.docker." + media,
            "size": len(body),
            "digest": digest(body),
        }

    manifest = json.dumps(
        {
            "schemaVersion": 2,
            "mediaType": "application/vnd.docker.distribution.manifest.v2+json",
            "config": desc(config, "container.image.v1+json"),
            "layers": [desc(packed, "image.rootfs.diff.tar.gzip")],
        }
    ).encode()
    return {digest(config): config, digest(packed): packed}, manifest


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        return None


def request(
    url, user=None, method="GET", body=None, expected=200, *, timeout=30, lab=LAB
):
    ctx = ssl.create_default_context(cafile=str(lab / "ca.crt"))
    client = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        NoRedirect,
        urllib.request.HTTPSHandler(context=ctx),
    )
    headers = {"Accept": "application/vnd.docker.distribution.manifest.v2+json"}
    if body is not None:
        headers["Content-Type"] = (
            headers["Accept"] if "/manifests/" in url else "application/octet-stream"
        )
    if hasattr(body, "fileno"):
        headers["Content-Length"] = str(os.fstat(body.fileno()).st_size - body.tell())
    if user:
        secret = (lab / (user + ".password")).read_text()
        headers["Authorization"] = (
            "Basic " + base64.b64encode((user + ":" + secret).encode()).decode()
        )
    req = urllib.request.Request(url, method=method, data=body, headers=headers)
    try:
        response = client.open(req, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error
    with response:
        if response.status != expected:
            raise RuntimeError(
                f"{method} {url.split('?')[0]} returned {response.status}, expected {expected}"
            )
        return response.read(), response.headers


def seed(base, objects, manifest, *, timeout=30, lab=LAB):
    for key, body in objects.items():
        _, headers = request(
            base + "/blobs/uploads/",
            "writer",
            "POST",
            b"",
            202,
            timeout=timeout,
            lab=lab,
        )
        location = urllib.parse.urljoin(base + "/", headers["Location"])
        if urllib.parse.urlsplit(location)[:2] != urllib.parse.urlsplit(base)[:2]:
            raise RuntimeError("foreign upload location")
        sep = "&" if "?" in location else "?"
        request(
            location + sep + "digest=" + key,
            "writer",
            "PUT",
            body,
            201,
            timeout=timeout,
            lab=lab,
        )
    request(
        base + "/manifests/v1", "writer", "PUT", manifest, 201, timeout=timeout, lab=lab
    )


def engines(host, alias, expected):
    for engine in ("docker", "podman"):
        with tempfile.TemporaryDirectory() as tmp:
            env = dict(
                os.environ,
                DOCKER_CONFIG=tmp,
                REGISTRY_AUTH_FILE=tmp + "/auth.json",
                SSL_CERT_FILE=str((LAB / "ca.crt").resolve()),
            )

            def run(*args, password=None):
                return subprocess.run(
                    [engine, *args],
                    input=password,
                    env=env,
                    check=True,
                    capture_output=True,
                    timeout=120,
                    text=True,
                ).stdout.strip()

            name = host + "/" + alias + "/team/demo:v1"
            try:
                run(
                    "login",
                    "-u",
                    "tester",
                    "--password-stdin",
                    host,
                    password=(LAB / "tester.password").read_text() + "\n",
                )
                run("pull", name)
                if expected not in run(
                    "image", "inspect", "--format", "{{json .RepoDigests}}", name
                ):
                    raise RuntimeError("wrong engine digest")
                if (
                    run("run", "--rm", "--network=none", name)
                    != "osiServ pull successful"
                ):
                    raise RuntimeError("wrong engine output")
                print(engine, name, expected, flush=True)
            except subprocess.CalledProcessError as e:
                raise RuntimeError(e.stderr) from e


def ready(count):
    for _ in range(90):
        try:
            targets = json.loads(request("http://127.0.0.1:19090/api/v1/targets")[0])[
                "data"
            ]["activeTargets"]
            if len(targets) == count and all(t["health"] == "up" for t in targets):
                request("http://127.0.0.1:13000/api/health")
                if all(
                    f"osiserv_members {count}\n"
                    in request(f"http://127.0.0.1:{19001 + i}/metrics")[0].decode()
                    for i in range(count)
                ):
                    return
        except (OSError, RuntimeError, ValueError):
            pass
        time.sleep(1)
    raise RuntimeError("cluster did not converge or monitoring unavailable")


def main():
    count = int((LAB / "nodes").read_text())
    ready(count)
    objects, manifest = fixture(Path(".work/hello").read_bytes())
    for i, alias in enumerate(ALIASES):
        base = f"https://127.0.0.1:{15443 + i}/v2/"
        request(base, expected=401 if i else 200)
        request(
            base + "team/demo/blobs/uploads/", "robot" if i else None, "POST", b"", 403
        )
        if "--engines" not in sys.argv and "--persisted" not in sys.argv:
            seed(f"https://127.0.0.1:{15543 + i}/v2/team/demo", objects, manifest)
        if "--persisted" in sys.argv:
            user = "robot" if i else None
            if request(base + "team/demo/manifests/v1", user)[0] != manifest:
                raise RuntimeError("registry volume lost")
            rate = int((LAB / "rate").read_text())
            key = max(objects, key=lambda k: len(objects[k]))
            if rate and len(objects[key]) > 2 * rate:
                start = time.monotonic()
                raw = request(base + "team/demo/blobs/" + key, user)[0]
                elapsed = time.monotonic() - start
                if digest(raw) != key or elapsed < len(raw) / rate - 1.5:
                    raise RuntimeError("rate check failed")
                print(alias, len(raw), "bytes in", round(elapsed, 2), "seconds")
        for n in range(count):
            host = f"127.0.0.1:{15001 + n}"
            if "--persisted" in sys.argv:
                metrics = request(f"http://127.0.0.1:{19001 + n}/metrics")[0].decode()
                values = dict(
                    line.split()[:2]
                    for line in metrics.splitlines()
                    if line.startswith("osiserv_cache_bytes ")
                )
                if float(values["osiserv_cache_bytes"]) < sum(
                    map(len, objects.values())
                ):
                    raise RuntimeError("cache volume lost")
            repo = "https://" + host + "/v2/" + alias + "/team/demo"
            if "--engines" in sys.argv:
                engines(host, alias, digest(manifest))
                continue
            request(repo + "/manifests/v1", expected=401)
            if request(repo + "/manifests/v1", "tester")[0] != manifest:
                raise RuntimeError("manifest mismatch")
            for key in objects:
                if digest(request(repo + "/blobs/" + key, "tester")[0]) != key:
                    raise RuntimeError("blob mismatch")
            print("verified", host, alias, digest(manifest), flush=True)


if __name__ == "__main__":
    main()
