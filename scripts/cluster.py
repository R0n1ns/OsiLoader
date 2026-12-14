"""Generate a private, disposable Linux Compose lab without editing host trust."""

import base64
import ipaddress
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
from datetime import datetime, timedelta, timezone

import bcrypt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization as pem
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID as EKU, NameOID


NODES = ["node-%02d" % i for i in range(1, int(os.getenv("NODES", "3")) + 1)]
ALIASES = ("hub", "corp")
SUFFIX = "" if len(NODES) == 3 else "-" + str(len(NODES))
LAB = Path(".work/cluster" + SUFFIX)


def save(path, data, public=False):
    target = LAB / path
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, dict):
        data = json.dumps(data, indent=2)
    if isinstance(data, str):
        data = data.encode()
    target.write_bytes(data)
    if public:
        target.chmod(0o644)


def issue(name, ca=None, hosts=(), client=False):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca[0].subject if ca else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=14))
        .add_extension(
            x509.BasicConstraints(ca=not ca, path_length=None), critical=True
        )
    )
    if ca:
        usage = [EKU.SERVER_AUTH] + ([EKU.CLIENT_AUTH] if client else [])
        names = [x509.DNSName(h) for h in hosts]
        if "localhost" in hosts:
            names.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
        cert = cert.add_extension(x509.SubjectAlternativeName(names), False)
        cert = cert.add_extension(x509.ExtendedKeyUsage(usage), False)
    return cert.sign(ca[1] if ca else key, hashes.SHA256()), key


def credentials():
    # Keep signing keys in memory. All runtime files are under a 0700 parent.
    ca, peer_ca = issue("lab"), issue("peer")
    save("ca.crt", ca[0].public_bytes(pem.Encoding.PEM), True)
    save("peer.crt", peer_ca[0].public_bytes(pem.Encoding.PEM), True)
    for name in NODES + list(ALIASES) + ["server"]:
        peer = name in NODES
        hosts = [name] if peer else [name, "localhost"]
        cert, key = issue(name, peer_ca if peer else ca, hosts, peer)
        save(name + ".crt", cert.public_bytes(pem.Encoding.PEM), True)
        save(
            name + ".key",
            key.private_bytes(
                pem.Encoding.PEM, pem.PrivateFormat.PKCS8, pem.NoEncryption()
            ),
            True,
        )
    save("gossip", base64.b64encode(secrets.token_bytes(32)), True)
    for user in ["tester", "robot", "writer", "admin"]:
        password = secrets.token_hex(18)
        save(user + ".password", password, user == "admin")
        if user == "robot":
            save("robot.json", {"username": user, "password": password}, True)
        if user != "admin":
            hashed = bcrypt.hashpw(
                password.encode(), bcrypt.gensalt(rounds=10)
            ).decode()
            save(user + ".htpasswd", user + ":" + hashed + "\n", True)
    save(
        "acl.json", {"users": {"tester": {"pull": ["hub/team/*", "corp/team/*"]}}}, True
    )
    save("nodes", str(len(NODES)))


def mount(name, dest=None):
    return "./" + name + ":" + (dest or "/config/" + name) + ":ro"


def proxy(name, index):
    registries = {
        alias: {"endpoint": "https://" + alias + ":5443", "ca_file": "/config/ca.crt"}
        for alias in ALIASES
    }
    registries["corp"]["credentials_file"] = "/config/robot.json"
    files = [
        "ca.crt",
        "peer.crt",
        name + ".crt",
        name + ".key",
        "server.crt",
        "server.key",
        "gossip",
        "tester.htpasswd",
        "acl.json",
        "robot.json",
    ]
    config = {
        "node": {"id": name},
        "shutdown_timeout": "10s",
        "admin": {"listen": "0.0.0.0:9090"},
        "gossip": {
            "bind": "0.0.0.0:7946",
            "secret_file": "/config/gossip",
            "seeds": ["node-01:7946"] if index else [],
        },
        "peer": {
            "listen": "0.0.0.0:8443",
            "ca_file": "/config/peer.crt",
            "cert_file": "/config/" + name + ".crt",
            "key_file": "/config/" + name + ".key",
            "nodes": {other: other + ":8443" for other in NODES if other != name},
        },
        "proxy": {
            "listen": "0.0.0.0:5000",
            "storage": "/data",
            "users_file": "/config/tester.htpasswd",
            "acl_file": "/config/acl.json",
            "cert_file": "/config/server.crt",
            "key_file": "/config/server.key",
            "registries": registries,
        },
    }
    save(name + ".json", config, True)
    return {
        "image": "osiserv:lab",
        "read_only": True,
        "pull_policy": "never",
        "volumes": [mount(f) for f in files]
        + [mount(name + ".json", "/config/node.json"), name + ":/data"],
        "ports": [f"127.0.0.1:{15001 + index}:5000", f"127.0.0.1:{19001 + index}:9090"],
        "depends_on": list(ALIASES) + (["node-01"] if index else []),
    }


def gateway(alias, index, rate):
    private = (
        'auth_basic "corp"; auth_basic_user_file /config/robot.htpasswd;'
        if index
        else ""
    )
    target = alias + "-store"
    common = f"""
    ssl_certificate /config/{alias}.crt;
    ssl_certificate_key /config/{alias}.key;
    client_max_body_size 0;
    proxy_set_header Host $http_host;
    proxy_set_header X-Forwarded-Proto https;
    proxy_set_header Authorization "";
    proxy_request_buffering off;
    proxy_buffering on;
    proxy_max_temp_file_size 0;
    proxy_http_version 1.1;
    proxy_pass_request_headers on;
    """
    save(
        alias + ".conf",
        f"""
server {{
    listen 5443 ssl;
    {common}
    location /v2/ {{
        limit_except GET {{ deny all; }}
        {private}
        proxy_limit_rate {rate};
        limit_rate {rate};
        proxy_pass http://{target}:5000;
    }}
}}
server {{
    listen 5444 ssl;
    {common}
    location /v2/ {{
        auth_basic "seed";
        auth_basic_user_file /config/writer.htpasswd;
        proxy_pass http://{target}:5000;
    }}
}}
""",
        True,
    )
    files = [alias + ".crt", alias + ".key", "writer.htpasswd"] + (
        ["robot.htpasswd"] if index else []
    )
    return {
        "image": "nginx:alpine",
        "depends_on": [target],
        "networks": ["default", alias],
        "ports": [f"127.0.0.1:{15443 + index}:5443", f"127.0.0.1:{15543 + index}:5444"],
        "volumes": [mount(f) for f in files]
        + [mount(alias + ".conf", "/etc/nginx/conf.d/default.conf")],
    }


def generate():
    if len(NODES) not in (1, 3, 5):
        raise ValueError("NODES must be 1, 3 or 5")
    rate = int(os.getenv("UPSTREAM_BPS", "0"))
    if rate < 0:
        raise ValueError("negative rate")
    if LAB.is_symlink() or (LAB.exists() and LAB.stat().st_mode & 0o077):
        raise PermissionError("Lab directory must be private (0700)")
    if not LAB.exists():
        LAB.mkdir(parents=True, mode=0o700)
        credentials()
    if (LAB / "nodes").read_text() != str(len(NODES)):
        raise ValueError("Use the existing node count or a fresh lab directory")
    services = {node: proxy(node, i) for i, node in enumerate(NODES)}
    volumes = {name: {} for name in NODES}
    for i, alias in enumerate(ALIASES):
        target = alias + "-store"
        volumes[target] = {}
        services[target] = {
            "image": "registry:2",
            "networks": [alias],
            "environment": {"REGISTRY_HTTP_RELATIVEURLS": "true"},
            "volumes": [target + ":/var/lib/registry"],
        }
        services[alias] = gateway(alias, i, rate)
    save(
        "prometheus.yml",
        {
            "global": {"scrape_interval": "5s"},
            "scrape_configs": [
                {
                    "job_name": "osiserv",
                    "static_configs": [{"targets": [name + ":9090" for name in NODES]}],
                }
            ],
        },
        True,
    )
    services["prometheus"] = {
        "image": "prom/prometheus:v3.5.0",
        "ports": ["127.0.0.1:19090:9090"],
        "volumes": [
            mount("prometheus.yml", "/etc/prometheus/prometheus.yml"),
            "prom:/prometheus",
        ],
    }
    grafana = "../../monitoring/grafana/"
    services["grafana"] = {
        "image": "grafana/grafana:12.1.0",
        "ports": ["127.0.0.1:13000:3000"],
        "environment": {
            "GF_SECURITY_ADMIN_PASSWORD__FILE": "/config/admin.password",
            "GF_ANALYTICS_REPORTING_ENABLED": "false",
            "GF_ANALYTICS_CHECK_FOR_UPDATES": "false",
        },
        "volumes": [
            mount("admin.password"),
            grafana + "provisioning:/etc/grafana/provisioning:ro",
            grafana + "dashboards:/var/lib/grafana/dashboards:ro",
            "grafana:/var/lib/grafana",
        ],
    }
    volumes.update({"prom": {}, "grafana": {}})
    save("rate", str(rate))
    save(
        "compose.yaml",
        {
            "services": services,
            "volumes": volumes,
            "networks": {alias: {"internal": True} for alias in ALIASES},
        },
    )


def compose(*args):
    subprocess.run(
        [
            "docker",
            "compose",
            "-p",
            "osiserv-lab" + SUFFIX,
            "-f",
            str(LAB / "compose.yaml"),
            *args,
        ],
        check=True,
    )


if __name__ == "__main__":
    os.umask(0o077)
    if sys.argv[1] == "up":
        generate()
        compose("up", "-d", "--force-recreate")
    elif sys.argv[1] == "down":
        compose("down")
    else:
        raise ValueError("expected up or down")
