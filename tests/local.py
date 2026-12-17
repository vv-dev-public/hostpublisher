"""Synthetic internal Compose project. No existing volumes or external network."""

import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import os
import pathlib
import re
import secrets
import ssl
import subprocess as sp
import tempfile
import threading
import time

from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

P = pathlib.Path


def run(*args, **kw):
    return sp.check_output(args, **kw).decode().strip()


def docker(*args, **kw):
    return run("docker", *args, **kw)


def encode(b):
    return base64.b64encode(b).decode()


def wait(fn, limit=60):
    end = time.monotonic() + limit
    while time.monotonic() < end:
        if fn():
            return
        time.sleep(0.2)
    raise RuntimeError("timeout at " + str(fn.__code__.co_firstlineno))


class DoH(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        query = self.rfile.read(int(self.headers["Content-Length"]))
        # Synthetic A reply. Skip the request's optional EDNS data.
        end = query.index(b"\0", 12) + 5
        reply = (
            query[:2]
            + bytes.fromhex("81800001000100000000")
            + query[12:end]
            + bytes.fromhex("c00c000100010000003c0004c0000237")
        )
        self.send_response(200)
        self.send_header("Content-Type", "application/dns-message")
        self.end_headers()
        self.wfile.write(reply)


class AdminProxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        dst = http.client.HTTPConnection(server, 8081, timeout=8)
        dst.request(
            self.command,
            self.path,
            self.rfile.read(int(self.headers.get("Content-Length", 0))),
            dict(self.headers, **{"X-Forwarded-Proto": "https"}),
        )
        r = dst.getresponse()
        self.send_response(r.status)
        for k, v in r.getheaders():
            if k.lower() != "transfer-encoding":
                self.send_header(k, v)
        self.end_headers()
        self.wfile.write(r.read())
        dst.close()

    do_POST = do_GET


class Bridge(http.server.ThreadingHTTPServer):
    request_queue_size = 256


def main(root, stack):
    global server
    import yaml
    from cryptography import x509

    name = "hp1-" + secrets.token_hex(6)
    services = {}
    for role in ("server", "client", "restore"):
        app = "server" if role == "restore" else role
        example = P(f"compose.{app}.example.yaml")
        if example.exists():
            # Normalize short bind syntax before redirecting mounts to the test root.
            service = json.loads(
                docker("compose", "-f", example, "config", "--format", "json")
            )["services"][app]
            service.pop("networks", None)
            service.pop("ports", None)
        else:
            # Operator examples are local-only. Keep a clean checkout testable.
            service = {
                "platform": "linux/amd64",
                "user": "1000:1000",
                "read_only": True,
                "cap_drop": ["ALL"],
                "security_opt": ["no-new-privileges:true"],
                "volumes": [
                    {"type": "bind", "target": f"/config/{app}.yaml", "read_only": True},
                    {"type": "bind", "target": "/data"},
                ],
            }
        service["image"] = f"hostpublisher-{app}:1.1.1-dev"
        service["pull_policy"] = "never"
        service["restart"] = "no"
        data = root / role
        data.mkdir(mode=0o700)
        os.chown(data, 1000, 1000)
        for v in service["volumes"]:
            v["source"] = str(
                data if v["target"] == "/data" else root / (app + ".yaml")
            )
        services[role] = service
    current_client = services["client"]["image"]
    if os.getenv("HP_TEST_UPGRADE"):
        services["client"]["image"] = "hostpublisher-client:1.1.0-dev"
    cfg = root / "compose.yaml"
    cfg.write_text(
        json.dumps({"services": services, "networks": {"default": {"internal": True}}})
    )

    def compose(*args):
        return docker("compose", "-f", cfg, "-p", name, *args, stderr=sp.PIPE)

    stack.callback(compose, "down", "--timeout", "2")

    def ip(role):
        return docker(
            "inspect",
            "-f",
            "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
            compose("ps", "-q", role),
        )

    def token(role):
        def find():
            return re.search("setup_token=([a-f0-9]+)", compose("logs", role))

        wait(find, 10)
        return find()[1]

    def write(file, b):
        file.write_bytes(b)
        os.chown(file, 1000, 1000)
        file.chmod(0o600)

    password = secrets.token_urlsafe(25)
    secret = secrets.token_hex(18)
    write(
        root / "server.yaml",
        f"version: 1.1.0\nbase_url: http://server:8080\nbackup: {{password: '{secret}'}}\n".encode(),
    )
    compose("up", "-d", "server")
    server = ip("server")
    initial = token("server")
    origin = "http://" + server + ":8081"

    def request(host, path, payload=None, headers=None, status=200):
        c = http.client.HTTPConnection(host, 8081, timeout=10)
        c.request(
            "GET" if payload is None else "POST",
            path,
            payload,
            dict({"Origin": "http://" + host + ":8081"}, **(headers or {})),
        )
        r = c.getresponse()
        b = r.read()
        c.close()
        assert r.status == status, (path, r.status)
        return b, r.headers

    def login(host):
        _, h = request(
            host,
            "/login",
            json.dumps({"Username": "admin", "Password": password}),
            status=204,
        )
        auth = {"Cookie": h["Set-Cookie"].split(";")[0]}
        b, h = request(host, "/state", headers=auth)
        auth["X-CSRF"] = h["X-CSRF"]
        return json.loads(b), auth

    client = root / "client.yaml"
    if os.getenv("HP_BROWSER"):
        pem, key = root / "cert", root / "key"
        run(
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key,
            "-out",
            pem,
            "-days",
            "1",
            "-subj",
            "/CN=hp.test",
            "-addext",
            "subjectAltName=IP:127.0.0.1,DNS:doh.hp.test",
            stderr=sp.DEVNULL,
        )
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(pem, key)
        ui = Bridge(("127.0.0.1", 0), AdminProxy)
        ui.socket = tls.wrap_socket(ui.socket, server_side=True)
        stack.callback(ui.server_close)
        stack.callback(ui.shutdown)
        threading.Thread(target=ui.serve_forever, daemon=True).start()
        pub = (
            x509.load_pem_x509_certificate(pem.read_bytes())
            .public_key()
            .public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        )
        sp.run(
            [
                "node",
                os.environ["HP_BROWSER"],
                "https://127.0.0.1:" + str(ui.server_port),
                encode(hashlib.sha256(pub).digest()),
                origin,
                client,
            ],
            input=json.dumps({"password": password, "token": initial}).encode(),
            check=True,
        )
        write(client, client.read_bytes())
    else:
        request(
            server,
            "/setup",
            json.dumps({"Username": "admin", "Password": password, "Token": initial}),
            status=204,
        )
        state, auth = login(server)
        request(
            server,
            "/commit",
            json.dumps(
                {
                    "Action": "import",
                    "Revision": state["Revision"],
                    "Groups": ["BASE"],
                    "Text": "2001:db8::1 api.hp.test",
                }
            ),
            auth,
            204,
        )
        write(
            client,
            request(
                server,
                "/client-config",
                json.dumps({"Group": "ALL", "Base": "http://server:8080"}),
                auth,
            )[0],
        )
    state, auth = login(server)
    template = client.read_text()
    assert "# adaptive_ttl: true" in template and "# max_adaptive_ttl: 120" in template
    values = yaml.safe_load(template)
    assert not {"adaptive_ttl", "max_adaptive_ttl"}.intersection(values["dns"])
    path = values["download_path"]

    def fetch(host, expected):
        con = http.client.HTTPConnection(host, 8080, timeout=5)
        con.request("GET", path)
        r = con.getresponse()
        assert r.status == expected, r.status
        return r.read()

    def ready(host):
        try:
            return fetch(host, 200)
        except OSError:
            return False

    first = fetch(server, 200)
    request(server, "/backup-now", "{}", auth, 204)
    backup = max(
        (root / "server" / "backups").glob("*.enc"), key=lambda f: f.stat().st_mtime_ns
    ).read_bytes()
    compose("up", "-d", "client")
    hosts = root / "client" / "hosts"
    wait(lambda: hosts.exists() and "2001:db8::1" in hosts.read_text(), 15)

    def resolve(ttl=5):
        addr = ip("client")
        for mode in ("+tcp", "+notcp"):
            answer = run(
                "dig", "@" + addr, "-p", "1053", mode, "+noall", "+answer", "api.hp.test", "AAAA"
            )
            assert answer.split() == ["api.hp.test.", str(ttl), "IN", "AAAA", "2001:db8::1"]

    resolve(10)
    compose("stop", "client")
    services["client"]["image"] = current_client
    cfg.write_text(json.dumps({"services": services, "networks": {"default": {"internal": True}}}))
    values["dns"].update(local_ttl=5, adaptive_ttl=True, max_adaptive_ttl=120)
    write(client, yaml.safe_dump(values).encode())
    compose("up", "-d", "--force-recreate", "client")
    wait(lambda: "INFO primary" in compose("logs", "client"), 15)
    resolve()
    print("client template and adaptive TTL over UDP/TCP PASS")
    if os.getenv("HP_BROWSER"):
        gateway = docker(
            "network",
            "inspect",
            "-f",
            "{{(index .IPAM.Config 0).Gateway}}",
            name + "_default",
        )
        doh = Bridge((gateway, 0), DoH)
        doh.socket = tls.wrap_socket(doh.socket, server_side=True)
        stack.callback(doh.server_close)
        stack.callback(doh.shutdown)
        threading.Thread(target=doh.serve_forever, daemon=True).start()
        services["client"]["extra_hosts"] = ["doh.hp.test=" + gateway]
        services["client"]["volumes"].append(
            str(pem) + ":/etc/ssl/certs/ca-certificates.crt:ro"
        )
        cfg.write_text(
            json.dumps(
                {"services": services, "networks": {"default": {"internal": True}}}
            )
        )
        values = yaml.safe_load(client.read_text())
        values["dns"].update(
            {
                "upstream": True,
                "upstream_servers": [
                    f"https://doh.hp.test:{doh.server_port}/dns-query"
                ],
                "private_domains": ["**.private.test"],
            }
        )
        write(client, yaml.safe_dump(values).encode())
    compose("stop", "server", "client")
    hosts.unlink()
    compose("up", "-d", "--force-recreate", "client")
    wait(hosts.exists, 10)
    resolve()
    if os.getenv("HP_BROWSER"):
        addr = ip("client")
        assert (
            run("dig", "@" + addr, "-p", "1053", "+short", "external.hp.test", "A")
            == "192.0.2.55"
        )
        assert "REFUSED" in run(
            "dig", "@" + addr, "-p", "1053", "secret.private.test", "A"
        )
        print("fixed-address container DoH PASS")
    compose("up", "-d", "restore")
    target = ip("restore")
    if os.getenv("HP_BROWSER"):
        copy = root / "upload.enc"
        copy.write_bytes(backup)
        sp.run(
            [
                "node",
                os.environ["HP_BROWSER"],
                "http://" + target + ":8081",
                "",
                str(copy),
            ],
            input=json.dumps(
                {"token": token("restore"), "password": password, "secret": secret}
            ).encode(),
            check=True,
        )
    else:
        request(
            target,
            "/restore",
            backup,
            {
                "X-Setup-Token": token("restore"),
                "X-Backup-Password": json.dumps(secret),
            },
            204,
        )
    state, auth = login(target)
    assert state["Restored"] and state["Paused"]
    fetch(target, 404)
    request(
        target,
        "/commit",
        json.dumps({"Revision": state["Revision"], "Action": "confirm"}),
        auth,
        204,
    )
    latest = fetch(target, 200)
    assert first != latest
    # Same group, original configuration and persisted state. Switch only the direct origin.
    values = yaml.safe_load(client.read_text())
    values["base_url"] = "http://restore:8080"
    write(client, yaml.safe_dump(values).encode())
    compose("up", "-d", "--force-recreate", "client")
    wait(lambda: (root / "client" / "private" / "hosts.hp").read_bytes() == latest, 15)
    resolve()
    compose("restart", "restore")
    wait(lambda: ready(target), 10)
    assert fetch(target, 200) == latest
    logs = compose("logs")
    for value in (password, secret, values["psk"], path, "api.hp.test", "2001:db8::1"):
        if value in logs:
            raise AssertionError("sensitive test material in service logs")
    print("isolated Compose, offline DNS, restore, log checks PASS")


with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
    main(P(tmp), stack)
