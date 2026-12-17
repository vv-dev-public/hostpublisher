"""Local image structure and reproducibility checks. Never push images."""

import glob
import io
import json
import os
import re
import subprocess
import tarfile
import tempfile
from pathlib import Path


def run(*args, **kw):
    return subprocess.check_output(args, **kw)


def audit(app):
    tag = f"hostpublisher-{app}:1.1.1-dev"
    metadata = json.loads(run("docker", "image", "inspect", tag))[0]
    cfg = metadata["Config"]
    assert (
        metadata["Os"],
        metadata["Architecture"],
        cfg["User"],
        cfg["Entrypoint"],
    ) == ("linux", "amd64", "1000:1000", ["/hp"])
    assert not cfg.get("Labels") and all(
        s.startswith("PATH=") for s in cfg.get("Env") or []
    )
    saved = run("docker", "image", "save", tag)
    with tarfile.open(fileobj=io.BytesIO(saved)) as archive:
        manifest = json.load(archive.extractfile("manifest.json"))[0]
        files = {}
        for layer in manifest["Layers"]:
            with tarfile.open(fileobj=archive.extractfile(layer)) as t:
                for item in t:
                    if item.isdir():
                        continue
                    assert item.isfile() and item.name not in files
                    files[item.name] = t.extractfile(item).read()
        assert set(files) == {"hp", "etc/ssl/certs/ca-certificates.crt"}
        assert files["etc/ssl/certs/ca-certificates.crt"] == b"".join(
            Path(f).read_bytes()
            for f in sorted(glob.glob("/usr/share/ca-certificates/mozilla/*.crt"))
        )
    with tempfile.TemporaryDirectory() as tmp:
        output = Path(tmp) / "app"
        run(
            "go",
            "build",
            "-trimpath",
            "-buildvcs=false",
            "-ldflags=-s -w",
            "-o",
            output,
            "./" + app,
            env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH="amd64"),
        )
        assert files["hp"] == output.read_bytes()
    history = run("docker", "history", "--no-trunc", "--format", "{{.CreatedBy}}", tag)
    assert len(history.splitlines()) == 4
    for item in (files["hp"], history, json.dumps(metadata).encode()):
        assert not re.search(
            rb"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY-----|/[a-f0-9]{32}(?:[a-f0-9]{32})?/hosts|github_pat_|ghp_[a-zA-Z0-9]{30}|/home/[^/\s]+/",
            item,
        )
    print(app, metadata["Id"], metadata["Size"], len(files["hp"]), "PASS")


for name in ["client", "server"]:
    audit(name)
