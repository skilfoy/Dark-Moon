"""Reproduce an operator-supplied HTTP probe inside a local container.

The probe is a path, method and marker from `.darkmoon/repro.json`. It is not
a shell command, and this module does not invent one. No container is started
unless the caller passes run=True and docker is on PATH.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional

_PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,200}")


def evaluate_probe(status: int, body: str, probe: Dict[str, Any]) -> str:
    marker = str(probe.get("marker") or "")
    bad_status = probe.get("exploit_status") or []
    if marker and marker in (body or ""):
        return "exploited"
    if isinstance(bad_status, list) and status in bad_status:
        return "exploited"
    if probe.get("expect") == "normal" and 200 <= status < 400 and (not marker or marker not in (body or "")):
        return "safe"
    return "inconclusive"


def validate_repro(doc: Dict[str, Any]) -> List[Dict[str, Any]]:
    if not isinstance(doc, dict) or not doc:
        raise ValueError("repro.json must be an object")
    plans = []
    for key, spec in doc.items():
        if not isinstance(spec, dict):
            raise ValueError("each repro entry must be an object")
        for kind in ("exploit", "normal"):
            probe = spec.get(kind)
            if probe is None:
                continue
            path = str(probe.get("path") or "")
            if not _PATH.fullmatch(path):
                raise ValueError("probe path must be a URL path, not a shell command")
            method = str(probe.get("method") or "GET").upper()
            if method not in ("GET", "POST", "PUT", "HEAD"):
                raise ValueError("probe method is not allowed")
            plans.append({
                "id": str(key)[:80],
                "kind": kind,
                "port": int(spec.get("port") or 8080),
                "path": path,
                "method": method,
                "marker": str(probe.get("marker") or "")[:120],
                "expect": "exploit" if kind == "exploit" else "normal",
            })
    if not plans:
        raise ValueError("repro.json has no probes")
    return plans


def docker_argv(repo: Path, host_port: int, container_port: int, tag: str) -> List[List[str]]:
    """The exact docker invocations. Bound to loopback, removed on exit, no extra caps."""
    return [
        ["docker", "build", "-t", tag, str(repo)],
        ["docker", "run", "--rm", "-d", "--name", tag, "-p", f"127.0.0.1:{host_port}:{container_port}", tag],
    ]


def run_repro(repo: str, repro_path: str, run: bool = False) -> Dict[str, Any]:
    path = Path(repo)
    spec_path = Path(repro_path) if repro_path else path / ".darkmoon" / "repro.json"
    if not path.is_dir() or not spec_path.is_file():
        return {"disposition": "draft", "ran": False, "reason": "no local repo or repro.json"}
    plans = validate_repro(json.loads(spec_path.read_text(encoding="utf-8")))
    tag = "dm-repro-local"
    argv = docker_argv(path, 18080, plans[0]["port"], tag)
    if not run or shutil.which("docker") is None:
        return {"disposition": "draft", "ran": False, "reason": "docker was not started", "argv": argv, "probes": plans}
    proc = subprocess.run(argv[0], capture_output=True, text=True, timeout=600)
    if proc.returncode != 0:
        return {"disposition": "failed", "ran": False, "reason": "docker build failed"}
    up = subprocess.run(argv[1], capture_output=True, text=True, timeout=60)
    try:
        if up.returncode != 0:
            return {"disposition": "failed", "ran": False, "reason": "docker run failed"}
        return {"disposition": "draft", "ran": True, "reason": "container started for operator probes; a human reads the result", "probes": plans}
    finally:
        subprocess.run(["docker", "rm", "-f", tag], capture_output=True, text=True, timeout=30)
