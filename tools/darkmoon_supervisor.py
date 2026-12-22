#!/usr/bin/env python3
"""Restart one side of the node without starting a campaign.

control  -> systemd unit darkmoon-full.service
toolbox  -> docker compose restart of the opencode service
Neither command runs ./darkmoon.sh. Pass --apply to actually restart.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mcp"))

from full.nodeops import health  # noqa: E402


def plan(which: str) -> list:
    if which == "control":
        return ["systemctl", "restart", "darkmoon-full.service"]
    if which == "toolbox":
        return ["docker", "compose", "restart", "opencode"]
    raise ValueError("which must be control or toolbox")


def queued(root: Path) -> int:
    path = root / "full" / "queue.jsonl"
    if not path.is_file():
        return 0
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("status", "restart"))
    parser.add_argument("which", nargs="?", choices=("control", "toolbox"))
    parser.add_argument("--data-dir", default=os.environ.get("DARKMOON_DATA_DIR", "darkmoon-settings"))
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args(argv)
    root = Path(args.data_dir)
    if args.command == "status":
        report = {
            "control_plane": health(root)["ok"],
            "queued": queued(root),
            "toolbox": "not started by this supervisor",
        }
        print(json.dumps(report))
        return 0 if report["control_plane"] else 1
    if not args.which:
        print("restart needs control or toolbox", file=sys.stderr)
        return 2
    argv = plan(args.which)
    if not args.apply:
        print(" ".join(argv))
        return 0
    proc = subprocess.run(argv, capture_output=True, text=True)
    sys.stderr.write(proc.stderr)
    return proc.returncode


if __name__ == "__main__":
    raise SystemExit(main())
