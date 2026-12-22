#!/usr/bin/env python3
"""backup, restore, and a fast-forward update. Restore and update never run without an explicit flag."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mcp"))

from full.nodeops import backup, data_dir, drill_latest, health, restore, update_plan  # noqa: E402


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def cmd_update(repo: Path, root: Path, ref: str) -> int:
    dirty = bool(_git(repo, "status", "--porcelain"))
    try:
        behind = int(_git(repo, "rev-list", "--count", f"HEAD..{ref}") or "0")
    except subprocess.CalledProcessError as exc:
        print(exc.stderr or exc)
        return 2
    head_is_ancestor = subprocess.run(
        ["git", "-C", str(repo), "merge-base", "--is-ancestor", "HEAD", ref],
        capture_output=True,
    ).returncode == 0
    plan = update_plan(dirty, behind, diverged=behind > 0 and not head_is_ancestor)
    print(plan["action"] + ": " + plan["reason"])
    if plan["action"] != "fast-forward":
        return 0 if plan["action"] == "noop" else 2
    saved = backup(root)
    before = _git(repo, "rev-parse", "HEAD")
    try:
        _git(repo, "merge", "--ff-only", ref)
    except subprocess.CalledProcessError:
        print("fast-forward failed; data backup kept at " + saved["archive"])
        return 2
    if health(root)["ok"]:
        print("updated " + before + " -> " + _git(repo, "rev-parse", "HEAD"))
        print("backup " + saved["archive"])
        return 0
    _git(repo, "reset", "--hard", before)
    print("health failed; code reset to " + before + "; backup " + saved["archive"])
    return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("health", "backup", "restore", "update", "drill"))
    parser.add_argument("--data-dir", default=os.environ.get("DARKMOON_DATA_DIR", "darkmoon-settings"))
    parser.add_argument("--archive")
    parser.add_argument("--confirm", action="store_true")
    parser.add_argument("--repo", default=".")
    parser.add_argument("--ref", default="origin/master")
    args = parser.parse_args(argv)
    root = Path(args.data_dir)
    if args.command == "health":
        report = health(root)
        print("ok" if report["ok"] else "FAIL")
        return 0 if report["ok"] else 1
    if args.command == "backup":
        print(backup(root)["archive"])
        return 0
    if args.command == "drill":
        result = drill_latest(root)
        print(json.dumps(result))
        return 0 if result.get("ok") else 1
    if args.command == "restore":
        if not args.archive:
            print("restore needs --archive", file=sys.stderr)
            return 2
        result = restore(Path(args.archive), root, confirm=args.confirm)
        print(result["restored"])
        return 0
    return cmd_update(Path(args.repo), root, args.ref)


if __name__ == "__main__":
    raise SystemExit(main())
