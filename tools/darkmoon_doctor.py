#!/usr/bin/env python3
"""Check a full-edition node. --fix only creates missing directories. It never deletes campaigns."""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
from pathlib import Path


def checks(data_dir: Path) -> list:
    rows = []
    rows.append({"check": "data_dir", "ok": data_dir.exists() and os.access(data_dir, os.W_OK), "detail": str(data_dir)})
    full = data_dir / "full"
    rows.append({"check": "control_plane", "ok": full.exists(), "detail": str(full)})
    rows.append({"check": "docker", "ok": shutil.which("docker") is not None, "detail": "optional"})
    try:
        usage = shutil.disk_usage(data_dir if data_dir.exists() else Path("."))
        free_gb = usage.free / (1024 ** 3)
        rows.append({"check": "disk", "ok": free_gb >= 1, "detail": f"{free_gb:.1f} GiB free"})
    except OSError as exc:
        rows.append({"check": "disk", "ok": False, "detail": str(exc)})
    rows.append({"check": "license_server", "ok": True, "detail": "not used"})
    return rows


def fix(data_dir: Path) -> list:
    made = []
    for path in (data_dir, data_dir / "campaigns", data_dir / "full", data_dir / "full" / "live"):
        if not path.exists():
            path.mkdir(parents=True, exist_ok=True)
            made.append(str(path))
    return made


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", default=os.environ.get("DARKMOON_DATA_DIR", "darkmoon-settings"))
    parser.add_argument("--fix", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    data = Path(args.data_dir)
    created = fix(data) if args.fix else []
    rows = checks(data)
    report = {"ok": all(row["ok"] or row["check"] == "docker" for row in rows), "checks": rows, "created": created}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for row in rows:
            mark = "ok" if row["ok"] else "FAIL"
            print(f"{mark:4} {row['check']:16} {row['detail']}")
        if created:
            print("created " + ", ".join(created))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
