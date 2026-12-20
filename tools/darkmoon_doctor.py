#!/usr/bin/env python3
"""Check a full-edition node. --fix creates missing directories and a secret file. It never deletes campaigns."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "mcp"))

from full.nodeops import ensure_layout, ensure_secret, health  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-dir", default=os.environ.get("DARKMOON_DATA_DIR", "darkmoon-settings"))
    parser.add_argument("--fix", action="store_true")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)
    data = Path(args.data_dir)
    created: list = []
    if args.fix:
        created = ensure_layout(data)
        ensure_secret(data)
    report = health(data)
    report["created"] = created
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for row in report["checks"]:
            mark = "ok" if row["ok"] else "FAIL"
            print(f"{mark:4} {row['check']:16} {row['detail']}")
        if created:
            print("created " + ", ".join(created))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
