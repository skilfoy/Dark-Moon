#!/usr/bin/env python3
"""Fail a pipeline when stored posture crosses a severity.

Reads a metrics JSON file or GET {base}/api/v1/metrics. Evidence is never read.
Exit 0 when everything is under the threshold, 1 when it is not, 2 on usage errors.
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.request

_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def over(series, fail_on: str) -> list:
    limit = _RANK[fail_on]
    hits = []
    for row in series:
        for name, rank in _RANK.items():
            if rank >= limit and int(row.get(name) or 0) > 0:
                hits.append(f"{row.get('campaign_id')}: {name}={row.get(name)}")
    return hits


def drops(data, max_drop: int) -> list:
    hits = []
    for row in data.get("drops") or []:
        delta = int(row.get("delta") or 0)
        if delta <= -abs(max_drop):
            hits.append(f"{row.get('campaign_id')}: score {delta}")
    return hits


def from_api(base: str, token: str) -> dict:
    req = urllib.request.Request(base.rstrip("/") + "/api/v1/metrics", headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=20) as res:
        return json.loads(res.read().decode())


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fail-on", default="high", choices=sorted(_RANK))
    parser.add_argument("--max-drop", type=int, help="also fail when a Cyber Score falls by at least this many points")
    parser.add_argument("--file", help="metrics JSON with a series array")
    parser.add_argument("--base")
    parser.add_argument("--token")
    args = parser.parse_args(argv)
    if args.file:
        data = json.loads(open(args.file, encoding="utf-8").read())
    elif args.base and args.token:
        data = from_api(args.base, args.token)
    else:
        print("pass --file or --base and --token", file=sys.stderr)
        return 2
    hits = over(data.get("series") or [], args.fail_on)
    if args.max_drop:
        hits.extend(drops(data, args.max_drop))
    if hits:
        print("gate failed:")
        print("\n".join(hits))
        return 1
    print("gate passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
