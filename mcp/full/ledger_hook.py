"""Record MCP executions the server actually ran.

The command text is not stored. It can carry targets and secrets.
A line is written only when DARKMOON_DATA_DIR is set, so a stock community
process does not create a store under the home directory.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from typing import Any, Dict


def record_execution(tool_name: str, exit_code: int, session_id: str = "") -> None:
    if not os.environ.get("DARKMOON_DATA_DIR"):
        return
    try:
        from api import json_storage
        campaign_id = os.environ.get("DARKMOON_CAMPAIGN_ID", "live")
        if not json_storage.is_safe_id(campaign_id):
            campaign_id = "live"
        directory = json_storage.DATA_DIR / "full"
        directory.mkdir(parents=True, exist_ok=True)
        now = datetime.now(timezone.utc).replace(microsecond=0).isoformat()
        outcome = "success" if exit_code == 0 else "unknown"
        line = {
            "execution_id": f"ex_{os.urandom(4).hex()}",
            "run_id": session_id or "mcp",
            "tool": (tool_name or "unknown")[:64],
            "rc": int(exit_code) if isinstance(exit_code, int) else None,
            "oc": outcome,
            "ob": "exit0_expected_output" if exit_code == 0 else "exit_nonzero",
            "at": now,
        }
        ledgers_path = directory / "ledgers.json"
        ledgers: Dict[str, Any] = {}
        if ledgers_path.exists():
            ledgers = json.loads(ledgers_path.read_text(encoding="utf-8"))
        ledgers.setdefault(campaign_id, [])
        ledgers[campaign_id].append(line)
        ledgers[campaign_id] = ledgers[campaign_id][-1000:]
        ledgers_path.write_text(json.dumps(ledgers), encoding="utf-8")
        live = directory / "live" / f"{campaign_id}.jsonl"
        live.parent.mkdir(parents=True, exist_ok=True)
        with live.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"type": "tool", "tool": line["tool"], "exit_code": line["rc"], "at": now}) + "\n")
    except Exception:
        return
