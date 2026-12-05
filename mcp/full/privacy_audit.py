"""Audit privacy rehydration. Categories and placeholders only. Never values."""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Dict, List

_WITHHELD = "[privacy filter error: output withheld]"


def enabled() -> bool:
    flag = os.environ.get("DARKMOON_PRIVACY_AUDIT", "")
    if flag.lower() in ("0", "false", "no", "off"):
        return False
    if flag.lower() in ("1", "true", "yes", "on"):
        return True
    return os.environ.get("DARKMOON_EDITION", "").lower() == "full"


def _path():
    from api import json_storage
    directory = json_storage.DATA_DIR / "full"
    directory.mkdir(parents=True, exist_ok=True)
    return directory / "privacy-audit.json"


def _load() -> List[Dict[str, Any]]:
    import json
    path = _path()
    if not path.exists():
        return []
    return json.loads(path.read_text(encoding="utf-8"))


def _save(rows: List[Dict[str, Any]]) -> None:
    import json
    path = _path()
    path.write_text(json.dumps(rows[-500:], indent=2), encoding="utf-8")


def note_rehydrate(session_id: str, category: str, placeholder: str) -> None:
    if not enabled():
        return
    try:
        rows = _load()
        rows.append({
            "at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "kind": "rehydrate",
            "session_id": session_id or "",
            "category": category,
            "placeholder": placeholder,
        })
        _save(rows)
    except Exception:
        return


def note_filter_failure(session_id: str = "") -> None:
    if not enabled():
        return
    try:
        rows = _load()
        rows.append({
            "at": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            "kind": "filter_failure",
            "session_id": session_id or "",
        })
        _save(rows)
    except Exception:
        return


def recent(limit: int = 50) -> List[Dict[str, Any]]:
    if not enabled():
        return []
    try:
        return _load()[-limit:]
    except Exception:
        return []


def withheld_marker() -> str:
    return _WITHHELD
