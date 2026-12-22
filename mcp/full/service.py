"""Control plane for the self-hosted full edition.

Sits on the Community JSON store. Does not start offensive tooling and does
not talk to a license server.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

from api import json_storage as store
from full.edition import manifest
from full.pdftext import render_pdf
from full.seal import open_seal, seal

_USER_RE = re.compile(r"[a-z0-9][a-z0-9._-]{2,31}")
_SECRETISH = re.compile(
    r"(password|secret|token|api[_-]?key|bearer|authorization)\s*[:=]",
    re.I,
)
_ROLES = ("viewer", "operator", "admin", "owner")
_EVIDENCE_KEYS = {
    "evidence", "request", "response", "payload", "proof", "output",
    "stdout", "stderr", "raw", "body", "http_request", "http_response",
}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def _dir():
    path = store.DATA_DIR / "full"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _load(name: str, default: Any) -> Any:
    path = _dir() / name
    if not path.exists():
        return default
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _save(name: str, data: Any) -> None:
    path = _dir() / name
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, ensure_ascii=False)
    os.replace(tmp, path)


def _id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(4)}"


def _hash_password(password: str, salt: Optional[str] = None) -> str:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt.encode("ascii"),
        n=2**14,
        r=8,
        p=1,
        dklen=32,
    )
    return f"scrypt${salt}${digest.hex()}"


def _check_password(password: str, stored: str) -> bool:
    try:
        _, salt, digest = stored.split("$", 2)
    except ValueError:
        return False
    calc = _hash_password(password, salt).split("$", 2)[2]
    return hmac.compare_digest(calc, digest)


def _role_at_least(have: str, need: str) -> bool:
    return _ROLES.index(have) >= _ROLES.index(need)


def audit(action: str, actor: str, detail: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    row = {"id": _id("aud"), "at": _now(), "action": action, "actor": actor, "detail": detail or {}}
    rows = _load("audit.json", [])
    rows.append(row)
    _save("audit.json", rows[-500:])
    return row


def _default_workspace() -> Dict[str, Any]:
    rows = _load("workspaces.json", [])
    if rows:
        return rows[0]
    ws = {
        "id": "ws_default",
        "name": "Default",
        "kind": "standard",
        "seat_limit": 25,
        "created_at": _now(),
    }
    _save("workspaces.json", [ws])
    return ws


def user_count() -> int:
    return len(_load("users.json", []))


def bootstrap(username: str, password: str, display_name: str = "") -> Dict[str, Any]:
    if user_count():
        raise PermissionError("bootstrap is closed")
    return _create_user(username, password, "owner", _default_workspace()["id"], display_name, boot=True)


def _create_user(username: str, password: str, role: str, workspace_id: str, display_name: str = "", boot: bool = False) -> Dict[str, Any]:
    username = username.strip().lower()
    if not _USER_RE.fullmatch(username):
        raise ValueError("username must be 3-32 lowercase letters, digits, dot, underscore or hyphen")
    if len(password) < 10:
        raise ValueError("password must be at least 10 characters")
    if role not in _ROLES:
        raise ValueError("unknown role")
    users = _load("users.json", [])
    if any(u["username"] == username for u in users):
        raise ValueError("username already exists")
    _assert_seat(workspace_id, users)
    user = {
        "id": _id("usr"),
        "username": username,
        "display_name": display_name or username,
        "role": role,
        "workspace_id": workspace_id,
        "password": _hash_password(password),
        "created_at": _now(),
    }
    users.append(user)
    _save("users.json", users)
    if not boot:
        audit("user.create", username, {"role": role, "workspace_id": workspace_id})
    return public_user(user)


def public_user(user: Dict[str, Any]) -> Dict[str, Any]:
    return {k: user[k] for k in ("id", "username", "display_name", "role", "workspace_id", "created_at") if k in user}


def _assert_seat(workspace_id: str, users: List[Dict[str, Any]]) -> None:
    ws = next((w for w in _load("workspaces.json", []) if w["id"] == workspace_id), None)
    if ws is None:
        raise ValueError("unknown workspace")
    used = sum(1 for u in users if u.get("workspace_id") == workspace_id)
    if used >= int(ws.get("seat_limit") or 25):
        raise PermissionError("seat limit reached")


def login(username: str, password: str) -> Dict[str, Any]:
    username = username.strip().lower()
    user = next((u for u in _load("users.json", []) if u["username"] == username), None)
    if user is None or not _check_password(password, user["password"]):
        audit("auth.fail", username or "unknown", {})
        raise PermissionError("invalid credentials")
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    sessions = _load("sessions.json", [])
    sessions.append({
        "token": token,
        "csrf": csrf,
        "user_id": user["id"],
        "created_at": _now(),
    })
    _save("sessions.json", sessions[-200:])
    audit("auth.login", user["username"], {})
    return {"token": token, "csrf": csrf, "user": public_user(user)}


def logout(token: str) -> None:
    sessions = [s for s in _load("sessions.json", []) if s.get("token") != token]
    _save("sessions.json", sessions)


def session_user(token: Optional[str]) -> Optional[Dict[str, Any]]:
    if not token:
        return None
    sess = next((s for s in _load("sessions.json", []) if s.get("token") == token), None)
    if sess is None:
        return None
    user = next((u for u in _load("users.json", []) if u["id"] == sess["user_id"]), None)
    if user is None:
        return None
    pub = public_user(user)
    pub["csrf"] = sess["csrf"]
    pub["token"] = token
    return pub


def require(user: Optional[Dict[str, Any]], role: str = "viewer") -> Dict[str, Any]:
    if user is None:
        raise PermissionError("authentication required")
    if not _role_at_least(user["role"], role):
        raise PermissionError("insufficient role")
    return user


def list_workspaces(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    require(user, "viewer")
    rows = _load("workspaces.json", [])
    if user["role"] == "owner":
        return rows
    return [w for w in rows if w["id"] == user["workspace_id"]]


def create_workspace(user: Dict[str, Any], name: str, kind: str = "standard", seat_limit: int = 25) -> Dict[str, Any]:
    require(user, "owner")
    if kind not in ("standard", "partner"):
        raise ValueError("kind must be standard or partner")
    seat_limit = max(1, min(int(seat_limit), 100))
    ws = {"id": _id("ws"), "name": name.strip()[:80] or "Workspace", "kind": kind, "seat_limit": seat_limit, "created_at": _now()}
    rows = _load("workspaces.json", [])
    rows.append(ws)
    _save("workspaces.json", rows)
    audit("workspace.create", user["username"], {"id": ws["id"], "kind": kind})
    return ws


def add_member(actor: Dict[str, Any], workspace_id: str, username: str, password: str, role: str) -> Dict[str, Any]:
    require(actor, "admin")
    if actor["role"] != "owner" and workspace_id != actor["workspace_id"]:
        raise PermissionError("cannot manage another workspace")
    if role == "owner" and actor["role"] != "owner":
        raise PermissionError("only an owner can create an owner")
    return _create_user(username, password, role, workspace_id)


def list_members(user: Dict[str, Any], workspace_id: str) -> List[Dict[str, Any]]:
    require(user, "admin")
    if user["role"] != "owner" and workspace_id != user["workspace_id"]:
        raise PermissionError("cannot read another workspace")
    return [public_user(u) for u in _load("users.json", []) if u.get("workspace_id") == workspace_id]


def branding_get() -> Dict[str, Any]:
    return _load("branding.json", {
        "org_name": "Dark Moon Full",
        "accent": "#e4c27a",
        "footer": "Independent fork. Not Darkmoon Pro. Authorized testing only.",
        "logo_url": "",
    })


def branding_put(user: Dict[str, Any], patch: Dict[str, Any]) -> Dict[str, Any]:
    require(user, "admin")
    current = branding_get()
    for key in ("org_name", "accent", "footer", "logo_url"):
        if key in patch and isinstance(patch[key], str):
            current[key] = patch[key][:240]
    _save("branding.json", current)
    audit("branding.update", user["username"], {})
    return current


def maintenance_get() -> Dict[str, Any]:
    return _load("maintenance.json", {"windows": [], "timezone": "UTC"})


def maintenance_put(user: Dict[str, Any], policy: Dict[str, Any]) -> Dict[str, Any]:
    require(user, "admin")
    windows = []
    for row in policy.get("windows") or []:
        windows.append({
            "days": [int(d) for d in row.get("days") or [] if int(d) in range(7)],
            "start": str(row.get("start") or "00:00")[:5],
            "end": str(row.get("end") or "23:59")[:5],
        })
    saved = {"windows": windows, "timezone": "UTC"}
    _save("maintenance.json", saved)
    audit("maintenance.update", user["username"], {"windows": len(windows)})
    return saved


def _minutes(hhmm: str) -> int:
    hour, minute = hhmm.split(":")
    return int(hour) * 60 + int(minute)


def window_open(when: Optional[datetime] = None) -> bool:
    policy = maintenance_get()
    windows = policy.get("windows") or []
    if not windows:
        return True
    when = when or datetime.now(timezone.utc)
    minute = when.hour * 60 + when.minute
    for row in windows:
        if when.weekday() not in row["days"]:
            continue
        if _minutes(row["start"]) <= minute <= _minutes(row["end"]):
            return True
    return False


def _campaign_visible(user: Dict[str, Any], campaign: Dict[str, Any]) -> bool:
    ws = campaign.get("workspace_id")
    if not ws or user["role"] == "owner":
        return True
    return ws == user["workspace_id"]


def list_campaigns(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    require(user, "viewer")
    rows = []
    for camp in store.load_campaigns():
        if _campaign_visible(user, camp):
            rows.append(_campaign_summary(camp))
    return rows


def _campaign_summary(camp: Dict[str, Any]) -> Dict[str, Any]:
    keep = ("id", "project_id", "target_id", "date", "status", "overall_risk", "stats",
            "executive_summary", "duration_seconds", "workspace_id", "methodology")
    return {k: camp.get(k) for k in keep}


def get_campaign(user: Dict[str, Any], campaign_id: str) -> Dict[str, Any]:
    require(user, "viewer")
    camp = store.load_campaign(campaign_id)
    if camp is None or not _campaign_visible(user, camp):
        raise LookupError("campaign not found")
    return camp


def _clean_finding(vuln: Dict[str, Any], include_evidence: bool) -> Dict[str, Any]:
    if include_evidence:
        return vuln
    return {k: v for k, v in vuln.items() if k not in _EVIDENCE_KEYS}


def list_findings(user: Dict[str, Any], campaign_id: str, include_evidence: bool = False) -> List[Dict[str, Any]]:
    get_campaign(user, campaign_id)
    if include_evidence:
        require(user, "operator")
    return [_clean_finding(v, include_evidence) for v in store.load_vulnerabilities(campaign_id)]


def list_projects(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    require(user, "viewer")
    return store.load_projects() or []


def report_markdown(user: Dict[str, Any], campaign_id: str) -> str:
    camp = get_campaign(user, campaign_id)
    path = camp.get("report_path") or ""
    text = store.load_report_content(path) if path else None
    if text:
        return text
    brand = branding_get()
    lines = [
        f"# {brand['org_name']} assessment report",
        "",
        f"Campaign: {camp.get('id')}",
        f"Status: {camp.get('status')}",
        f"Risk: {camp.get('overall_risk')}",
        "",
        str(camp.get("executive_summary") or ""),
        "",
        "## Findings",
    ]
    for vuln in store.load_vulnerabilities(campaign_id):
        lines.append(f"- [{vuln.get('severity', 'info')}] {vuln.get('title') or vuln.get('name') or vuln.get('id')}")
    lines += ["", brand["footer"]]
    return "\n".join(lines)


def report_pdf(user: Dict[str, Any], campaign_id: str) -> bytes:
    brand = branding_get()
    return render_pdf(brand["org_name"], report_markdown(user, campaign_id))


def submission_template(user: Dict[str, Any], campaign_id: str, kind: str) -> str:
    if kind not in ("hackerone", "bugcrowd"):
        raise ValueError("template must be hackerone or bugcrowd")
    require(user, "operator")
    camp = get_campaign(user, campaign_id)
    blocks = [f"# {kind} submission draft", "", f"Program notes: fill the programme name before sending.", f"Campaign: {camp.get('id')}", ""]
    for vuln in store.load_vulnerabilities(campaign_id):
        title = vuln.get("title") or vuln.get("name") or vuln.get("id")
        blocks += [
            f"## {title}",
            f"Severity: {vuln.get('severity', 'unspecified')}",
            f"Asset: {vuln.get('asset') or vuln.get('endpoint') or vuln.get('target') or 'unspecified'}",
            "",
            "### Summary",
            str(vuln.get("description") or vuln.get("summary") or "Operator to complete from the finding."),
            "",
            "### Remediation",
            str(vuln.get("remediation") or vuln.get("recommendation") or "Operator to complete."),
            "",
            "Evidence stays in the local report. Do not paste secrets into the programme form.",
            "",
        ]
    return "\n".join(blocks)


def paths_for(user: Dict[str, Any], campaign_id: str) -> Dict[str, Any]:
    camp = get_campaign(user, campaign_id)
    vulns = store.load_vulnerabilities(campaign_id)
    nodes = store.load_infrastructure(campaign_id) or []
    ledger = _load("ledgers.json", {}).get(campaign_id, [])
    qualified = _qualify_ledger(ledger)
    built: Dict[str, Any] = {"available": False}
    try:
        from api.attack_paths import build_paths
        built = {"available": True, "paths": build_paths(camp, nodes, [], vulns)}
    except Exception as exc:  # the engine abstains rather than inventing a path
        built = {"available": False, "reason": exc.__class__.__name__}
    return {
        "campaign_id": campaign_id,
        "possible": built,
        "ledger_lines": len(ledger),
        "qualified": qualified,
        "note": "A link is evidence-backed only when edge_verifier accepts a server execution record. Otherwise it stays possible.",
    }


def _qualify_ledger(lines: List[Dict[str, Any]]) -> Dict[str, Any]:
    if not lines:
        return {"executions": 0, "states": {}}
    try:
        from api.edge_verifier import executions_from_lines
        records = executions_from_lines(lines, lines[0].get("run_id"))
    except Exception:
        return {"executions": 0, "states": {}, "error": "ledger_unreadable"}
    return {"executions": len(records)}


def add_ledger(user: Dict[str, Any], campaign_id: str, lines: List[Dict[str, Any]]) -> Dict[str, Any]:
    require(user, "operator")
    get_campaign(user, campaign_id)
    if not isinstance(lines, list) or len(lines) > 500:
        raise ValueError("lines must be a list of at most 500 records")
    clean = []
    for line in lines:
        if not isinstance(line, dict):
            raise ValueError("ledger line must be an object")
        blob = json.dumps(line)
        if _SECRETISH.search(blob) or len(blob) > 4000:
            raise ValueError("ledger line looks like it carries a secret or is too large")
        clean.append(line)
    all_ledgers = _load("ledgers.json", {})
    all_ledgers[campaign_id] = (all_ledgers.get(campaign_id) or []) + clean
    _save("ledgers.json", all_ledgers)
    audit("ledger.append", user["username"], {"campaign_id": campaign_id, "count": len(clean)})
    return {"stored": len(clean)}


def annotate(user: Dict[str, Any], campaign_id: str, text: str, finding_id: str = "") -> Dict[str, Any]:
    require(user, "operator")
    get_campaign(user, campaign_id)
    text = (text or "").strip()
    if not text or len(text) > 240 or _SECRETISH.search(text):
        raise ValueError("annotation must be a short value-free note")
    row = {"id": _id("ann"), "campaign_id": campaign_id, "finding_id": finding_id, "text": text, "at": _now(), "actor": user["username"]}
    rows = _load("annotations.json", [])
    rows.append(row)
    _save("annotations.json", rows)
    return row


def queue_run(user: Dict[str, Any], target: str, prompt: str, override_reason: str = "") -> Dict[str, Any]:
    require(user, "operator")
    target = (target or "").strip()
    if not target:
        raise ValueError("target is required")
    from full.advance import enqueue, scope_allows
    if not scope_allows(target):
        audit("run.refused", user["username"], {"target": target, "reason": "scope"})
        raise PermissionError("target is outside the launch scope")
    open_now = window_open()
    if not open_now and not override_reason.strip():
        audit("run.refused", user["username"], {"target": target})
        raise PermissionError("outside the maintenance window")
    if override_reason.strip():
        audit("run.override", user["username"], {"reason": override_reason.strip()[:240]})
    run_key = secrets.token_hex(4)
    row = {
        "id": _id("run"),
        "target": target[:200],
        "prompt": prompt[:2000],
        "status": "queued",
        "actor": user["username"],
        "workspace_id": user["workspace_id"],
        "at": _now(),
        "override": bool(override_reason.strip()),
        "run_key": run_key,
        "cli": f'DARKMOON_CAMPAIGN_FRAG={run_key} ./darkmoon.sh "TARGET: {target}"',
    }
    rows = _load("runs.json", [])
    rows.append(row)
    _save("runs.json", rows)
    enqueue(row)
    audit("run.queue", user["username"], {"id": row["id"], "target": row["target"], "run_key": run_key})
    return row


def list_schedules(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    require(user, "viewer")
    return _load("schedules.json", [])


def create_schedule(user: Dict[str, Any], body: Dict[str, Any]) -> Dict[str, Any]:
    require(user, "operator")
    when = str(body.get("run_at") or "")
    row = {
        "id": _id("sch"),
        "name": str(body.get("name") or "Scheduled assessment")[:80],
        "target": str(body.get("target") or "").strip()[:200],
        "prompt": str(body.get("prompt") or "")[:2000],
        "run_at": when,
        "recurrence": str(body.get("recurrence") or "once"),
        "enabled": True,
        "actor": user["username"],
        "workspace_id": user["workspace_id"],
    }
    if not row["target"] or not row["run_at"]:
        raise ValueError("target and run_at are required")
    if row["recurrence"] not in ("once", "daily", "weekly"):
        raise ValueError("recurrence must be once, daily or weekly")
    rows = _load("schedules.json", [])
    rows.append(row)
    _save("schedules.json", rows)
    audit("schedule.create", user["username"], {"id": row["id"]})
    return row


def delete_schedule(user: Dict[str, Any], schedule_id: str) -> None:
    require(user, "operator")
    rows = [r for r in _load("schedules.json", []) if r.get("id") != schedule_id]
    _save("schedules.json", rows)
    audit("schedule.delete", user["username"], {"id": schedule_id})


def scheduler_tick(user: Dict[str, Any], now: Optional[datetime] = None) -> Dict[str, Any]:
    require(user, "admin")
    now = now or datetime.now(timezone.utc)
    acted = []
    rows = _load("schedules.json", [])
    for row in rows:
        if not row.get("enabled"):
            continue
        try:
            due = datetime.fromisoformat(row["run_at"].replace("Z", "+00:00"))
        except ValueError:
            continue
        if due > now:
            continue
        if not window_open(now):
            row["last_status"] = "skipped_window"
            acted.append({"id": row["id"], "status": "skipped_window"})
            audit("schedule.skip", user["username"], {"id": row["id"]})
        else:
            queued = queue_run(user, row["target"], row.get("prompt") or "")
            row["last_status"] = "queued"
            row["last_run_id"] = queued["id"]
            acted.append({"id": row["id"], "status": "queued", "run_id": queued["id"]})
            if row["recurrence"] == "once":
                row["enabled"] = False
        row["last_tick"] = now.isoformat()
    _save("schedules.json", rows)
    try:
        from full.advance import score_drift
        drift = score_drift(user)
    except Exception:
        drift = []
    return {"acted": acted, "score_drops": drift}


def start_retest(user: Dict[str, Any], campaign_id: str, reason: str = "") -> Dict[str, Any]:
    require(user, "operator")
    get_campaign(user, campaign_id)
    if not window_open():
        raise PermissionError("outside the maintenance window")
    row = {
        "id": _id("re"),
        "campaign_id": campaign_id,
        "reason": reason[:240],
        "status": "queued",
        "coverage_met": False,
        "actor": user["username"],
        "at": _now(),
    }
    rows = _load("retests.json", [])
    rows.append(row)
    _save("retests.json", rows)
    audit("retest.start", user["username"], {"id": row["id"], "campaign_id": campaign_id})
    return row


def complete_retest(user: Dict[str, Any], retest_id: str, coverage_met: bool, notes: str = "") -> Dict[str, Any]:
    require(user, "operator")
    rows = _load("retests.json", [])
    row = next((r for r in rows if r["id"] == retest_id), None)
    if row is None:
        raise LookupError("retest not found")
    row["status"] = "completed"
    row["coverage_met"] = bool(coverage_met)
    row["notes"] = notes[:500]
    row["completed_at"] = _now()
    _save("retests.json", rows)
    verified = 0
    if coverage_met:
        verified = _verify_applied(row["campaign_id"])
    try:
        from full.advance import note_retest
        note_retest(row["campaign_id"], bool(coverage_met))
    except Exception:
        pass
    audit("retest.complete", user["username"], {"id": retest_id, "coverage_met": bool(coverage_met), "verified": verified})
    row["verified_actions"] = verified
    return row


def _treatment() -> Dict[str, Any]:
    return _load("treatment.json", {})


def set_treatment(user: Dict[str, Any], campaign_id: str, finding_id: str, status: str, note: str = "") -> Dict[str, Any]:
    require(user, "admin")
    get_campaign(user, campaign_id)
    if status not in ("open", "accepted", "deferred", "applied"):
        raise ValueError("status must be open, accepted, deferred or applied")
    doc = _treatment()
    key = f"{campaign_id}:{finding_id}"
    row = {
        "campaign_id": campaign_id,
        "finding_id": finding_id,
        "status": status,
        "note": note[:240],
        "verified": False,
        "actor": user["username"],
        "at": _now(),
    }
    doc[key] = row
    _save("treatment.json", doc)
    audit("treatment.set", user["username"], {"key": key, "status": status})
    return row


def list_treatment(user: Dict[str, Any], campaign_id: str) -> List[Dict[str, Any]]:
    get_campaign(user, campaign_id)
    return [row for row in _treatment().values() if row.get("campaign_id") == campaign_id]


def _verify_applied(campaign_id: str) -> int:
    doc = _treatment()
    count = 0
    for row in doc.values():
        if row.get("campaign_id") == campaign_id and row.get("status") == "applied" and not row.get("verified"):
            row["verified"] = True
            row["verified_at"] = _now()
            count += 1
    _save("treatment.json", doc)
    return count


def save_credential(user: Dict[str, Any], name: str, provider: str, token: str) -> Dict[str, Any]:
    require(user, "admin")
    if not token or len(token) < 8:
        raise ValueError("token is required")
    providers = {
        "github", "gitlab", "gitea", "gogs", "bitbucket", "azure_devops", "generic_git", "ssh",
    }
    if provider not in providers:
        raise ValueError("unsupported git provider")
    row = {
        "id": _id("cred"),
        "name": name[:80] or provider,
        "provider": provider,
        "hint": "…" + token[-4:],
        "seal": seal(token),
        "actor": user["username"],
        "at": _now(),
    }
    rows = _load("credentials.json", [])
    rows.append(row)
    _save("credentials.json", rows)
    audit("credential.save", user["username"], {"id": row["id"], "provider": provider})
    return {k: row[k] for k in ("id", "name", "provider", "hint", "at")}


def list_credentials(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    require(user, "operator")
    return [{k: row[k] for k in ("id", "name", "provider", "hint", "at") if k in row} for row in _load("credentials.json", [])]


def _credential_token(ref: str) -> str:
    row = next((r for r in _load("credentials.json", []) if r["id"] == ref), None)
    if row is None:
        raise LookupError("credential not found")
    return open_seal(row["seal"])


def remediate(user: Dict[str, Any], campaign_id: str, repo: str = "", credential_ref: str = "", dry_run: bool = True) -> Dict[str, Any]:
    require(user, "operator")
    get_campaign(user, campaign_id)
    findings = [
        v for v in store.load_vulnerabilities(campaign_id)
        if str(v.get("status") or v.get("proof_level") or "").lower() in ("exploited", "confirmed", "verified")
        or str(v.get("severity") or "").lower() in ("critical", "high", "medium", "low")
    ]
    packets = []
    token_ok = False
    if credential_ref:
        _credential_token(credential_ref)  # resolve locally; never return it
        token_ok = True
    for vuln in findings:
        title = vuln.get("title") or vuln.get("name") or vuln.get("id")
        advice = vuln.get("remediation") or vuln.get("recommendation") or ""
        if not advice:
            disposition = "skipped"
            summary = "No remediation text on the finding. Nothing was invented."
        elif dry_run or not repo or not token_ok:
            disposition = "proposed"
            summary = "Local review packet only. No pull request was opened."
        else:
            disposition = "draft"
            summary = "Credential and repo are present, but this edition does not push. A human opens the pull request."
        packets.append({
            "id": _id("fix"),
            "campaign_id": campaign_id,
            "finding_id": vuln.get("id"),
            "title": title,
            "disposition": disposition,
            "summary": summary,
            "recommendation": str(advice)[:2000],
            "repo": repo[:300],
            "credential_ref": credential_ref or None,
            "pr_url": None,
            "actor": user["username"],
            "at": _now(),
        })
    if not packets:
        packets.append({
            "id": _id("fix"),
            "campaign_id": campaign_id,
            "finding_id": None,
            "title": "No findings",
            "disposition": "skipped",
            "summary": "The campaign has no findings to remediate.",
            "recommendation": "",
            "repo": repo,
            "credential_ref": credential_ref or None,
            "pr_url": None,
            "actor": user["username"],
            "at": _now(),
        })
    rows = _load("remediation.json", [])
    rows.extend(packets)
    _save("remediation.json", rows)
    audit("remediation.run", user["username"], {"campaign_id": campaign_id, "packets": len(packets)})
    return {"campaign_id": campaign_id, "packets": packets, "pushed": False}


def link_pr(user: Dict[str, Any], packet_id: str, pr_url: str) -> Dict[str, Any]:
    require(user, "operator")
    if not pr_url.startswith("https://"):
        raise ValueError("pr_url must be https")
    rows = _load("remediation.json", [])
    row = next((r for r in rows if r["id"] == packet_id), None)
    if row is None:
        raise LookupError("remediation packet not found")
    row["pr_url"] = pr_url[:500]
    row["disposition"] = "proposed" if row["disposition"] == "skipped" else row["disposition"]
    row["linked_at"] = _now()
    _save("remediation.json", rows)
    audit("remediation.link", user["username"], {"id": packet_id})
    return row


def list_remediation(user: Dict[str, Any], campaign_id: str = "") -> List[Dict[str, Any]]:
    require(user, "viewer")
    rows = _load("remediation.json", [])
    if campaign_id:
        rows = [r for r in rows if r.get("campaign_id") == campaign_id]
    return rows


def metrics(user: Dict[str, Any]) -> Dict[str, Any]:
    require(user, "viewer")
    series = []
    for camp in store.load_campaigns():
        if not _campaign_visible(user, camp):
            continue
        stats = camp.get("stats") or {}
        series.append({
            "campaign_id": camp.get("id"),
            "date": camp.get("date"),
            "critical": stats.get("critical", 0),
            "high": stats.get("high", 0),
            "medium": stats.get("medium", 0),
            "low": stats.get("low", 0),
        })
    return {"series": series, "evidence": "withheld"}


def add_webhook(user: Dict[str, Any], url: str, secret: str) -> Dict[str, Any]:
    require(user, "admin")
    if not url.startswith("https://"):
        raise ValueError("webhook url must be https")
    row = {"id": _id("wh"), "url": url[:300], "secret_hint": "…" + secret[-4:], "seal": seal(secret), "at": _now()}
    rows = _load("webhooks.json", [])
    rows.append(row)
    _save("webhooks.json", rows)
    audit("webhook.add", user["username"], {"id": row["id"]})
    return {"id": row["id"], "url": row["url"], "secret_hint": row["secret_hint"]}


def list_webhooks(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    require(user, "admin")
    return [{"id": r["id"], "url": r["url"], "secret_hint": r.get("secret_hint")} for r in _load("webhooks.json", [])]


def sign_body(secret: str, body: bytes) -> str:
    return hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()


def webhook_signatures(payload: Dict[str, Any]) -> List[Dict[str, str]]:
    """Sign a payload for every webhook. Does not send it."""
    raw = json.dumps(payload, sort_keys=True).encode("utf-8")
    out = []
    for row in _load("webhooks.json", []):
        secret = open_seal(row["seal"])
        out.append({"id": row["id"], "url": row["url"], "signature": sign_body(secret, raw)})
    return out


def recent_events(limit: int = 20) -> List[Dict[str, Any]]:
    rows = _load("audit.json", [])
    return rows[-limit:]


def create_engagement(user: Dict[str, Any], target: str, notes: str = "") -> Dict[str, Any]:
    require(user, "operator")
    row = {
        "id": _id("eng"),
        "target": target[:200],
        "notes": notes[:1000],
        "status": "requested",
        "workspace_id": user["workspace_id"],
        "actor": user["username"],
        "at": _now(),
    }
    if not row["target"]:
        raise ValueError("target is required")
    rows = _load("engagements.json", [])
    rows.append(row)
    _save("engagements.json", rows)
    audit("engagement.create", user["username"], {"id": row["id"]})
    return row


def list_engagements(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    require(user, "viewer")
    return [r for r in _load("engagements.json", []) if user["role"] == "owner" or r.get("workspace_id") == user["workspace_id"]]


def oidc_settings_put(user: Dict[str, Any], body: Dict[str, Any]) -> Dict[str, Any]:
    require(user, "owner")
    saved = {
        "issuer": str(body.get("issuer") or "").rstrip("/"),
        "client_id": str(body.get("client_id") or ""),
        "client_secret_hint": "",
        "redirect_uri": str(body.get("redirect_uri") or ""),
    }
    secret = str(body.get("client_secret") or "")
    if secret:
        saved["client_secret_seal"] = seal(secret)
        saved["client_secret_hint"] = "…" + secret[-4:]
    if saved["issuer"] and not saved["issuer"].startswith("https://"):
        raise ValueError("issuer must be https")
    _save("oidc.json", saved)
    audit("oidc.update", user["username"], {})
    return {k: saved[k] for k in saved if "seal" not in k}


def oidc_start(redirect_after: str = "/") -> Dict[str, str]:
    cfg = _load("oidc.json", {})
    if not cfg.get("issuer") or not cfg.get("client_id"):
        raise LookupError("oidc is not configured")
    state = secrets.token_urlsafe(24)
    states = _load("oidc_states.json", [])
    states.append({"state": state, "at": _now(), "redirect": redirect_after[:200]})
    _save("oidc_states.json", states[-50:])
    query = urlencode({
        "response_type": "code",
        "client_id": cfg["client_id"],
        "redirect_uri": cfg.get("redirect_uri") or "",
        "scope": "openid profile email",
        "state": state,
    })
    return {"authorization_url": f"{cfg['issuer']}/authorize?{query}", "state": state}


def system_info() -> Dict[str, Any]:
    info = manifest()
    info["users"] = user_count()
    info["bootstrap_open"] = user_count() == 0
    return info


def new_state() -> str:
    return str(uuid.uuid4())
