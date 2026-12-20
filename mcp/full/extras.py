"""The rest of the full-edition control plane: paths, replay, providers, OIDC, webhooks."""

from __future__ import annotations

import json
import os
import re
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from api import json_storage as store
from full import service

_ENV_KEYS = (
    "OPENCODE_MODEL",
    "OPENCODE_LOCAL_BASE_URL",
    "OPENCODE_LOCAL_MODEL",
    "ANTHROPIC_BASE_URL",
    "OPENAI_BASE_URL",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
)
_URL_KEYS = {"OPENCODE_LOCAL_BASE_URL", "ANTHROPIC_BASE_URL", "OPENAI_BASE_URL"}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def fix_first(user: Dict[str, Any], campaign_id: str, finding_ids: List[str]) -> Dict[str, Any]:
    camp = service.get_campaign(user, campaign_id)
    vulns = store.load_vulnerabilities(campaign_id)
    nodes = store.load_infrastructure(campaign_id) or []
    try:
        from api.attack_paths import simulate
        simulated = simulate(camp, nodes, [], vulns, finding_ids)
    except Exception as exc:
        simulated = {"available": False, "reason": exc.__class__.__name__}
    return {
        "campaign_id": campaign_id,
        "finding_ids": finding_ids,
        "simulation": simulated,
        "note": "A simulation is not a completed retest and does not change the findings.",
    }


def frameworks(user: Dict[str, Any], campaign_id: str) -> Dict[str, Any]:
    camp = service.get_campaign(user, campaign_id)
    try:
        from api.framework_local import assessment_doc
        doc = assessment_doc(campaign_id)
    except Exception as exc:
        doc = None
        reason = exc.__class__.__name__
    else:
        reason = None
    return {"campaign_id": campaign_id, "methodology": camp.get("methodology"), "assessment": doc, "error": reason}


def replay(user: Dict[str, Any], campaign_id: str) -> Dict[str, Any]:
    """Read-only timeline. Tool output is not included."""
    service.get_campaign(user, campaign_id)
    events: List[Dict[str, Any]] = []
    live = store.DATA_DIR / "full" / "live" / f"{campaign_id}.jsonl"
    if live.exists():
        for line in live.read_text(encoding="utf-8").splitlines()[-200:]:
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(row, dict):
                events.append({k: row.get(k) for k in ("type", "tool", "exit_code", "at", "agent")})
    camp = service.get_campaign(user, campaign_id)
    for agent in camp.get("agents_dispatched") or []:
        if isinstance(agent, dict):
            events.append({"type": "agent", "agent": agent.get("agent"), "at": camp.get("date"), "status": agent.get("status")})
    return {"campaign_id": campaign_id, "events": events, "readonly": True}


def live_text(user: Dict[str, Any], campaign_id: str) -> str:
    service.get_campaign(user, campaign_id)
    rows = replay(user, campaign_id)["events"]
    if not rows:
        return "event: live\ndata: {\"type\":\"idle\"}\n\n"
    return "".join("event: live\ndata: " + json.dumps(row) + "\n\n" for row in rows)


def prometheus(user: Dict[str, Any]) -> str:
    data = service.metrics(user)
    lines = ["# HELP darkmoon_findings Findings by severity. Counts only.", "# TYPE darkmoon_findings gauge"]
    for row in data["series"]:
        cid = re.sub(r"[^A-Za-z0-9_:-]", "_", str(row.get("campaign_id") or "unknown"))
        for severity in ("critical", "high", "medium", "low"):
            lines.append(f'darkmoon_findings{{campaign="{cid}",severity="{severity}"}} {int(row.get(severity) or 0)}')
    return "\n".join(lines) + "\n"


def set_provider(user: Dict[str, Any], body: Dict[str, Any]) -> Dict[str, Any]:
    service.require(user, "admin")
    chosen = {}
    for key in _ENV_KEYS:
        if key not in body or body[key] in (None, ""):
            continue
        value = str(body[key])
        if "\n" in value or "\r" in value or len(value) > 300:
            raise ValueError(f"{key} is not a single line")
        if key in _URL_KEYS and not value.startswith(("http://", "https://")):
            raise ValueError(f"{key} must be an http(s) URL")
        chosen[key] = value
    if not chosen:
        raise ValueError("no provider fields")
    directory = store.DATA_DIR / "full"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "provider.env"
    lines = [f"{key}={value}" for key, value in chosen.items()]
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, ("\n".join(lines) + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    public = {key: ("set" if key.endswith("API_KEY") else value) for key, value in chosen.items()}
    service.audit("provider.update", user["username"], {"keys": list(public)})
    return {"applied": "next darkmoon.sh invocation, no image rebuild", "provider": public, "path": str(path)}


def set_email(user: Dict[str, Any], username: str, email: str) -> Dict[str, Any]:
    service.require(user, "admin")
    email = email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        raise ValueError("email is not valid")
    users = service._load("users.json", [])
    row = next((u for u in users if u["username"] == username.lower()), None)
    if row is None:
        raise LookupError("user not found")
    if user["role"] != "owner" and row.get("workspace_id") != user["workspace_id"]:
        raise PermissionError("cannot edit another workspace")
    row["email"] = email
    service._save("users.json", users)
    return service.public_user(row)


def issue_session(user_row: Dict[str, Any]) -> Dict[str, Any]:
    import secrets
    token = secrets.token_urlsafe(32)
    csrf = secrets.token_urlsafe(24)
    sessions = service._load("sessions.json", [])
    sessions.append({"token": token, "csrf": csrf, "user_id": user_row["id"], "created_at": _now()})
    service._save("sessions.json", sessions[-200:])
    service.audit("auth.oidc", user_row["username"], {})
    return {"token": token, "csrf": csrf, "user": service.public_user(user_row)}


def _http_form(url: str, data: Dict[str, str], headers: Dict[str, str]) -> Dict[str, Any]:
    raw = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=15) as res:
        return json.loads(res.read().decode())


def _http_get(url: str, headers: Dict[str, str]) -> Dict[str, Any]:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=15) as res:
        return json.loads(res.read().decode())


def oidc_exchange(code: str, state: str, http_form: Callable = _http_form, http_get: Callable = _http_get) -> Dict[str, Any]:
    cfg = service._load("oidc.json", {})
    if not cfg.get("issuer") or not cfg.get("client_id") or not cfg.get("client_secret_seal"):
        raise LookupError("oidc is not configured")
    states = service._load("oidc_states.json", [])
    row = next((s for s in states if s.get("state") == state and not s.get("used")), None)
    if row is None:
        raise PermissionError("oidc state is invalid")
    row["used"] = True
    service._save("oidc_states.json", states)
    from full.seal import open_seal
    secret = open_seal(cfg["client_secret_seal"])
    token = http_form(
        cfg["issuer"] + "/token",
        {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": cfg.get("redirect_uri") or "",
            "client_id": cfg["client_id"],
            "client_secret": secret,
        },
        {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"},
    )
    access = token.get("access_token")
    if not access:
        raise PermissionError("idp did not return an access token")
    info = http_get(cfg["issuer"] + "/userinfo", {"Authorization": "Bearer " + access, "Accept": "application/json"})
    email = str(info.get("email") or "").strip().lower()
    if not email:
        raise PermissionError("idp did not return an email")
    user = next((u for u in service._load("users.json", []) if u.get("email") == email), None)
    if user is None:
        raise PermissionError("no workspace member for this email")
    return issue_session(user)


def safe_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    banned = {"evidence", "request", "response", "payload", "token", "secret", "password", "stdout", "stderr"}
    return {k: v for k, v in payload.items() if k not in banned}


def deliver_webhooks(event: str, payload: Dict[str, Any], opener: Optional[Callable] = None) -> List[Dict[str, Any]]:
    document = {"event": event, "at": _now(), **safe_payload(payload)}
    body = json.dumps(document, sort_keys=True).encode()
    from full.seal import open_seal
    sent = []
    for row in service._load("webhooks.json", []):
        secret = open_seal(row["seal"])
        headers = {
            "Content-Type": "application/json",
            "X-Darkmoon-Event": event,
            "X-Darkmoon-Timestamp": document["at"],
            "X-Darkmoon-Signature": "sha256=" + service.sign_body(secret, body),
        }
        status = "queued"
        if opener is not None:
            opener(row["url"], body, headers)
            status = "sent"
        else:
            try:
                req = urllib.request.Request(row["url"], data=body, headers=headers, method="POST")
                with urllib.request.urlopen(req, timeout=8) as res:
                    status = f"sent:{res.status}"
            except Exception as exc:
                status = "failed:" + exc.__class__.__name__
        sent.append({"id": row["id"], "status": status})
    return sent


def privacy_recent(user: Dict[str, Any]) -> Dict[str, Any]:
    service.require(user, "admin")
    from full.privacy_audit import recent
    return {"events": recent()}


def posture(user: Dict[str, Any], campaign_id: str) -> Dict[str, Any]:
    """Cyber Score from the community executive core. Not a certification, and not a proof verdict."""
    camp = service.get_campaign(user, campaign_id)
    error = None
    score = None
    try:
        from api.exec_score import campaign_score
        score = campaign_score(campaign_id)
    except Exception as exc:
        error = exc.__class__.__name__
    findings = store.load_vulnerabilities(campaign_id) or []
    bands: Dict[str, int] = {}
    try:
        from api.severity_norm import normalize
        for vuln in findings:
            if isinstance(vuln, dict):
                band, _note = normalize(vuln.get("severity"), vuln.get("cvss_score") or vuln.get("cvss"))
                bands[band] = bands.get(band, 0) + 1
    except Exception:
        bands = {}
    return {
        "campaign_id": campaign_id,
        "status": camp.get("status"),
        "cyber_score": _public_score(score),
        "severity_bands": bands,
        "score_error": error,
        "note": "The grade is the community Cyber Score. It is not a compliance audit. This endpoint does not mark a path proven.",
    }


def _public_score(score: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(score, dict):
        return None
    keep = {}
    for key in ("score", "grade", "score_status", "band"):
        if key in score and not isinstance(score[key], (dict, list)):
            keep[key] = score[key]
    return keep or None
