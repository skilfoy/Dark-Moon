"""The four MCP tools the commercial edition adds, backed by the local control plane.

Registered from src/server.py. They never return evidence bodies or secrets.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


def _operator():
    """Tool calls are already inside the trusted MCP process. Attribute them to the engine."""
    return {
        "id": "usr_engine",
        "username": "engine",
        "role": "operator",
        "workspace_id": "ws_default",
        "token": "",
        "csrf": "",
    }


def dashboard_list_findings(campaign_id: str) -> Dict[str, Any]:
    """Findings for this campaign with evidence fields removed."""
    from full import service
    try:
        findings = service.list_findings(_operator(), campaign_id, include_evidence=False)
    except LookupError:
        return {"ok": False, "error": "campaign not found"}
    return {"ok": True, "campaign_id": campaign_id, "findings": findings, "evidence": "masked"}


def record_evidence_annotations(campaign_id: str, text: str, finding_id: str = "") -> Dict[str, Any]:
    """Store a short value-free annotation. Rejects anything that looks like a secret."""
    from full import service
    try:
        row = service.annotate(_operator(), campaign_id, text, finding_id)
    except (LookupError, ValueError, PermissionError) as exc:
        return {"ok": False, "error": str(exc)}
    return {"ok": True, "annotation": row}


def dashboard_link_pr(packet_id: str, pr_url: str) -> Dict[str, Any]:
    """Attach a human-opened pull request URL to a remediation packet. Never merges."""
    from full import service
    try:
        row = service.link_pr(_operator(), packet_id, pr_url)
    except (LookupError, ValueError, PermissionError) as exc:
        return {"ok": False, "error": str(exc)}
    public = {k: row.get(k) for k in ("id", "campaign_id", "finding_id", "disposition", "pr_url")}
    return {"ok": True, "packet": public}


def remediation_run(campaign_id: str, repo: str = "", credential_ref: str = "", dry_run: bool = True) -> Dict[str, Any]:
    """Build defensive review packets for findings that already carry remediation text.

    Does not generate exploits, does not push, and does not merge.
    """
    from full import service
    try:
        result = service.remediate(_operator(), campaign_id, repo, credential_ref, dry_run)
    except (LookupError, ValueError, PermissionError) as exc:
        return {"ok": False, "error": str(exc)}
    packets = [
        {k: row.get(k) for k in ("id", "finding_id", "title", "disposition", "summary", "pr_url")}
        for row in result["packets"]
    ]
    return {"ok": True, "campaign_id": campaign_id, "pushed": False, "packets": packets}
