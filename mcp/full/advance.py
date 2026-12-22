"""Control-plane upgrades. No exploit generation, no auto-merge, no toolbox start."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from full import service

_MODEL = re.compile(r"[A-Za-z0-9_.:/@+-]{1,120}")
_PATH = re.compile(r"[A-Za-z0-9_./-]{1,180}")


def host_of(value: str) -> str:
    text = (value or "").strip().lower()
    if "://" in text:
        return (urlparse(text).hostname or "").lower()
    return text


def scope_allows(target: str) -> bool:
    doc = service._load("scope.json", {})
    allowed = [str(item) for item in (doc.get("targets") or [])]
    if not allowed and not doc.get("enforce"):
        return True
    host = host_of(target)
    if not host:
        return False
    return any(host == host_of(item) for item in allowed)


def set_scope(user: Dict[str, Any], targets: List[str], enforce: bool = True) -> Dict[str, Any]:
    service.require(user, "admin")
    clean = []
    for item in targets:
        host = host_of(str(item))
        if not host or len(host) > 200 or " " in host:
            raise ValueError("scope targets must be hosts")
        clean.append(host)
    doc = {"targets": clean, "enforce": bool(enforce) or bool(clean)}
    service._save("scope.json", doc)
    service.audit("scope.put", user["username"], {"count": len(clean)})
    return doc


def get_scope(user: Dict[str, Any]) -> Dict[str, Any]:
    service.require(user, "viewer")
    doc = service._load("scope.json", {})
    return {"targets": doc.get("targets") or [], "enforce": bool(doc.get("enforce"))}


def enqueue(run: Dict[str, Any], root: Optional[Path] = None) -> None:
    """Append a launch line for the supervisor. The prompt is not copied."""
    base = root or service.store.DATA_DIR
    path = base / "full" / "queue.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    row = {
        "id": run.get("id"),
        "target": run.get("target"),
        "run_key": run.get("run_key"),
        "cli": run.get("cli"),
        "at": run.get("at"),
    }
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(row) + "\n")


def record_model(user: Dict[str, Any], campaign_id: str, finding_id: str, model: str) -> Dict[str, Any]:
    service.get_campaign(user, campaign_id)
    service.require(user, "operator")
    name = (model or "").strip()
    if not _MODEL.fullmatch(name):
        raise ValueError("model must be a single name")
    finding = (finding_id or "").strip()
    if not finding or len(finding) > 80:
        raise ValueError("finding id is required")
    row = {
        "campaign_id": campaign_id,
        "finding_id": finding,
        "model": name,
        "retest_coverage_met": False,
        "at": service._now(),
    }
    rows = service._load("models.json", [])
    rows.append(row)
    service._save("models.json", rows)
    return row


def note_retest(campaign_id: str, coverage_met: bool) -> int:
    rows = service._load("models.json", [])
    changed = 0
    for row in rows:
        if row.get("campaign_id") == campaign_id:
            row["retest_coverage_met"] = bool(coverage_met)
            changed += 1
    if changed:
        service._save("models.json", rows)
    return changed


def model_summary(user: Dict[str, Any], campaign_id: str) -> Dict[str, Any]:
    service.get_campaign(user, campaign_id)
    groups: Dict[str, Dict[str, Any]] = {}
    for row in service._load("models.json", []):
        if row.get("campaign_id") != campaign_id:
            continue
        bucket = groups.setdefault(row["model"], {"model": row["model"], "findings": 0, "coverage_met": 0})
        bucket["findings"] += 1
        if row.get("retest_coverage_met"):
            bucket["coverage_met"] += 1
    return {
        "campaign_id": campaign_id,
        "models": list(groups.values()),
        "note": "Counts only. No model input and no evidence. Coverage is the campaign retest, not a per-finding proof.",
    }


def score_drift(user: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Remember the community Cyber Score. Alert only when the number falls. No evidence."""
    history = service._load("scores.json", {})
    alerts = []
    try:
        from api.exec_score import campaign_score
    except Exception:
        return []
    for camp in service.list_campaigns(user):
        cid = camp.get("id")
        if not cid:
            continue
        try:
            doc = campaign_score(cid) or {}
        except Exception:
            continue
        score = doc.get("score")
        if not isinstance(score, int):
            continue
        previous = history.get(cid, {}).get("score") if isinstance(history.get(cid), dict) else None
        history[cid] = {"score": score, "grade": doc.get("grade"), "at": service._now()}
        if isinstance(previous, int) and score < previous:
            alerts.append({"campaign_id": cid, "previous": previous, "score": score, "delta": score - previous})
    service._save("scores.json", history)
    if alerts:
        try:
            from full.extras import deliver_webhooks
            deliver_webhooks("score.drop", {"drops": alerts})
        except Exception:
            pass
    return alerts


def live_findings(user: Dict[str, Any], campaign_id: str) -> str:
    findings = service.list_findings(user, campaign_id, include_evidence=False)
    rows = []
    for vuln in findings:
        if not isinstance(vuln, dict):
            continue
        rows.append({"type": "finding", "id": vuln.get("id"), "severity": vuln.get("severity"), "status": vuln.get("status")})
    if not rows:
        return "event: finding\ndata: {\"type\":\"idle\"}\n\n"
    return "".join("event: finding\ndata: " + json.dumps(row) + "\n\n" for row in rows)


def mask_report(text: str) -> str:
    """Hide evidence-shaped sections on the HTML report page."""
    out = []
    skip = False
    for line in text.splitlines():
        stripped = line.strip().lower()
        if stripped.startswith("#"):
            skip = any(word in stripped for word in ("evidence", "request", "response", "payload"))
            out.append(line)
            if skip:
                out.append("[redacted]")
            continue
        if skip:
            continue
        if re.search(r"(?i)\b(evidence|request|response|payload|password|secret|token)\s*[:=]", line):
            out.append("[redacted]")
            continue
        out.append(line)
    return "\n".join(out)


def _diff_path(header: str) -> str:
    path = header.strip()
    if path.startswith("b/") or path.startswith("a/"):
        path = path[2:]
    path = path.replace("\\", "/")
    if not _PATH.fullmatch(path) or ".." in Path(path).parts or path.startswith("/"):
        raise ValueError("diff path is not a relative file")
    return path


def validate_unified_diff(diff: str) -> List[str]:
    """Check shape and paths. Does not write, and does not need the original tree."""
    files, _chunks = _split_diff(diff)
    if not files:
        raise ValueError("diff has no files")
    return files


def apply_unified_diff(root: Path, diff: str) -> List[str]:
    """Apply a text unified diff onto a tree. Rejects traversal and binaries."""
    _files, chunks = _split_diff(diff)
    written = []
    for path, chunk in chunks:
        target = root / path
        original = target.read_text(encoding="utf-8").splitlines() if target.is_file() else []
        updated = _apply_hunks(original, chunk)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("\n".join(updated) + ("\n" if updated else ""), encoding="utf-8")
        written.append(path)
    if not written:
        raise ValueError("diff has no files")
    return written


def _split_diff(diff: str):
    if not diff or len(diff) > 65536 or "\x00" in diff:
        raise ValueError("diff must be a short text file")
    if not diff.startswith("diff --git "):
        raise ValueError("diff must be a unified git diff")
    chunks: List[List[str]] = []
    current: List[str] = []
    for line in diff.splitlines():
        if line.startswith("diff --git ") and current:
            chunks.append(current)
            current = [line]
        else:
            current.append(line)
    if current:
        chunks.append(current)
    files: List[str] = []
    paired: List[tuple] = []
    for chunk in chunks:
        plus = next((line[4:] for line in chunk if line.startswith("+++ ")), "")
        if plus.strip() == "/dev/null":
            continue
        path = _diff_path(plus)
        if not any(line.startswith("@@") for line in chunk):
            raise ValueError("diff hunk is not unified")
        files.append(path)
        paired.append((path, chunk))
    return files, paired


def _apply_hunks(original: List[str], chunk: List[str]) -> List[str]:
    result = list(original)
    cursor = 0
    i = 0
    while i < len(chunk):
        line = chunk[i]
        if not line.startswith("@@"):
            i += 1
            continue
        match = re.search(r"@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@", line)
        if not match:
            raise ValueError("diff hunk is not unified")
        start = max(int(match.group(1)) - 1, 0)
        # Apply relative to the original start, adjusted by lines already inserted or removed before it.
        pos = start + cursor
        i += 1
        while i < len(chunk) and not chunk[i].startswith("@@") and not chunk[i].startswith("diff --git "):
            row = chunk[i]
            if row.startswith("\\"):
                i += 1
                continue
            if row.startswith("-"):
                if pos >= len(result) or result[pos] != row[1:]:
                    raise ValueError("diff did not apply")
                del result[pos]
                cursor -= 1
            elif row.startswith("+"):
                result.insert(pos, row[1:])
                pos += 1
                cursor += 1
            elif row.startswith(" "):
                if pos >= len(result) or result[pos] != row[1:]:
                    raise ValueError("diff did not apply")
                pos += 1
            i += 1
    return result


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        raise urllib.error.HTTPError(req.full_url, code, msg, headers, fp)


_OPENER = urllib.request.build_opener(_NoRedirect)


def loopback_probe(plans: List[Dict[str, Any]]) -> str:
    """Re-run recorded HTTP probes against 127.0.0.1 only. Never a shell, never a redirect."""
    from full.sandbox import evaluate_probe
    saw = []
    for plan in plans:
        if plan.get("expect") != "exploit" and plan.get("kind") != "exploit":
            continue
        port = int(plan.get("port") or 0)
        path = str(plan.get("path") or "")
        method = str(plan.get("method") or "GET").upper()
        if (
            not (1 <= port <= 65535)
            or not path.startswith("/")
            or "//" in path
            or "\\" in path
            or any(part == ".." for part in path.split("/"))
            or method not in ("GET", "POST", "PUT", "HEAD")
        ):
            raise ValueError("probe is not a loopback HTTP path")
        url = f"http://127.0.0.1:{port}{path}"
        parsed = urlparse(url)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1":
            raise ValueError("probe is not a loopback HTTP path")
        req = urllib.request.Request(url, method=method)
        try:
            with _OPENER.open(req, timeout=3) as res:
                body = res.read(4096).decode("utf-8", "replace")
                status = getattr(res, "status", None) or res.getcode()
        except urllib.error.HTTPError as exc:
            status = exc.code
            body = exc.read(4096).decode("utf-8", "replace")
        except Exception:
            return "inconclusive"
        if 300 <= int(status) < 400:
            saw.append("inconclusive")
            continue
        verdict = evaluate_probe(status, body, plan)
        if verdict == "exploited":
            saw.append("still_open")
        elif str(plan.get("marker") or "") and str(plan.get("marker")) not in body:
            saw.append("closed")
        else:
            saw.append("inconclusive")
    if any(item == "still_open" for item in saw):
        return "still_open"
    if saw and all(item == "closed" for item in saw):
        return "closed"
    return "inconclusive"


def review_fix(
    user: Dict[str, Any],
    campaign_id: str,
    finding_id: str,
    diff: str = "",
    probe: Optional[str] = None,
    confirm: bool = False,
) -> Dict[str, Any]:
    """A fix stays a proposal until a loopback probe says the recorded condition is closed.

    confirm never merges. It only marks the review ready for the existing draft-PR path.
    """
    service.require(user, "operator")
    service.get_campaign(user, campaign_id)
    findings = service.list_findings(user, campaign_id, include_evidence=False)
    finding = next((row for row in findings if str(row.get("id")) == str(finding_id)), None)
    if finding is None:
        raise LookupError("finding not found")
    remediation = str(finding.get("remediation") or finding.get("recommendation") or "").strip()
    if not remediation:
        return {"disposition": "skipped", "pushed": False, "merged": False, "reason": "no remediation text on the finding"}
    patched: List[str] = []
    if diff:
        patched = validate_unified_diff(diff)
    if probe is None:
        return {
            "disposition": "proposal",
            "pushed": False,
            "merged": False,
            "patch_files": patched,
            "reason": "not retested",
        }
    if probe == "still_open":
        return {"disposition": "still_open", "pushed": False, "merged": False, "patch_files": patched}
    if probe != "closed":
        return {"disposition": "inconclusive", "pushed": False, "merged": False, "patch_files": patched}
    if confirm is not True:
        return {"disposition": "closed", "pushed": False, "merged": False, "patch_files": patched, "reason": "confirm required before a draft review"}
    return {
        "disposition": "ready_for_review",
        "pushed": False,
        "merged": False,
        "patch_files": patched,
        "reason": "closed on the recorded probe; a person still opens the draft",
    }
