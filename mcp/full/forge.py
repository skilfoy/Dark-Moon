"""Open a review pull request. Never merges. The token stays in the Authorization header."""

from __future__ import annotations

import json
import urllib.request
from typing import Any, Callable, Dict, Optional
from urllib.parse import urlparse

from full import service

Http = Callable[[str, str, Dict[str, str], Optional[bytes]], Dict[str, Any]]


def _default_http(method: str, url: str, headers: Dict[str, str], body: Optional[bytes]) -> Dict[str, Any]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    with urllib.request.urlopen(req, timeout=20) as res:
        raw = res.read().decode()
        return json.loads(raw) if raw else {}


def _repo_parts(repo: str) -> tuple:
    parsed = urlparse(repo if "://" in repo else "https://" + repo)
    host = parsed.netloc
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) < 2 or not host:
        raise ValueError("repo must look like https://host/owner/name")
    name = parts[1][:-4] if parts[1].endswith(".git") else parts[1]
    return host, parts[0], name


def open_review_pr(user: Dict[str, Any], packet_id: str, credential_ref: str, confirm: bool, http: Http = _default_http) -> Dict[str, Any]:
    service.require(user, "admin")
    if confirm is not True:
        raise PermissionError("confirm must be true; nothing was pushed")
    rows = service._load("remediation.json", [])
    packet = next((r for r in rows if r["id"] == packet_id), None)
    if packet is None:
        raise LookupError("remediation packet not found")
    if packet.get("disposition") == "skipped" or not packet.get("recommendation"):
        raise ValueError("there is no review text to open")
    cred = next((c for c in service._load("credentials.json", []) if c["id"] == credential_ref), None)
    if cred is None:
        raise LookupError("credential not found")
    token = service._credential_token(credential_ref)
    host, owner, name = _repo_parts(packet.get("repo") or "")
    provider = cred["provider"]
    title = "Review: " + str(packet.get("title") or "finding")[:70]
    body = (
        "Dark Moon Full prepared this for a human review.\n\n"
        + str(packet.get("recommendation"))
        + "\n\nThis pull request is not a merge. No exploit was generated.\n"
    )
    if provider == "github":
        result = _github(http, token, owner, name, title, body, packet_id)
    elif provider == "gitea":
        result = _github(http, token, owner, name, title, body, packet_id, api=f"https://{host}/api/v1")
    elif provider == "gitlab":
        result = _gitlab(http, token, host, owner, name, title, body, packet_id)
    else:
        raise ValueError("this provider cannot open a pull request")
    packet["pr_url"] = result["url"]
    packet["disposition"] = "proposed"
    service._save("remediation.json", rows)
    service.audit("remediation.push", user["username"], {"id": packet_id, "url": result["url"]})
    return {"pushed": True, "merged": False, "pr_url": result["url"]}


def _auth(token: str) -> Dict[str, str]:
    return {"Authorization": "Bearer " + token, "Accept": "application/json", "Content-Type": "application/json", "User-Agent": "darkmoon-full"}


def _github(http: Http, token: str, owner: str, name: str, title: str, body: str, packet_id: str, api: str = "https://api.github.com") -> Dict[str, str]:
    headers = _auth(token)
    repo = http("GET", f"{api}/repos/{owner}/{name}", headers, None)
    branch = repo.get("default_branch") or "main"
    ref = http("GET", f"{api}/repos/{owner}/{name}/git/ref/heads/{branch}", headers, None)
    sha = ref.get("object", {}).get("sha")
    if not sha:
        raise ValueError("could not read the default branch")
    new_branch = f"darkmoon-review-{packet_id}"
    http("POST", f"{api}/repos/{owner}/{name}/git/refs", headers, json.dumps({"ref": "refs/heads/" + new_branch, "sha": sha}).encode())
    import base64
    content = base64.b64encode(body.encode()).decode()
    http(
        "PUT",
        f"{api}/repos/{owner}/{name}/contents/docs/darkmoon-review-{packet_id}.md",
        headers,
        json.dumps({"message": title, "content": content, "branch": new_branch}).encode(),
    )
    pr = http(
        "POST",
        f"{api}/repos/{owner}/{name}/pulls",
        headers,
        json.dumps({"title": title, "head": new_branch, "base": branch, "body": body, "draft": True}).encode(),
    )
    url = pr.get("html_url") or ""
    if not url.startswith("https://"):
        raise ValueError("forge did not return a pull request url")
    return {"url": url}


def _gitlab(http: Http, token: str, host: str, owner: str, name: str, title: str, body: str, packet_id: str) -> Dict[str, str]:
    headers = _auth(token)
    project = urllib_quote(f"{owner}/{name}")
    api = f"https://{host}/api/v4/projects/{project}"
    info = http("GET", api, headers, None)
    ref = info.get("default_branch") or "main"
    branch = f"darkmoon-review-{packet_id}"
    http("POST", api + "/repository/branches?branch=" + branch + "&ref=" + ref, headers, b"")
    http(
        "POST",
        api + "/repository/commits",
        headers,
        json.dumps({
            "branch": branch,
            "commit_message": title,
            "actions": [{
                "action": "create",
                "file_path": f"docs/darkmoon-review-{packet_id}.md",
                "content": body,
            }],
        }).encode(),
    )
    mr = http("POST", api + "/merge_requests", headers, json.dumps({"source_branch": branch, "target_branch": ref, "title": title, "description": body, "draft": True}).encode())
    url = mr.get("web_url") or ""
    if not url.startswith("https://"):
        raise ValueError("gitlab did not return a merge request url")
    return {"url": url}


def urllib_quote(value: str) -> str:
    from urllib.parse import quote
    return quote(value, safe="")
