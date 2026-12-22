"""Stdlib HTTP command center. `python -m full` from the mcp directory."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from full import service
from full.dashboard import PAGE
from full import extras
from full import forge
from full import sandbox

Json = Dict[str, Any]


class APIError(Exception):
    def __init__(self, status: int, message: str):
        self.status = status
        self.message = message


def _bearer(header: str) -> str:
    if header.lower().startswith("bearer "):
        return header[7:].strip()
    return ""


def _cookie_token(header: str) -> str:
    for part in header.split(";"):
        name, _, value = part.strip().partition("=")
        if name == "dm_session":
            return value
    return ""


class Handler(BaseHTTPRequestHandler):
    server_version = "DarkMoonFull/0.1"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:  # noqa: N802
        self._dispatch()

    def do_POST(self) -> None:  # noqa: N802
        self._dispatch()

    def do_PUT(self) -> None:  # noqa: N802
        self._dispatch()

    def do_DELETE(self) -> None:  # noqa: N802
        self._dispatch()

    def _body(self) -> Json:
        length = int(self.headers.get("Content-Length") or 0)
        if length > 1_000_000:
            raise APIError(413, "body too large")
        if length == 0:
            return {}
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise APIError(400, "body must be JSON")
        if not isinstance(data, dict):
            raise APIError(400, "body must be a JSON object")
        return data

    def _user(self) -> Optional[Json]:
        token = _bearer(self.headers.get("Authorization") or "") or _cookie_token(self.headers.get("Cookie") or "")
        return service.session_user(token)

    def _dispatch(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        query = parse_qs(parsed.query)
        try:
            bearer = _bearer(self.headers.get("Authorization") or "")
            cookie = _cookie_token(self.headers.get("Cookie") or "")
            user = service.session_user(bearer or cookie)
            if self.command in ("POST", "PUT", "DELETE") and cookie and not bearer:
                if user is None or self.headers.get("X-CSRF-Token") != user.get("csrf"):
                    raise APIError(403, "csrf token required")
            status, payload, headers = route(self.command, path, query, self._body() if self.command in ("POST", "PUT") else {}, user)
        except APIError as exc:
            status, payload, headers = exc.status, {"error": exc.message}, {}
        except PermissionError as exc:
            status, payload, headers = 403, {"error": str(exc)}, {}
        except LookupError as exc:
            status, payload, headers = 404, {"error": str(exc)}, {}
        except ValueError as exc:
            status, payload, headers = 400, {"error": str(exc)}, {}
        self._send(status, payload, headers)

    def _send(self, status: int, payload: Any, headers: Dict[str, str]) -> None:
        if isinstance(payload, bytes):
            body = payload
            content_type = headers.pop("Content-Type", "application/pdf")
        elif isinstance(payload, str):
            body = payload.encode("utf-8")
            content_type = headers.pop("Content-Type", "text/html; charset=utf-8")
        else:
            body = json.dumps(payload).encode("utf-8")
            content_type = "application/json; charset=utf-8"
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src 'self' data:")
        self.send_header("Cache-Control", "no-store")
        for key, value in headers.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)


def _parts(path: str) -> Tuple[str, ...]:
    return tuple(p for p in path.split("/") if p)


def route(method: str, path: str, query: Dict[str, list], body: Json, user: Optional[Json]) -> Tuple[int, Any, Dict[str, str]]:
    parts = _parts(path)
    if method == "GET" and path == "/":
        return 200, PAGE, {"Content-Type": "text/html; charset=utf-8"}
    if method == "GET" and path in ("/healthz", "/readyz"):
        from full.nodeops import health
        report = health()
        public = {"ok": report["ok"], "edition": "full", "license_required": False}
        return (200 if report["ok"] else 503), public, {}
    if method == "GET" and path == "/api/v1/system/info":
        return 200, service.system_info(), {}
    if method == "GET" and path == "/api/v1/openapi.json":
        return 200, openapi(), {}
    if method == "POST" and path == "/api/v1/auth/bootstrap":
        user_row = service.bootstrap(body.get("username", ""), body.get("password", ""), body.get("display_name", ""))
        return 201, {"user": user_row}, {}
    if method == "POST" and path == "/api/v1/auth/login":
        session = service.login(body.get("username", ""), body.get("password", ""))
        cookie = f"dm_session={session['token']}; HttpOnly; SameSite=Strict; Path=/"
        return 200, session, {"Set-Cookie": cookie}
    if method == "POST" and path == "/api/v1/auth/logout":
        if user:
            service.logout(user["token"])
        return 200, {"ok": True}, {}
    if method == "GET" and path == "/api/v1/auth/me":
        service.require(user)
        return 200, {"user": user}, {}
    if method == "GET" and path == "/api/v1/auth/oidc/callback":
        code = (query.get("code") or [""])[0]
        state = (query.get("state") or [""])[0]
        session = extras.oidc_exchange(code, state)
        cookie = f"dm_session={session['token']}; HttpOnly; SameSite=Strict; Path=/"
        return 200, session, {"Set-Cookie": cookie}
    if method == "PUT" and path == "/api/v1/auth/oidc":
        return 200, service.oidc_settings_put(user, body), {}
    if len(parts) >= 3 and parts[:2] == ("api", "v1"):
        return _api(method, parts[2:], query, body, user)
    raise APIError(404, "not found")


def _api(method: str, parts: Tuple[str, ...], query: Dict[str, list], body: Json, user: Optional[Json]) -> Tuple[int, Any, Dict[str, str]]:
    head = parts[0]
    if head == "system" and method == "GET" and parts == ("system", "health"):
        service.require(user, "admin")
        from full.nodeops import health
        return 200, health(), {}
    if head == "scope" and method == "GET":
        from full.advance import get_scope
        return 200, get_scope(user), {}
    if head == "scope" and method == "PUT":
        from full.advance import set_scope
        return 200, set_scope(user, body.get("targets") or [], bool(body.get("enforce", True))), {}
    if head == "projects" and method == "GET":
        return 200, {"projects": service.list_projects(user)}, {}
    if head == "campaigns" and method == "GET" and len(parts) == 1:
        return 200, {"campaigns": service.list_campaigns(user)}, {}
    if head == "campaigns" and len(parts) >= 2:
        return _campaign(method, parts[1], parts[2:], query, body, user)
    if head == "retests" and method == "POST" and len(parts) == 3 and parts[2] == "complete":
        return 200, service.complete_retest(user, parts[1], bool(body.get("coverage_met")), body.get("notes", "")), {}
    if head == "scheduler" and method == "GET":
        return 200, {"schedules": service.list_schedules(user)}, {}
    if head == "scheduler" and method == "POST" and len(parts) == 1:
        return 201, service.create_schedule(user, body), {}
    if head == "scheduler" and method == "POST" and parts[1:] == ("tick",):
        return 200, service.scheduler_tick(user), {}
    if head == "scheduler" and method == "DELETE" and len(parts) == 2:
        service.delete_schedule(user, parts[1])
        return 200, {"ok": True}, {}
    if head == "run" and method == "POST":
        return 202, service.queue_run(user, body.get("target", ""), body.get("prompt", ""), body.get("override_reason", "")), {}
    if head == "workspaces" and method == "GET":
        return 200, {"workspaces": service.list_workspaces(user)}, {}
    if head == "workspaces" and method == "POST" and len(parts) == 1:
        return 201, service.create_workspace(user, body.get("name", ""), body.get("kind", "standard"), int(body.get("seat_limit") or 25)), {}
    if head == "workspaces" and method == "POST" and len(parts) == 3 and parts[2] == "members":
        return 201, service.add_member(user, parts[1], body.get("username", ""), body.get("password", ""), body.get("role", "viewer")), {}
    if head == "workspaces" and method == "GET" and len(parts) == 3 and parts[2] == "members":
        return 200, {"members": service.list_members(user, parts[1])}, {}
    if head == "branding" and method == "GET":
        service.require(user)
        return 200, service.branding_get(), {}
    if head == "branding" and method == "PUT":
        return 200, service.branding_put(user, body), {}
    if head == "maintenance" and method == "GET":
        service.require(user)
        return 200, service.maintenance_get(), {}
    if head == "maintenance" and method == "PUT":
        return 200, service.maintenance_put(user, body), {}
    if head == "credentials" and method == "GET":
        return 200, {"credentials": service.list_credentials(user)}, {}
    if head == "credentials" and method == "POST":
        return 201, service.save_credential(user, body.get("name", ""), body.get("provider", ""), body.get("token", "")), {}
    if head == "remediation" and method == "GET":
        campaign = (query.get("campaign") or [""])[0]
        return 200, {"packets": service.list_remediation(user, campaign)}, {}
    if head == "remediation" and method == "POST" and len(parts) == 3 and parts[2] == "push":
        return 200, forge.open_review_pr(user, parts[1], body.get("credential_ref", ""), body.get("confirm") is True), {}
    if head == "remediation" and method == "POST" and len(parts) == 3 and parts[2] == "link":
        return 200, service.link_pr(user, parts[1], body.get("pr_url", "")), {}
    if head == "metrics" and method == "GET" and len(parts) == 2 and parts[1] == "prometheus":
        return 200, extras.prometheus(user), {"Content-Type": "text/plain; version=0.0.4; charset=utf-8"}
    if head == "metrics" and method == "GET":
        return 200, service.metrics(user), {}
    if head == "providers" and method == "PUT":
        return 200, extras.set_provider(user, body), {}
    if head == "privacy" and method == "GET" and parts[1:] == ("audit",):
        return 200, extras.privacy_recent(user), {}
    if head == "webhooks" and method == "POST" and parts[1:] == ("deliver",):
        return 200, {"results": extras.deliver_webhooks(body.get("event") or "test", body.get("payload") or {})}, {}
    if head == "members" and method == "POST" and len(parts) == 3 and parts[2] == "email":
        return 200, extras.set_email(user, parts[1], body.get("email", "")), {}
    if head == "webhooks" and method == "GET":
        return 200, {"webhooks": service.list_webhooks(user)}, {}
    if head == "webhooks" and method == "POST":
        return 201, service.add_webhook(user, body.get("url", ""), body.get("secret", "")), {}
    if head == "events" and method == "GET":
        service.require(user)
        lines = ["event: audit\ndata: " + json.dumps(row) for row in service.recent_events()]
        return 200, "\n\n".join(lines) + "\n\n", {"Content-Type": "text/event-stream; charset=utf-8"}
    if head == "engagements" and method == "GET":
        return 200, {"engagements": service.list_engagements(user)}, {}
    if head == "engagements" and method == "POST":
        return 201, service.create_engagement(user, body.get("target", ""), body.get("notes", "")), {}
    raise APIError(404, "not found")


def _campaign(method: str, campaign_id: str, rest: Tuple[str, ...], query: Dict[str, list], body: Json, user: Optional[Json]) -> Tuple[int, Any, Dict[str, str]]:
    if method == "GET" and not rest:
        return 200, service.get_campaign(user, campaign_id), {}
    if method == "GET" and rest == ("findings",):
        include = (query.get("evidence") or ["0"])[0] in ("1", "true")
        return 200, {"findings": service.list_findings(user, campaign_id, include)}, {}
    if method == "GET" and rest == ("infrastructure",):
        service.get_campaign(user, campaign_id)
        from api import json_storage
        return 200, {"nodes": json_storage.load_infrastructure(campaign_id)}, {}
    if method == "GET" and rest == ("paths",):
        return 200, service.paths_for(user, campaign_id), {}
    if method == "GET" and rest == ("posture",):
        return 200, extras.posture(user, campaign_id), {}
    if method == "GET" and rest == ("report.md",):
        return 200, service.report_markdown(user, campaign_id), {"Content-Type": "text/markdown; charset=utf-8"}
    if method == "GET" and rest == ("report.html",):
        from full.advance import mask_report
        md = mask_report(service.report_markdown(user, campaign_id))
        page = "<!doctype html><meta charset=utf-8><title>Report</title><pre>" + _escape(md) + "</pre>"
        return 200, page, {"Content-Type": "text/html; charset=utf-8"}
    if method == "GET" and rest == ("report.pdf",):
        password = (query.get("password") or [""])[0]
        if password:
            from full.pdftext import render_protected_pdf
            text = service.report_markdown(user, campaign_id)
            return 200, render_protected_pdf(service.branding_get()["org_name"], text[:4000], password), {"Content-Type": "application/pdf"}
        return 200, service.report_pdf(user, campaign_id), {"Content-Type": "application/pdf"}
    if method == "GET" and rest == ("fix-first",):
        ids = (query.get("finding") or [])
        return 200, extras.fix_first(user, campaign_id, ids), {}
    if method == "GET" and rest == ("frameworks",):
        return 200, extras.frameworks(user, campaign_id), {}
    if method == "GET" and rest == ("replay",):
        return 200, extras.replay(user, campaign_id), {}
    if method == "GET" and rest == ("live",):
        return 200, extras.live_text(user, campaign_id), {"Content-Type": "text/event-stream; charset=utf-8"}
    if method == "GET" and rest == ("live-findings",):
        from full.advance import live_findings
        return 200, live_findings(user, campaign_id), {"Content-Type": "text/event-stream; charset=utf-8"}
    if method == "POST" and rest == ("fix-review",):
        from full.advance import loopback_probe, review_fix
        from full.sandbox import validate_repro
        probe = None
        if body.get("run"):
            probe = loopback_probe(validate_repro(body.get("repro") or {}))
        result = review_fix(
            user,
            campaign_id,
            str(body.get("finding_id") or ""),
            diff=str(body.get("diff") or ""),
            probe=probe,
            confirm=body.get("confirm") is True,
        )
        if result.get("disposition") == "ready_for_review" and body.get("packet_id") and body.get("credential_ref"):
            opened = forge.open_review_pr(user, str(body["packet_id"]), str(body["credential_ref"]), True)
            result["pushed"] = opened["pushed"]
            result["merged"] = False
            result["pr_url"] = opened["pr_url"]
        return 200, result, {}
    if method == "GET" and rest == ("models",):
        from full.advance import model_summary
        return 200, model_summary(user, campaign_id), {}
    if method == "POST" and rest == ("models",):
        from full.advance import record_model
        return 201, record_model(user, campaign_id, str(body.get("finding_id") or ""), str(body.get("model") or "")), {}
    if method == "POST" and rest == ("sandbox",):
        service.require(user, "operator")
        return 200, sandbox.run_repro(body.get("repo") or "", body.get("repro") or "", run=bool(body.get("run"))), {}
    if method == "GET" and rest == ("template",):
        kind = (query.get("kind") or ["hackerone"])[0]
        return 200, service.submission_template(user, campaign_id, kind), {"Content-Type": "text/markdown; charset=utf-8"}
    if method == "GET" and rest == ("treatment",):
        return 200, {"actions": service.list_treatment(user, campaign_id)}, {}
    if method == "POST" and rest == ("treatment",):
        return 200, service.set_treatment(user, campaign_id, body.get("finding_id", ""), body.get("status", ""), body.get("note", "")), {}
    if method == "POST" and rest == ("retest",):
        return 202, service.start_retest(user, campaign_id, body.get("reason", "")), {}
    if method == "POST" and rest == ("remediate",):
        return 200, service.remediate(user, campaign_id, body.get("repo", ""), body.get("credential_ref", ""), bool(body.get("dry_run", True))), {}
    if method == "POST" and rest == ("ledger",):
        return 200, service.add_ledger(user, campaign_id, body.get("lines") or []), {}
    if method == "POST" and rest == ("annotations",):
        return 201, service.annotate(user, campaign_id, body.get("text", ""), body.get("finding_id", "")), {}
    raise APIError(404, "not found")


def _escape(text: str) -> str:
    return text.replace("&", "&").replace("<", "<").replace(">", ">")


def openapi() -> Json:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Dark Moon Full", "version": "0.1.0"},
        "paths": {
            "/api/v1/system/info": {"get": {"summary": "Edition and feature manifest"}},
            "/healthz": {"get": {"summary": "Public liveness. No paths, no secrets."}},
            "/api/v1/system/health": {"get": {"summary": "Admin node checks."}},
            "/api/v1/campaigns": {"get": {"summary": "Campaign list, safe fields"}},
            "/api/v1/metrics": {"get": {"summary": "Severity counts. No evidence."}},
            "/api/v1/run": {"post": {"summary": "Queue a launch. Does not start tooling."}},
            "/api/v1/scheduler": {"get": {}, "post": {}},
            "/api/v1/events": {"get": {"summary": "SSE audit stream"}},
        },
    }


def serve(host: str = "127.0.0.1", port: int = 8787) -> ThreadingHTTPServer:
    httpd = ThreadingHTTPServer((host, port), Handler)
    return httpd


def main() -> None:
    import os
    os.environ.setdefault("DARKMOON_EDITION", "full")
    os.environ.setdefault("DARKMOON_PRIVACY_AUDIT", "1")
    host = os.environ.get("DARKMOON_FULL_HOST", "127.0.0.1")
    port = int(os.environ.get("DARKMOON_FULL_PORT", "8787"))
    httpd = serve(host, port)
    print(f"Dark Moon Full command center on http://{host}:{port}")
    print("Not Darkmoon Pro. No license server. Authorized testing only.")
    httpd.serve_forever()
