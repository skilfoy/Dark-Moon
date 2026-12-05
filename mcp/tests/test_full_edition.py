"""Control-plane tests for the self-hosted full edition. No Docker, no license server."""

import json
import os
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

_ROOT = tempfile.mkdtemp(prefix="dmfull-")
os.environ["DARKMOON_DATA_DIR"] = _ROOT
os.environ["DARKMOON_SECRET_KEY"] = "test-secret-key-not-for-production"

from api import json_storage  # noqa: E402
from full import service  # noqa: E402
from full.http_api import serve  # noqa: E402
from full.pdftext import render_pdf  # noqa: E402
from full.seal import open_seal, seal  # noqa: E402


def _bind(root: str) -> None:
    from pathlib import Path
    from api import json_storage
    path = Path(root)
    os.environ["DARKMOON_DATA_DIR"] = str(path)
    json_storage.DATA_DIR = path
    json_storage.PROJECTS_FILE = path / "projects.json"
    json_storage.TARGETS_FILE = path / "targets.json"
    json_storage.CAMPAIGNS_DIR = path / "campaigns"
    json_storage.INFRASTRUCTURE_DIR = path / "infrastructure"
    json_storage.VULNERABILITIES_DIR = path / "vulnerabilities"
    json_storage.REPORTS_DIR = path / "reports"


class FullEditionTests(unittest.TestCase):
    def setUp(self):
        _bind(_ROOT)
        for name in ("users.json", "sessions.json", "workspaces.json", "schedules.json",
                     "retests.json", "treatment.json", "credentials.json", "remediation.json",
                     "audit.json", "runs.json", "maintenance.json", "branding.json", "webhooks.json"):
            path = Path(_ROOT) / "full" / name
            if path.exists():
                path.unlink()

    def _owner(self):
        service.bootstrap("sean", "correct-horse-battery", "Sean")
        return service.login("sean", "correct-horse-battery")

    def test_no_license_in_manifest(self):
        info = service.system_info()
        self.assertFalse(info["license_required"])
        self.assertFalse(info["official_pro"])
        self.assertIsNone(info["license_server"])
        self.assertTrue(info["features"]["web_dashboard"])
        self.assertTrue(info["features"]["remediation"])

    def test_bootstrap_once_and_seat_cap(self):
        session = self._owner()
        user = session["user"]
        self.assertEqual(user["role"], "owner")
        with self.assertRaises(PermissionError):
            service.bootstrap("other", "correct-horse-battery")
        ws = service.create_workspace(user, "Partner desk", kind="partner", seat_limit=1)
        service.add_member(user, ws["id"], "ada", "correct-horse-battery", "operator")
        with self.assertRaises(PermissionError):
            service.add_member(user, ws["id"], "grace", "correct-horse-battery", "operator")

    def test_maintenance_window_blocks_run(self):
        user = self._owner()["user"]
        service.maintenance_put(user, {"windows": [{"days": [0], "start": "09:00", "end": "09:05"}]})
        from datetime import datetime, timezone
        # Thursday 12:00 UTC is weekday 3
        self.assertFalse(service.window_open(datetime(2026, 12, 3, 12, 0, tzinfo=timezone.utc)))
        with self.assertRaises(PermissionError):
            service.queue_run(user, "app.internal", "scoped")
        queued = service.queue_run(user, "app.internal", "scoped", override_reason="incident bridge")
        self.assertTrue(queued["override"])
        self.assertIn("TARGET:", queued["cli"])

    def test_retest_verifies_only_when_coverage_met(self):
        user = self._owner()["user"]
        json_storage.save_campaign({"id": "camp_demo_full", "status": "completed", "overall_risk": "high", "stats": {"critical": 1, "high": 0, "medium": 0, "low": 0}})
        json_storage.save_vulnerabilities("camp_demo_full", [{
            "id": "vuln_1", "title": "Missing lock", "severity": "high", "status": "confirmed",
            "remediation": "Require authentication on the export route.",
        }])
        service.set_treatment(user, "camp_demo_full", "vuln_1", "applied", "patch staged")
        retest = service.start_retest(user, "camp_demo_full", "confirm the lock")
        early = service.complete_retest(user, retest["id"], coverage_met=False)
        self.assertEqual(early["verified_actions"], 0)
        self.assertFalse(service.list_treatment(user, "camp_demo_full")[0]["verified"])
        retest = service.start_retest(user, "camp_demo_full", "again")
        done = service.complete_retest(user, retest["id"], coverage_met=True)
        self.assertEqual(done["verified_actions"], 1)
        self.assertTrue(service.list_treatment(user, "camp_demo_full")[0]["verified"])

    def test_remediation_does_not_push_or_invent(self):
        user = self._owner()["user"]
        json_storage.save_campaign({"id": "camp_fix", "status": "completed"})
        json_storage.save_vulnerabilities("camp_fix", [{
            "id": "vuln_fix", "title": "Open export", "severity": "high", "status": "confirmed",
            "remediation": "Require authentication on the export route.",
        }])
        result = service.remediate(user, "camp_fix", repo="https://github.com/example/app", dry_run=True)
        self.assertFalse(result["pushed"])
        self.assertEqual(result["packets"][0]["disposition"], "proposed")
        self.assertNotIn("exploit", result["packets"][0]["summary"].lower())
        saved = service.save_credential(user, "gh", "github", "ghp_example_token_value")
        self.assertNotIn("ghp_example", json.dumps(saved))
        self.assertTrue(saved["hint"].endswith("alue"))
        linked = service.link_pr(user, result["packets"][0]["id"], "https://github.com/example/app/pull/1")
        self.assertEqual(linked["pr_url"], "https://github.com/example/app/pull/1")

    def test_seal_roundtrip_and_pdf(self):
        blob = seal("super-secret-token")
        self.assertNotIn("super-secret", blob)
        self.assertEqual(open_seal(blob), "super-secret-token")
        pdf = render_pdf("Report", "Finding one\n\nNo secrets here.")
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"%%EOF", pdf)

    def test_annotation_rejects_secrets(self):
        user = self._owner()["user"]
        json_storage.save_campaign({"id": "camp_note", "status": "completed"})
        with self.assertRaises(ValueError):
            service.annotate(user, "camp_note", "password: hunter2")
        row = service.annotate(user, "camp_note", "Reviewed by the app owner.")
        self.assertEqual(row["text"], "Reviewed by the app owner.")

    def test_http_roundtrip(self):
        httpd = serve("127.0.0.1", 0)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            base = f"http://127.0.0.1:{port}"
            info = json.load(urllib.request.urlopen(base + "/api/v1/system/info"))
            self.assertEqual(info["edition"], "full")
            page = urllib.request.urlopen(base + "/").read().decode("utf-8")
            self.assertIn("not Darkmoon Pro", page)
            req = urllib.request.Request(
                base + "/api/v1/auth/bootstrap",
                data=json.dumps({"username": "ada", "password": "correct-horse-battery"}).encode(),
                headers={"Content-Type": "application/json"},
            )
            urllib.request.urlopen(req)
            req = urllib.request.Request(
                base + "/api/v1/auth/login",
                data=json.dumps({"username": "ada", "password": "correct-horse-battery"}).encode(),
                headers={"Content-Type": "application/json"},
            )
            session = json.load(urllib.request.urlopen(req))
            req = urllib.request.Request(base + "/api/v1/campaigns", headers={"Authorization": "Bearer " + session["token"]})
            body = json.load(urllib.request.urlopen(req))
            self.assertIn("campaigns", body)
            json_storage.save_campaign({"id": "camp_http", "status": "completed", "executive_summary": "Synthetic."})
            req = urllib.request.Request(base + "/api/v1/campaigns/camp_http/report.pdf", headers={"Authorization": "Bearer " + session["token"]})
            pdf = urllib.request.urlopen(req).read()
            self.assertTrue(pdf.startswith(b"%PDF"))
            login = urllib.request.Request(
                base + "/api/v1/auth/login",
                data=json.dumps({"username": "ada", "password": "correct-horse-battery"}).encode(),
                headers={"Content-Type": "application/json"},
            )
            with urllib.request.urlopen(login) as res:
                token_cookie = res.headers.get("Set-Cookie").split(";", 1)[0]
            bad = urllib.request.Request(
                base + "/api/v1/run",
                data=json.dumps({"target": "app.internal"}).encode(),
                headers={"Content-Type": "application/json", "Cookie": token_cookie},
            )
            try:
                urllib.request.urlopen(bad)
                self.fail("cookie write without csrf should fail")
            except urllib.error.HTTPError as exc:
                self.assertEqual(exc.code, 403)
        finally:
            httpd.shutdown()


if __name__ == "__main__":
    unittest.main()
