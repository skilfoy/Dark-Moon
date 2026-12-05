"""Second-slice tests: PDF lock, OIDC, forge, sandbox, gate, doctor, ledger, privacy audit."""

import json
import os
import tempfile
import unittest
from pathlib import Path

_ROOT = tempfile.mkdtemp(prefix="dmfull2-")
os.environ["DARKMOON_DATA_DIR"] = _ROOT
os.environ["DARKMOON_SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["DARKMOON_PRIVACY_AUDIT"] = "1"
os.environ["DARKMOON_EDITION"] = "full"

from api import json_storage as js  # noqa: E402
from full import extras, forge, sandbox, service  # noqa: E402
from full.ledger_hook import record_execution  # noqa: E402
from full.pdftext import render_protected_pdf  # noqa: E402
from full.privacy_audit import note_rehydrate  # noqa: E402
from full.seal import seal  # noqa: E402

def _bind(root: Path) -> None:
    os.environ["DARKMOON_DATA_DIR"] = str(root)
    js.DATA_DIR = root
    js.CAMPAIGNS_DIR = root / "campaigns"
    js.VULNERABILITIES_DIR = root / "vulnerabilities"
    js.INFRASTRUCTURE_DIR = root / "infrastructure"
    js.PROJECTS_FILE = root / "projects.json"
    js.TARGETS_FILE = root / "targets.json"
    js.REPORTS_DIR = root / "reports"


class Round2Tests(unittest.TestCase):
    def setUp(self):
        _bind(Path(_ROOT))
        if service.user_count() == 0:
            service.bootstrap("owner2", "correct-horse-battery")

    def test_protected_pdf_hides_text(self):
        pdf = render_protected_pdf("Report", "UNIQUEWORD should not leak", "correct-horse")
        self.assertTrue(pdf.startswith(b"%PDF-1.4"))
        self.assertIn(b"/Encrypt", pdf)
        self.assertNotIn(b"UNIQUEWORD", pdf)

    def test_webhook_delivery_signs_body_and_strips_evidence(self):
        owner = service.login("owner2", "correct-horse-battery")["user"]
        service.add_webhook(owner, "https://hooks.example/darkmoon", "webhook-secret-value")
        seen = {}

        def opener(url, body, headers):
            seen["url"] = url
            seen["body"] = body
            seen["sig"] = headers["X-Darkmoon-Signature"]
            self.assertNotIn(b"secret-evidence", body)

        extras.deliver_webhooks("run.queue", {"target": "app.internal", "evidence": "secret-evidence"}, opener)
        self.assertEqual(seen["url"], "https://hooks.example/darkmoon")
        self.assertTrue(seen["sig"].startswith("sha256="))
        signed = json.loads(seen["body"])
        self.assertNotIn("evidence", signed)

    def test_oidc_maps_email_and_refuses_strangers(self):
        users = service._load("users.json", [])
        users[0]["email"] = "ada@example.com"
        service._save("users.json", users)
        service._save("oidc.json", {
            "issuer": "https://idp.example",
            "client_id": "darkmoon-full",
            "redirect_uri": "https://localhost/callback",
            "client_secret_seal": seal("idp-secret"),
        })
        service._save("oidc_states.json", [{"state": "state-1", "used": False}])

        def form(url, data, headers):
            self.assertNotIn("idp-secret", url)
            self.assertEqual(data["client_secret"], "idp-secret")
            return {"access_token": "tok"}

        def get(url, headers):
            self.assertTrue(headers["Authorization"].startswith("Bearer "))
            return {"email": "ada@example.com"}

        session = extras.oidc_exchange("code", "state-1", form, get)
        self.assertEqual(session["user"]["username"], "owner2")
        service._save("oidc_states.json", [{"state": "state-2", "used": False}])
        with self.assertRaises(PermissionError):
            extras.oidc_exchange("code", "state-2", form, lambda url, headers: {"email": "nobody@example.com"})

    def test_forge_requires_confirm_and_keeps_the_token_out_of_the_url(self):
        owner = service.login("owner2", "correct-horse-battery")["user"]
        js.save_campaign({"id": "camp_pr", "status": "completed"})
        js.save_vulnerabilities("camp_pr", [{"id": "v1", "title": "Lock", "status": "confirmed", "remediation": "Require auth."}])
        packet = service.remediate(owner, "camp_pr", repo="https://github.com/acme/app", dry_run=True)["packets"][0]
        cred = service.save_credential(owner, "gh", "github", "ghp_example_token_value")
        with self.assertRaises(PermissionError):
            forge.open_review_pr(owner, packet["id"], cred["id"], confirm=False)
        calls = []

        def http(method, url, headers, body):
            calls.append(url)
            self.assertNotIn("ghp_example", url)
            self.assertTrue(headers["Authorization"].startswith("Bearer "))
            if method == "GET" and url.endswith("/repos/acme/app"):
                return {"default_branch": "main"}
            if url.endswith("/git/ref/heads/main"):
                return {"object": {"sha": "abc123"}}
            if url.endswith("/pulls"):
                return {"html_url": "https://github.com/acme/app/pull/9"}
            return {}

        opened = forge.open_review_pr(owner, packet["id"], cred["id"], confirm=True, http=http)
        self.assertFalse(opened["merged"])
        self.assertEqual(opened["pr_url"], "https://github.com/acme/app/pull/9")
        self.assertTrue(calls)

    def test_sandbox_refuses_shell_and_binds_loopback(self):
        plans = sandbox.validate_repro({"a": {"port": 3000, "exploit": {"path": "/login", "method": "POST", "marker": "no"}}})
        self.assertEqual(plans[0]["path"], "/login")
        with self.assertRaises(ValueError):
            sandbox.validate_repro({"a": {"exploit": {"path": "/login;rm -rf", "method": "GET"}}})
        self.assertEqual(sandbox.evaluate_probe(200, "saw-no", {"marker": "saw-no"}), "exploited")
        argv = sandbox.docker_argv(Path("/tmp/repo"), 18080, 3000, "dm-repro-local")
        self.assertIn("127.0.0.1:18080:3000", argv[1])
        result = sandbox.run_repro("/this/path/does/not/exist", "", run=False)
        self.assertFalse(result["ran"])

    def test_provider_rejects_newlines(self):
        owner = service.login("owner2", "correct-horse-battery")["user"]
        with self.assertRaises(ValueError):
            extras.set_provider(owner, {"OPENCODE_MODEL": "bad\nrm -rf"})
        saved = extras.set_provider(owner, {"OPENCODE_MODEL": "ollama/llama3", "OPENCODE_LOCAL_BASE_URL": "http://127.0.0.1:11434/v1"})
        self.assertEqual(saved["provider"]["OPENCODE_MODEL"], "ollama/llama3")
        text = Path(saved["path"]).read_text()
        self.assertIn("OPENCODE_MODEL=ollama/llama3", text)

    def test_doctor_fix_does_not_delete(self):
        import subprocess
        import sys
        data = Path(_ROOT) / "doctor"
        (data / "campaigns").mkdir(parents=True)
        (data / "campaigns" / "camp_keep.json").write_text('{"id":"camp_keep"}')
        script = Path(__file__).resolve().parents[2] / "tools" / "darkmoon_doctor.py"
        proc = subprocess.run([sys.executable, str(script), "--data-dir", str(data), "--fix", "--json"], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertTrue((data / "campaigns" / "camp_keep.json").exists())
        self.assertTrue((data / "full").is_dir())

    def test_ci_gate(self):
        import subprocess
        import sys
        gate = Path(__file__).resolve().parents[2] / "integrations" / "ci" / "darkmoon_gate.py"
        sample = Path(_ROOT) / "metrics.json"
        sample.write_text(json.dumps({"series": [{"campaign_id": "c", "critical": 0, "high": 0, "medium": 1, "low": 0}]}))
        ok = subprocess.run([sys.executable, str(gate), "--file", str(sample), "--fail-on", "high"], capture_output=True, text=True)
        self.assertEqual(ok.returncode, 0, ok.stdout)
        sample.write_text(json.dumps({"series": [{"campaign_id": "c", "critical": 1, "high": 0, "medium": 0, "low": 0}]}))
        bad = subprocess.run([sys.executable, str(gate), "--file", str(sample), "--fail-on", "high"], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1)

    def test_ledger_and_privacy_audit_store_no_secrets(self):
        record_execution("nuclei", 0, "sess")
        blob = (js.DATA_DIR / "full" / "ledgers.json").read_text()
        self.assertIn("nuclei", blob)
        self.assertNotIn("password", blob)
        note_rehydrate("sess", "CRED", "CRED_001")
        audit = (js.DATA_DIR / "full" / "privacy-audit.json").read_text()
        self.assertIn("CRED_001", audit)
        self.assertNotIn("s3cret-value", audit)

    def test_prometheus_and_replay(self):
        owner = service.login("owner2", "correct-horse-battery")["user"]
        js.save_campaign({"id": "camp_metrics", "status": "completed", "date": "2026-12-05T00:00:00+00:00", "stats": {"critical": 1, "high": 0, "medium": 0, "low": 0}, "agents_dispatched": [{"agent": "web", "status": "completed"}]})
        text = extras.prometheus(owner)
        self.assertIn("darkmoon_findings", text)
        self.assertNotIn("evidence", text)
        timeline = extras.replay(owner, "camp_metrics")
        self.assertTrue(timeline["readonly"])
        self.assertEqual(timeline["events"][0]["agent"], "web")


if __name__ == "__main__":
    unittest.main()
