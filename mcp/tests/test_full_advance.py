"""Scope, run keys, fix gate, score gate, signed backups, and masked live findings."""

import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

_ROOT = tempfile.mkdtemp(prefix="dmadv-")
os.environ["DARKMOON_DATA_DIR"] = _ROOT
os.environ["DARKMOON_SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["DARKMOON_EDITION"] = "full"

from api import json_storage as js  # noqa: E402
from full import service  # noqa: E402
from full.advance import (  # noqa: E402
    apply_unified_diff,
    live_findings,
    loopback_probe,
    mask_report,
    model_summary,
    record_model,
    review_fix,
    set_scope,
)
from full.nodeops import backup, drill, restore  # noqa: E402


def _bind(root: Path) -> None:
    os.environ["DARKMOON_DATA_DIR"] = str(root)
    js.DATA_DIR = root
    js.CAMPAIGNS_DIR = root / "campaigns"
    js.VULNERABILITIES_DIR = root / "vulnerabilities"
    js.INFRASTRUCTURE_DIR = root / "infrastructure"
    js.PROJECTS_FILE = root / "projects.json"
    js.TARGETS_FILE = root / "targets.json"
    js.REPORTS_DIR = root / "reports"


class Quiet(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        if self.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "http://example.com/")
            self.end_headers()
            return
        body = b"PWNED" if self.path == "/open" else b"ok"
        self.send_response(200)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args) -> None:
        return


class AdvanceTests(unittest.TestCase):
    def setUp(self):
        _bind(Path(_ROOT))
        if service.user_count() == 0:
            service.bootstrap("owner4", "correct-horse-battery")
        self.user = service.login("owner4", "correct-horse-battery")["user"]

    def test_scope_and_run_key(self):
        set_scope(self.user, ["app.internal"])
        with self.assertRaises(PermissionError):
            service.queue_run(self.user, "other.internal", "nope")
        queued = service.queue_run(self.user, "https://app.internal/start", "prompt-secret")
        self.assertEqual(len(queued["run_key"]), 8)
        self.assertIn("DARKMOON_CAMPAIGN_FRAG=" + queued["run_key"], queued["cli"])
        line = (Path(_ROOT) / "full" / "queue.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("prompt-secret", line)
        service._save("scope.json", {"targets": [], "enforce": False})

    def test_fix_gate_does_not_push_while_open(self):
        js.save_campaign({"id": "camp_fix", "status": "completed", "date": "2026-12-22T00:00:00+00:00"})
        js.save_vulnerabilities("camp_fix", [{"id": "f1", "severity": "high", "title": "header", "remediation": "remove the header", "evidence": "SECRET-BODY"}])
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Quiet)
        port = httpd.server_address[1]
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            open_result = loopback_probe([{"kind": "exploit", "expect": "exploit", "port": port, "path": "/open", "method": "GET", "marker": "PWNED"}])
            closed_result = loopback_probe([{"kind": "exploit", "expect": "exploit", "port": port, "path": "/closed", "method": "GET", "marker": "PWNED"}])
            redir_result = loopback_probe([{"kind": "exploit", "expect": "exploit", "port": port, "path": "/redir", "method": "GET", "marker": "PWNED"}])
        finally:
            httpd.shutdown()
        self.assertEqual(open_result, "still_open")
        self.assertEqual(closed_result, "closed")
        self.assertEqual(redir_result, "inconclusive")
        proposal = review_fix(
            self.user,
            "camp_fix",
            "f1",
            diff="diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-old\n+new\n",
        )
        self.assertEqual(proposal["disposition"], "proposal")
        self.assertEqual(proposal["patch_files"], ["app.txt"])
        self.assertFalse(proposal["merged"])
        still = review_fix(self.user, "camp_fix", "f1", probe="still_open", confirm=True)
        self.assertEqual(still["disposition"], "still_open")
        self.assertFalse(still["pushed"])
        self.assertFalse(still["merged"])
        ready = review_fix(self.user, "camp_fix", "f1", probe="closed", confirm=True)
        self.assertEqual(ready["disposition"], "ready_for_review")
        self.assertFalse(ready["pushed"])
        held = review_fix(self.user, "camp_fix", "f1", probe="closed", confirm=False)
        self.assertEqual(held["disposition"], "closed")
        self.assertIn("confirm", held["reason"])

    def test_diff_rejects_traversal_and_applies_a_text_hunk(self):
        root = Path(_ROOT) / "tree"
        root.mkdir()
        (root / "app.txt").write_text("old\n", encoding="utf-8")
        written = apply_unified_diff(root, "diff --git a/app.txt b/app.txt\n--- a/app.txt\n+++ b/app.txt\n@@ -1 +1 @@\n-old\n+new\n")
        self.assertEqual(written, ["app.txt"])
        self.assertEqual((root / "app.txt").read_text(encoding="utf-8"), "new\n")
        with self.assertRaises(ValueError):
            apply_unified_diff(root, "diff --git a/x b/../x\n--- a/x\n+++ b/../x\n@@ -0,0 +1 @@\n+no\n")

    def test_live_and_report_mask(self):
        js.save_campaign({"id": "camp_live", "status": "completed", "date": "2026-12-22T00:00:00+00:00"})
        js.save_vulnerabilities("camp_live", [{"id": "f9", "severity": "low", "status": "open", "evidence": "SECRET-BODY"}])
        text = live_findings(self.user, "camp_live")
        self.assertIn("f9", text)
        self.assertNotIn("SECRET-BODY", text)
        masked = mask_report("# Findings\n\n## Evidence\nSECRET-BODY\n\n## Next\nfine\n")
        self.assertNotIn("SECRET-BODY", masked)
        self.assertIn("fine", masked)

    def test_model_record_has_no_prompt(self):
        js.save_campaign({"id": "camp_model", "status": "completed", "date": "2026-12-22T00:00:00+00:00"})
        record_model(self.user, "camp_model", "f1", "ollama/llama3")
        summary = model_summary(self.user, "camp_model")
        self.assertEqual(summary["models"][0]["findings"], 1)
        self.assertNotIn("prompt", json.dumps(summary))
        blob = (Path(_ROOT) / "full" / "models.json").read_text(encoding="utf-8")
        self.assertNotIn("evidence", blob)

    def test_signed_backup_and_drill(self):
        root = Path(_ROOT) / "signed"
        (root / "campaigns").mkdir(parents=True)
        (root / "campaigns" / "keep.json").write_text("keep", encoding="utf-8")
        (root / "full").mkdir()
        saved = backup(root)
        archive = Path(saved["archive"])
        self.assertTrue(Path(str(archive) + ".sig").is_file())
        drilled = drill(archive, root)
        self.assertTrue(drilled["ok"])
        self.assertFalse(drilled["replaced"])
        self.assertEqual((root / "campaigns" / "keep.json").read_text(encoding="utf-8"), "keep")
        blob = bytearray(archive.read_bytes())
        blob[20] ^= 0xFF
        archive.write_bytes(blob)
        with self.assertRaises(ValueError):
            restore(archive, root, confirm=True)

    def test_supervisor_plans_and_score_gate(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("darkmoon_supervisor", Path(__file__).resolve().parents[2] / "tools" / "darkmoon_supervisor.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        self.assertNotIn("darkmoon.sh", mod.plan("toolbox"))
        self.assertNotIn("docker", mod.plan("control"))
        gate = Path(__file__).resolve().parents[2] / "integrations" / "ci" / "darkmoon_gate.py"
        sample = Path(_ROOT) / "drop.json"
        sample.write_text(json.dumps({"series": [{"campaign_id": "c", "critical": 0, "high": 0, "medium": 0, "low": 0}], "drops": [{"campaign_id": "c", "delta": -12}]}))
        bad = subprocess.run([sys.executable, str(gate), "--file", str(sample), "--fail-on", "high", "--max-drop", "10"], capture_output=True, text=True)
        self.assertEqual(bad.returncode, 1, bad.stdout + bad.stderr)
        self.assertNotIn("evidence", bad.stdout)


if __name__ == "__main__":
    unittest.main()
