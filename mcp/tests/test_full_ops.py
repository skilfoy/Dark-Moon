"""Node backup, restore, health, and Cyber Score posture. No Docker and no license server."""

import io
import os
import tarfile
import tempfile
import unittest
from pathlib import Path

_ROOT = tempfile.mkdtemp(prefix="dmops-")
os.environ["DARKMOON_DATA_DIR"] = _ROOT
os.environ["DARKMOON_SECRET_KEY"] = "test-secret-key-not-for-production"
os.environ["DARKMOON_EDITION"] = "full"

from api import json_storage as js  # noqa: E402
from full import extras, service  # noqa: E402
from full.http_api import route  # noqa: E402
from full.nodeops import backup, health, restore, update_plan  # noqa: E402


def _bind(root: Path) -> None:
    os.environ["DARKMOON_DATA_DIR"] = str(root)
    js.DATA_DIR = root
    js.CAMPAIGNS_DIR = root / "campaigns"
    js.VULNERABILITIES_DIR = root / "vulnerabilities"
    js.INFRASTRUCTURE_DIR = root / "infrastructure"
    js.PROJECTS_FILE = root / "projects.json"
    js.TARGETS_FILE = root / "targets.json"
    js.REPORTS_DIR = root / "reports"


class OpsTests(unittest.TestCase):
    def setUp(self):
        _bind(Path(_ROOT))
        if service.user_count() == 0:
            service.bootstrap("owner3", "correct-horse-battery")

    def test_backup_roundtrip_keeps_the_previous_directory(self):
        root = Path(_ROOT) / "node"
        camp = root / "campaigns"
        camp.mkdir(parents=True)
        (camp / "keep.json").write_text('{"id":"keep"}')
        (root / "full").mkdir()
        saved = backup(root)
        self.assertTrue(Path(saved["archive"]).is_file())
        self.assertEqual(len(saved["sha256"]), 64)
        (camp / "keep.json").write_text("changed")
        result = restore(Path(saved["archive"]), root, confirm=True)
        self.assertEqual((root / "campaigns" / "keep.json").read_text(), '{"id":"keep"}')
        self.assertTrue(Path(result["previous"]).exists())

    def test_restore_refuses_without_confirm_and_rejects_traversal(self):
        root = Path(_ROOT) / "safe"
        root.mkdir()
        archive = Path(_ROOT) / "evil.tar.gz"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            info = tarfile.TarInfo("../escape.txt")
            payload = b"nope"
            info.size = len(payload)
            tar.addfile(info, io.BytesIO(payload))
        archive.write_bytes(buf.getvalue())
        with self.assertRaises(ValueError):
            restore(archive, root, confirm=False)
        with self.assertRaises(ValueError):
            restore(archive, root, confirm=True)
        self.assertFalse((root.parent / "escape.txt").exists())

    def test_update_plan_refuses_dirty_and_divergence(self):
        self.assertEqual(update_plan(True, 3, False)["action"], "refuse")
        self.assertEqual(update_plan(False, 3, True)["action"], "refuse")
        self.assertEqual(update_plan(False, 0, False)["action"], "noop")
        self.assertEqual(update_plan(False, 2, False)["action"], "fast-forward")

    def test_health_and_posture_do_not_leak(self):
        root = Path(_ROOT)
        (root / "full").mkdir(exist_ok=True)
        status, body, _headers = route("GET", "/healthz", {}, {}, None)
        self.assertIn(status, (200, 503))
        self.assertNotIn("secret", body)
        self.assertNotIn(str(root), str(body))
        owner = service.login("owner3", "correct-horse-battery")["user"]
        js.save_campaign({"id": "camp_ops", "status": "completed", "date": "2026-12-20T00:00:00+00:00"})
        (root / "vulnerabilities").mkdir(exist_ok=True)
        js.save_vulnerabilities("camp_ops", [{"id": "f1", "severity": "high", "title": "header", "evidence": "SECRET-BODY"}])
        doc = extras.posture(owner, "camp_ops")
        self.assertNotIn("SECRET-BODY", str(doc))
        self.assertIn("not a compliance audit", doc["note"])
        self.assertIn("high", doc["severity_bands"])


if __name__ == "__main__":
    unittest.main()
