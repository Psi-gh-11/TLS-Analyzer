"""Integration tests for Database and REST API Server."""
import unittest
import threading
import time
import tempfile
import urllib.request
import json
from pathlib import Path
from dashboard.backend.server import ThreadingHTTPServer, RESTHandler
from dashboard.backend.database import DatabaseManager


class TestDashboardAPI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(('127.0.0.1', 8999), RESTHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever)
        cls.thread.daemon = True
        cls.thread.start()
        time.sleep(0.5)

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_health_endpoint(self):
        with urllib.request.urlopen("http://127.0.0.1:8999/api/health") as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode())
            self.assertEqual(data.get("status"), "healthy")

    def test_overview_endpoint(self):
        with urllib.request.urlopen("http://127.0.0.1:8999/api/overview") as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode())
            self.assertIn("statistics", data)
            self.assertIn("recent_experiments", data)

    def test_implementations_endpoint(self):
        with urllib.request.urlopen("http://127.0.0.1:8999/api/implementations") as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode())
            self.assertIn("implementations", data)
            for impl in data["implementations"]:
                self.assertIn("detected", impl)
                self.assertIn("capability_reported", impl)
                self.assertIn("experiment_recorded", impl)

    def test_overview_empty_filter(self):
        with urllib.request.urlopen("http://127.0.0.1:8999/api/overview?scenario=NON_EXISTENT_999") as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode())
            self.assertEqual(data["statistics"]["total_experiments"], 0)
            self.assertEqual(data["recent_experiments"], [])

    def test_performance_and_scenarios_and_doctor(self):
        with urllib.request.urlopen("http://127.0.0.1:8999/api/performance") as resp:
            self.assertEqual(resp.status, 200)
            p = json.loads(resp.read().decode())
            self.assertIn("classical", p)
            self.assertIn("hybrid", p)
            self.assertIn("runs", p)
        with urllib.request.urlopen("http://127.0.0.1:8999/api/scenarios") as resp:
            self.assertEqual(resp.status, 200)
            s = json.loads(resp.read().decode())
            self.assertGreaterEqual(len(s.get("scenarios", [])), 10)
        with urllib.request.urlopen("http://127.0.0.1:8999/api/doctor") as resp:
            self.assertEqual(resp.status, 200)
            doc = json.loads(resp.read().decode())
            self.assertIn("openssl", doc)

    def test_evidence_and_path_traversal_blocked(self):
        with urllib.request.urlopen("http://127.0.0.1:8999/api/evidence?verify=0") as resp:
            self.assertEqual(resp.status, 200)
            ev = json.loads(resp.read().decode())
            self.assertIn("manifests", ev)
        req = urllib.request.Request(
            "http://127.0.0.1:8999/api/evidence/verify",
            data=json.dumps({"path": "C:\\Windows\\System32\\drivers\\etc\\hosts"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 403)

    def test_report_export_in_memory(self):
        req = urllib.request.Request(
            "http://127.0.0.1:8999/api/reports/export",
            data=json.dumps({"format": "json"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode())
            self.assertEqual(data["format"], "json")
            self.assertIn("content", data)
            self.assertIn("generated_utc", data)

    def test_scan_unreachable_port(self):
        req = urllib.request.Request(
            "http://127.0.0.1:8999/api/scan",
            data=json.dumps({"target": "127.0.0.1", "port": 59999, "policy": "HYBRID_REQUIRED"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            data = json.loads(resp.read().decode())
            self.assertEqual(data["connection_status"], "FAILED")
            self.assertEqual(data["security_assessment"], "CONNECTION_FAILED")
            self.assertIn("Group support unknown", data["group_support_status"])

    def test_dashboard_scan_rejects_non_loopback_target(self):
        req = urllib.request.Request(
            "http://127.0.0.1:8999/api/scan",
            data=json.dumps({"target": "example.com", "port": 443, "policy": "HYBRID_REQUIRED"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 400)
        self.assertIn("loopback", json.loads(ctx.exception.read().decode())["error"])

    def test_report_download_is_a_file_response_and_omits_local_paths(self):
        req = urllib.request.Request(
            "http://127.0.0.1:8999/api/reports/export?download=1",
            data=json.dumps({
                "experiment_ids": ["URE-20261130-B1-001"],
                "format": "json",
                "researcher": "Test Researcher",
            }).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("attachment;", resp.headers.get("Content-Disposition", ""))
            self.assertIn("X-Report-Generated-UTC", resp.headers)
            report = json.loads(resp.read().decode())
            self.assertEqual(report["source_run_ids"], ["URE-20261130-B1-001"])
            self.assertIn("research_findings", report)
            self.assertIn("measurement_definitions", report)
            self.assertNotIn("directory", report["experiments"][0])

    def test_report_export_rejects_empty_explicit_selection(self):
        req = urllib.request.Request(
            "http://127.0.0.1:8999/api/reports/export",
            data=json.dumps({"experiment_ids": [], "format": "json"}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            urllib.request.urlopen(req)
        self.assertEqual(ctx.exception.code, 400)

    def test_manifest_catalog_rejects_paths_outside_package(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            package = Path(temp_dir) / "run"
            package.mkdir()
            manifest = package / "checksums.sha256"
            manifest.write_text(f"{'0' * 64}  ..\\outside.txt\n", encoding="utf-8")
            handler = object.__new__(RESTHandler)
            entries = handler._read_manifest_entries(manifest)
            self.assertEqual(entries[0]["status"], "UNSAFE_PATH")

    def test_dashboard_evidence_reports_missing_manifest_entry(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            package = Path(temp_dir) / "run"
            package.mkdir()
            manifest = package / "checksums.sha256"
            manifest.write_text(f"{'0' * 64}  missing.json\n", encoding="utf-8")
            handler = object.__new__(RESTHandler)
            handler.evidence_cache = {}
            entry = handler._build_evidence_entry(
                {"manifest_path": manifest, "experiment_id": "TEST-RUN", "source": "workspace"},
                run_verify=True,
            )
            self.assertEqual(entry["status"], "MISSING_FILES")
            self.assertEqual(entry["missing"], 1)
            self.assertEqual(entry["details"][0]["status"], "MISSING")


if __name__ == "__main__":
    unittest.main()
