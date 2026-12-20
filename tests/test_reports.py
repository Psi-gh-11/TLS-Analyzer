"""Unit tests for Report Generators."""
import unittest
import tempfile
from pathlib import Path
from analyzer.reporting.report_generator import ReportGenerator


class TestReportGenerator(unittest.TestCase):
    def test_report_generation(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            sample_res = {
                "metadata": {"experiment_id": "TEST-REP-01", "timestamp": "2026-11-24T00:00:00Z"},
                "handshake": {"tls_version": "TLSv1.3", "negotiated_group": "X25519MLKEM768", "cipher_suite": "TLS_AES_256_GCM_SHA384"},
                "policy_assessment": "POLICY_COMPLIANT",
                "fallback_classification": "NO_FALLBACK",
                "findings": [],
                "measurements": [{"attempt": 1, "status": "OK", "latency_ms": 115.2}]
            }

            json_out = tmp / "rep.json"
            ReportGenerator.generate_json_report(sample_res, json_out)
            self.assertTrue(json_out.exists())
            self.assertIn("TEST-REP-01", json_out.read_text(encoding="utf-8"))

            csv_out = tmp / "rep.csv"
            ReportGenerator.generate_csv_report(sample_res["measurements"], csv_out)
            self.assertTrue(csv_out.exists())
            self.assertIn("115.2", csv_out.read_text(encoding="utf-8"))

            html_out = tmp / "rep.html"
            ReportGenerator.generate_html_report(sample_res, html_out)
            self.assertTrue(html_out.exists())
            self.assertIn("X25519MLKEM768", html_out.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
