"""Unit tests for Evidence Manager and SHA-256 Cryptographic Integrity."""
import unittest
import tempfile
from pathlib import Path
from analyzer.evidence.checksum_manager import ChecksumManager
from analyzer.evidence.evidence_manager import EvidenceManager


class TestEvidence(unittest.TestCase):
    def test_checksum_manifest_and_verification(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            f1 = tmp_path / "data1.txt"
            f2 = tmp_path / "data2.json"
            f1.write_text("Hello Classical World", encoding="utf-8")
            f2.write_text('{"pqc": "ML-KEM-768"}', encoding="utf-8")

            manifest = ChecksumManager.generate_manifest(tmp_path, "test.sha256")
            self.assertIn("data1.txt", manifest)
            self.assertIn("data2.json", manifest)
            self.assertNotIn("test.sha256", manifest)  # Manifest must NOT include itself

            # Verify clean
            res = ChecksumManager.verify_manifest(tmp_path / "test.sha256")
            self.assertTrue(res["verified"])
            self.assertEqual(res["matched"], 2)
            self.assertEqual(len(res["modified"]), 0)
            self.assertEqual(len(res["missing"]), 0)

            # Test modification detection
            f1.write_text("Tampered Content", encoding="utf-8")
            res_tampered = ChecksumManager.verify_manifest(tmp_path / "test.sha256")
            self.assertFalse(res_tampered["verified"])
            self.assertIn("data1.txt", res_tampered["modified"])

            # Test missing detection
            f2.unlink()
            res_missing = ChecksumManager.verify_manifest(tmp_path / "test.sha256")
            self.assertFalse(res_missing["verified"])
            self.assertIn("data2.json", res_missing["missing"])


if __name__ == "__main__":
    unittest.main()
