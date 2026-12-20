"""Unit tests for PQC Group Detection and Specification Validation."""
import unittest
from analyzer.pqc.group_detector import GroupDetector
from analyzer.pqc.pqc_validator import PQCValidator
from analyzer.models.handshake import GroupCategory


class TestPQC(unittest.TestCase):
    def test_hybrid_group_detection(self):
        cat, info = GroupDetector.identify_group("X25519MLKEM768")
        self.assertEqual(cat, GroupCategory.HYBRID_PQC)
        self.assertEqual(info.iana_codepoint, 0x11EC)
        self.assertIn("X25519", info.classical_component)
        self.assertIn("ML-KEM-768", info.pqc_component)

    def test_classical_group_detection(self):
        cat, info = GroupDetector.identify_group("X25519")
        self.assertEqual(cat, GroupCategory.CLASSICAL)
        self.assertEqual(info.iana_codepoint, 0x001D)

    def test_pure_pqc_detection(self):
        cat, info = GroupDetector.identify_group("ML-KEM-768")
        self.assertEqual(cat, GroupCategory.PURE_PQC)

    def test_fips_203_specs(self):
        specs = PQCValidator.get_parameter_specs("ML-KEM-768")
        self.assertIsNotNone(specs)
        self.assertEqual(specs["public_key_bytes"], 1184)
        self.assertEqual(specs["ciphertext_bytes"], 1088)


if __name__ == "__main__":
    unittest.main()
