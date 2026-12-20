"""Unit tests for Downgrade Detector and transcript tampering verification."""
import unittest
from analyzer.detection.downgrade_detector import DowngradeDetector
from analyzer.models.handshake import HandshakeRecord
from analyzer.models.experiment import FallbackClassification


class TestDowngradeDetector(unittest.TestCase):
    def test_rejected_downgrade_attempt(self):
        rec = HandshakeRecord(
            handshake_completed=False,
            error_message="SSL alert: decryption failed or bad record mac",
            negotiated_group="X25519"
        )
        stats = {"clienthellos_seen": 1, "pq_entries_removed": 2, "parse_errors": 0}
        dwn_class, findings = DowngradeDetector.analyze_downgrade(
            rec,
            tamper_proxy_stats=stats,
            is_controlled_strip_experiment=True
        )
        self.assertEqual(dwn_class, FallbackClassification.DOWNGRADE_CONFIRMED)
        self.assertTrue(any("Transcript Authentication" in f.title for f in findings))

    def test_successful_downgrade_breach(self):
        # In a vulnerable implementation where tampering was not detected
        rec = HandshakeRecord(
            handshake_completed=True,
            negotiated_group="X25519"
        )
        stats = {"clienthellos_seen": 1, "pq_entries_removed": 2, "parse_errors": 0}
        dwn_class, findings = DowngradeDetector.analyze_downgrade(
            rec,
            tamper_proxy_stats=stats,
            is_controlled_strip_experiment=True
        )
        self.assertEqual(dwn_class, FallbackClassification.DOWNGRADE_CONFIRMED)
        self.assertTrue(any("Downgrade Attack" in f.title for f in findings))


if __name__ == "__main__":
    unittest.main()
