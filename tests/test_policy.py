"""Unit tests for Security Policy and Fallback Engine."""
import unittest
from analyzer.detection.policy_engine import PolicyEngine
from analyzer.detection.fallback_detector import FallbackDetector
from analyzer.models.handshake import HandshakeRecord, GroupCategory
from analyzer.models.experiment import PolicyType, PolicyAssessment, FallbackClassification


class TestPolicyAndFallback(unittest.TestCase):
    def test_hybrid_compliant_handshake(self):
        rec = HandshakeRecord(
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            offered_groups=["X25519MLKEM768", "X25519"],
            negotiated_group="X25519MLKEM768",
            negotiated_group_category=GroupCategory.HYBRID_PQC,
            handshake_completed=True
        )
        pe = PolicyEngine(PolicyType.HYBRID_REQUIRED, "X25519MLKEM768")
        assessment, findings = pe.evaluate_handshake(rec)
        self.assertEqual(assessment, PolicyAssessment.POLICY_COMPLIANT)
        self.assertEqual(len(findings), 0)

    def test_unexpected_classical_fallback_violation(self):
        rec = HandshakeRecord(
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            offered_groups=["X25519MLKEM768", "X25519"],
            negotiated_group="X25519",
            negotiated_group_category=GroupCategory.CLASSICAL,
            handshake_completed=True
        )
        pe = PolicyEngine(PolicyType.HYBRID_REQUIRED, "X25519MLKEM768")
        assessment, findings = pe.evaluate_handshake(rec)
        self.assertEqual(assessment, PolicyAssessment.POLICY_VIOLATION)
        self.assertTrue(any("Policy Violation" in f.title for f in findings))

        fb_class, fb_findings = FallbackDetector.classify_fallback(rec, PolicyType.HYBRID_REQUIRED, "X25519MLKEM768")
        self.assertEqual(fb_class, FallbackClassification.UNEXPECTED_FALLBACK)

    def test_permitted_compatibility_fallback(self):
        rec = HandshakeRecord(
            tls_version="TLSv1.3",
            cipher_suite="TLS_AES_256_GCM_SHA384",
            offered_groups=["X25519MLKEM768", "X25519"],
            negotiated_group="X25519",
            negotiated_group_category=GroupCategory.CLASSICAL,
            handshake_completed=True
        )
        pe = PolicyEngine(PolicyType.HYBRID_PREFERRED, "X25519MLKEM768")
        assessment, findings = pe.evaluate_handshake(rec)
        self.assertEqual(assessment, PolicyAssessment.POLICY_COMPLIANT)

        fb_class, _ = FallbackDetector.classify_fallback(rec, PolicyType.HYBRID_PREFERRED, "X25519MLKEM768")
        self.assertEqual(fb_class, FallbackClassification.PERMITTED_COMPATIBILITY_FALLBACK)

    def test_fail_closed_detection(self):
        rec = HandshakeRecord(
            tls_version="TLSv1.3",
            offered_groups=["X25519MLKEM768"],
            negotiated_group=None,
            handshake_completed=False,
            error_message="SSL alert: no shared group"
        )
        fb_class, findings = FallbackDetector.classify_fallback(rec, PolicyType.HYBRID_REQUIRED, "X25519MLKEM768")
        self.assertEqual(fb_class, FallbackClassification.FAIL_CLOSED)


if __name__ == "__main__":
    unittest.main()
