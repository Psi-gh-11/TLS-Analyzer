"""Integration tests for ExperimentRunner with live OpenSSL 3.5.9."""
import unittest
from analyzer.core.experiment_runner import ExperimentRunner


class TestExperimentRunner(unittest.TestCase):
    def setUp(self):
        self.runner = ExperimentRunner()

    def test_run_scenario_b1_classical(self):
        res = self.runner.run_scenario("B1")
        self.assertTrue(res.handshake.handshake_completed)
        self.assertEqual(res.handshake.negotiated_group, "X25519")
        self.assertEqual(res.policy_assessment.value, "POLICY_COMPLIANT")
        self.assertEqual(res.fallback_classification.value, "NO_FALLBACK")

    def test_run_scenario_b2_hybrid(self):
        res = self.runner.run_scenario("B2")
        self.assertTrue(res.handshake.handshake_completed)
        self.assertEqual(res.handshake.negotiated_group, "X25519MLKEM768")
        self.assertEqual(res.policy_assessment.value, "POLICY_COMPLIANT")
        self.assertEqual(res.fallback_classification.value, "NO_FALLBACK")

    def test_run_scenario_b5_fail_closed(self):
        res = self.runner.run_scenario("B5")
        self.assertFalse(res.handshake.handshake_completed)
        self.assertEqual(res.fallback_classification.value, "FAIL_CLOSED")


if __name__ == "__main__":
    unittest.main()
