"""Unit tests for Statistical Calculations."""
import unittest
from analyzer.performance.statistics import StatsCalculator


class TestStats(unittest.TestCase):
    def test_summary_calculations(self):
        vals = [100.0, 110.0, 120.0, 130.0, 140.0]
        res = StatsCalculator.compute_summary(vals)
        self.assertEqual(res["count"], 5)
        self.assertEqual(res["mean"], 120.0)
        self.assertEqual(res["median"], 120.0)
        self.assertEqual(res["min"], 100.0)
        self.assertEqual(res["max"], 140.0)

    def test_wilson_score_interval(self):
        low, high = StatsCalculator.wilson_score_interval(95, 100)
        self.assertGreater(low, 0.85)
        self.assertLessEqual(high, 1.0)


if __name__ == "__main__":
    unittest.main()
