"""Statistical analysis engine for PQC experimental data."""
import math
from typing import List, Optional, Dict, Any, Tuple

try:
    import numpy as np
    HAVE_NUMPY = True
except ImportError:
    HAVE_NUMPY = False

try:
    from scipy import stats as scipy_stats
    HAVE_SCIPY = True
except ImportError:
    HAVE_SCIPY = False


class StatsCalculator:
    @staticmethod
    def percentile(values: List[float], q: float) -> Optional[float]:
        if not values:
            return None
        if HAVE_NUMPY:
            return float(np.percentile(values, q * 100))
        sorted_v = sorted(values)
        pos = (len(sorted_v) - 1) * q
        lo = math.floor(pos)
        hi = math.ceil(pos)
        return round(sorted_v[lo] + (sorted_v[hi] - sorted_v[lo]) * (pos - lo), 3)

    @classmethod
    def compute_summary(cls, values: List[float]) -> Dict[str, Optional[float]]:
        if not values:
            return {
                "count": 0,
                "mean": None,
                "median": None,
                "std_dev": None,
                "min": None,
                "max": None,
                "p90": None,
                "p95": None,
                "p99": None,
            }

        count = len(values)
        if HAVE_NUMPY:
            arr = np.array(values, dtype=float)
            mean_val = float(np.mean(arr))
            median_val = float(np.median(arr))
            std_val = float(np.std(arr, ddof=1)) if count > 1 else 0.0
            min_val = float(np.min(arr))
            max_val = float(np.max(arr))
            p90_val = float(np.percentile(arr, 90))
            p95_val = float(np.percentile(arr, 95))
            p99_val = float(np.percentile(arr, 99))
        else:
            mean_val = sum(values) / count
            sorted_v = sorted(values)
            median_val = cls.percentile(values, 0.5)
            variance = sum((x - mean_val) ** 2 for x in values) / (count - 1) if count > 1 else 0.0
            std_val = math.sqrt(variance)
            min_val = sorted_v[0]
            max_val = sorted_v[-1]
            p90_val = cls.percentile(values, 0.90)
            p95_val = cls.percentile(values, 0.95)
            p99_val = cls.percentile(values, 0.99)

        return {
            "count": count,
            "mean": round(mean_val, 3),
            "median": round(median_val, 3) if median_val is not None else None,
            "std_dev": round(std_val, 3),
            "min": round(min_val, 3),
            "max": round(max_val, 3),
            "p90": round(p90_val, 3) if p90_val is not None else None,
            "p95": round(p95_val, 3) if p95_val is not None else None,
            "p99": round(p99_val, 3) if p99_val is not None else None,
        }

    @staticmethod
    def wilson_score_interval(successes: int, total: int, confidence: float = 0.95) -> Tuple[float, float]:
        """Calculates Wilson score confidence interval for binomial proportions."""
        if total == 0:
            return 0.0, 0.0
        z = 1.95996  # 95% confidence
        p_hat = successes / total
        denominator = 1 + z**2 / total
        centre = (p_hat + z**2 / (2 * total)) / denominator
        half_width = (z * math.sqrt((p_hat * (1 - p_hat) + z**2 / (4 * total)) / total)) / denominator
        return max(0.0, round(centre - half_width, 4)), min(1.0, round(centre + half_width, 4))
