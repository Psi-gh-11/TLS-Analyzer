"""Benchmarking engine comparing classical vs hybrid TLS."""
import time
import os
try:
    import psutil
except ImportError:
    psutil = None
from typing import Dict, Any, List, Optional
from analyzer.tls.openssl_adapter import OpenSSLAdapter
from analyzer.performance.statistics import StatsCalculator
from analyzer.models.benchmark import BenchmarkIteration, BenchmarkStats, BenchmarkComparison


class BenchmarkEngine:
    def __init__(self, openssl_path: Optional[str] = None):
        self.adapter = OpenSSLAdapter(openssl_path)

    def run_benchmark_series(
        self,
        target_host: str,
        target_port: int,
        group_to_test: str,
        iterations: int = 30,
        timeout: float = 5.0,
    ) -> BenchmarkStats:
        measurements: List[float] = []
        handshake_measurements: List[float] = []
        client_hello_sizes: List[int] = []
        successes = 0
        failures = 0
        retries = 0

        process = psutil.Process() if "psutil" in globals() else None

        for i in range(1, iterations + 1):
            rec = self.adapter.execute_handshake(
                target_host=target_host,
                target_port=target_port,
                groups=group_to_test,
                timeout=timeout,
            )

            if rec.handshake_completed:
                successes += 1
                if rec.latency_ms is not None:
                    measurements.append(rec.latency_ms)
                if rec.tls_handshake_ms is not None:
                    handshake_measurements.append(rec.tls_handshake_ms)
                if rec.client_hello_size_bytes is not None:
                    client_hello_sizes.append(rec.client_hello_size_bytes)
            else:
                failures += 1

            if rec.hello_retry_request_observed:
                retries += 1

            # Brief pause to avoid OS socket exhaustion
            time.sleep(0.05)

        summary = StatsCalculator.compute_summary(measurements)
        hs_summary = StatsCalculator.compute_summary(handshake_measurements)
        ch_summary = StatsCalculator.compute_summary([float(x) for x in client_hello_sizes])

        return BenchmarkStats(
            total_iterations=iterations,
            successes=successes,
            failures=failures,
            success_rate=round(successes / iterations, 4) if iterations > 0 else 0.0,
            latency_mean_ms=summary["mean"],
            latency_median_ms=summary["median"],
            latency_std_dev_ms=summary["std_dev"],
            latency_min_ms=summary["min"],
            latency_max_ms=summary["max"],
            latency_p90_ms=summary["p90"],
            latency_p95_ms=summary["p95"],
            latency_p99_ms=summary["p99"],
            handshake_mean_ms=hs_summary["mean"],
            handshake_median_ms=hs_summary["median"],
            handshake_p95_ms=hs_summary["p95"],
            client_hello_mean_bytes=ch_summary["mean"],
            retry_count_total=retries,
        )

    def run_comparative_benchmark(
        self,
        target_host: str,
        target_port: int,
        iterations: int = 30,
        baseline_group: str = "X25519",
        hybrid_group: str = "X25519MLKEM768",
    ) -> BenchmarkComparison:
        baseline_stats = self.run_benchmark_series(target_host, target_port, baseline_group, iterations)
        hybrid_stats = self.run_benchmark_series(target_host, target_port, hybrid_group, iterations)

        lat_diff = None
        lat_overhead_pct = None
        if baseline_stats.latency_median_ms and hybrid_stats.latency_median_ms:
            lat_diff = round(hybrid_stats.latency_median_ms - baseline_stats.latency_median_ms, 3)
            if baseline_stats.latency_median_ms > 0:
                lat_overhead_pct = round((lat_diff / baseline_stats.latency_median_ms) * 100, 2)

        ch_diff = None
        ch_overhead_pct = None
        if baseline_stats.client_hello_mean_bytes and hybrid_stats.client_hello_mean_bytes:
            ch_diff = int(hybrid_stats.client_hello_mean_bytes - baseline_stats.client_hello_mean_bytes)
            if baseline_stats.client_hello_mean_bytes > 0:
                ch_overhead_pct = round((ch_diff / baseline_stats.client_hello_mean_bytes) * 100, 2)

        summary_text = (
            f"Compared over {iterations} iterations: Hybrid {hybrid_group} introduced "
            f"{lat_diff if lat_diff is not None else 'N/A'} ms ({lat_overhead_pct if lat_overhead_pct is not None else 'N/A'}%) "
            f"median latency overhead and ~{ch_diff if ch_diff is not None else 'N/A'} bytes ClientHello overhead "
            f"compared to classical {baseline_group}."
        )

        return BenchmarkComparison(
            baseline_group=baseline_group,
            hybrid_group=hybrid_group,
            baseline_stats=baseline_stats,
            hybrid_stats=hybrid_stats,
            latency_overhead_ms=lat_diff,
            latency_overhead_percent=lat_overhead_pct,
            client_hello_overhead_bytes=ch_diff,
            client_hello_overhead_percent=ch_overhead_pct,
            success_rate_difference=round(hybrid_stats.success_rate - baseline_stats.success_rate, 4),
            summary_text=summary_text,
        )
