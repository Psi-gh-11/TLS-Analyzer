"""CLI Benchmark and Performance Command."""
from analyzer.performance.benchmark_engine import BenchmarkEngine
from analyzer.utils.terminal import (
    print_banner,
    print_header,
    print_kv,
    print_table,
    badge,
    Style,
)


def run_benchmark(target: str = "127.0.0.1", port: int = 443, iterations: int = 30):
    print_banner()
    print_header("Quantitative Performance Benchmark", f"Comparing Classical vs Hybrid PQC ({iterations} iterations)")

    engine = BenchmarkEngine()
    print(f"{Style.DIM}Running comparative benchmark against {target}:{port}...{Style.RESET}\n")

    comp = engine.run_comparative_benchmark(target, port, iterations=iterations)
    b_stats = comp.baseline_stats
    h_stats = comp.hybrid_stats

    rows = [
        ["Total Attempts", str(b_stats.total_iterations), str(h_stats.total_iterations), "Equal"],
        ["Success Rate", f"{b_stats.success_rate*100:.1f}%", f"{h_stats.success_rate*100:.1f}%", f"{comp.success_rate_difference*100:+.1f}%"],
        ["Mean Latency (ms)", f"{b_stats.latency_mean_ms or 0:.2f}", f"{h_stats.latency_mean_ms or 0:.2f}", f"{(h_stats.latency_mean_ms or 0) - (b_stats.latency_mean_ms or 0):+.2f} ms"],
        ["Median Latency (ms)", f"{b_stats.latency_median_ms or 0:.2f}", f"{h_stats.latency_median_ms or 0:.2f}", f"{comp.latency_overhead_ms or 0:+.2f} ms ({comp.latency_overhead_percent or 0:+.1f}%)"],
        ["P95 Latency (ms)", f"{b_stats.latency_p95_ms or 0:.2f}", f"{h_stats.latency_p95_ms or 0:.2f}", f"{(h_stats.latency_p95_ms or 0) - (b_stats.latency_p95_ms or 0):+.2f} ms"],
        ["ClientHello Size", f"{b_stats.client_hello_mean_bytes or 0:.0f} B", f"{h_stats.client_hello_mean_bytes or 0:.0f} B", f"{comp.client_hello_overhead_bytes or 0:+d} B ({comp.client_hello_overhead_percent or 0:+.1f}%)"],
        ["Retry Count", str(b_stats.retry_count_total), str(h_stats.retry_count_total), f"{h_stats.retry_count_total - b_stats.retry_count_total:+d}"],
    ]

    print_table(["Metric", f"Classical ({comp.baseline_group})", f"Hybrid ({comp.hybrid_group})", "Overhead / Delta"], rows)
    print(f"{Style.BOLD}Statistical Conclusion:{Style.RESET}")
    print(f"  {comp.summary_text}\n")
