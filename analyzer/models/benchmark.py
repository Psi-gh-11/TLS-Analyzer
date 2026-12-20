"""Benchmark and performance models."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from typing import Optional, List, Dict, Any


@dataclass
class BenchmarkIteration:
    iteration: int
    started_utc: str
    finished_utc: str
    ok: bool
    latency_ms: Optional[float] = None
    tls_handshake_ms: Optional[float] = None
    client_hello_size_bytes: Optional[int] = None
    server_hello_size_bytes: Optional[int] = None
    total_bytes: Optional[int] = None
    retry_count: int = 0
    cpu_percent: Optional[float] = None
    memory_mb: Optional[float] = None
    negotiated_group: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class BenchmarkStats:
    total_iterations: int = 0
    successes: int = 0
    failures: int = 0
    success_rate: float = 0.0
    latency_mean_ms: Optional[float] = None
    latency_median_ms: Optional[float] = None
    latency_std_dev_ms: Optional[float] = None
    latency_min_ms: Optional[float] = None
    latency_max_ms: Optional[float] = None
    latency_p90_ms: Optional[float] = None
    latency_p95_ms: Optional[float] = None
    latency_p99_ms: Optional[float] = None
    handshake_mean_ms: Optional[float] = None
    handshake_median_ms: Optional[float] = None
    handshake_p95_ms: Optional[float] = None
    client_hello_mean_bytes: Optional[float] = None
    total_bytes_mean: Optional[float] = None
    retry_count_total: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class BenchmarkComparison:
    baseline_group: str
    hybrid_group: str
    baseline_stats: BenchmarkStats
    hybrid_stats: BenchmarkStats
    latency_overhead_ms: Optional[float] = None
    latency_overhead_percent: Optional[float] = None
    client_hello_overhead_bytes: Optional[int] = None
    client_hello_overhead_percent: Optional[float] = None
    success_rate_difference: float = 0.0
    summary_text: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "baseline_group": self.baseline_group,
            "hybrid_group": self.hybrid_group,
            "baseline_stats": self.baseline_stats.to_dict(),
            "hybrid_stats": self.hybrid_stats.to_dict(),
            "latency_overhead_ms": self.latency_overhead_ms,
            "latency_overhead_percent": self.latency_overhead_percent,
            "client_hello_overhead_bytes": self.client_hello_overhead_bytes,
            "client_hello_overhead_percent": self.client_hello_overhead_percent,
            "success_rate_difference": self.success_rate_difference,
            "summary_text": self.summary_text,
        }
