"""Rule-based and Statistical Anomaly Detection Engine."""
from typing import Dict, Any, List, Optional
from analyzer.models.handshake import HandshakeRecord
from analyzer.models.finding import Finding, FindingCategory, Severity


class AnomalyDetector:
    @staticmethod
    def detect_anomalies(handshake: HandshakeRecord, baseline_stats: Optional[Dict[str, Any]] = None) -> List[Finding]:
        findings: List[Finding] = []

        # 1. Unusual ClientHello Size
        if handshake.client_hello_size_bytes is not None:
            # Typical hybrid ClientHello is ~1400-1550 bytes; classical is ~200-300 bytes
            if "MLKEM" in (handshake.negotiated_group or "").upper() and handshake.client_hello_size_bytes < 500:
                findings.append(Finding(
                    finding_id="ANOM-SIZE-01",
                    category=FindingCategory.ANOMALY,
                    severity=Severity.MEDIUM,
                    title="Anomalously Small Hybrid ClientHello",
                    description=f"ClientHello size was {handshake.client_hello_size_bytes} bytes, smaller than expected hybrid key share (~1216 bytes).",
                    expected_behavior="Hybrid ClientHello size >= 1300 bytes",
                    observed_behavior=f"{handshake.client_hello_size_bytes} bytes",
                    evidence_reference="Handshake byte counter",
                    recommended_action="Verify whether ML-KEM-768 key share was included in initial ClientHello or delayed to HRR.",
                    timestamp="now",
                ))

        # 2. HelloRetryRequest Anomaly
        if handshake.hello_retry_request_observed:
            findings.append(Finding(
                finding_id="ANOM-HRR-01",
                category=FindingCategory.ANOMALY,
                severity=Severity.LOW,
                title="HelloRetryRequest Observed",
                description="Server requested HelloRetryRequest before key share agreement was completed.",
                expected_behavior="Single round-trip 1-RTT handshake",
                observed_behavior="HelloRetryRequest triggered extra round-trip",
                evidence_reference="HelloRetryRequest message flag",
                recommended_action="Ensure client offers preferred group in first key_share extension to avoid 1-RTT delay.",
                timestamp="now",
            ))

        # 3. Latency Spike Anomaly
        if baseline_stats and handshake.latency_ms is not None:
            mean = baseline_stats.get("mean_latency")
            p95 = baseline_stats.get("p95_latency")
            if p95 and handshake.latency_ms > (p95 * 2.0):
                findings.append(Finding(
                    finding_id="ANOM-LAT-01",
                    category=FindingCategory.PERFORMANCE,
                    severity=Severity.LOW,
                    title="Handshake Latency Spike",
                    description=f"Handshake latency ({handshake.latency_ms:.1f} ms) exceeded 2x baseline P95 ({p95:.1f} ms).",
                    expected_behavior=f"Latency near baseline mean ({mean:.1f} ms)",
                    observed_behavior=f"{handshake.latency_ms:.1f} ms",
                    evidence_reference="Execution timer",
                    recommended_action="Check network congestion, CPU load, or server thread availability.",
                    timestamp="now",
                ))

        return findings
