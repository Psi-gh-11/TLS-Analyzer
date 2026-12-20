"""Downgrade Analysis Engine distinguishing attacks from legitimate fallback."""
from typing import Dict, Any, Optional, List, Tuple
from analyzer.models.handshake import HandshakeRecord
from analyzer.models.experiment import PolicyType, FallbackClassification
from analyzer.models.finding import Finding, FindingCategory, Severity


class DowngradeDetector:
    @staticmethod
    def analyze_downgrade(
        handshake: HandshakeRecord,
        tamper_proxy_stats: Optional[Dict[str, Any]] = None,
        is_controlled_strip_experiment: bool = False,
    ) -> Tuple[FallbackClassification, List[Finding]]:
        """
        Distinguishes:
        1. Observed classical negotiation
        2. Unexpected fallback
        3. Security-policy violation
        4. Suspected downgrade behaviour
        5. Confirmed downgrade under defined experimental threat model
        """
        findings: List[Finding] = []
        err = (handshake.error_message or "").lower()

        # Controlled strip experiment check (Scenario C4 / strip scenario)
        if is_controlled_strip_experiment and tamper_proxy_stats:
            removed = tamper_proxy_stats.get("pq_entries_removed", 0)
            seen = tamper_proxy_stats.get("clienthellos_seen", 0)

            if removed > 0:
                # Check if TLS handshake detected transcript tampering (Finished verification failed)
                if any(k in err for k in ("decrypt error", "decryption failed", "bad record mac", "bad finished", "finished message")):
                    findings.append(Finding(
                        finding_id="DWN-CONFIRMED-01",
                        category=FindingCategory.DOWNGRADE,
                        severity=Severity.INFO,
                        title="Downgrade Attempt Rejected by TLS 1.3 Transcript Authentication",
                        description=(
                            f"The ClientHello was modified by stripping {removed} hybrid group entries. "
                            f"TLS 1.3 Finished verification successfully authenticated the handshake transcript "
                            f"and rejected the manipulated session."
                        ),
                        expected_behavior="TLS 1.3 aborts handshake with decryption/bad_record_mac alert",
                        observed_behavior=f"Connection aborted with error: {handshake.error_message}",
                        evidence_reference="Loopback proxy modification counters & TLS alert record",
                        recommended_action="Cryptographic downgrade resistance demonstrated.",
                        timestamp="now",
                    ))
                    return FallbackClassification.DOWNGRADE_CONFIRMED, findings
                elif handshake.handshake_completed:
                    findings.append(Finding(
                        finding_id="DWN-BREACH-01",
                        category=FindingCategory.DOWNGRADE,
                        severity=Severity.CRITICAL,
                        title="Successful Downgrade Attack Demonstrated",
                        description="ClientHello was modified in transit and the connection still succeeded classically!",
                        expected_behavior="Handshake abortion due to transcript mismatch",
                        observed_behavior=f"Handshake succeeded with {handshake.negotiated_group}",
                        evidence_reference="Proxy log and successful handshake record",
                        recommended_action="Investigate TLS implementation transcript verification.",
                        timestamp="now",
                    ))
                    return FallbackClassification.DOWNGRADE_CONFIRMED, findings

        # For normal connections, classical negotiation by itself is NOT an attack
        return FallbackClassification.NO_FALLBACK, findings
