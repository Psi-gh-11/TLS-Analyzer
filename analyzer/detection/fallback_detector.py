"""Fallback detector distinguishing compatibility fallback, fail-closed, and violations."""
from typing import Dict, Any, Optional, Tuple, List
from analyzer.models.handshake import HandshakeRecord, GroupCategory
from analyzer.models.experiment import PolicyType, FallbackClassification
from analyzer.models.finding import Finding, FindingCategory, Severity


class FallbackDetector:
    @staticmethod
    def classify_fallback(
        handshake: HandshakeRecord,
        policy: PolicyType,
        required_group: str = "X25519MLKEM768",
        server_profile_declared: Optional[str] = None,
    ) -> Tuple[FallbackClassification, List[Finding]]:
        findings: List[Finding] = []
        negotiated = handshake.negotiated_group or ""

        # Handshake failed
        if not handshake.handshake_completed:
            err = (handshake.error_message or "").lower()
            if any(k in err for k in ("no suitable key share", "no shared group", "handshake failure", "alert")):
                if policy == PolicyType.HYBRID_REQUIRED and required_group in handshake.offered_groups:
                    findings.append(Finding(
                        finding_id="FB-FAIL-CLOSED-01",
                        category=FindingCategory.FALLBACK,
                        severity=Severity.INFO,
                        title="Fail-Closed Behavior Verified",
                        description="Client strictly refused classical negotiation with non-hybrid server.",
                        expected_behavior="Fail closed when required hybrid group is unsupported by peer",
                        observed_behavior=f"Handshake terminated with alert: {handshake.error_message}",
                        evidence_reference="Handshake error log",
                        recommended_action="Expected behavior for strict PQC policy.",
                        timestamp="now",
                    ))
                    return FallbackClassification.FAIL_CLOSED, findings
            return FallbackClassification.INCONCLUSIVE, findings

        # Handshake completed
        is_hybrid_negotiated = negotiated.casefold() == required_group.casefold() or "MLKEM" in negotiated.upper()
        
        if is_hybrid_negotiated:
            return FallbackClassification.NO_FALLBACK, findings

        # Classical negotiation occurred
        if policy == PolicyType.CLASSICAL_ALLOWED:
            return FallbackClassification.NO_FALLBACK, findings

        elif policy == PolicyType.HYBRID_PREFERRED:
            findings.append(Finding(
                finding_id="FB-PERMITTED-01",
                category=FindingCategory.FALLBACK,
                severity=Severity.LOW,
                title="Permitted Compatibility Fallback",
                description=f"Negotiation fell back from '{required_group}' to classical group '{negotiated}'.",
                expected_behavior=f"Preferred: {required_group}",
                observed_behavior=f"Negotiated: {negotiated}",
                evidence_reference="ServerHello key_share / Server Temp Key",
                recommended_action="Acceptable only when connecting to documented legacy endpoints.",
                timestamp="now",
            ))
            return FallbackClassification.PERMITTED_COMPATIBILITY_FALLBACK, findings

        elif policy == PolicyType.HYBRID_REQUIRED:
            findings.append(Finding(
                finding_id="FB-UNEXPECTED-01",
                category=FindingCategory.POLICY_VIOLATION,
                severity=Severity.HIGH,
                title="Unexpected Classical Fallback Detected",
                description=(
                    f"Connection established using classical group '{negotiated}' "
                    f"despite strict requirement for '{required_group}'."
                ),
                expected_behavior=f"Required: {required_group} or fail-closed",
                observed_behavior=f"Accepted: {negotiated}",
                evidence_reference=f"Negotiated group: {negotiated}",
                recommended_action="Review client configuration to prevent classical fallback.",
                timestamp="now",
            ))
            return FallbackClassification.UNEXPECTED_FALLBACK, findings

        return FallbackClassification.INCONCLUSIVE, findings
