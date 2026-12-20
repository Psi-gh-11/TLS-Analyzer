"""Configurable Security Policy Engine for TLS negotiation."""
from typing import Dict, Any, Optional, List, Tuple
from analyzer.models.handshake import HandshakeRecord, GroupCategory
from analyzer.models.experiment import PolicyType, PolicyAssessment, FallbackClassification
from analyzer.models.finding import Finding, FindingCategory, Severity


class PolicyEngine:
    def __init__(self, policy_type: PolicyType = PolicyType.HYBRID_REQUIRED, required_group: str = "X25519MLKEM768"):
        self.policy_type = policy_type
        self.required_group = required_group

    def evaluate_handshake(
        self,
        handshake: HandshakeRecord,
        server_profile_declared: Optional[str] = None,
    ) -> Tuple[PolicyAssessment, List[Finding]]:
        findings: List[Finding] = []
        
        # 1. Check if handshake completed
        if not handshake.handshake_completed:
            # Check if fail-closed was the expected security posture
            if self.policy_type == PolicyType.HYBRID_REQUIRED and server_profile_declared == "classical":
                # Server lacks hybrid; client strict offer led to rejection -> Fail-closed!
                findings.append(Finding(
                    finding_id="SEC-POLICY-FC-01",
                    category=FindingCategory.POLICY_VIOLATION,
                    severity=Severity.INFO,
                    title="Expected Fail-Closed Rejection",
                    description="Connection terminated because classical server could not satisfy strict hybrid policy.",
                    expected_behavior=f"Strict client rejection of non-hybrid server ({self.required_group})",
                    observed_behavior=f"Handshake failed with error: {handshake.error_message}",
                    evidence_reference="Handshake failure record",
                    recommended_action="Maintain strict policy if classical fallback is prohibited.",
                    timestamp="now",
                ))
                return PolicyAssessment.POLICY_COMPLIANT, findings

            findings.append(Finding(
                finding_id="SEC-POLICY-FAIL-01",
                category=FindingCategory.POLICY_VIOLATION,
                severity=Severity.MEDIUM,
                title="TLS Handshake Incomplete",
                description=f"TLS negotiation did not complete successfully: {handshake.error_message}",
                expected_behavior="Completed TLS 1.3 handshake",
                observed_behavior=f"Handshake failed: {handshake.error_message}",
                evidence_reference="Handshake transcript",
                recommended_action="Inspect network path, certificates, and TLS group compatibility.",
                timestamp="now",
            ))
            return PolicyAssessment.NEGOTIATION_FAILED, findings

        negotiated = handshake.negotiated_group or ""

        # 2. Evaluate against policy type
        if self.policy_type == PolicyType.CLASSICAL_ALLOWED:
            return PolicyAssessment.POLICY_COMPLIANT, findings

        elif self.policy_type == PolicyType.HYBRID_PREFERRED:
            if negotiated.casefold() == self.required_group.casefold():
                return PolicyAssessment.POLICY_COMPLIANT, findings
            else:
                findings.append(Finding(
                    finding_id="SEC-POLICY-FALLBACK-01",
                    category=FindingCategory.FALLBACK,
                    severity=Severity.LOW,
                    title="Permitted Classical Fallback Observed",
                    description=f"Negotiation fell back to classical group '{negotiated}' under HYBRID_PREFERRED policy.",
                    expected_behavior=f"Hybrid group '{self.required_group}' preferred",
                    observed_behavior=f"Classical group '{negotiated}' negotiated",
                    evidence_reference=f"Negotiated group parameter: {negotiated}",
                    recommended_action="Verify if the peer is a legitimate legacy system requiring compatibility.",
                    timestamp="now",
                ))
                return PolicyAssessment.POLICY_COMPLIANT, findings

        elif self.policy_type == PolicyType.HYBRID_REQUIRED:
            if negotiated.casefold() == self.required_group.casefold():
                return PolicyAssessment.POLICY_COMPLIANT, findings
            else:
                findings.append(Finding(
                    finding_id="SEC-POLICY-VIOLATION-01",
                    category=FindingCategory.POLICY_VIOLATION,
                    severity=Severity.HIGH,
                    title="Strict Hybrid Policy Violation: Classical Fallback",
                    description=(
                        f"Connection established with classical group '{negotiated}', "
                        f"violating strict post-quantum security policy requiring '{self.required_group}'."
                    ),
                    expected_behavior=f"Mandatory hybrid key exchange: {self.required_group}",
                    observed_behavior=f"Classical negotiation accepted: {negotiated}",
                    evidence_reference=f"Negotiated group parameter: {negotiated}",
                    recommended_action="Enforce strict client group list or disable classical fallback options.",
                    timestamp="now",
                ))
                return PolicyAssessment.POLICY_VIOLATION, findings

        return PolicyAssessment.INSUFFICIENT_EVIDENCE, findings
