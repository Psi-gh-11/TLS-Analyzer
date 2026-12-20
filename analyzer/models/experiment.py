"""Experiment and Security Assessment Models."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional, List, Dict, Any
from analyzer.models.handshake import HandshakeRecord
from analyzer.models.finding import Finding


class PolicyType(str, Enum):
    CLASSICAL_ALLOWED = "CLASSICAL_ALLOWED"
    HYBRID_PREFERRED = "HYBRID_PREFERRED"
    HYBRID_REQUIRED = "HYBRID_REQUIRED"


class PolicyAssessment(str, Enum):
    POLICY_COMPLIANT = "POLICY_COMPLIANT"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    NEGOTIATION_FAILED = "NEGOTIATION_FAILED"
    INSUFFICIENT_EVIDENCE = "INSUFFICIENT_EVIDENCE"
    UNSUPPORTED_CONFIGURATION = "UNSUPPORTED_CONFIGURATION"


class FallbackClassification(str, Enum):
    NO_FALLBACK = "NO_FALLBACK"
    PERMITTED_COMPATIBILITY_FALLBACK = "PERMITTED_COMPATIBILITY_FALLBACK"
    UNEXPECTED_FALLBACK = "UNEXPECTED_FALLBACK"
    FAIL_CLOSED = "FAIL_CLOSED"
    DOWNGRADE_SUSPECTED = "DOWNGRADE_SUSPECTED"
    DOWNGRADE_CONFIRMED = "DOWNGRADE_CONFIRMED"
    INCONCLUSIVE = "INCONCLUSIVE"


@dataclass
class ExperimentMetadata:
    experiment_id: str
    scenario_id: str
    timestamp: str
    os_info: str
    python_version: str
    openssl_version: str
    implementation: str = "OpenSSL"
    target_host: str = "127.0.0.1"
    target_port: int = 443
    security_policy: PolicyType = PolicyType.HYBRID_REQUIRED
    required_group: Optional[str] = "X25519MLKEM768"
    preferred_group: Optional[str] = "X25519MLKEM768"
    offered_groups: List[str] = field(default_factory=lambda: ["X25519MLKEM768", "X25519"])
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["security_policy"] = self.security_policy.value
        return d


@dataclass
class ExperimentResult:
    metadata: ExperimentMetadata
    handshake: HandshakeRecord
    policy_assessment: PolicyAssessment
    fallback_classification: FallbackClassification
    findings: List[Finding] = field(default_factory=list)
    evidence_paths: Dict[str, str] = field(default_factory=dict)
    checksums: Dict[str, str] = field(default_factory=dict)
    summary_stats: Dict[str, Any] = field(default_factory=dict)
    measurements: List[Dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "metadata": self.metadata.to_dict(),
            "handshake": self.handshake.to_dict(),
            "policy_assessment": self.policy_assessment.value,
            "fallback_classification": self.fallback_classification.value,
            "findings": [f.to_dict() for f in self.findings],
            "evidence_paths": self.evidence_paths,
            "checksums": self.checksums,
            "summary_stats": self.summary_stats,
            "measurements": self.measurements,
        }
