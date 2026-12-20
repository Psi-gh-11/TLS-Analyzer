"""Security findings and anomaly models."""
from __future__ import annotations
from dataclasses import dataclass, asdict
from enum import Enum
from typing import Optional, Dict, Any


class Severity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class FindingCategory(str, Enum):
    FALLBACK = "FALLBACK"
    DOWNGRADE = "DOWNGRADE"
    POLICY_VIOLATION = "POLICY_VIOLATION"
    ANOMALY = "ANOMALY"
    CONFIGURATION = "CONFIGURATION"
    PERFORMANCE = "PERFORMANCE"


@dataclass
class Finding:
    finding_id: str
    category: FindingCategory
    severity: Severity
    title: str
    description: str
    expected_behavior: str
    observed_behavior: str
    evidence_reference: str
    recommended_action: str
    timestamp: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "category": self.category.value,
            "severity": self.severity.value,
            "title": self.title,
            "description": self.description,
            "expected_behavior": self.expected_behavior,
            "observed_behavior": self.observed_behavior,
            "evidence_reference": self.evidence_reference,
            "recommended_action": self.recommended_action,
            "timestamp": self.timestamp,
        }
