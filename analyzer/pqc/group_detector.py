"""PQC Group Detector and Classifier."""
from typing import Optional, Dict, Any, Tuple
from analyzer.models.handshake import GroupCategory, KeyExchangeGroup, KNOWN_GROUPS


class GroupDetector:
    @staticmethod
    def identify_group(group_name: Optional[str]) -> Tuple[GroupCategory, Optional[KeyExchangeGroup]]:
        if not group_name:
            return GroupCategory.UNKNOWN, None

        for name, info in KNOWN_GROUPS.items():
            if name.casefold() == group_name.casefold():
                return info.category, info

        # Heuristic detection for novel/custom groups
        up = group_name.upper()
        if "MLKEM" in up or "KYBER" in up or "ML-KEM" in up:
            if any(c in up for c in ["X25519", "P256", "SECP256", "X448", "P384"]):
                return GroupCategory.HYBRID_PQC, KeyExchangeGroup(
                    name=group_name,
                    iana_codepoint=None,
                    category=GroupCategory.HYBRID_PQC,
                    description="Custom/experimental hybrid key exchange group",
                )
            return GroupCategory.PURE_PQC, KeyExchangeGroup(
                name=group_name,
                iana_codepoint=None,
                category=GroupCategory.PURE_PQC,
                description="Custom/experimental pure PQC KEM group",
            )

        return GroupCategory.CLASSICAL, KeyExchangeGroup(
            name=group_name,
            iana_codepoint=None,
            category=GroupCategory.CLASSICAL,
            description="Classical elliptic curve or Diffie-Hellman group",
        )
