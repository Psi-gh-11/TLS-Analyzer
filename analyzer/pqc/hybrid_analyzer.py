"""Hybrid PQC Analyzer explaining hybrid construction and security boundaries."""
from typing import Dict, Any, Optional
from analyzer.models.handshake import HandshakeRecord, GroupCategory
from analyzer.pqc.group_detector import GroupDetector


class HybridAnalyzer:
    @staticmethod
    def analyze_handshake(handshake: HandshakeRecord, target_policy: str = "HYBRID_REQUIRED") -> Dict[str, Any]:
        category, group_info = GroupDetector.identify_group(handshake.negotiated_group)
        is_hybrid = category == GroupCategory.HYBRID_PQC
        is_classical = category == GroupCategory.CLASSICAL
        is_pure_pqc = category == GroupCategory.PURE_PQC

        # Policy evaluation
        policy_met = False
        notes = []

        if target_policy.upper() == "HYBRID_REQUIRED":
            policy_met = is_hybrid or is_pure_pqc
            if not policy_met:
                notes.append("VIOLATION: Handshake negotiated classical group while policy strictly requires hybrid PQC.")
        elif target_policy.upper() == "HYBRID_PREFERRED":
            policy_met = True
            if is_classical:
                notes.append("WARNING: Classical fallback occurred under HYBRID_PREFERRED policy.")
        else:  # CLASSICAL_ALLOWED
            policy_met = True

        explanation = {
            "negotiated_group": handshake.negotiated_group,
            "category": category.value,
            "is_hybrid": is_hybrid,
            "is_classical": is_classical,
            "classical_component": group_info.classical_component if group_info else None,
            "pqc_component": group_info.pqc_component if group_info else None,
            "cipher_suite": handshake.cipher_suite,
            "cipher_suite_distinction": (
                f"The negotiated cipher suite '{handshake.cipher_suite}' governs symmetric bulk encryption "
                f"and message authentication. Key exchange is governed separately by the group '{handshake.negotiated_group}'."
            ),
            "policy_evaluated": target_policy,
            "policy_satisfied": policy_met,
            "security_interpretation": (
                "Post-quantum confidentiality verified against Store-Now-Decrypt-Later attacks."
                if is_hybrid else
                "Vulnerable to retrospective decryption if captured traffic is stored and analyzed with a cryptanalytically relevant quantum computer (CRQC)."
            ),
            "notes": notes,
        }
        return explanation
