"""Controlled TLS multi-probe scanner engine."""
from typing import Dict, Any, List, Optional
from analyzer.tls.openssl_adapter import OpenSSLAdapter
from analyzer.models.handshake import HandshakeRecord, GroupCategory
from analyzer.utils.validators import validate_target, validate_port


class TLSScanner:
    def __init__(self, openssl_path: Optional[str] = None):
        self.adapter = OpenSSLAdapter(openssl_path)

    def scan_target(
        self,
        host: str,
        port: int = 443,
        preferred_policy: str = "HYBRID_REQUIRED",
        timeout: float = 5.0,
    ) -> Dict[str, Any]:
        """Perform controlled multi-probe analysis on the target."""
        valid, msg = validate_target(host)
        if not valid:
            raise ValueError(msg)
        valid, msg = validate_port(port)
        if not valid:
            raise ValueError(msg)

        probes = [
            ("hybrid_default", "X25519MLKEM768:X25519", "Probe hybrid X25519MLKEM768 with classical fallback"),
            ("hybrid_pinned", "X25519MLKEM768", "Probe hybrid X25519MLKEM768 strictly (fail-closed check)"),
            ("classical_only", "X25519", "Probe classical X25519 only"),
            ("secp_hybrid", "SecP256r1MLKEM768:P-256", "Probe SecP256r1MLKEM768 hybrid group"),
        ]

        probe_results = {}
        supported_groups_observed = []

        for probe_id, groups, desc in probes:
            rec = self.adapter.execute_handshake(
                target_host=host,
                target_port=port,
                groups=groups,
                timeout=timeout,
            )
            probe_results[probe_id] = {
                "description": desc,
                "offered_groups": groups,
                "handshake_completed": rec.handshake_completed,
                "negotiated_group": rec.negotiated_group,
                "cipher_suite": rec.cipher_suite,
                "latency_ms": rec.latency_ms,
                "error": rec.error_message,
            }
            if rec.handshake_completed and rec.negotiated_group and rec.negotiated_group not in supported_groups_observed:
                supported_groups_observed.append(rec.negotiated_group)

        # Main baseline result
        primary_rec = self.adapter.execute_handshake(
            target_host=host,
            target_port=port,
            groups="X25519MLKEM768:X25519",
            timeout=timeout,
        )

        any_connected = any(p["handshake_completed"] for p in probe_results.values()) or primary_rec.handshake_completed
        has_hybrid = any("MLKEM" in g.upper() for g in supported_groups_observed)
        policy_norm = (preferred_policy or "HYBRID_REQUIRED").upper()

        if not any_connected:
            security_assessment = "CONNECTION_FAILED"
            group_support_status = "Connection failed · Group support unknown"
            policy_reason = "No TLS connection established across any probe; server group support could not be determined."
        elif policy_norm == "HYBRID_REQUIRED":
            if has_hybrid:
                security_assessment = "POLICY_COMPLIANT"
                policy_reason = f"Hybrid PQC key exchange verified ({', '.join(supported_groups_observed)})."
            else:
                security_assessment = "POLICY_VIOLATION"
                policy_reason = "Server completed classical handshake(s) without hybrid PQC support under HYBRID_REQUIRED."
            group_support_status = "Hybrid PQC supported" if has_hybrid else "Classical only"
        elif policy_norm == "HYBRID_PREFERRED":
            if has_hybrid:
                security_assessment = "POLICY_COMPLIANT"
                policy_reason = f"Hybrid PQC preferred and supported ({', '.join(supported_groups_observed)})."
            else:
                security_assessment = "PERMITTED_FALLBACK"
                policy_reason = "Hybrid unavailable; classical negotiation permitted under HYBRID_PREFERRED."
            group_support_status = "Hybrid PQC supported" if has_hybrid else "Classical fallback only"
        else:  # CLASSICAL_ALLOWED
            security_assessment = "POLICY_COMPLIANT"
            policy_reason = "Classical or hybrid negotiation permitted under CLASSICAL_ALLOWED."
            group_support_status = "Hybrid PQC supported" if has_hybrid else "Classical supported"

        return {
            "target": {"host": host, "port": port},
            "timestamp": "now",
            "evaluated_policy": policy_norm,
            "connection_status": "CONNECTED" if any_connected else "FAILED",
            "group_support_status": group_support_status,
            "tls_version": primary_rec.tls_version if primary_rec.handshake_completed else None,
            "cipher_suite": primary_rec.cipher_suite if primary_rec.handshake_completed else None,
            "negotiated_group": primary_rec.negotiated_group if primary_rec.handshake_completed else None,
            "negotiated_group_category": primary_rec.negotiated_group_category.value if primary_rec.handshake_completed else "UNKNOWN",
            "hybrid_pqc_supported": has_hybrid if any_connected else None,
            "supported_groups_verified": supported_groups_observed,
            "probe_details": probe_results,
            "peer_certificate": primary_rec.peer_certificate.to_dict() if primary_rec.peer_certificate else None,
            "latency_ms": primary_rec.latency_ms,
            "error_message": primary_rec.error_message,
            "security_assessment": security_assessment,
            "policy_reason": policy_reason,
            "methodology_note": "Supported groups verified through independent controlled probes; single handshake does not reveal full server capability."
        }
