"""TLS Handshake parser for logs, JSON results, and wire records."""
import json
import re
from typing import Dict, Any, Optional, List
from analyzer.models.handshake import HandshakeRecord, GroupCategory, KNOWN_GROUPS, CertificateInfo


class HandshakeParser:
    @staticmethod
    def parse_json_result(data: Dict[str, Any]) -> HandshakeRecord:
        """Parse structured handshake from standard or historical PQC lab JSON."""
        # Check if it has modern schema or historical pqc-lab schema
        if "measurements" in data and isinstance(data["measurements"], list) and data["measurements"]:
            # Pick first or successful measurement
            m = next((item for item in data["measurements"] if item.get("ok")), data["measurements"][0])
            cfg = data.get("configuration", {})
            offered_str = cfg.get("groups", "X25519MLKEM768:X25519")
            offered = [g.strip() for g in offered_str.split(":") if g.strip()]
            neg_group = m.get("negotiated_group")
            
            # Group category
            cat = GroupCategory.UNKNOWN
            if neg_group:
                for k, v in KNOWN_GROUPS.items():
                    if k.casefold() == neg_group.casefold():
                        cat = v.category
                        break
                if cat == GroupCategory.UNKNOWN:
                    if "MLKEM" in neg_group.upper():
                        cat = GroupCategory.HYBRID_PQC
                    else:
                        cat = GroupCategory.CLASSICAL

            return HandshakeRecord(
                tls_version=m.get("protocol_version") or "TLSv1.3",
                cipher_suite=m.get("cipher_suite"),
                offered_groups=offered,
                negotiated_group=neg_group,
                negotiated_group_category=cat,
                hello_retry_request_observed=False,
                retry_count=0,
                handshake_completed=bool(m.get("ok")),
                client_hello_size_bytes=m.get("client_hello_bytes"),
                server_hello_size_bytes=m.get("server_hello_bytes"),
                latency_ms=m.get("latency_ms"),
                tls_handshake_ms=m.get("tls_handshake_ms"),
                server_profile_declared=cfg.get("server_profile_declared"),
                error_message=m.get("error"),
                diagnostic_details={"run_id": data.get("run_id"), "scenario": data.get("scenario")}
            )
        
        # If already HandshakeRecord dict
        cat_str = data.get("negotiated_group_category", "UNKNOWN")
        try:
            cat = GroupCategory(cat_str)
        except ValueError:
            cat = GroupCategory.UNKNOWN

        return HandshakeRecord(
            tls_version=data.get("tls_version", "TLSv1.3"),
            cipher_suite=data.get("cipher_suite"),
            offered_groups=data.get("offered_groups", []),
            negotiated_group=data.get("negotiated_group"),
            negotiated_group_category=cat,
            hello_retry_request_observed=data.get("hello_retry_request_observed", False),
            retry_count=data.get("retry_count", 0),
            handshake_completed=data.get("handshake_completed", False),
            client_hello_size_bytes=data.get("client_hello_size_bytes"),
            server_hello_size_bytes=data.get("server_hello_size_bytes"),
            total_handshake_bytes=data.get("total_handshake_bytes"),
            latency_ms=data.get("latency_ms"),
            tls_handshake_ms=data.get("tls_handshake_ms"),
            error_message=data.get("error_message"),
        )
