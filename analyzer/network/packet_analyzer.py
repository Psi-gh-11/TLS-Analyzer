"""Packet Analyzer for TLS wire captures and ClientHello dissection."""
import struct
from typing import Dict, Any, List, Optional
from analyzer.models.handshake import HandshakeRecord, GroupCategory, KNOWN_GROUPS


class PacketAnalyzer:
    @staticmethod
    def parse_client_hello_record(record_bytes: bytes) -> Dict[str, Any]:
        """Pure-Python dissection of TLS ClientHello record without external dependencies."""
        if len(record_bytes) < 9 or record_bytes[0] != 22:
            return {"error": "Not a TLS Handshake record"}

        handshake_type = record_bytes[5]
        if handshake_type != 1:  # ClientHello
            return {"error": f"Not a ClientHello record (type {handshake_type})"}

        body = record_bytes[9:]
        if len(body) < 34:
            return {"error": "Truncated ClientHello header"}

        client_version = f"0x{int.from_bytes(body[:2], 'big'):04x}"
        random_bytes = body[2:34].hex()

        i = 34
        session_id_len = body[i]
        i += 1 + session_id_len

        if i + 2 > len(body):
            return {"error": "Truncated cipher suites"}
        ciphers_len = int.from_bytes(body[i:i+2], "big")
        i += 2 + ciphers_len

        if i + 1 > len(body):
            return {"error": "Truncated compression methods"}
        comp_len = body[i]
        i += 1 + comp_len

        if i + 2 > len(body):
            return {"error": "No extensions present"}

        ext_total_len = int.from_bytes(body[i:i+2], "big")
        ext_start = i + 2
        ext_end = ext_start + ext_total_len

        extensions: Dict[int, bytes] = {}
        cursor = ext_start
        while cursor + 4 <= ext_end:
            kind = int.from_bytes(body[cursor:cursor+2], "big")
            length = int.from_bytes(body[cursor+2:cursor+4], "big")
            data = body[cursor+4:cursor+4+length]
            extensions[kind] = data
            cursor += 4 + length

        # Parse Supported Groups (Extension 10)
        supported_groups: List[str] = []
        if 10 in extensions:
            sg_data = extensions[10]
            if len(sg_data) >= 2:
                vec_len = int.from_bytes(sg_data[:2], "big")
                groups_bytes = sg_data[2:2+vec_len]
                for j in range(0, len(groups_bytes), 2):
                    g_id = int.from_bytes(groups_bytes[j:j+2], "big")
                    name = None
                    for gn, gi in KNOWN_GROUPS.items():
                        if gi.iana_codepoint == g_id:
                            name = gn
                            break
                    supported_groups.append(name or f"0x{g_id:04x}")

        # Parse Key Shares (Extension 51)
        key_shares: List[str] = []
        if 51 in extensions:
            ks_data = extensions[51]
            if len(ks_data) >= 2:
                vec_len = int.from_bytes(ks_data[:2], "big")
                shares_bytes = ks_data[2:2+vec_len]
                j = 0
                while j + 4 <= len(shares_bytes):
                    g_id = int.from_bytes(shares_bytes[j:j+2], "big")
                    k_len = int.from_bytes(shares_bytes[j+2:j+4], "big")
                    j += 4 + k_len
                    name = None
                    for gn, gi in KNOWN_GROUPS.items():
                        if gi.iana_codepoint == g_id:
                            name = gn
                            break
                    key_shares.append(name or f"0x{g_id:04x}")

        return {
            "record_type": "ClientHello",
            "tls_record_length": len(record_bytes),
            "client_version": client_version,
            "supported_groups": supported_groups,
            "offered_key_shares": key_shares,
            "has_hybrid_group": any("MLKEM" in g.upper() for g in supported_groups),
            "extensions_count": len(extensions),
        }
