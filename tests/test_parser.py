"""Unit and fuzz/robustness tests for TLS Handshake and Packet Parsing."""
import unittest
from analyzer.tls.handshake_parser import HandshakeParser
from analyzer.network.packet_analyzer import PacketAnalyzer
from analyzer.models.handshake import GroupCategory


class TestHandshakeParser(unittest.TestCase):
    def test_parse_json_result(self):
        sample_data = {
            "schema": "pqc-lab/v2",
            "run_id": "TEST-RUN-001",
            "configuration": {
                "groups": "X25519MLKEM768:X25519",
                "required_group": "X25519MLKEM768"
            },
            "summary": {"completed": 1, "successes": 1},
            "measurements": [{
                "ok": True,
                "protocol_version": "TLSv1.3",
                "negotiated_group": "X25519MLKEM768",
                "cipher_suite": "TLS_AES_256_GCM_SHA384",
                "latency_ms": 110.5,
                "tls_handshake_ms": 65.2
            }]
        }
        rec = HandshakeParser.parse_json_result(sample_data)
        self.assertTrue(rec.handshake_completed)
        self.assertEqual(rec.tls_version, "TLSv1.3")
        self.assertEqual(rec.negotiated_group, "X25519MLKEM768")
        self.assertEqual(rec.negotiated_group_category, GroupCategory.HYBRID_PQC)
        self.assertEqual(rec.latency_ms, 110.5)

    def test_packet_analyzer_empty_and_garbage(self):
        # Empty byte string
        res = PacketAnalyzer.parse_client_hello_record(b"")
        self.assertIn("error", res)

        # Non-TLS record
        res = PacketAnalyzer.parse_client_hello_record(b"HTTP/1.1 200 OK\r\n\r\n")
        self.assertIn("error", res)

        # TLS alert record instead of handshake (record type 21)
        res = PacketAnalyzer.parse_client_hello_record(b"\x15\x03\x03\x00\x02\x02\x32")
        self.assertIn("error", res)

    def test_packet_analyzer_truncated_records(self):
        # Handshake record type 22, but truncated before body
        res = PacketAnalyzer.parse_client_hello_record(b"\x16\x03\x03\x00\x10\x01\x00\x00")
        self.assertIn("error", res)

        # Header claiming 100 bytes, but only 20 bytes provided
        truncated_hello = b"\x16\x03\x03\x00\x64\x01\x00\x00\x60" + (b"\x00" * 15)
        res = PacketAnalyzer.parse_client_hello_record(truncated_hello)
        self.assertIn("error", res)

    def test_packet_analyzer_synthetic_valid_client_hello(self):
        # Construct synthetic minimal TLS 1.3 ClientHello with Extension 10 (supported_groups)
        # Record Header: Type 22 (Handshake), Version 0x0303, Length
        # Handshake Header: Type 1 (ClientHello), Length
        # Client Version: 0x0303, Random (32 bytes), Session ID len 0, CipherSuites len 2 (0x1301), Comp len 1 (0)
        body = bytearray()
        body.extend(b"\x03\x03")               # Client version
        body.extend(b"\xaa" * 32)             # Random
        body.append(0)                        # Session ID length
        body.extend(b"\x00\x02\x13\x01")       # Cipher suites: TLS_AES_128_GCM_SHA256
        body.extend(b"\x01\x00")              # Compression: null

        # Extensions: Extension 10 (supported_groups) with X25519MLKEM768 (0x11EC) and X25519 (0x001D)
        groups_data = b"\x00\x04\x11\xec\x00\x1d"
        ext_10 = b"\x00\x0a" + len(groups_data).to_bytes(2, "big") + groups_data
        body.extend(len(ext_10).to_bytes(2, "big") + ext_10)

        hs_header = b"\x01" + len(body).to_bytes(3, "big")
        record = b"\x16\x03\x03" + len(hs_header + body).to_bytes(2, "big") + hs_header + body

        res = PacketAnalyzer.parse_client_hello_record(bytes(record))
        self.assertEqual(res.get("record_type"), "ClientHello")
        self.assertTrue(res.get("has_hybrid_group"))
        self.assertIn("X25519MLKEM768", res.get("supported_groups"))
        self.assertIn("X25519", res.get("supported_groups"))


if __name__ == "__main__":
    unittest.main()
