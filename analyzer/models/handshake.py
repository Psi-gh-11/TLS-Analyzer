"""Handshake and TLS protocol models."""
from __future__ import annotations
from dataclasses import dataclass, field, asdict
from enum import Enum
from typing import Optional, List, Dict, Any


class TLSVersion(str, Enum):
    TLS_1_3 = "TLSv1.3"
    TLS_1_2 = "TLSv1.2"
    TLS_1_1 = "TLSv1.1"
    TLS_1_0 = "TLSv1.0"
    UNKNOWN = "UNKNOWN"


class GroupCategory(str, Enum):
    CLASSICAL = "CLASSICAL"
    HYBRID_PQC = "HYBRID_PQC"
    PURE_PQC = "PURE_PQC"
    UNKNOWN = "UNKNOWN"


@dataclass
class KeyExchangeGroup:
    name: str
    iana_codepoint: Optional[int]
    category: GroupCategory
    classical_component: Optional[str] = None
    pqc_component: Optional[str] = None
    description: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "iana_codepoint": f"0x{self.iana_codepoint:04x}" if self.iana_codepoint else None,
            "category": self.category.value,
            "classical_component": self.classical_component,
            "pqc_component": self.pqc_component,
            "description": self.description,
        }


KNOWN_GROUPS: Dict[str, KeyExchangeGroup] = {
    "X25519MLKEM768": KeyExchangeGroup(
        name="X25519MLKEM768",
        iana_codepoint=0x11EC,
        category=GroupCategory.HYBRID_PQC,
        classical_component="X25519 (ECDH Curve25519)",
        pqc_component="ML-KEM-768 (FIPS 203)",
        description="Standardized hybrid key exchange combining classical X25519 and post-quantum ML-KEM-768 (RFC 10024, Section 7.1).",
    ),
    "x25519_kyber768": KeyExchangeGroup(
        name="x25519_kyber768",
        iana_codepoint=0x6399,
        category=GroupCategory.HYBRID_PQC,
        classical_component="X25519",
        pqc_component="Kyber-768 (Pre-standard)",
        description="Draft hybrid group combining X25519 and pre-standard Kyber-768.",
    ),
    "SecP256r1MLKEM768": KeyExchangeGroup(
        name="SecP256r1MLKEM768",
        iana_codepoint=0x11EB,
        category=GroupCategory.HYBRID_PQC,
        classical_component="ECDH P-256",
        pqc_component="ML-KEM-768 (FIPS 203)",
        description="Hybrid group combining NIST P-256 and post-quantum ML-KEM-768.",
    ),
    "X448MLKEM1024": KeyExchangeGroup(
        name="X448MLKEM1024",
        iana_codepoint=0x11ED,
        category=GroupCategory.HYBRID_PQC,
        classical_component="X448",
        pqc_component="ML-KEM-1024 (FIPS 203)",
        description="High-security hybrid combining Curve448 and ML-KEM-1024.",
    ),
    "SecP384r1MLKEM1024": KeyExchangeGroup(
        name="SecP384r1MLKEM1024",
        iana_codepoint=0x11EE,
        category=GroupCategory.HYBRID_PQC,
        classical_component="ECDH P-384",
        pqc_component="ML-KEM-1024 (FIPS 203)",
        description="Hybrid group combining NIST P-384 and ML-KEM-1024.",
    ),
    "ML-KEM-768": KeyExchangeGroup(
        name="ML-KEM-768",
        iana_codepoint=0x0201,
        category=GroupCategory.PURE_PQC,
        classical_component=None,
        pqc_component="ML-KEM-768 (FIPS 203)",
        description="Pure post-quantum key encapsulation mechanism.",
    ),
    "ML-KEM-512": KeyExchangeGroup(
        name="ML-KEM-512",
        iana_codepoint=0x0200,
        category=GroupCategory.PURE_PQC,
        classical_component=None,
        pqc_component="ML-KEM-512 (FIPS 203)",
        description="Pure post-quantum key encapsulation mechanism (Level 1).",
    ),
    "ML-KEM-1024": KeyExchangeGroup(
        name="ML-KEM-1024",
        iana_codepoint=0x0202,
        category=GroupCategory.PURE_PQC,
        classical_component=None,
        pqc_component="ML-KEM-1024 (FIPS 203)",
        description="Pure post-quantum key encapsulation mechanism (Level 5).",
    ),
    "X25519": KeyExchangeGroup(
        name="X25519",
        iana_codepoint=0x001D,
        category=GroupCategory.CLASSICAL,
        classical_component="X25519 (ECDH Curve25519)",
        pqc_component=None,
        description="Classical Montgomery curve Diffie-Hellman key exchange.",
    ),
    "P-256": KeyExchangeGroup(
        name="P-256",
        iana_codepoint=0x0017,
        category=GroupCategory.CLASSICAL,
        classical_component="secp256r1 (NIST P-256)",
        pqc_component=None,
        description="Classical Weierstrass NIST curve P-256.",
    ),
    "P-384": KeyExchangeGroup(
        name="P-384",
        iana_codepoint=0x0018,
        category=GroupCategory.CLASSICAL,
        classical_component="secp384r1 (NIST P-384)",
        pqc_component=None,
        description="Classical Weierstrass NIST curve P-384.",
    ),
    "P-521": KeyExchangeGroup(
        name="P-521",
        iana_codepoint=0x0019,
        category=GroupCategory.CLASSICAL,
        classical_component="secp521r1 (NIST P-521)",
        pqc_component=None,
        description="Classical Weierstrass NIST curve P-521.",
    ),
    "X448": KeyExchangeGroup(
        name="X448",
        iana_codepoint=0x001E,
        category=GroupCategory.CLASSICAL,
        classical_component="X448 (ECDH Curve448)",
        pqc_component=None,
        description="Classical Edwards curve 448 key exchange.",
    ),
}


@dataclass
class CertificateInfo:
    subject: str = ""
    issuer: str = ""
    valid_from: Optional[str] = None
    valid_to: Optional[str] = None
    is_valid: bool = False
    is_expired: bool = False
    public_key_type: Optional[str] = None
    public_key_bits: Optional[int] = None
    signature_algorithm: Optional[str] = None
    san_entries: List[str] = field(default_factory=list)
    sha256_fingerprint: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CipherSuite:
    name: str
    tls_version: str = "TLSv1.3"
    auth_algorithm: Optional[str] = None
    encryption_algorithm: Optional[str] = None
    hash_algorithm: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class HandshakeRecord:
    tls_version: str = "TLSv1.3"
    cipher_suite: Optional[str] = None
    offered_groups: List[str] = field(default_factory=list)
    offered_key_shares: List[str] = field(default_factory=list)
    negotiated_group: Optional[str] = None
    negotiated_group_category: GroupCategory = GroupCategory.UNKNOWN
    hello_retry_request_observed: bool = False
    retry_count: int = 0
    handshake_completed: bool = False
    peer_certificate: Optional[CertificateInfo] = None
    client_hello_size_bytes: Optional[int] = None
    server_hello_size_bytes: Optional[int] = None
    total_handshake_bytes: Optional[int] = None
    latency_ms: Optional[float] = None
    tls_handshake_ms: Optional[float] = None
    server_profile_declared: Optional[str] = None
    error_message: Optional[str] = None
    diagnostic_details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["negotiated_group_category"] = self.negotiated_group_category.value
        return d
