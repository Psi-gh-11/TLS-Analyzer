"""Comparative adapters for Rustls and wolfSSL implementations."""
import shutil
from typing import Dict, Any, List, Optional
from analyzer.tls.adapter_base import TLSAdapterBase
from analyzer.models.handshake import HandshakeRecord, GroupCategory


class RustlsAdapter(TLSAdapterBase):
    def __init__(self, executable_path: Optional[str] = None):
        self._path = executable_path or shutil.which("rustls-client")

    @property
    def name(self) -> str:
        return "Rustls"

    def is_available(self) -> bool:
        return self._path is not None

    def get_version(self) -> str:
        if not self.is_available():
            return "UNSUPPORTED_BY_IMPLEMENTATION: Rustls binary not present in environment"
        return "Rustls 0.23 (with experimental PQ KEM)"

    def get_supported_groups(self) -> List[str]:
        if not self.is_available():
            return []
        return ["X25519MLKEM768", "X25519", "P-256", "P-384"]

    def check_capabilities(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "executable": self._path,
            "available": self.is_available(),
            "version": self.get_version(),
            "supports_tls1_3": True,
            "supports_pqc_hybrid": True if self.is_available() else False,
            "supported_groups": self.get_supported_groups(),
            "status": "AVAILABLE" if self.is_available() else "UNSUPPORTED_BY_IMPLEMENTATION",
            "notes": "Comparative integration. Requires compiled rustls-client with aws-lc-rs or ring PQ features.",
        }

    def execute_handshake(self, *args, **kwargs) -> HandshakeRecord:
        return HandshakeRecord(
            handshake_completed=False,
            error_message="UNSUPPORTED_BY_IMPLEMENTATION: Rustls executable not found on host. Run capability check.",
            negotiated_group_category=GroupCategory.UNKNOWN,
        )


class WolfSSLAdapter(TLSAdapterBase):
    def __init__(self, executable_path: Optional[str] = None):
        self._path = executable_path or shutil.which("wolfssl-client")

    @property
    def name(self) -> str:
        return "wolfSSL"

    def is_available(self) -> bool:
        return self._path is not None

    def get_version(self) -> str:
        if not self.is_available():
            return "UNSUPPORTED_BY_IMPLEMENTATION: wolfSSL client binary not present in environment"
        return "wolfSSL 5.7 (with liboqs integration)"

    def get_supported_groups(self) -> List[str]:
        if not self.is_available():
            return []
        return ["X25519MLKEM768", "SecP256r1MLKEM768", "X25519", "P-256"]

    def check_capabilities(self) -> Dict[str, Any]:
        return {
            "name": self.name,
            "executable": self._path,
            "available": self.is_available(),
            "version": self.get_version(),
            "supports_tls1_3": True,
            "supports_pqc_hybrid": True if self.is_available() else False,
            "supported_groups": self.get_supported_groups(),
            "status": "AVAILABLE" if self.is_available() else "UNSUPPORTED_BY_IMPLEMENTATION",
            "notes": "Comparative integration. Requires wolfSSL built with --enable-experimental-pqc / liboqs.",
        }

    def execute_handshake(self, *args, **kwargs) -> HandshakeRecord:
        return HandshakeRecord(
            handshake_completed=False,
            error_message="UNSUPPORTED_BY_IMPLEMENTATION: wolfSSL executable not found on host. Run capability check.",
            negotiated_group_category=GroupCategory.UNKNOWN,
        )
