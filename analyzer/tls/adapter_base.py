"""Abstract base adapter for TLS implementations."""
from abc import ABC, abstractmethod
from typing import Dict, Any, List, Optional
from analyzer.models.handshake import HandshakeRecord


class TLSAdapterBase(ABC):
    @property
    @abstractmethod
    def name(self) -> str:
        """Name of the TLS implementation."""
        pass

    @abstractmethod
    def is_available(self) -> bool:
        """Check if the implementation is installed and executable."""
        pass

    @abstractmethod
    def get_version(self) -> str:
        """Return the implementation version string."""
        pass

    @abstractmethod
    def get_supported_groups(self) -> List[str]:
        """Return list of supported key-exchange groups."""
        pass

    @abstractmethod
    def check_capabilities(self) -> Dict[str, Any]:
        """Return structured capability report."""
        pass

    @abstractmethod
    def execute_handshake(
        self,
        target_host: str,
        target_port: int,
        groups: str,
        ciphersuites: Optional[str] = None,
        sigalgs: Optional[str] = None,
        ca_file: Optional[str] = None,
        timeout: float = 5.0,
    ) -> HandshakeRecord:
        """Execute a controlled handshake and return structured record."""
        pass
