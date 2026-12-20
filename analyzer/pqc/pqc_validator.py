"""PQC specification and key parameter validator."""
from typing import Dict, Any, Optional


class PQCValidator:
    # FIPS 203 Parameter Specifications
    SPECIFICATIONS = {
        "ML-KEM-512": {
            "claimed_nist_level": 1,
            "public_key_bytes": 800,
            "ciphertext_bytes": 768,
            "shared_secret_bytes": 32,
        },
        "ML-KEM-768": {
            "claimed_nist_level": 3,
            "public_key_bytes": 1184,
            "ciphertext_bytes": 1088,
            "shared_secret_bytes": 32,
        },
        "ML-KEM-1024": {
            "claimed_nist_level": 5,
            "public_key_bytes": 1568,
            "ciphertext_bytes": 1568,
            "shared_secret_bytes": 32,
        },
        "X25519MLKEM768": {
            "claimed_nist_level": 3,
            "classical_key_bytes": 32,  # X25519 public key
            "pqc_key_bytes": 1184,       # ML-KEM-768 public key
            "combined_client_share_bytes": 1216,
            "classical_ciphertext_bytes": 32,
            "pqc_ciphertext_bytes": 1088,
            "combined_server_share_bytes": 1120,
        }
    }

    @classmethod
    def get_parameter_specs(cls, group_name: str) -> Optional[Dict[str, Any]]:
        for k, v in cls.SPECIFICATIONS.items():
            if k.casefold() == group_name.casefold():
                return v
        return None
