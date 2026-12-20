"""Certificate Analyzer distinguishing identity authentication from key exchange security."""
import re
from typing import Dict, Any, Optional
from analyzer.models.handshake import CertificateInfo


class CertificateAnalyzer:
    @staticmethod
    def analyze_certificate_text(cert_text: str) -> CertificateInfo:
        """Parses certificate text extracted from OpenSSL or x509 utility."""
        subject = "Unknown"
        issuer = "Unknown"
        valid_from = None
        valid_to = None
        key_type = None
        key_bits = None
        sig_alg = None
        is_valid = True
        is_expired = False

        s_match = re.search(r"Subject:\s*([^\r\n]+)", cert_text, re.I)
        if s_match:
            subject = s_match.group(1).strip()
        else:
            s2 = re.search(r"subject=\s*([^\r\n]+)", cert_text, re.I)
            if s2:
                subject = s2.group(1).strip()

        i_match = re.search(r"Issuer:\s*([^\r\n]+)", cert_text, re.I)
        if i_match:
            issuer = i_match.group(1).strip()
        else:
            i2 = re.search(r"issuer=\s*([^\r\n]+)", cert_text, re.I)
            if i2:
                issuer = i2.group(1).strip()

        # Key type & size
        if "RSA Public-Key" in cert_text:
            key_type = "RSA"
            m = re.search(r"RSA Public-Key:\s*\((\d+)\s*bit\)", cert_text)
            if m:
                key_bits = int(m.group(1))
        elif "id-ecPublicKey" in cert_text or "EC Public Key" in cert_text:
            key_type = "ECDSA"
            m = re.search(r"\((\d+)\s*bit\)", cert_text)
            if m:
                key_bits = int(m.group(1))
        elif "ML-DSA" in cert_text:
            key_type = "ML-DSA (Post-Quantum Signature)"

        # Signature algorithm
        sig_m = re.search(r"Signature Algorithm:\s*([a-zA-Z0-9_\-]+)", cert_text)
        if sig_m:
            sig_alg = sig_m.group(1).strip()

        if "certificate has expired" in cert_text.lower():
            is_expired = True
            is_valid = False

        return CertificateInfo(
            subject=subject,
            issuer=issuer,
            valid_from=valid_from,
            valid_to=valid_to,
            is_valid=is_valid,
            is_expired=is_expired,
            public_key_type=key_type,
            public_key_bits=key_bits,
            signature_algorithm=sig_alg,
        )

    @staticmethod
    def explain_authentication_vs_key_exchange(cert: Optional[CertificateInfo], group: Optional[str]) -> str:
        explanation = [
            "CRITICAL SECURITY DISTINCTION:",
            "- Key Exchange Security protects confidentiality against future quantum cryptanalysis (Store Now, Decrypt Later).",
            f"  Observed Key-Exchange Group: {group or 'None'}",
            "- Certificate Authentication proves server identity against active impersonation.",
            f"  Observed Certificate Public Key: {cert.public_key_type if cert else 'RSA/Classical'} ({cert.signature_algorithm if cert else 'SHA256'})",
            "- NOTE: Deploying hybrid key exchange (e.g. X25519MLKEM768) provides immediate confidentiality resistance even when classical RSA/ECDSA certificates are used for authentication.",
        ]
        return "\n".join(explanation)
