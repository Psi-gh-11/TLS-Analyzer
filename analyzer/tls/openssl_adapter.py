"""OpenSSL implementation adapter for TLS Analyzer."""
import os
import re
import time
import subprocess
from pathlib import Path
from typing import Dict, Any, List, Optional

from analyzer.tls.adapter_base import TLSAdapterBase
from analyzer.models.handshake import HandshakeRecord, GroupCategory, KNOWN_GROUPS, CertificateInfo
from analyzer.utils.environment import find_openssl_executable


class OpenSSLAdapter(TLSAdapterBase):
    def __init__(self, executable_path: Optional[str] = None):
        self._path = executable_path or find_openssl_executable() or "openssl"

    @property
    def name(self) -> str:
        return "OpenSSL"

    def is_available(self) -> bool:
        try:
            res = subprocess.run([self._path, "version"], capture_output=True, text=True, timeout=5)
            return res.returncode == 0
        except Exception:
            return False

    def get_version(self) -> str:
        try:
            res = subprocess.run([self._path, "version"], capture_output=True, text=True, timeout=5)
            return res.stdout.strip() if res.returncode == 0 else "Unknown OpenSSL version"
        except Exception as e:
            return f"Error detecting OpenSSL: {e}"

    def get_supported_groups(self) -> List[str]:
        groups = []
        try:
            res = subprocess.run([self._path, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                for line in res.stdout.splitlines():
                    cleaned = line.strip()
                    if cleaned and not cleaned.startswith("{") and "@" in cleaned:
                        groups.append(cleaned.split("@")[0].strip())
        except Exception:
            pass

        # Classical fallback list
        for g in ["X25519", "P-256", "P-384", "P-521", "X448"]:
            if g not in groups:
                groups.append(g)
        return groups

    def check_capabilities(self) -> Dict[str, Any]:
        supported_groups = self.get_supported_groups()
        has_hybrid = "X25519MLKEM768" in supported_groups
        return {
            "name": self.name,
            "executable": self._path,
            "version": self.get_version(),
            "available": self.is_available(),
            "supports_tls1_3": True,
            "supports_pqc_hybrid": has_hybrid,
            "supported_groups": supported_groups,
            "features": {
                "client_hello_diagnostics": True,
                "msg_tracing": True,
                "key_logging": True,
            }
        }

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
        endpoint = f"[{target_host}]:{target_port}" if ":" in target_host else f"{target_host}:{target_port}"
        cmd = [self._path, "s_client", "-connect", endpoint, "-tls1_3", "-groups", groups, "-msg"]

        # On Windows force IPv4 if localhost or IPv4 address
        if target_host in ("127.0.0.1", "localhost") or re.match(r"^\d+\.\d+\.\d+\.\d+$", target_host):
            cmd.insert(2, "-4")

        if ciphersuites:
            cmd += ["-ciphersuites", ciphersuites]
        if sigalgs:
            cmd += ["-sigalgs", sigalgs]
        if ca_file and os.path.exists(ca_file):
            cmd += ["-CAfile", ca_file, "-verify_return_error"]

        start_time = time.perf_counter()
        hello_at = None
        finished_at = None
        raw_output = ""
        error_msg = None
        return_code = 1

        try:
            proc = subprocess.run(
                cmd,
                input="GET / HTTP/1.0\r\n\r\nQ\n",
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            raw_output = proc.stdout + "\n" + proc.stderr
            return_code = proc.returncode
        except subprocess.TimeoutExpired:
            error_msg = f"Handshake timed out after {timeout} seconds"
        except Exception as e:
            error_msg = str(e)

        elapsed_ms = (time.perf_counter() - start_time) * 1000

        # Parse timing from -msg traces
        for line in raw_output.splitlines():
            low = line.lower()
            now = time.perf_counter()
            if hello_at is None and "clienthello" in low and ">>>" in low:
                hello_at = now
            elif hello_at is not None and finished_at is None and "finished" in low and ">>>" in low:
                finished_at = now

        tls_handshake_ms = None
        if hello_at and finished_at:
            tls_handshake_ms = round((finished_at - hello_at) * 1000, 3)

        # Parse TLS parameters
        ok = (return_code == 0) and ("Protocol version: TLSv1.3" in raw_output or "Protocol  : TLSv1.3" in raw_output)

        pm = re.search(r"Protocol(?:\s+version)?:\s*([^\r\n]+)", raw_output, re.I)
        tls_version = pm.group(1).strip() if pm else "TLSv1.3"

        gm = re.search(r"(?:Negotiated TLS1\.3 group|(?:Server|Peer) Temp Key):\s*([^\r\n,]+)", raw_output, re.I)
        negotiated_group = gm.group(1).strip() if gm else None

        cm = re.search(r"Ciphersuite:\s*([^\r\n]+)", raw_output, re.I)
        if not cm:
            cm = re.search(r"Cipher\s*:\s*([^\r\n]+)", raw_output, re.I)
        cipher_suite = cm.group(1).strip() if cm else None

        # Determine group category
        cat = GroupCategory.UNKNOWN
        if negotiated_group:
            for g_name, g_info in KNOWN_GROUPS.items():
                if g_name.casefold() == negotiated_group.casefold():
                    cat = g_info.category
                    break
            if cat == GroupCategory.UNKNOWN:
                if "MLKEM" in negotiated_group.upper() or "KYBER" in negotiated_group.upper():
                    cat = GroupCategory.HYBRID_PQC
                else:
                    cat = GroupCategory.CLASSICAL

        # Check for HelloRetryRequest
        hrr_observed = "helloretryrequest" in raw_output.lower() or "hello retry request" in raw_output.lower()

        # Parse certificate info
        cert_info = None
        subj_m = re.search(r"subject=\s*([^\r\n]+)", raw_output, re.I)
        iss_m = re.search(r"issuer=\s*([^\r\n]+)", raw_output, re.I)
        if subj_m:
            cert_info = CertificateInfo(
                subject=subj_m.group(1).strip(),
                issuer=iss_m.group(1).strip() if iss_m else "Unknown",
                is_valid="Verify return code: 0" in raw_output or "Verification: OK" in raw_output,
            )

        # Extract ClientHello size if observable from -msg
        client_hello_size = None
        ch_match = re.search(r">>> TLS 1\.3, Handshake \[length [0-9a-f]+], ClientHello", raw_output, re.I)
        if not ch_match:
            ch_match = re.search(r">>> TLS 1\.3.*ClientHello.*length\s*=\s*(\d+)", raw_output, re.I)
        # Parse byte count from SSL handshake line
        bytes_read = None
        bytes_written = None
        bytes_m = re.search(r"SSL handshake has read (\d+) bytes and written (\d+) bytes", raw_output)
        if bytes_m:
            bytes_read = int(bytes_m.group(1))
            bytes_written = int(bytes_m.group(2))
            client_hello_size = bytes_written

        # Safe error extraction
        if not ok and not error_msg:
            safe_errs = [l.strip() for l in raw_output.splitlines() if any(k in l.lower() for k in ("error", "alert", "verify", "failed", "no shared group", "no suitable"))]
            error_msg = "; ".join(safe_errs[-5:]) if safe_errs else f"OpenSSL exited with code {return_code}"

        return HandshakeRecord(
            tls_version=tls_version,
            cipher_suite=cipher_suite,
            offered_groups=[g.strip() for g in groups.split(":") if g.strip()],
            negotiated_group=negotiated_group,
            negotiated_group_category=cat,
            hello_retry_request_observed=hrr_observed,
            retry_count=1 if hrr_observed else 0,
            handshake_completed=ok,
            peer_certificate=cert_info,
            client_hello_size_bytes=client_hello_size,
            server_hello_size_bytes=bytes_read,
            total_handshake_bytes=(bytes_read + bytes_written) if (bytes_read and bytes_written) else None,
            latency_ms=round(elapsed_ms, 3),
            tls_handshake_ms=tls_handshake_ms,
            error_message=error_msg,
            diagnostic_details={
                "openssl_cmd": " ".join(cmd),
                "return_code": return_code,
                "bytes_read": bytes_read,
                "bytes_written": bytes_written,
            }
        )
