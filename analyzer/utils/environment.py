"""System environment and dependency detection."""
import os
import sys
import shutil
import platform
import subprocess
from typing import Dict, Any, List, Optional


def find_openssl_executable() -> Optional[str]:
    # Check PATH first
    which_path = shutil.which("openssl")
    if which_path:
        return which_path

    # Common Windows paths for OpenSSL 3.5+
    candidates = [
        r"C:\Program Files\Git\ucrt64\bin\openssl.exe",
        r"C:\Program Files\Git\usr\bin\openssl.exe",
        r"C:\OpenSSL-Win64\bin\openssl.exe",
        r"C:\Program Files\OpenSSL\bin\openssl.exe",
    ]
    for c in candidates:
        if os.path.exists(c):
            return c
    return None


def get_environment_info() -> Dict[str, Any]:
    openssl_path = find_openssl_executable()
    openssl_version = "Not found"
    openssl_groups: List[str] = []

    if openssl_path:
        try:
            res = subprocess.run([openssl_path, "version"], capture_output=True, text=True, timeout=5)
            if res.returncode == 0:
                openssl_version = res.stdout.strip()
        except Exception:
            openssl_version = "Execution error"

        try:
            # Check KEM algorithms
            res_kem = subprocess.run([openssl_path, "list", "-kem-algorithms"], capture_output=True, text=True, timeout=5)
            if res_kem.returncode == 0:
                for line in res_kem.stdout.splitlines():
                    cleaned = line.strip()
                    if cleaned and not cleaned.startswith("{") and "@" in cleaned:
                        group_name = cleaned.split("@")[0].strip()
                        openssl_groups.append(group_name)
                    elif "ML-KEM" in cleaned or "X25519" in cleaned:
                        openssl_groups.append(cleaned)
        except Exception:
            pass

    tshark_path = shutil.which("tshark") or shutil.which("tshark.exe")
    if not tshark_path:
        candidates = [
            r"C:\Program Files\Wireshark\tshark.exe",
            r"C:\Program Files (x86)\Wireshark\tshark.exe"
        ]
        for c in candidates:
            if os.path.exists(c):
                tshark_path = c
                break

    return {
        "os_platform": platform.platform(),
        "os_name": os.name,
        "python_version": platform.python_version(),
        "python_executable": sys.executable,
        "openssl_executable": openssl_path,
        "openssl_version": openssl_version,
        "openssl_groups": openssl_groups,
        "has_pqc_native": "X25519MLKEM768" in openssl_groups or any("MLKEM" in g for g in openssl_groups),
        "tshark_executable": tshark_path,
        "tshark_available": tshark_path is not None,
    }
