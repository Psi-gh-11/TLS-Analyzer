"""CLI Doctor command checking environment, dependencies, and OpenSSL capabilities."""
import os
import sys
import shutil
from pathlib import Path
from analyzer.utils.environment import get_environment_info
from analyzer.utils.terminal import (
    print_banner,
    print_header,
    print_table,
    badge,
    Style,
)


def run_doctor():
    print_banner()
    print_header("System Health & Diagnostic Check", "Verifying environment, cryptographic engines, and toolchains")

    env = get_environment_info()
    checks = []

    # 1. Python Check
    py_ver = sys.version.split()[0]
    py_ok = sys.version_info >= (3, 11)
    checks.append([
        "Python Runtime",
        py_ver,
        badge("PASS", "SUCCESS") if py_ok else badge("FAIL", "CRITICAL"),
        "Python 3.11+ required" if not py_ok else "Compatible",
    ])

    # 2. OpenSSL Check
    openssl_exec = env.get("openssl_executable")
    openssl_ver = env.get("openssl_version", "Not found")
    openssl_ok = bool(openssl_exec and "3.5" in openssl_ver or "3.6" in openssl_ver)
    checks.append([
        "OpenSSL Engine",
        openssl_ver,
        badge("PASS", "SUCCESS") if openssl_ok else badge("WARN", "WARNING"),
        openssl_exec or "Install OpenSSL 3.5.x with ML-KEM support",
    ])

    # 3. Post-Quantum Native KEM Support
    has_pqc = env.get("has_pqc_native", False)
    groups = env.get("openssl_groups", [])
    checks.append([
        "PQC Hybrid Groups",
        f"{len(groups)} groups detected",
        badge("PASS", "SUCCESS") if has_pqc else badge("WARN", "WARNING"),
        "Native X25519MLKEM768 enabled" if has_pqc else "Fallback emulation only",
    ])

    # 4. Packet Analysis Utility (tshark)
    tshark_avail = env.get("tshark_available", False)
    tshark_exec = env.get("tshark_executable")
    checks.append([
        "Packet Analysis (tshark)",
        tshark_exec or "Not found",
        badge("PASS", "SUCCESS") if tshark_avail else badge("OPTIONAL", "INFO"),
        "Wire-level capture tool (Wireshark)" if not tshark_avail else "Available",
    ])

    # 5. Output Directory Permissions
    results_dir = Path("results").resolve()
    evidence_dir = Path("evidence").resolve()
    try:
        results_dir.mkdir(parents=True, exist_ok=True)
        evidence_dir.mkdir(parents=True, exist_ok=True)
        test_file = results_dir / ".doctor_test"
        test_file.write_text("ok", encoding="utf-8")
        test_file.unlink()
        perm_ok = True
    except Exception:
        perm_ok = False

    checks.append([
        "Results Directory",
        str(results_dir),
        badge("PASS", "SUCCESS") if perm_ok else badge("FAIL", "CRITICAL"),
        "Write permissions verified" if perm_ok else "Check filesystem access",
    ])

    print_table(["Component", "Current Status / Path", "Result", "Guidance"], checks)

    # List verified hybrid groups
    if groups:
        print(f"{Style.BOLD}Detected Cryptographic Groups in OpenSSL:{Style.RESET}")
        for g in groups:
            is_pq = "MLKEM" in g.upper() or "KYBER" in g.upper()
            tag = badge("HYBRID PQC", "HYBRID_PQC") if is_pq else badge("CLASSICAL", "INFO")
            print(f"  * {g:<28} {tag}")
        print()

    print(f"{Style.DIM}Doctor diagnosis complete.{Style.RESET}\n")
