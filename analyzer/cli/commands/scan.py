"""CLI Scan command for controlled TLS endpoint probing."""
import json
from pathlib import Path
from analyzer.tls.tls_scanner import TLSScanner
from analyzer.utils.terminal import (
    print_banner,
    print_header,
    print_table,
    badge,
    print_kv,
    Style,
)


def run_scan(target: str, port: int = 443, output_json: str = None):
    print_banner()
    print_header("TLS Endpoint Multi-Probe Scanner", f"Target: {target}:{port}")

    scanner = TLSScanner()
    try:
        result = scanner.scan_target(target, port)
    except Exception as e:
        print(f"{Style.BRIGHT_RED}Scan failed:{Style.RESET} {e}")
        return

    print_kv("Target Endpoint", f"{target}:{port}")
    print_kv("Connection Status", badge(result["connection_status"], "SUCCESS" if result["connection_status"] == "CONNECTED" else "FAIL"))
    print_kv("Negotiated Protocol", result.get("tls_version", "N/A"))
    print_kv("Cipher Suite", result.get("cipher_suite", "N/A"))
    
    neg_group = result.get("negotiated_group") or "None"
    cat = result.get("negotiated_group_category", "UNKNOWN")
    print_kv("Negotiated Key-Exchange", f"{neg_group} {badge(cat, cat)}")
    print_kv("Hybrid PQC Supported", badge("YES" if result["hybrid_pqc_supported"] else "NO", "SUCCESS" if result["hybrid_pqc_supported"] else "WARN"))

    cert = result.get("peer_certificate")
    if cert:
        print_kv("Certificate Subject", cert.get("subject", "N/A"))
        print_kv("Certificate Issuer", cert.get("issuer", "N/A"))
        print_kv("Certificate Validity", badge("VALID" if cert.get("is_valid") else "INVALID", "SUCCESS" if cert.get("is_valid") else "DANGER"))

    print("\n" + Style.BOLD + "Controlled Probe Outcomes:" + Style.RESET)
    rows = []
    for pid, pdata in result.get("probe_details", {}).items():
        status = badge("OK", "SUCCESS") if pdata["handshake_completed"] else badge("FAIL", "DANGER")
        rows.append([
            pid,
            pdata["offered_groups"],
            pdata["negotiated_group"] or "None",
            status,
            f"{pdata['latency_ms']:.1f} ms" if pdata["latency_ms"] else "N/A"
        ])
    print_table(["Probe ID", "Offered Groups", "Negotiated Group", "Handshake", "Latency"], rows)

    if output_json:
        p = Path(output_json)
        p.write_text(json.dumps(result, indent=2), encoding="utf-8")
        print(f"{Style.DIM}Saved structured scan report to: {p.resolve()}{Style.RESET}\n")
