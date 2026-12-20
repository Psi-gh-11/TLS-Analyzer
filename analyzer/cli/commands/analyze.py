"""CLI Handshake analysis command."""
import json
from pathlib import Path
from analyzer.tls.handshake_parser import HandshakeParser
from analyzer.pqc.hybrid_analyzer import HybridAnalyzer
from analyzer.utils.terminal import (
    print_banner,
    print_header,
    print_kv,
    badge,
    Style,
)


def run_analyze(input_file: str):
    print_banner()
    print_header("TLS Handshake Deep Analysis", f"Input: {input_file}")

    p = Path(input_file)
    if not p.exists():
        print(f"{Style.BRIGHT_RED}Input file not found:{Style.RESET} {input_file}")
        return

    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except Exception as e:
        print(f"{Style.BRIGHT_RED}Failed to parse JSON file:{Style.RESET} {e}")
        return

    rec = HandshakeParser.parse_json_result(data)
    pqc_eval = HybridAnalyzer.analyze_handshake(rec)

    print_kv("Handshake Status", badge("COMPLETED" if rec.handshake_completed else "FAILED", "SUCCESS" if rec.handshake_completed else "DANGER"))
    print_kv("TLS Version", rec.tls_version)
    print_kv("Cipher Suite", rec.cipher_suite or "None")
    print_kv("Offered Groups", ", ".join(rec.offered_groups) or "None recorded")
    print_kv("Negotiated Group", f"{rec.negotiated_group} {badge(rec.negotiated_group_category.value, rec.negotiated_group_category.value)}")
    print_kv("HelloRetryRequest", badge("OBSERVED" if rec.hello_retry_request_observed else "NONE", "WARN" if rec.hello_retry_request_observed else "SUCCESS"))
    print_kv("ClientHello Size", f"{rec.client_hello_size_bytes} bytes" if rec.client_hello_size_bytes else "Not recorded")
    print_kv("Total Handshake Time", f"{rec.latency_ms} ms" if rec.latency_ms else "N/A")
    if rec.tls_handshake_ms:
        print_kv("TLS Handshake Interval", f"{rec.tls_handshake_ms} ms (ClientHello to Finished)")

    print(f"\n{Style.BOLD}Cryptographic Security Assessment:{Style.RESET}")
    print(f"  {pqc_eval['security_interpretation']}")
    print(f"  {Style.DIM}{pqc_eval['cipher_suite_distinction']}{Style.RESET}\n")
