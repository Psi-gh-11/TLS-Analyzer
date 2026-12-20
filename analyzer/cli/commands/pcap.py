"""CLI Packet Analysis Command for PCAP and wire inspection."""
from pathlib import Path
from analyzer.network.packet_analyzer import PacketAnalyzer
from analyzer.utils.terminal import (
    print_banner,
    print_header,
    print_kv,
    badge,
    Style,
)


def run_pcap(input_pcap: str):
    print_banner()
    print_header("Packet & Wire-Level Handshake Dissector", f"File: {input_pcap}")

    p = Path(input_pcap)
    if not p.exists():
        print(f"{Style.BRIGHT_RED}PCAP file not found:{Style.RESET} {input_pcap}")
        return

    content = p.read_bytes()
    # Find TLS handshake record
    tls_pos = content.find(b"\x16\x03")
    if tls_pos == -1:
        print(f"{Style.BRIGHT_YELLOW}No raw TLS 1.3 Handshake record found in capture snippet.{Style.RESET}")
        return

    record = content[tls_pos:]
    info = PacketAnalyzer.parse_client_hello_record(record)
    if "error" in info:
        print(f"{Style.BRIGHT_YELLOW}Record Dissection:{Style.RESET} {info['error']}")
        return

    print_kv("Dissected Record", info["record_type"])
    print_kv("Client Version", info["client_version"])
    print_kv("Extensions Present", info["extensions_count"])
    print_kv("Supported Groups", ", ".join(info["supported_groups"]))
    print_kv("Offered Key Shares", ", ".join(info["offered_key_shares"]))
    print_kv("Hybrid PQC Present", badge("YES" if info["has_hybrid_group"] else "NO", "SUCCESS" if info["has_hybrid_group"] else "WARN"))
    print()
