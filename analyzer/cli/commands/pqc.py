"""CLI PQC Analysis and Fallback Check commands."""
import json
from pathlib import Path
from analyzer.tls.handshake_parser import HandshakeParser
from analyzer.pqc.hybrid_analyzer import HybridAnalyzer
from analyzer.detection.policy_engine import PolicyEngine
from analyzer.detection.fallback_detector import FallbackDetector
from analyzer.models.experiment import PolicyType
from analyzer.utils.terminal import (
    print_banner,
    print_header,
    print_kv,
    print_table,
    badge,
    Style,
)


def run_pqc_check(input_file: str, policy: str = "HYBRID_REQUIRED"):
    print_banner()
    print_header("Post-Quantum Cryptographic Verification", f"Input: {input_file} | Policy: {policy}")

    p = Path(input_file)
    if not p.exists():
        print(f"{Style.BRIGHT_RED}Input file not found:{Style.RESET} {input_file}")
        return

    data = json.loads(p.read_text(encoding="utf-8"))
    rec = HandshakeParser.parse_json_result(data)
    eval_res = HybridAnalyzer.analyze_handshake(rec, policy)

    print_kv("Negotiated Key-Exchange", f"{eval_res['negotiated_group']} {badge(eval_res['category'], eval_res['category'])}")
    print_kv("Classical Component", eval_res.get("classical_component") or "None")
    print_kv("Post-Quantum Component", eval_res.get("pqc_component") or "None")
    print_kv("Policy Satisfaction", badge("SATISFIED" if eval_res["policy_satisfied"] else "VIOLATED", "SUCCESS" if eval_res["policy_satisfied"] else "DANGER"))
    print_kv("Cipher Suite (Symmetric)", eval_res["cipher_suite"])

    print(f"\n{Style.BOLD}Analysis Notes:{Style.RESET}")
    print(f"  {eval_res['security_interpretation']}")
    if eval_res.get("notes"):
        for n in eval_res["notes"]:
            print(f"  {Style.BRIGHT_YELLOW}* {n}{Style.RESET}")
    print()


def run_fallback_check(input_file: str, policy_name: str = "HYBRID_REQUIRED"):
    print_banner()
    print_header("Classical Fallback & Downgrade Assessment", f"Evaluating under policy: {policy_name}")

    p = Path(input_file)
    if not p.exists():
        print(f"{Style.BRIGHT_RED}Input file not found:{Style.RESET} {input_file}")
        return

    data = json.loads(p.read_text(encoding="utf-8"))
    rec = HandshakeParser.parse_json_result(data)

    policy_enum = PolicyType[policy_name.upper()] if policy_name.upper() in PolicyType.__members__ else PolicyType.HYBRID_REQUIRED
    pe = PolicyEngine(policy_enum)
    assessment, findings = pe.evaluate_handshake(rec)
    fallback_class, fb_findings = FallbackDetector.classify_fallback(rec, policy_enum)

    print_kv("Expected Group", "X25519MLKEM768")
    print_kv("Negotiated Group", f"{rec.negotiated_group} {badge(rec.negotiated_group_category.value, rec.negotiated_group_category.value)}")
    print_kv("Security Assessment", badge(assessment.value, "SUCCESS" if assessment.value == "POLICY_COMPLIANT" else "DANGER"))
    print_kv("Fallback Classification", badge(fallback_class.value, "WARN" if "FALLBACK" in fallback_class.value else "SUCCESS" if fallback_class.value == "NO_FALLBACK" else "DANGER"))

    all_findings = findings + fb_findings
    print(f"\n{Style.BOLD}Findings Identified ({len(all_findings)}):{Style.RESET}")
    rows = []
    for f in all_findings:
        rows.append([
            f.finding_id,
            badge(f.severity.value, f.severity.value),
            f.title,
            f.observed_behavior,
            f.recommended_action
        ])
    print_table(["ID", "Severity", "Finding Title", "Observed Behavior", "Action"], rows)
