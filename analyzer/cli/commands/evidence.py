"""CLI Evidence management and verification command."""
from pathlib import Path
from analyzer.evidence.checksum_manager import ChecksumManager
from analyzer.core.result_manager import ResultManager
from analyzer.utils.terminal import (
    print_banner,
    print_header,
    print_table,
    badge,
    print_kv,
    Style,
)


def run_evidence_verify(manifest_or_dir: str = None):
    print_banner()
    print_header("SHA-256 Cryptographic Evidence Integrity Verification")

    target_path = Path(manifest_or_dir) if manifest_or_dir else Path("results")

    if target_path.is_dir():
        # Look for checksums in subdirectories
        manifests = list(target_path.rglob("checksums.sha256")) + list(target_path.rglob("*.sha256"))
        if not manifests:
            print(f"{Style.BRIGHT_YELLOW}No checksum manifests found in: {target_path}{Style.RESET}")
            return
        print(f"Found {len(manifests)} integrity manifest(s) to verify.\n")
        all_passed = True
        rows = []
        for mf in manifests:
            res = ChecksumManager.verify_manifest(mf)
            status = badge("VERIFIED", "SUCCESS") if res["verified"] else badge("CORRUPTED", "DANGER")
            if not res["verified"]:
                all_passed = False
            rows.append([
                mf.parent.name,
                mf.name,
                str(res["total_files"]),
                str(res["matched"]),
                str(len(res["modified"])),
                str(len(res["missing"])),
                status
            ])
        print_table(["Directory", "Manifest", "Total Files", "Matched", "Modified", "Missing", "Status"], rows)
        if all_passed:
            print(f"{badge('INTEGRITY ASSURED', 'SUCCESS')} All experimental artifacts matched original cryptographic digests.\n")
        else:
            print(f"{badge('TAMPERING / CORRUPTION DETECTED', 'DANGER')} Some artifacts failed hash validation!\n")
    else:
        res = ChecksumManager.verify_manifest(target_path)
        print_kv("Manifest File", target_path)
        print_kv("Verification Status", badge("PASS" if res["verified"] else "FAIL", "SUCCESS" if res["verified"] else "DANGER"))
        print_kv("Total Files Checked", res["total_files"])
        print_kv("Matched Files", res["matched"])
        print_kv("Modified Files", len(res["modified"]))
        print_kv("Missing Files", len(res["missing"]))

        if res["details"]:
            print(f"\n{Style.BOLD}Detailed Artifact Manifest:{Style.RESET}")
            rows = []
            for d in res["details"]:
                st = badge("MATCH", "SUCCESS") if d["status"] == "VERIFIED" else badge(d["status"], "DANGER")
                rows.append([d["file"], st, d["expected"][:16] + "...", (d["actual"] or "None")[:16] + "..."])
            print_table(["Artifact Filename", "Status", "Expected SHA-256", "Current SHA-256"], rows)


def run_evidence_list():
    print_banner()
    print_header("Experimental Evidence Catalog")

    rm = ResultManager()
    experiments = rm.list_experiments()

    rows = []
    for exp in experiments[:25]:
        rows.append([
            exp["experiment_id"],
            exp["scenario_id"],
            exp["date"][:19],
            exp["implementation"][:15],
            exp["negotiated_group"],
            badge(exp["security_status"], "SUCCESS" if "COMPLIANT" in exp["security_status"] else "DANGER"),
            exp["source"],
        ])

    print_table(["Experiment ID", "Scenario", "Timestamp", "Implementation", "Negotiated Group", "Security Status", "Source"], rows)
    print(f"{Style.DIM}Displaying {len(rows)} of {len(experiments)} total experiment records.{Style.RESET}\n")
