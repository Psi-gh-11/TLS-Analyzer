"""Main entry point for TLS Analyzer CLI."""
import sys
import argparse
from analyzer.cli.commands.doctor import run_doctor
from analyzer.cli.commands.scan import run_scan
from analyzer.cli.commands.analyze import run_analyze
from analyzer.cli.commands.pqc import run_pqc_check, run_fallback_check
from analyzer.cli.commands.benchmark import run_benchmark
from analyzer.cli.commands.experiment import run_experiment_cli
from analyzer.cli.commands.evidence import run_evidence_verify, run_evidence_list
from analyzer.cli.commands.pcap import run_pcap
from analyzer.cli.commands.report import run_report
from analyzer.utils.terminal import print_banner, Style

__version__ = "2.0.0-URE"


def main():
    parser = argparse.ArgumentParser(
        prog="tlsanalyzer",
        description="TLS Analyzer — Hybrid Post-Quantum TLS Security & Negotiation Analysis Framework",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")

    subparsers = parser.add_subparsers(dest="command", help="Available subcommands")

    # doctor
    subparsers.add_parser("doctor", help="Inspect Python, OpenSSL, PQC groups, and toolchains")

    # scan
    scan_p = subparsers.add_parser("scan", help="Perform controlled TLS multi-probe scan against target")
    scan_p.add_argument("target", help="Target hostname or IP address")
    scan_p.add_argument("--port", type=int, default=443, help="Port (default: 443)")
    scan_p.add_argument("--out", help="Save output JSON")

    # analyze
    an_p = subparsers.add_parser("analyze", help="Deep analysis of TLS handshake metadata and parameters")
    an_p.add_argument("--input", required=True, help="Input JSON handshake file")

    # pqc-check
    pqc_p = subparsers.add_parser("pqc-check", help="Verify post-quantum cryptographic parameters and groups")
    pqc_p.add_argument("--input", required=True, help="Input JSON handshake file")
    pqc_p.add_argument("--policy", default="HYBRID_REQUIRED", help="Policy (CLASSICAL_ALLOWED, HYBRID_PREFERRED, HYBRID_REQUIRED)")

    # fallback-check
    fb_p = subparsers.add_parser("fallback-check", help="Detect classical fallback, fail-closed, and policy violations")
    fb_p.add_argument("--input", required=True, help="Input JSON handshake file")
    fb_p.add_argument("--policy", default="HYBRID_REQUIRED", help="Security policy to enforce")

    # benchmark
    bm_p = subparsers.add_parser("benchmark", help="Run quantitative performance comparison between classical and hybrid PQC")
    bm_p.add_argument("--target", default="127.0.0.1", help="Target host")
    bm_p.add_argument("--port", type=int, default=443, help="Target port")
    bm_p.add_argument("--iterations", type=int, default=30, help="Number of iterations (default: 30)")

    # experiment
    exp_p = subparsers.add_parser("experiment", help="Automated research scenario executor (B1-B5, C1-C8)")
    exp_sub = exp_p.add_subparsers(dest="exp_command")
    exp_run_p = exp_sub.add_parser("run", help="Run scenario or suite")
    exp_run_p.add_argument("scenario", nargs="?", default="B1", help="Scenario ID (e.g. B1, B2, B5, C4) or suite name")
    exp_run_p.add_argument("--suite", help="Run whole suite (baseline, fallback, downgrade, all)")
    exp_run_p.add_argument("--target", help="Remote lab target host (optional)")
    exp_run_p.add_argument("--port", type=int, help="Remote lab target port (optional)")

    # evidence
    ev_p = subparsers.add_parser("evidence", help="Evidence management and SHA-256 integrity verification")
    ev_sub = ev_p.add_subparsers(dest="ev_command")
    ev_verify_p = ev_sub.add_parser("verify", help="Verify SHA-256 integrity manifest")
    ev_verify_p.add_argument("--path", help="Path to manifest or experiment directory")
    ev_list_p = ev_sub.add_parser("list", help="Catalog all experiment records")

    # pcap
    pcap_p = subparsers.add_parser("pcap", help="Dissect TLS packet capture records")
    pcap_p.add_argument("--input", required=True, help="Input PCAP or raw record file")

    # report
    rep_p = subparsers.add_parser("report", help="Generate research reports")
    rep_p.add_argument("--id", help="Experiment ID to report on")
    rep_p.add_argument("--format", choices=["json", "csv", "html", "pdf"], default="html", help="Report format")
    rep_p.add_argument("--out", help="Output file path")

    args = parser.parse_args()

    if not args.command:
        print_banner()
        parser.print_help()
        sys.exit(0)

    if args.command == "doctor":
        run_doctor()
    elif args.command == "scan":
        run_scan(args.target, args.port, args.out)
    elif args.command == "analyze":
        run_analyze(args.input)
    elif args.command == "pqc-check":
        run_pqc_check(args.input, args.policy)
    elif args.command == "fallback-check":
        run_fallback_check(args.input, args.policy)
    elif args.command == "benchmark":
        run_benchmark(args.target, args.port, args.iterations)
    elif args.command == "experiment":
        target_scenario = args.suite if args.suite else args.scenario
        run_experiment_cli(target_scenario, args.target, args.port)
    elif args.command == "evidence":
        if args.ev_command == "list":
            run_evidence_list()
        else:
            run_evidence_verify(getattr(args, "path", None))
    elif args.command == "pcap":
        run_pcap(args.input)
    elif args.command == "report":
        run_report(args.id, args.format, args.out)


if __name__ == "__main__":
    main()
