"""CLI Report Generation Command."""
import json
from pathlib import Path
from analyzer.reporting.report_generator import ReportGenerator
from analyzer.core.result_manager import ResultManager
from analyzer.utils.terminal import (
    print_banner,
    print_header,
    print_kv,
    badge,
    Style,
)


def run_report(experiment_id: str = None, format_type: str = "html", output_file: str = None):
    print_banner()
    print_header("Research Report Generator", f"Format: {format_type.upper()}")

    rm = ResultManager()
    experiments = rm.list_experiments()
    if not experiments:
        print(f"{Style.BRIGHT_RED}No experiments available to generate report.{Style.RESET}")
        return

    target_exp = None
    if experiment_id:
        target_exp = rm.get_experiment_details(experiment_id)
        if not target_exp:
            print(f"{Style.BRIGHT_RED}Experiment ID not found:{Style.RESET} {experiment_id}")
            return
    else:
        # Use latest experiment
        first = experiments[0]
        experiment_id = first["experiment_id"]
        target_exp = rm.get_experiment_details(experiment_id)

    out_name = output_file or f"report_{experiment_id}.{format_type}"
    out_path = Path(out_name)

    fmt = format_type.lower()
    if fmt == "json":
        ReportGenerator.generate_json_report(target_exp, out_path)
    elif fmt == "csv":
        measurements = target_exp.get("measurements", [])
        ReportGenerator.generate_csv_report(measurements, out_path)
    elif fmt in ("html", "pdf"):
        ReportGenerator.generate_html_report(target_exp, out_path)
    else:
        print(f"{Style.BRIGHT_RED}Unsupported format:{Style.RESET} {format_type}. Choose json, csv, html, pdf")
        return

    print_kv("Experiment ID", experiment_id)
    print_kv("Report Format", format_type.upper())
    print_kv("Output Location", str(out_path.resolve()))
    print(f"\n{badge('REPORT GENERATED', 'SUCCESS')} Successfully exported research report.\n")
