"""Reporting engines: JSON, CSV, HTML, and Printable Reports."""
import json
import csv
from pathlib import Path
from typing import Dict, Any, List, Optional
from analyzer.models.experiment import ExperimentResult


class ReportGenerator:
    @staticmethod
    def generate_json_report(result: Dict[str, Any], output_path: Path) -> Path:
        output_path.write_text(json.dumps(result, indent=2), encoding="utf-8")
        return output_path

    @staticmethod
    def generate_csv_report(measurements: List[Dict[str, Any]], output_path: Path) -> Path:
        if not measurements:
            output_path.write_text("attempt,status,latency_ms,group,cipher\n", encoding="utf-8")
            return output_path

        keys = list(measurements[0].keys())
        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=keys, extrasaction="ignore")
            writer.writeheader()
            for m in measurements:
                writer.writerow(m)
        return output_path

    @staticmethod
    def generate_html_report(result: Dict[str, Any], output_path: Path) -> Path:
        meta = result.get("metadata", {})
        hs = result.get("handshake", {})
        findings = result.get("findings", [])
        policy_assessment = result.get("policy_assessment", "UNKNOWN")
        fallback_class = result.get("fallback_classification", "UNKNOWN")

        findings_html = ""
        for f in findings:
            sev = f.get("severity", "INFO")
            tone = "crimson" if sev in ("HIGH", "CRITICAL") else "goldenrod" if sev == "MEDIUM" else "deepskyblue"
            findings_html += f"""
            <div style="background:#0f172a; border-left:4px solid {tone}; padding:12px; margin-bottom:10px; border-radius:4px;">
                <div style="font-weight:bold; color:#f8fafc;">[{f.get('category')}] {f.get('title')} ({sev})</div>
                <div style="color:#cbd5e1; font-size:13px; margin-top:4px;">{f.get('description')}</div>
                <div style="color:#94a3b8; font-size:12px; margin-top:6px;"><b>Expected:</b> {f.get('expected_behavior')} | <b>Observed:</b> {f.get('observed_behavior')}</div>
                <div style="color:#38bdf8; font-size:12px; margin-top:4px;"><b>Recommendation:</b> {f.get('recommended_action')}</div>
            </div>
            """

        if not findings_html:
            findings_html = "<div style='color:#94a3b8;'>No security findings or violations recorded.</div>"

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>TLS Security Analysis Report - {meta.get('experiment_id', 'Report')}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #030712; color: #f3f4f6; margin: 0; padding: 30px; }}
        .container {{ max-width: 960px; margin: 0 auto; }}
        .header {{ border-bottom: 2px solid #1e293b; padding-bottom: 20px; margin-bottom: 30px; }}
        .title {{ font-size: 24px; font-weight: bold; color: #38bdf8; }}
        .subtitle {{ font-size: 14px; color: #94a3b8; margin-top: 5px; }}
        .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 15px; margin-bottom: 25px; }}
        .card {{ background: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 15px; }}
        .card-label {{ font-size: 11px; text-transform: uppercase; color: #64748b; font-weight: bold; }}
        .card-val {{ font-size: 18px; font-weight: bold; margin-top: 6px; color: #f8fafc; }}
        .badge {{ display: inline-block; padding: 4px 10px; border-radius: 4px; font-size: 12px; font-weight: bold; }}
        .badge-compliant {{ background: #064e3b; color: #34d399; }}
        .badge-violation {{ background: #7f1d1d; color: #f87171; }}
        .section-title {{ font-size: 16px; font-weight: bold; color: #cbd5e1; margin-top: 30px; margin-bottom: 15px; border-bottom: 1px solid #1e293b; padding-bottom: 5px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
        th, td {{ text-align: left; padding: 8px 12px; border-bottom: 1px solid #1e293b; }}
        th {{ color: #64748b; text-transform: uppercase; font-size: 11px; }}
        .footer {{ font-size: 12px; color: #64748b; text-align: center; margin-top: 50px; border-top: 1px solid #1e293b; padding-top: 20px; }}
    </style>
</head>
<body>
<div class="container">
    <div class="header">
        <div class="title">TLS Analyzer — Post-Quantum Security Research Report</div>
        <div class="subtitle">Experiment ID: {meta.get('experiment_id', 'N/A')} | Generated: {meta.get('timestamp', 'N/A')}</div>
    </div>

    <div class="grid">
        <div class="card">
            <div class="card-label">Security Policy Assessment</div>
            <div class="card-val"><span class="badge {'badge-compliant' if 'COMPLIANT' in policy_assessment else 'badge-violation'}">{policy_assessment}</span></div>
        </div>
        <div class="card">
            <div class="card-label">Negotiated Group</div>
            <div class="card-val" style="color:#38bdf8;">{hs.get('negotiated_group') or 'None'}</div>
        </div>
        <div class="card">
            <div class="card-label">Fallback Classification</div>
            <div class="card-val" style="font-size:14px;">{fallback_class}</div>
        </div>
        <div class="card">
            <div class="card-label">Handshake Latency</div>
            <div class="card-val">{hs.get('latency_ms') or 'N/A'} ms</div>
        </div>
    </div>

    <div class="section-title">TLS Handshake Parameters</div>
    <table>
        <tr><th>TLS Protocol Version</th><td>{hs.get('tls_version', 'TLSv1.3')}</td></tr>
        <tr><th>Negotiated Cipher Suite</th><td>{hs.get('cipher_suite', 'N/A')}</td></tr>
        <tr><th>Offered Groups</th><td>{', '.join(hs.get('offered_groups', []))}</td></tr>
        <tr><th>Selected Group Category</th><td>{hs.get('negotiated_group_category', 'UNKNOWN')}</td></tr>
        <tr><th>HelloRetryRequest Triggered</th><td>{'Yes' if hs.get('hello_retry_request_observed') else 'No'}</td></tr>
        <tr><th>ClientHello Size</th><td>{hs.get('client_hello_size_bytes') or 'N/A'} bytes</td></tr>
    </table>

    <div class="section-title">Security & Downgrade Findings ({len(findings)})</div>
    {findings_html}

    <div class="footer">
        Generated by TLS Analyzer Research Platform | Researcher: Prachi Shankar Inamdar | Presidency University
    </div>
</div>
</body>
</html>
"""
        output_path.write_text(html, encoding="utf-8")
        return output_path

    @staticmethod
    def generate_pdf_report(result: Dict[str, Any], output_path: Path) -> Path:
        """
        Generates a clean text/HTML formatted printable report.
        When weasyprint is not present, produces an HTML printable document
        that prints directly to PDF via standard browser print.
        """
        html_path = output_path.with_suffix(".html")
        ReportGenerator.generate_html_report(result, html_path)
        # Also copy/save for direct view
        output_path.write_text(html_path.read_text(encoding="utf-8"), encoding="utf-8")
        return output_path
