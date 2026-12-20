"""REST API Server for TLS Analyzer Dashboard."""
import csv
import html
import ipaddress
import io
import json
import re
import statistics
import threading
import time
import urllib.parse
import uuid
from datetime import datetime, timezone
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from pathlib import Path
from typing import Dict, Any, List, Optional

from dashboard.backend.database import DatabaseManager
from analyzer.core.result_manager import ResultManager
from analyzer.core.experiment_runner import ExperimentRunner
from analyzer.core.configuration import ConfigManager
from analyzer.tls.tls_scanner import TLSScanner
from analyzer.tls.openssl_adapter import OpenSSLAdapter
from analyzer.tls.comparative_adapters import RustlsAdapter, WolfSSLAdapter
from analyzer.evidence.checksum_manager import ChecksumManager
from analyzer.utils.environment import get_environment_info


SCENARIO_GUIDANCE: Dict[str, Dict[str, str]] = {
    "B1": {
        "plain_title": "Classical X25519 Baseline",
        "evidence_to_check": "Negotiated group X25519, ClientHello ~226 B (or OpenSSL bytes_written), POLICY_COMPLIANT under CLASSICAL_ALLOWED.",
    },
    "B2": {
        "plain_title": "Hybrid X25519MLKEM768 Baseline",
        "evidence_to_check": "Negotiated group X25519MLKEM768, larger ClientHello (~1,400+ B), POLICY_COMPLIANT under HYBRID_REQUIRED.",
    },
    "B3": {
        "plain_title": "Controlled Hybrid Fallback to Classical",
        "evidence_to_check": "Dual offer (X25519MLKEM768:X25519) against classical server -> X25519 selected, PERMITTED_COMPATIBILITY_FALLBACK.",
    },
    "B4": {
        "plain_title": "Controlled Fallback & Retry Verification",
        "evidence_to_check": "Negotiated group X25519 with retry/HRR fields recorded under HYBRID_PREFERRED.",
    },
    "B5": {
        "plain_title": "Strict Hybrid-Required Fail-Closed",
        "evidence_to_check": "Client offers only X25519MLKEM768 to classical server -> handshake fails closed (handshake_failure alert).",
    },
    "C1": {
        "plain_title": "Hybrid Supported on Both Endpoints",
        "evidence_to_check": "Both peers prioritize X25519MLKEM768 -> negotiated X25519MLKEM768, NO_FALLBACK.",
    },
    "C2": {
        "plain_title": "Policy Mismatch: Hybrid Unavailable on Server",
        "evidence_to_check": "Completed X25519 handshake under HYBRID_REQUIRED -> POLICY_VIOLATION / UNEXPECTED_FALLBACK.",
    },
    "C3": {
        "plain_title": "Classical-Only Client vs Hybrid Server",
        "evidence_to_check": "Client offers X25519 only -> X25519 negotiated, POLICY_COMPLIANT under CLASSICAL_ALLOWED.",
    },
    "C4": {
        "plain_title": "Controlled ClientHello Strip Alteration",
        "evidence_to_check": "Proxy strips PQ groups in transit -> TLS 1.3 Finished / record MAC rejects manipulated transcript.",
    },
    "C5": {
        "plain_title": "Classical Fallback Permitted",
        "evidence_to_check": "Classical server accepts X25519 under HYBRID_PREFERRED -> PERMITTED_COMPATIBILITY_FALLBACK.",
    },
    "C6": {
        "plain_title": "Classical Fallback Prohibited",
        "evidence_to_check": "Strict hybrid-only offer against classical server -> handshake fails closed.",
    },
    "C7": {
        "plain_title": "Modified Curve & Key Share Offer Order",
        "evidence_to_check": "Multiple hybrid/classical groups offered -> server selects SecP256r1MLKEM768.",
    },
    "C8": {
        "plain_title": "Repeated Hybrid Connection Stability",
        "evidence_to_check": "Repeated hybrid negotiation completes with X25519MLKEM768.",
    },
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _filter_experiments(experiments: List[Dict[str, Any]], query: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    f_date = (query.get("date", [""])[0] or "").strip().lower()
    f_scen = (query.get("scenario", [""])[0] or "").strip().lower()
    f_group = (query.get("group", [""])[0] or "").strip().lower()
    f_outcome = (query.get("outcome", [""])[0] or "").strip().upper()
    f_policy = (query.get("policy", [""])[0] or "").strip().upper()

    out = []
    for exp in experiments:
        if f_date and not str(exp.get("date") or "").lower().startswith(f_date):
            continue
        if f_scen and str(exp.get("scenario_id") or "").lower() != f_scen:
            continue
        if f_group:
            ng = str(exp.get("negotiated_group") or "NONE").lower()
            if f_group == "none":
                if exp.get("negotiated_group"):
                    continue
            elif f_group not in ng:
                continue
        if f_outcome and str(exp.get("outcome") or "").upper() != f_outcome:
            continue
        if f_policy and str(exp.get("security_policy") or "").upper() != f_policy:
            continue
        out.append(exp)
    return out


def _is_loopback_target(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


class RESTHandler(SimpleHTTPRequestHandler):
    db = DatabaseManager()
    rm = ResultManager()
    evidence_cache: Dict[str, Dict[str, Any]] = {}
    jobs: Dict[str, Dict[str, Any]] = {}
    jobs_lock = threading.Lock()

    def log_message(self, format, *args):
        # Keep console output clean and structured
        pass

    def _send_json(self, data: Dict[str, Any], status: int = 200):
        out = json.dumps(data).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def _send_download(self, filename: str, mime: str, content: str, generated_utc: str, run_ids: List[str]):
        out = content.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", mime)
        self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
        self.send_header("X-Report-Generated-UTC", generated_utc)
        self.send_header("X-Report-Source-Run-IDs", ",".join(run_ids))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def _is_allowed_evidence_path(self, p: Path) -> bool:
        try:
            rp = p.resolve()
            for root in (self.rm.results_dir.resolve(), self.rm.scratch_dir.resolve()):
                try:
                    rp.relative_to(root)
                    return True
                except ValueError:
                    continue
        except Exception:
            return False
        return False

    def _collect_manifests(self) -> List[Dict[str, Any]]:
        items: List[Dict[str, Any]] = []
        if self.rm.results_dir.exists():
            for mf in sorted(self.rm.results_dir.rglob("checksums.sha256")):
                if not self._is_allowed_evidence_path(mf):
                    continue
                items.append({
                    "manifest_path": mf,
                    "experiment_id": mf.parent.name,
                    "source": "workspace",
                })
        if self.rm.scratch_dir.exists():
            for mf in sorted(self.rm.scratch_dir.rglob("*.sha256")):
                if not self._is_allowed_evidence_path(mf):
                    continue
                items.append({
                    "manifest_path": mf,
                    "experiment_id": mf.stem,
                    "source": "historical_testbed",
                })
        return items

    def _build_evidence_entry(self, item: Dict[str, Any], run_verify: bool = False) -> Dict[str, Any]:
        mf: Path = item["manifest_path"]
        key = str(mf.resolve())
        if run_verify:
            try:
                manifest_details = self._read_manifest_entries(mf)
            except (OSError, UnicodeError) as exc:
                manifest_details = [{"file": mf.name, "status": "UNREADABLE", "expected": None, "actual": None, "error": str(exc)}]
            if any(row["status"] in ("UNSAFE_PATH", "INVALID_ENTRY", "UNREADABLE") for row in manifest_details):
                entry = {
                    "experiment_id": item["experiment_id"],
                    "dir": mf.parent.name,
                    "manifest_name": mf.name,
                    "manifest": key,
                    "source": item["source"],
                    "status": "VERIFICATION_FAILED",
                    "verified": False,
                    "total": len(manifest_details),
                    "matched": 0,
                    "missing": 0,
                    "modified": 0,
                    "missing_files": [],
                    "modified_files": [],
                    "details": manifest_details,
                    "last_checked_utc": _utc_now(),
                }
                self.evidence_cache[key] = entry
                return entry
            v = ChecksumManager.verify_manifest(mf)
            total = v.get("total_files", 0)
            matched = v.get("matched", 0)
            missing_list = v.get("missing") or []
            modified_list = v.get("modified") or []
            if v.get("verified"):
                status = "VERIFIED"
            elif missing_list:
                status = "MISSING_FILES"
            elif modified_list:
                status = "MODIFIED_FILES"
            else:
                status = "VERIFICATION_FAILED"
            entry = {
                "experiment_id": item["experiment_id"],
                "dir": mf.parent.name,
                "manifest_name": mf.name,
                "manifest": key,
                "source": item["source"],
                "status": status,
                "verified": bool(v.get("verified")),
                "total": total,
                "matched": matched,
                "missing": len(missing_list),
                "modified": len(modified_list),
                "missing_files": missing_list,
                "modified_files": modified_list,
                "details": v.get("details", []),
                "last_checked_utc": _utc_now(),
            }
            self.evidence_cache[key] = entry
            return entry

        if key in self.evidence_cache:
            return self.evidence_cache[key]

        # Count lines without hashing when not checked yet
        try:
            manifest_details = self._read_manifest_entries(mf)
            total = len(manifest_details)
        except (OSError, UnicodeError) as exc:
            total = 0
            manifest_details = [{"file": mf.name, "status": "UNREADABLE", "expected": None, "actual": None, "error": str(exc)}]

        unreadable = any(row["status"] == "UNREADABLE" for row in manifest_details)
        return {
            "experiment_id": item["experiment_id"],
            "dir": mf.parent.name,
            "manifest_name": mf.name,
            "manifest": key,
            "source": item["source"],
            "status": "VERIFICATION_FAILED" if unreadable else "NOT_CHECKED",
            "verified": False if unreadable else None,
            "total": total,
            "matched": None,
            "missing": None,
            "modified": None,
            "missing_files": [],
            "modified_files": [],
            "details": manifest_details,
            "last_checked_utc": None,
        }

    def _read_manifest_entries(self, manifest_path: Path) -> List[Dict[str, Any]]:
        base = manifest_path.parent.resolve()
        entries = []
        for line in manifest_path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split(None, 1)
            if len(parts) != 2:
                entries.append({"file": line, "status": "INVALID_ENTRY", "expected": None, "actual": None})
                continue
            expected_hash, relative_name = parts[0], parts[1].strip("* ")
            relative_path = Path(relative_name)
            try:
                target = (base / relative_path).resolve()
                target.relative_to(base)
                safe_path = not relative_path.is_absolute()
            except (OSError, ValueError):
                safe_path = False
            if not safe_path or not re.fullmatch(r"[0-9a-fA-F]{64}", expected_hash):
                entries.append({
                    "file": relative_name,
                    "status": "UNSAFE_PATH" if not safe_path else "INVALID_ENTRY",
                    "expected": expected_hash,
                    "actual": None,
                })
                continue
            entries.append({
                "file": relative_name,
                "status": "NOT_CHECKED",
                "expected": expected_hash,
                "actual": None,
            })
        return entries

    def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        path = url.path
        query = urllib.parse.parse_qs(url.query)

        # Static file route for dashboard UI
        if path == "/" or not path.startswith("/api/"):
            frontend_dir = (Path(__file__).resolve().parent.parent / "frontend").resolve()
            req_file = path.lstrip("/") or "index.html"
            target_path = (frontend_dir / req_file).resolve()

            try:
                target_path.relative_to(frontend_dir)
            except ValueError:
                self.send_response(403)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"403 Forbidden: Path traversal prohibited\n")
                return

            if not target_path.exists() or not target_path.is_file():
                target_path = frontend_dir / "index.html"

            if target_path.exists() and target_path.is_file():
                ctype = (
                    "text/html; charset=utf-8" if target_path.suffix == ".html"
                    else "text/css; charset=utf-8" if target_path.suffix == ".css"
                    else "application/javascript; charset=utf-8" if target_path.suffix == ".js"
                    else "application/octet-stream"
                )
                content = target_path.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", ctype)
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Content-Length", str(len(content)))
                self.end_headers()
                self.wfile.write(content)
                return

        if path == "/api/health":
            self._send_json({"status": "healthy", "service": "TLS Analyzer Dashboard API", "version": "2.0.0-URE"})
            return

        if path == "/api/doctor":
            o_cap = OpenSSLAdapter().check_capabilities()
            env_info = get_environment_info()
            self._send_json({
                "environment": env_info,
                "openssl": o_cap,
                "checked_utc": _utc_now(),
            })
            return

        if path == "/api/overview":
            all_exps = self.rm.list_experiments()
            filtered = _filter_experiments(all_exps, query)

            total = len(filtered)
            completed = sum(1 for e in filtered if e.get("handshake_completed"))
            failed = total - completed
            hybrid = sum(1 for e in filtered if e.get("handshake_completed") and ("MLKEM" in str(e.get("negotiated_group") or "").upper() or "KYBER" in str(e.get("negotiated_group") or "").upper()))
            classical = sum(1 for e in filtered if e.get("handshake_completed") and e.get("negotiated_group") and "MLKEM" not in str(e.get("negotiated_group")).upper() and "KYBER" not in str(e.get("negotiated_group")).upper())
            fallbacks = sum(1 for e in filtered if "FALLBACK" in str(e.get("fallback_status") or "").upper() and str(e.get("fallback_status") or "").upper() != "NO_FALLBACK")
            violations = sum(1 for e in filtered if "VIOLATION" in str(e.get("security_status") or "").upper())
            fail_closed = sum(1 for e in filtered if e.get("outcome") == "FAIL_CLOSED")
            downgrade_rejected = sum(1 for e in filtered if e.get("outcome") == "DOWNGRADE_REJECTED")
            lats = [e["latency_ms"] for e in filtered if e.get("latency_ms") is not None]
            avg_lat = round(statistics.mean(lats), 2) if lats else None

            outcome_breakdown = {
                "HYBRID_SUCCESS": sum(1 for e in filtered if e.get("outcome") == "HYBRID_SUCCESS"),
                "CLASSICAL_SUCCESS": sum(1 for e in filtered if e.get("outcome") == "CLASSICAL_SUCCESS"),
                "POLICY_VIOLATION": sum(1 for e in filtered if e.get("outcome") == "POLICY_VIOLATION"),
                "FAIL_CLOSED": fail_closed,
                "DOWNGRADE_REJECTED": downgrade_rejected,
                "CONNECTION_FAILED": sum(1 for e in filtered if e.get("outcome") == "CONNECTION_FAILED"),
            }

            dates = sorted({str(e.get("date") or "")[:10] for e in all_exps if e.get("date")}, reverse=True)
            scenarios = sorted({str(e.get("scenario_id") or "") for e in all_exps if e.get("scenario_id")})
            groups = sorted({str(e.get("negotiated_group") or "None") for e in all_exps})
            policies = sorted({str(e.get("security_policy") or "") for e in all_exps if e.get("security_policy")})

            self._send_json({
                "statistics": {
                    "total_experiments": total,
                    "successful_handshakes": completed,
                    "failed_handshakes": failed,
                    "hybrid_negotiations": hybrid,
                    "classical_negotiations": classical,
                    "fallback_events": fallbacks,
                    "policy_violations": violations,
                    "fail_closed_events": fail_closed,
                    "downgrade_rejected": downgrade_rejected,
                    "average_latency_ms": avg_lat,
                },
                "outcome_breakdown": outcome_breakdown,
                "available_filters": {
                    "dates": dates,
                    "scenarios": scenarios,
                    "groups": groups,
                    "outcomes": list(outcome_breakdown.keys()),
                    "policies": policies,
                },
                "recent_experiments": filtered[:50],
                "total_unfiltered": len(all_exps),
            })
            return

        if path == "/api/experiments":
            all_exps = self.rm.list_experiments()
            filtered = _filter_experiments(all_exps, query)
            self._send_json({"experiments": filtered, "total": len(filtered)})
            return

        if path.startswith("/api/experiments/jobs/"):
            job_id = path.replace("/api/experiments/jobs/", "").strip()
            with self.jobs_lock:
                job = self.jobs.get(job_id)
            if not job:
                self._send_json({"error": "Job not found"}, status=404)
            else:
                self._send_json(job)
            return

        if path.startswith("/api/experiments/"):
            exp_id = urllib.parse.unquote(path.replace("/api/experiments/", "").strip())
            exp_data = self.rm.get_experiment_details(exp_id)
            if exp_data:
                self._send_json({"experiment": exp_data})
            else:
                self._send_json({"error": "Experiment not found"}, status=404)
            return

        if path == "/api/scenarios":
            cfg = ConfigManager().load_experiments()
            scenarios_list = []
            for sid, sdata in cfg.items():
                if not isinstance(sdata, dict):
                    continue
                guide = SCENARIO_GUIDANCE.get(sid, {})
                scenarios_list.append({
                    "id": sid,
                    "suite": sdata.get("suite", "general"),
                    "name": sdata.get("name", sid),
                    "plain_title": guide.get("plain_title", sdata.get("name", sid)),
                    "objective": sdata.get("objective", ""),
                    "server_profile": sdata.get("server_profile", "hybrid"),
                    "client_groups": sdata.get("client_groups", "X25519MLKEM768:X25519"),
                    "policy": sdata.get("policy", "HYBRID_REQUIRED"),
                    "expected_group": sdata.get("expected_group"),
                    "expected_result": sdata.get("expected_result", ""),
                    "evidence_to_check": guide.get("evidence_to_check", ""),
                })
            self._send_json({"scenarios": scenarios_list})
            return

        if path == "/api/findings":
            with self.db.get_connection() as conn:
                cur = conn.cursor()
                cur.execute("SELECT * FROM security_findings ORDER BY timestamp DESC")
                self._send_json({"findings": [dict(r) for r in cur.fetchall()]})
            return

        if path == "/api/fallback-events":
            with self.db.get_connection() as conn:
                cur = conn.cursor()
                cur.execute("SELECT * FROM fallback_events ORDER BY timestamp DESC")
                self._send_json({"fallback_events": [dict(r) for r in cur.fetchall()]})
            return

        if path == "/api/implementations":
            all_exps = self.rm.list_experiments()
            adapters = [
                ("OpenSSL", OpenSSLAdapter().check_capabilities()),
                ("wolfSSL", WolfSSLAdapter().check_capabilities()),
                ("rustls", RustlsAdapter().check_capabilities()),
            ]
            impls = []
            for label, cap in adapters:
                key = label.lower()
                matching = [e for e in all_exps if key in str(e.get("implementation") or "").lower()]
                latest = matching[0] if matching else None
                impls.append({
                    "name": cap.get("name", label),
                    "detected": bool(cap.get("available")),
                    "capability_reported": bool(cap.get("available")),
                    "capability_source": "local adapter probe",
                    "experiment_recorded": len(matching) > 0,
                    "recorded_experiment_count": len(matching),
                    "version": cap.get("version", "Not detected"),
                    "supports_pqc_hybrid": bool(cap.get("supports_pqc_hybrid")),
                    "details": cap.get("details", ""),
                    "last_outcome": {
                        "experiment_id": latest["experiment_id"],
                        "negotiated_group": latest.get("negotiated_group"),
                        "outcome": latest.get("outcome"),
                        "date": latest.get("date"),
                    } if latest else None,
                })
            self._send_json({"implementations": impls})
            return

        if path == "/api/performance":
            source_filter = (query.get("source", [""])[0] or "").strip().lower()
            run_filter = (query.get("run_id", [""])[0] or "").strip()
            all_exps = self.rm.list_experiments()
            filtered = []
            for e in all_exps:
                if source_filter and str(e.get("source") or "").lower() != source_filter:
                    continue
                if run_filter and e.get("experiment_id") != run_filter:
                    continue
                filtered.append(e)

            def _group_stats(items: List[Dict[str, Any]]) -> Dict[str, Any]:
                def observations(field: str):
                    return [
                        (x[field], max(1, int(x.get("sample_count") or 1)))
                        for x in items
                        if x.get(field) is not None
                    ]

                def weighted_mean(values):
                    total_samples = sum(samples for _, samples in values)
                    return round(sum(value * samples for value, samples in values) / total_samples, 2) if total_samples else None

                proc_lats = observations("latency_ms")
                tls_lats = observations("tls_handshake_ms")
                ch_bytes = observations("client_hello_size_bytes")
                sh_bytes = observations("server_hello_size_bytes")
                bw = observations("bytes_written")
                br = observations("bytes_read")
                sample_total = lambda values: sum(samples for _, samples in values)
                return {
                    "count": len(items),
                    "completed_count": sum(1 for x in items if x.get("handshake_completed")),
                    "total_process_ms_mean": weighted_mean(proc_lats),
                    "total_process_ms_min": round(min(value for value, _ in proc_lats), 2) if proc_lats else None,
                    "total_process_ms_max": round(max(value for value, _ in proc_lats), 2) if proc_lats else None,
                    "total_process_sample_count": sample_total(proc_lats),
                    "tls_trace_ms_mean": round(weighted_mean(tls_lats), 3) if tls_lats else None,
                    "tls_trace_sample_count": sample_total(tls_lats),
                    "client_hello_bytes_mean": round(weighted_mean(ch_bytes), 1) if ch_bytes else None,
                    "client_hello_sample_count": sample_total(ch_bytes),
                    "server_hello_bytes_mean": round(weighted_mean(sh_bytes), 1) if sh_bytes else None,
                    "server_hello_sample_count": sample_total(sh_bytes),
                    "bytes_written_mean": round(weighted_mean(bw), 1) if bw else None,
                    "bytes_read_mean": round(weighted_mean(br), 1) if br else None,
                    "bytes_written_sample_count": sample_total(bw),
                    "bytes_read_sample_count": sample_total(br),
                }

            hybrid_items = [e for e in filtered if e.get("handshake_completed") and ("MLKEM" in str(e.get("negotiated_group") or "").upper() or "KYBER" in str(e.get("negotiated_group") or "").upper())]
            classical_items = [e for e in filtered if e.get("handshake_completed") and e.get("negotiated_group") and "MLKEM" not in str(e.get("negotiated_group")).upper() and "KYBER" not in str(e.get("negotiated_group")).upper()]

            runs_out = [
                {
                    "experiment_id": e["experiment_id"],
                    "scenario_id": e["scenario_id"],
                    "source": e["source"],
                    "negotiated_group": e.get("negotiated_group"),
                    "handshake_completed": e.get("handshake_completed"),
                    "total_process_ms": e.get("latency_ms"),
                    "tls_trace_ms": e.get("tls_handshake_ms"),
                    "client_hello_size_bytes": e.get("client_hello_size_bytes"),
                    "server_hello_size_bytes": e.get("server_hello_size_bytes"),
                    "bytes_written": e.get("bytes_written"),
                    "bytes_read": e.get("bytes_read"),
                    "sample_count": e.get("sample_count", 1),
                }
                for e in filtered
            ]

            self._send_json({
                "total_runs": len(filtered),
                "classical": _group_stats(classical_items),
                "hybrid": _group_stats(hybrid_items),
                "runs": runs_out,
            })
            return

        if path == "/api/evidence":
            run_verify = query.get("verify", ["0"])[0] == "1"
            manifests = [self._build_evidence_entry(item, run_verify=run_verify) for item in self._collect_manifests()]
            self._send_json({"manifests": manifests})
            return

        self._send_json({"error": f"Unknown endpoint: {path}"}, status=404)

    def _run_job_thread(self, job_id: str, scenario_id: str):
        def _set(stage: str, pct: int, **extra):
            with self.jobs_lock:
                self.jobs[job_id].update({"stage": stage, "progress": pct, **extra})

        try:
            _set("starting_server", 20, message=f"Preparing local OpenSSL 3.5.9 test endpoint for {scenario_id}...")
            runner = ExperimentRunner()
            _set("running_handshake", 55, message=f"Executing TLS 1.3 handshake for {scenario_id}...")
            res = runner.run_scenario(scenario_id)
            _set("analyzing_policy", 80, message="Evaluating security policy, fallback, and SHA-256 manifest...")
            res_dict = res.to_dict()
            # Normalize analysis sub-dict for DatabaseManager
            db_payload = {
                "metadata": res_dict["metadata"],
                "handshake": res_dict["handshake"],
                "analysis": {
                    "policy_assessment": res_dict["policy_assessment"],
                    "fallback_classification": res_dict["fallback_classification"],
                    "findings": res_dict["findings"],
                },
            }
            self.db.insert_experiment(db_payload)
            _set("completed", 100, status="SUCCESS", message="Scenario completed and evidence signed.", result=res_dict)
        except Exception as exc:
            _set("failed", 100, status="ERROR", error=str(exc), message=f"Scenario failed: {exc}")

    def do_POST(self):
        url = urllib.parse.urlparse(self.path)
        path = url.path
        try:
            length = int(self.headers.get("Content-Length", 0))
        except ValueError:
            self._send_json({"error": "Content-Length must be a non-negative integer."}, status=400)
            return
        if length < 0:
            self._send_json({"error": "Content-Length must be a non-negative integer."}, status=400)
            return
        if length > 2_000_000:
            self._send_json({"error": "Request payload too large"}, status=413)
            return
        body = self.rfile.read(length) if length > 0 else b"{}"

        try:
            req_data = json.loads(body.decode("utf-8"))
            if not isinstance(req_data, dict):
                self._send_json({"error": "JSON request body must be an object."}, status=400)
                return
        except Exception:
            self._send_json({"error": "Invalid JSON body"}, status=400)
            return

        if path == "/api/scan":
            raw_host = req_data.get("target", "127.0.0.1")
            if not isinstance(raw_host, str):
                self._send_json({"error": "Target must be a loopback hostname or IP address."}, status=400)
                return
            host = raw_host.strip()
            if not _is_loopback_target(host):
                self._send_json({"error": "Dashboard probes are restricted to loopback targets (localhost, 127.0.0.0/8, or ::1)."}, status=400)
                return
            policy = str(req_data.get("policy", "HYBRID_REQUIRED")).strip().upper()
            if policy not in ("HYBRID_REQUIRED", "HYBRID_PREFERRED", "CLASSICAL_ALLOWED"):
                self._send_json({"error": "Policy must be HYBRID_REQUIRED, HYBRID_PREFERRED, or CLASSICAL_ALLOWED."}, status=400)
                return
            try:
                if isinstance(req_data.get("port", 443), bool):
                    raise ValueError
                port = int(req_data.get("port", 443))
            except (TypeError, ValueError):
                self._send_json({"error": "Port must be an integer between 1 and 65535"}, status=400)
                return
            scanner = TLSScanner()
            try:
                resp = scanner.scan_target(host, port, preferred_policy=policy)
                self._send_json(resp)
            except Exception as e:
                self._send_json({"error": str(e)}, status=400)
            return

        if path == "/api/experiments/run":
            scenario_id = str(req_data.get("scenario", "B1")).strip()
            use_async = req_data.get("async", False)
            if not isinstance(use_async, bool):
                self._send_json({"error": "The async option must be a boolean."}, status=400)
                return
            if use_async:
                job_id = f"JOB-{uuid.uuid4().hex[:10]}"
                with self.jobs_lock:
                    self.jobs[job_id] = {
                        "job_id": job_id,
                        "scenario_id": scenario_id,
                        "status": "RUNNING",
                        "stage": "queued",
                        "progress": 5,
                        "message": f"Queued scenario {scenario_id}...",
                        "started_utc": _utc_now(),
                    }
                t = threading.Thread(target=self._run_job_thread, args=(job_id, scenario_id), daemon=True)
                t.start()
                self._send_json({"status": "QUEUED", "job_id": job_id})
                return

            runner = ExperimentRunner()
            try:
                res = runner.run_scenario(scenario_id)
                res_dict = res.to_dict()
                self.db.insert_experiment({
                    "metadata": res_dict["metadata"],
                    "handshake": res_dict["handshake"],
                    "analysis": {
                        "policy_assessment": res_dict["policy_assessment"],
                        "fallback_classification": res_dict["fallback_classification"],
                        "findings": res_dict["findings"],
                    },
                })
                self._send_json({"status": "SUCCESS", "result": res_dict})
            except Exception as e:
                self._send_json({"status": "ERROR", "error": str(e)}, status=400)
            return

        if path == "/api/evidence/verify":
            path_str = req_data.get("path")
            if path_str:
                p = Path(str(path_str))
                if not self._is_allowed_evidence_path(p):
                    self._send_json({"error": "Forbidden: Evidence path must reside inside known results directories."}, status=403)
                    return
                matching = [item for item in self._collect_manifests() if item["manifest_path"].resolve() == p.resolve()]
                if not matching:
                    self._send_json({"error": "Manifest not found in known results directories."}, status=404)
                    return
                entry = self._build_evidence_entry(matching[0], run_verify=True)
                self._send_json(entry)
                return
            manifests = [self._build_evidence_entry(item, run_verify=True) for item in self._collect_manifests()]
            self._send_json({"manifests": manifests, "checked_utc": _utc_now()})
            return

        if path == "/api/reports/export":
            exp_ids = req_data.get("experiment_ids")
            if exp_ids is not None and (
                not isinstance(exp_ids, list)
                or not exp_ids
                or len(exp_ids) > 500
                or any(not isinstance(run_id, str) or not run_id.strip() for run_id in exp_ids)
            ):
                self._send_json({"error": "Select between 1 and 500 valid run IDs for export."}, status=400)
                return
            fmt = str(req_data.get("format", "json")).lower()
            researcher = req_data.get("researcher", "Prachi Shankar Inamdar")
            if not isinstance(researcher, str) or len(researcher) > 200:
                self._send_json({"error": "Researcher details must be text no longer than 200 characters."}, status=400)
                return
            if fmt not in ("json", "csv", "html"):
                self._send_json({"error": "Unsupported export format. Use json, csv, or html."}, status=400)
                return

            all_exps = self.rm.list_experiments()
            if exp_ids:
                by_id = {e["experiment_id"]: e for e in all_exps}
                if any(run_id not in by_id for run_id in exp_ids):
                    self._send_json({"error": "One or more selected run IDs are not available in the local results index."}, status=404)
                    return
                selected = [by_id[run_id] for run_id in dict.fromkeys(exp_ids)]
            else:
                selected = all_exps

            if not selected:
                self._send_json({"error": "No eligible experiment records selected for export."}, status=400)
                return

            generated_utc = _utc_now()
            run_ids = [e["experiment_id"] for e in selected]
            filename = f"tlsanalyzer_report_{generated_utc.replace(':', '').replace('-', '')}.{fmt}"
            findings = []
            for label, outcome in (
                ("hybrid handshakes completed", "HYBRID_SUCCESS"),
                ("classical handshakes completed", "CLASSICAL_SUCCESS"),
                ("completed handshakes with a policy violation", "POLICY_VIOLATION"),
                ("strict rejections recorded", "FAIL_CLOSED"),
                ("recorded handshake alterations rejected", "DOWNGRADE_REJECTED"),
                ("connection failures recorded", "CONNECTION_FAILED"),
            ):
                matching_ids = [e["experiment_id"] for e in selected if e.get("outcome") == outcome]
                if matching_ids:
                    findings.append({
                        "finding": f"{len(matching_ids)} {label}.",
                        "source_run_ids": matching_ids,
                    })
            if not findings:
                findings.append({
                    "finding": "No classified handshake outcomes are present in the selected records.",
                    "source_run_ids": run_ids,
                })
            measurement_definitions = {
                "latency_ms": "Total client process wall-clock time, including OpenSSL startup and the connection round trip.",
                "tls_handshake_ms": "TLS trace interval reported by the recorded handshake instrumentation; not the total process time.",
                "client_hello_size_bytes": "ClientHello size only when directly recorded as an isolated field.",
                "bytes_written_read": "OpenSSL-reported total session bytes; these are not isolated TLS message sizes.",
            }
            measurement_limits = [
                "Compare total client process time only with the same metric; it includes process startup and connection overhead.",
                "TLS trace intervals are separately measured and are not interchangeable with total process time.",
                "Message sizes are included only when the saved run directly recorded the relevant field. OpenSSL bytes_read/bytes_written are session totals.",
                "The selected local runs are observations from their recorded scenarios, not a general performance guarantee.",
            ]
            local_path_details = []
            ip_address_details = []
            certificate_details = []
            for experiment in selected:
                run_id = experiment["experiment_id"]
                path_value = experiment.get("directory") or experiment.get("file_path")
                if path_value:
                    local_path_details.append({"run_id": run_id, "value": path_value})
                details = self.rm.get_experiment_details(run_id) or {}
                metadata = details.get("metadata") or {}
                target_host = metadata.get("target_host")
                if target_host:
                    try:
                        ipaddress.ip_address(str(target_host).strip("[]"))
                        ip_address_details.append({"run_id": run_id, "value": str(target_host)})
                    except ValueError:
                        pass
                certificate = (details.get("handshake") or {}).get("peer_certificate") or {}
                certificate_values = {
                    key: certificate[key]
                    for key in ("subject", "issuer", "sha256_fingerprint")
                    if certificate.get(key)
                }
                if certificate_values:
                    certificate_details.append({"run_id": run_id, "fields": certificate_values})
            exposure_review = {
                "local_paths_found": local_path_details,
                "ip_addresses_found": ip_address_details,
                "certificate_details_found": certificate_details,
                "note": "These values are present in selected local source records and shown only in the preview response; they are excluded from the downloadable report.",
            }
            export_runs = [
                {key: value for key, value in experiment.items() if key not in ("directory", "file_path")}
                for experiment in selected
            ]

            if fmt == "json":
                payload = {
                    "report_title": "TLS Analyzer — Hybrid Post-Quantum TLS Research Report",
                    "generated_utc": generated_utc,
                    "researcher": researcher,
                    "source_run_ids": run_ids,
                    "research_findings": findings,
                    "measurement_definitions": measurement_definitions,
                    "measurement_limits": measurement_limits,
                    "sensitive_source_fields_excluded": {
                        "local_paths": [item["run_id"] for item in local_path_details],
                        "target_ip_addresses": [item["run_id"] for item in ip_address_details],
                        "certificate_details": [item["run_id"] for item in certificate_details],
                    },
                    "experiments": export_runs,
                }
                content = json.dumps(payload, indent=2)
                mime = "application/json"
            elif fmt == "csv":
                buf = io.StringIO()
                cols = [
                    "experiment_id", "scenario_id", "date", "implementation", "security_policy",
                    "expected_group", "negotiated_group", "handshake_completed", "security_status",
                    "fallback_status", "outcome", "latency_ms", "tls_handshake_ms",
                    "client_hello_size_bytes", "bytes_written", "bytes_read", "source",
                    "report_generated_utc", "researcher", "research_findings",
                    "measurement_definitions", "measurement_limits", "source_run_ids",
                ]
                writer = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
                writer.writeheader()
                for row in selected:
                    csv_row = dict(row)
                    csv_row.update({
                        "report_generated_utc": generated_utc,
                        "researcher": researcher,
                        "research_findings": json.dumps(findings, ensure_ascii=False),
                        "measurement_definitions": json.dumps(measurement_definitions, ensure_ascii=False),
                        "measurement_limits": json.dumps(measurement_limits, ensure_ascii=False),
                        "source_run_ids": json.dumps(run_ids, ensure_ascii=False),
                    })
                    writer.writerow(csv_row)
                content = buf.getvalue()
                mime = "text/csv"
            else:
                rows_html = "\n".join(
                    f"<tr><td>{html.escape(str(e['experiment_id']))}</td>"
                    f"<td>{html.escape(str(e['scenario_id']))}</td>"
                    f"<td>{html.escape(str(e.get('security_policy') or 'N/A'))}</td>"
                    f"<td>{html.escape(str(e.get('negotiated_group') or 'None'))}</td>"
                    f"<td>{html.escape(str(e.get('outcome') or 'UNKNOWN'))}</td>"
                    f"<td>{html.escape(str(e.get('security_status') or 'UNKNOWN'))}</td>"
                    f"<td>{html.escape(str(e.get('latency_ms') if e.get('latency_ms') is not None else 'N/A'))}</td></tr>"
                    for e in selected
                )
                content = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><title>TLS Analyzer Report</title>
<style>body{{font-family:system-ui,sans-serif;margin:32px;color:#0f172a}}table{{width:100%;border-collapse:collapse;font-size:13px}}th,td{{border:1px solid #cbd5e1;padding:8px;text-align:left}}th{{background:#f1f5f9}}.meta{{color:#475569;font-size:13px;margin-bottom:18px}}</style>
</head><body>
<h1>TLS Analyzer — Hybrid Post-Quantum TLS Research Report</h1>
<div class="meta">Generated: {html.escape(generated_utc)} | Researcher: {html.escape(researcher)} | Runs: {len(selected)}</div>
<h2>Research Findings</h2><ul>{"".join(f"<li>{html.escape(item['finding'])} Source runs: {html.escape(', '.join(item['source_run_ids']))}</li>" for item in findings)}</ul>
<h2>Measurement Definitions &amp; Limits</h2><ul>{"".join(f"<li><strong>{html.escape(key)}:</strong> {html.escape(value)}</li>" for key, value in measurement_definitions.items())}{"".join(f"<li>{html.escape(limit)}</li>" for limit in measurement_limits)}</ul>
<h2>Export Exposure Review</h2><p>Local paths, target IP addresses, and certificate details found in source records are excluded from this report. Source run IDs with excluded fields: {html.escape(', '.join(sorted(set([item["run_id"] for item in local_path_details + ip_address_details + certificate_details]))) or "None")}.</p>
<table><thead><tr><th>Experiment ID</th><th>Scenario</th><th>Policy</th><th>Negotiated Group</th><th>Outcome</th><th>Policy Status</th><th>Latency (ms)</th></tr></thead>
<tbody>{rows_html}</tbody></table>
<p style="margin-top:20px;font-size:12px;color:#64748b">Source Run IDs: {html.escape(', '.join(run_ids))}</p>
</body></html>"""
                mime = "text/html"

            if urllib.parse.parse_qs(url.query).get("download", ["0"])[0] == "1":
                self._send_download(filename, mime, content, generated_utc, run_ids)
                return

            self._send_json({
                "filename": filename,
                "format": fmt,
                "mime": mime,
                "generated_utc": generated_utc,
                "source_run_ids": run_ids,
                "research_findings": findings,
                "exposure_review": exposure_review,
                "content": content,
            })
            return

        self._send_json({"error": f"Unknown POST endpoint: {path}"}, status=404)

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()


def run_dashboard_server(port: int = 8000):
    server = ThreadingHTTPServer(("127.0.0.1", port), RESTHandler)
    print(f"TLS Analyzer Research Dashboard running at: http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    run_dashboard_server()
