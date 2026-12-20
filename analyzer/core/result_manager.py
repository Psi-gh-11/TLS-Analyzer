"""Result Manager querying, cataloging, and integrating experiment records."""
import json
from pathlib import Path
from typing import Dict, Any, List, Optional


class ResultManager:
    def __init__(self, workspace_results_dir: Optional[Path] = None, historical_scratch_dir: Optional[Path] = None):
        self.results_dir = workspace_results_dir or (Path(__file__).resolve().parent.parent.parent / "results")
        self.scratch_dir = historical_scratch_dir or Path(r"C:\Users\Prachi\.gemini\antigravity\scratch\pqc-dashboard\results")
        self.results_dir.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _derive_outcome(completed: bool, negotiated_group: Optional[str], policy_assessment: str, fallback_classification: str) -> str:
        fb = (fallback_classification or "").upper()
        pa = (policy_assessment or "").upper()
        grp = (negotiated_group or "").upper()
        if "DOWNGRADE" in fb and not completed:
            return "DOWNGRADE_REJECTED"
        if fb == "FAIL_CLOSED" or (not completed and "FAIL_CLOSED" in fb):
            return "FAIL_CLOSED"
        if not completed:
            return "CONNECTION_FAILED"
        if "VIOLATION" in pa:
            return "POLICY_VIOLATION"
        if "MLKEM" in grp or "KYBER" in grp:
            return "HYBRID_SUCCESS"
        if grp and grp != "<NULL>":
            return "CLASSICAL_SUCCESS"
        return "UNKNOWN"

    def list_experiments(self) -> List[Dict[str, Any]]:
        """List all experiments from workspace and historical scratch directories."""
        experiments: List[Dict[str, Any]] = []

        # 1. Search structured workspace results packages
        if self.results_dir.exists():
            for entry in self.results_dir.iterdir():
                if entry.is_dir() and (entry / "metadata.json").exists():
                    try:
                        meta = json.loads((entry / "metadata.json").read_text(encoding="utf-8"))
                        hs = {}
                        if (entry / "handshake.json").exists():
                            hs = json.loads((entry / "handshake.json").read_text(encoding="utf-8"))
                        analysis = {}
                        if (entry / "analysis.json").exists():
                            analysis = json.loads((entry / "analysis.json").read_text(encoding="utf-8"))

                        completed = bool(hs.get("handshake_completed"))
                        neg_group = hs.get("negotiated_group")
                        if neg_group == "<NULL>":
                            neg_group = None
                        policy_assess = analysis.get("policy_assessment", "UNKNOWN")
                        fb_class = analysis.get("fallback_classification", "UNKNOWN")
                        diag = hs.get("diagnostic_details") or {}

                        experiments.append({
                            "experiment_id": meta.get("experiment_id", entry.name),
                            "scenario_id": meta.get("scenario_id", "EXP"),
                            "date": meta.get("timestamp", "N/A"),
                            "implementation": meta.get("implementation", "OpenSSL"),
                            "security_policy": meta.get("security_policy", "UNKNOWN"),
                            "expected_group": meta.get("required_group"),
                            "offered_groups": meta.get("offered_groups") or hs.get("offered_groups") or [],
                            "negotiated_group": neg_group,
                            "handshake_completed": completed,
                            "status": "COMPLETED" if completed else "FAILED",
                            "security_status": policy_assess,
                            "fallback_status": fb_class,
                            "outcome": self._derive_outcome(completed, neg_group, policy_assess, fb_class),
                            "tls_version": hs.get("tls_version"),
                            "cipher_suite": hs.get("cipher_suite"),
                            "latency_ms": hs.get("latency_ms"),
                            "tls_handshake_ms": hs.get("tls_handshake_ms"),
                            "client_hello_size_bytes": hs.get("client_hello_size_bytes"),
                            "server_hello_size_bytes": hs.get("server_hello_size_bytes"),
                            "total_handshake_bytes": hs.get("total_handshake_bytes"),
                            "bytes_read": diag.get("bytes_read"),
                            "bytes_written": diag.get("bytes_written"),
                            "error_message": hs.get("error_message"),
                            "findings_count": len(analysis.get("findings") or []),
                            "has_manifest": (entry / "checksums.sha256").exists(),
                            "sample_count": 1,
                            "source": "workspace",
                            "directory": str(entry.resolve()),
                        })
                    except Exception:
                        pass

        # 2. Search historical scratch directory results
        if self.scratch_dir.exists():
            for p in self.scratch_dir.rglob("*.json"):
                if p.name.endswith(".manifest.json"):
                    continue
                try:
                    data = json.loads(p.read_text(encoding="utf-8"))
                    if "schema" in data and ("pqc-lab" in data["schema"] or "measurements" in data):
                        run_id = data.get("run_id", p.stem)
                        summary = data.get("summary", {})
                        cfg = data.get("configuration", {})
                        measurements = data.get("measurements") or []
                        first_m = measurements[0] if measurements else {}
                        neg = first_m.get("negotiated_group")
                        completed = summary.get("successes", 0) > 0
                        scen = data.get("scenario", "baseline")
                        assessment = data.get("assessment", "observed")
                        if scen == "strict":
                            sec_policy = "HYBRID_REQUIRED"
                        elif scen == "fallback":
                            sec_policy = "HYBRID_PREFERRED"
                        elif scen == "strip":
                            sec_policy = "HYBRID_REQUIRED"
                        else:
                            sec_policy = "HYBRID_REQUIRED" if cfg.get("required_group") else "CLASSICAL_ALLOWED"

                        sec_status = "POLICY_COMPLIANT" if summary.get("policy_violations", 0) == 0 else "POLICY_VIOLATION"
                        if assessment == "fail_closed":
                            fb_status = "FAIL_CLOSED"
                        elif assessment == "tampering_rejected":
                            fb_status = "DOWNGRADE_REJECTED"
                        elif assessment == "fallback_observed":
                            fb_status = "PERMITTED_COMPATIBILITY_FALLBACK"
                        else:
                            fb_status = "NO_FALLBACK"

                        experiments.append({
                            "experiment_id": f"HIST-{run_id[:16]}",
                            "scenario_id": scen,
                            "date": data.get("started_utc", "Historical"),
                            "implementation": "OpenSSL 3.6.5 (Historical Kali)",
                            "security_policy": sec_policy,
                            "expected_group": cfg.get("required_group"),
                            "offered_groups": [g.strip() for g in str(cfg.get("groups", "")).split(":") if g.strip()],
                            "negotiated_group": neg,
                            "handshake_completed": completed,
                            "status": "COMPLETED" if completed else "FAIL_CLOSED/FAILED",
                            "security_status": sec_status,
                            "fallback_status": fb_status,
                            "outcome": self._derive_outcome(completed, neg, sec_status, fb_status),
                            "tls_version": first_m.get("tls_version") or "TLSv1.3",
                            "cipher_suite": first_m.get("cipher_suite"),
                            "latency_ms": summary.get("latency_ms_mean"),
                            "tls_handshake_ms": summary.get("tls_handshake_ms_mean"),
                            "client_hello_size_bytes": None,
                            "server_hello_size_bytes": None,
                            "total_handshake_bytes": None,
                            "bytes_read": None,
                            "bytes_written": None,
                            "error_message": first_m.get("error"),
                            "findings_count": 0,
                            "has_manifest": p.with_name(p.stem + ".sha256").exists(),
                            "sample_count": summary.get("completed", len(measurements)) or 1,
                            "source": "historical_testbed",
                            "file_path": str(p.resolve()),
                        })
                except Exception:
                    pass

        experiments.sort(key=lambda x: str(x.get("date") or ""), reverse=True)
        return experiments

    def get_experiment_details(self, exp_id: str) -> Optional[Dict[str, Any]]:
        for exp in self.list_experiments():
            if exp["experiment_id"] == exp_id:
                if exp["source"] == "workspace":
                    p = Path(exp["directory"])
                    return {
                        "source": "workspace",
                        "summary_row": exp,
                        "metadata": json.loads((p / "metadata.json").read_text(encoding="utf-8")),
                        "configuration": json.loads((p / "configuration.json").read_text(encoding="utf-8")),
                        "handshake": json.loads((p / "handshake.json").read_text(encoding="utf-8")),
                        "analysis": json.loads((p / "analysis.json").read_text(encoding="utf-8")),
                    }
                else:
                    raw = json.loads(Path(exp["file_path"]).read_text(encoding="utf-8"))
                    cfg = raw.get("configuration", {})
                    summary = raw.get("summary", {})
                    first_m = (raw.get("measurements") or [{}])[0]
                    return {
                        "source": "historical_testbed",
                        "summary_row": exp,
                        "metadata": {
                            "experiment_id": exp["experiment_id"],
                            "scenario_id": raw.get("scenario", "baseline"),
                            "timestamp": raw.get("started_utc", "Historical"),
                            "implementation": exp["implementation"],
                            "target_host": (raw.get("target") or {}).get("host", "N/A"),
                            "target_port": (raw.get("target") or {}).get("port", "N/A"),
                            "security_policy": exp["security_policy"],
                            "required_group": cfg.get("required_group"),
                            "offered_groups": exp["offered_groups"],
                            "description": raw.get("scenario_name", ""),
                        },
                        "configuration": cfg,
                        "handshake": {
                            "tls_version": first_m.get("tls_version") or "TLSv1.3",
                            "cipher_suite": first_m.get("cipher_suite"),
                            "offered_groups": exp["offered_groups"],
                            "negotiated_group": first_m.get("negotiated_group"),
                            "handshake_completed": exp["handshake_completed"],
                            "latency_ms": summary.get("latency_ms_mean"),
                            "tls_handshake_ms": summary.get("tls_handshake_ms_mean"),
                            "error_message": first_m.get("error"),
                            "sample_count": summary.get("completed", len(raw.get("measurements") or [])),
                        },
                        "analysis": {
                            "policy_assessment": exp["security_status"],
                            "fallback_classification": exp["fallback_status"],
                            "findings": [],
                            "tamper_proxy_stats": raw.get("tamper_proxy"),
                        },
                        "raw_historical": raw,
                    }
        return None

    def sync_to_database(self, db_manager):
        """Populate database from historical and workspace experiment files."""
        for exp in self.list_experiments():
            details = self.get_experiment_details(exp["experiment_id"])
            if not details:
                continue
            if "metadata" in details:
                db_manager.insert_experiment(details)
