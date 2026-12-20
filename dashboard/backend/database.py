"""SQLite Database Manager for TLS Analyzer Research Platform."""
import sqlite3
import json
from pathlib import Path
from typing import Dict, Any, List, Optional


class DatabaseManager:
    def __init__(self, db_path: Optional[Path] = None):
        self.db_path = db_path or (Path(__file__).resolve().parent.parent.parent / "tlsanalyzer.db")
        self.init_schema()

    def get_connection(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def init_schema(self):
        with self.get_connection() as conn:
            cur = conn.cursor()
            
            # 1. Experiments
            cur.execute("""
            CREATE TABLE IF NOT EXISTS experiments (
                experiment_id TEXT PRIMARY KEY,
                scenario_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                implementation TEXT NOT NULL,
                target_host TEXT NOT NULL,
                target_port INTEGER NOT NULL,
                security_policy TEXT NOT NULL,
                required_group TEXT,
                negotiated_group TEXT,
                policy_assessment TEXT NOT NULL,
                fallback_classification TEXT NOT NULL,
                handshake_completed INTEGER NOT NULL,
                latency_ms REAL,
                source TEXT DEFAULT 'workspace',
                raw_json TEXT
            );
            """)

            # 2. Handshakes
            cur.execute("""
            CREATE TABLE IF NOT EXISTS handshakes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                experiment_id TEXT NOT NULL,
                tls_version TEXT NOT NULL,
                cipher_suite TEXT,
                offered_groups TEXT,
                negotiated_group TEXT,
                group_category TEXT,
                hrr_observed INTEGER DEFAULT 0,
                client_hello_bytes INTEGER,
                latency_ms REAL,
                error_message TEXT,
                FOREIGN KEY (experiment_id) REFERENCES experiments(experiment_id)
            );
            """)

            # 3. Security Findings
            cur.execute("""
            CREATE TABLE IF NOT EXISTS security_findings (
                finding_id TEXT PRIMARY KEY,
                experiment_id TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT,
                expected_behavior TEXT,
                observed_behavior TEXT,
                evidence_reference TEXT,
                recommended_action TEXT,
                timestamp TEXT,
                FOREIGN KEY (experiment_id) REFERENCES experiments(experiment_id)
            );
            """)

            # 4. Fallback Events
            cur.execute("""
            CREATE TABLE IF NOT EXISTS fallback_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                experiment_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                policy TEXT NOT NULL,
                expected_group TEXT,
                actual_group TEXT,
                classification TEXT NOT NULL,
                severity TEXT NOT NULL,
                finding_title TEXT,
                FOREIGN KEY (experiment_id) REFERENCES experiments(experiment_id)
            );
            """)

            # 5. Performance Metrics
            cur.execute("""
            CREATE TABLE IF NOT EXISTS performance_metrics (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                experiment_id TEXT NOT NULL,
                group_tested TEXT NOT NULL,
                total_iterations INTEGER,
                success_rate REAL,
                latency_mean_ms REAL,
                latency_median_ms REAL,
                latency_p95_ms REAL,
                client_hello_bytes REAL,
                FOREIGN KEY (experiment_id) REFERENCES experiments(experiment_id)
            );
            """)

            # 6. Evidence Files
            cur.execute("""
            CREATE TABLE IF NOT EXISTS evidence_files (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                experiment_id TEXT NOT NULL,
                file_name TEXT NOT NULL,
                rel_path TEXT NOT NULL,
                sha256_hash TEXT NOT NULL,
                status TEXT DEFAULT 'VERIFIED',
                FOREIGN KEY (experiment_id) REFERENCES experiments(experiment_id)
            );
            """)

            # 7. Reports
            cur.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                report_id TEXT PRIMARY KEY,
                experiment_id TEXT NOT NULL,
                format TEXT NOT NULL,
                created_utc TEXT NOT NULL,
                file_path TEXT NOT NULL
            );
            """)

            conn.commit()

    def insert_experiment(self, exp_data: Dict[str, Any]):
        meta = exp_data.get("metadata", {})
        hs = exp_data.get("handshake", {})
        analysis = exp_data.get("analysis", {})
        exp_id = meta.get("experiment_id", "EXP-0")

        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("""
            INSERT OR REPLACE INTO experiments (
                experiment_id, scenario_id, timestamp, implementation, target_host, target_port,
                security_policy, required_group, negotiated_group, policy_assessment,
                fallback_classification, handshake_completed, latency_ms, source, raw_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                exp_id,
                meta.get("scenario_id", "EXP"),
                meta.get("timestamp", "now"),
                meta.get("implementation", "OpenSSL"),
                meta.get("target_host", "127.0.0.1"),
                meta.get("target_port", 443),
                meta.get("security_policy", "HYBRID_REQUIRED"),
                meta.get("required_group", "X25519MLKEM768"),
                hs.get("negotiated_group"),
                analysis.get("policy_assessment", "UNKNOWN"),
                analysis.get("fallback_classification", "UNKNOWN"),
                1 if hs.get("handshake_completed") else 0,
                hs.get("latency_ms"),
                "workspace",
                json.dumps(exp_data)
            ))

            # Findings
            for f in analysis.get("findings", []):
                cur.execute("""
                INSERT OR REPLACE INTO security_findings (
                    finding_id, experiment_id, category, severity, title, description,
                    expected_behavior, observed_behavior, evidence_reference, recommended_action, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    f.get("finding_id", "FIND-0"),
                    exp_id,
                    f.get("category", "POLICY_VIOLATION"),
                    f.get("severity", "MEDIUM"),
                    f.get("title", ""),
                    f.get("description", ""),
                    f.get("expected_behavior", ""),
                    f.get("observed_behavior", ""),
                    f.get("evidence_reference", ""),
                    f.get("recommended_action", ""),
                    f.get("timestamp", "now"),
                ))

            # Fallback event record
            fb_class = analysis.get("fallback_classification", "")
            if "FALLBACK" in fb_class or "DOWNGRADE" in fb_class:
                cur.execute("""
                INSERT INTO fallback_events (
                    experiment_id, timestamp, policy, expected_group, actual_group,
                    classification, severity, finding_title
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    exp_id,
                    meta.get("timestamp", "now"),
                    meta.get("security_policy", "HYBRID_REQUIRED"),
                    meta.get("required_group", "X25519MLKEM768"),
                    hs.get("negotiated_group", "X25519"),
                    fb_class,
                    "HIGH" if "VIOLATION" in analysis.get("policy_assessment", "") else "LOW",
                    f"Fallback to {hs.get('negotiated_group')}"
                ))

            conn.commit()

    def get_overview_statistics(self) -> Dict[str, Any]:
        with self.get_connection() as conn:
            cur = conn.cursor()
            cur.execute("SELECT COUNT(*) FROM experiments")
            total = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM experiments WHERE handshake_completed = 1")
            successes = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM experiments WHERE handshake_completed = 0")
            failures = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM experiments WHERE negotiated_group LIKE '%MLKEM%' OR negotiated_group LIKE '%Kyber%'")
            hybrid = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM experiments WHERE (negotiated_group LIKE '%X25519%' OR negotiated_group LIKE '%P-256%') AND negotiated_group NOT LIKE '%MLKEM%'")
            classical = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM fallback_events")
            fallbacks = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM experiments WHERE policy_assessment LIKE '%VIOLATION%'")
            violations = cur.fetchone()[0]

            cur.execute("SELECT COUNT(*) FROM security_findings WHERE category = 'DOWNGRADE'")
            downgrades = cur.fetchone()[0]

            cur.execute("SELECT AVG(latency_ms) FROM experiments WHERE latency_ms IS NOT NULL")
            avg_lat = cur.fetchone()[0] or 0.0

            return {
                "total_experiments": total,
                "successful_handshakes": successes,
                "failed_handshakes": failures,
                "hybrid_negotiations": hybrid,
                "classical_negotiations": classical,
                "fallback_events": fallbacks,
                "policy_violations": violations,
                "downgrade_findings": downgrades,
                "average_latency_ms": round(avg_lat, 2),
            }
