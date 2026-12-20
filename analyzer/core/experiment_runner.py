"""Automated Experiment Runner for B1-B5 and C1-C8 scenarios."""
import os
import sys
import time
import socket
import subprocess
from pathlib import Path
from typing import Dict, Any, Optional, List, Tuple

from analyzer.core.configuration import ConfigManager
from analyzer.tls.openssl_adapter import OpenSSLAdapter
from analyzer.detection.policy_engine import PolicyEngine
from analyzer.detection.fallback_detector import FallbackDetector
from analyzer.detection.downgrade_detector import DowngradeDetector
from analyzer.detection.anomaly_detector import AnomalyDetector
from analyzer.evidence.evidence_manager import EvidenceManager
from analyzer.network.strip_proxy import StripProxy
from analyzer.models.experiment import (
    PolicyType,
    PolicyAssessment,
    FallbackClassification,
    ExperimentMetadata,
    ExperimentResult,
)
from analyzer.models.handshake import HandshakeRecord


class LocalTLSServer:
    """Manages an isolated OpenSSL 3.5.9 TLS test server for controlled lab experiments."""
    def __init__(self, port: int = 0, server_profile: str = "hybrid", cert_dir: Optional[Path] = None, openssl_path: Optional[str] = None):
        self.port = port
        self.server_profile = server_profile
        self.cert_dir = cert_dir or (Path(__file__).resolve().parent.parent.parent / "temp_certs")
        self.cert_dir.mkdir(parents=True, exist_ok=True)
        self.cert_path = self.cert_dir / "server.crt"
        self.key_path = self.cert_dir / "server.key"
        self.openssl_path = openssl_path or "openssl"
        self.proc: Optional[subprocess.Popen] = None
        self.stats = {"connections_served": 0}

    def generate_cert(self):
        needs_regen = not self.cert_path.exists() or not self.key_path.exists()
        if not needs_regen:
            check = subprocess.run(
                [self.openssl_path, "x509", "-checkend", "3600", "-noout", "-in", str(self.cert_path)],
                capture_output=True,
            )
            if check.returncode != 0:
                needs_regen = True
        if needs_regen:
            subprocess.run([
                self.openssl_path, "req", "-x509", "-newkey", "rsa:2048",
                "-keyout", str(self.key_path), "-out", str(self.cert_path),
                "-days", "30", "-nodes", "-subj", "/CN=127.0.0.1"
            ], capture_output=True, check=True)

    def start(self):
        self.generate_cert()

        # Dynamically find an open loopback port if port is 0
        if self.port == 0:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.bind(("127.0.0.1", 0))
                self.port = s.getsockname()[1]

        # Configure server key-exchange groups
        if self.server_profile == "hybrid":
            groups = "X25519MLKEM768:X25519"
        elif self.server_profile == "classical":
            groups = "X25519"
        elif self.server_profile == "hybrid-only":
            groups = "X25519MLKEM768"
        else:
            groups = "X25519MLKEM768:X25519"

        cmd = [
            self.openssl_path, "s_server", "-4",
            "-accept", f"127.0.0.1:{self.port}",
            "-cert", str(self.cert_path),
            "-key", str(self.key_path),
            "-tls1_3",
            "-groups", groups,
            "-www"
        ]

        self.proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        time.sleep(0.8)

    def stop(self):
        if self.proc:
            try:
                self.proc.terminate()
                self.proc.kill()
                self.proc.wait(timeout=1.0)
            except Exception:
                pass


class ExperimentRunner:
    def __init__(self, openssl_path: Optional[str] = None):
        self.config_mgr = ConfigManager()
        self.adapter = OpenSSLAdapter(openssl_path)
        self.evidence_mgr = EvidenceManager()
        loaded = self.config_mgr.load_experiments()
        self.scenarios = loaded.get("scenarios") if isinstance(loaded.get("scenarios"), dict) and loaded.get("scenarios") else loaded

    def run_scenario(
        self,
        scenario_id: str,
        target_host: Optional[str] = None,
        target_port: Optional[int] = None,
        count: int = 1,
    ) -> ExperimentResult:
        scenario = self.scenarios.get(scenario_id)
        if not scenario:
            raise ValueError(f"Unknown scenario ID: {scenario_id}. Choose from: {list(self.scenarios.keys())}")

        local_server = None
        proxy = None
        is_strip = (scenario_id in ("C4", "strip"))

        # If no target specified or localhost, start controlled local OpenSSL server
        if not target_host or target_host in ("127.0.0.1", "localhost"):
            target_host = "127.0.0.1"
            local_server = LocalTLSServer(
                server_profile=scenario.get("server_profile", "hybrid"),
                openssl_path=self.adapter._path
            )
            local_server.start()
            target_port = local_server.port
        elif target_port is None:
            target_port = 443

        connect_host = target_host
        connect_port = target_port

        # Scenario C4: Route through ClientHello PQ Stripping Proxy
        if is_strip:
            proxy = StripProxy(target_host, target_port)
            proxy.start()
            connect_host = "127.0.0.1"
            connect_port = proxy.port

        policy_str = scenario.get("policy", "HYBRID_REQUIRED")
        policy_enum = PolicyType[policy_str] if policy_str in PolicyType.__members__ else PolicyType.HYBRID_REQUIRED
        required_group = scenario.get("required_group", "X25519MLKEM768")
        client_groups = scenario.get("client_groups", "X25519MLKEM768:X25519")

        metadata = ExperimentMetadata(
            experiment_id=self.evidence_mgr.generate_experiment_id(scenario_id),
            scenario_id=scenario_id,
            timestamp=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            os_info=os.name,
            python_version=sys.version,
            openssl_version=self.adapter.get_version(),
            target_host=target_host,
            target_port=target_port,
            security_policy=policy_enum,
            required_group=required_group,
            offered_groups=[g.strip() for g in client_groups.split(":") if g.strip()],
            description=scenario.get("objective", ""),
        )

        try:
            # Execute handshake probe
            ca_file = str(local_server.cert_path) if local_server else None
            handshake = self.adapter.execute_handshake(
                target_host=connect_host,
                target_port=connect_port,
                groups=client_groups,
                ca_file=ca_file,
                timeout=5.0,
            )

            # Security Policy Evaluation
            policy_engine = PolicyEngine(policy_enum, required_group or "X25519MLKEM768")
            assessment, policy_findings = policy_engine.evaluate_handshake(
                handshake,
                server_profile_declared=scenario.get("server_profile"),
            )

            # Fallback Detection
            classification, fallback_findings = FallbackDetector.classify_fallback(
                handshake,
                policy_enum,
                required_group=required_group or "X25519MLKEM768",
                server_profile_declared=scenario.get("server_profile"),
            )

            # Downgrade Detection (handling strip proxy if active)
            proxy_stats = proxy.stats if proxy else None
            if is_strip and proxy_stats:
                dwn_class, dwn_findings = DowngradeDetector.analyze_downgrade(
                    handshake,
                    tamper_proxy_stats=proxy_stats,
                    is_controlled_strip_experiment=True
                )
                classification = dwn_class
                fallback_findings.extend(dwn_findings)

            # Anomaly Detection
            anomalies = AnomalyDetector.detect_anomalies(handshake)

            all_findings = policy_findings + fallback_findings + anomalies

            # Create immutable evidence package
            package_path = self.evidence_mgr.create_experiment_package(
                experiment_id=metadata.experiment_id,
                metadata=metadata.to_dict(),
                configuration=scenario,
                handshake_data=handshake.to_dict(),
                analysis_data={
                    "policy_assessment": assessment.value,
                    "fallback_classification": classification.value,
                    "findings": [f.to_dict() for f in all_findings],
                    "tamper_proxy_stats": proxy_stats,
                },
                raw_logs=str(handshake.diagnostic_details),
            )

            return ExperimentResult(
                metadata=metadata,
                handshake=handshake,
                policy_assessment=assessment,
                fallback_classification=classification,
                findings=all_findings,
                evidence_paths={"package": str(package_path)},
            )
        finally:
            if proxy:
                proxy.close()
            if local_server:
                local_server.stop()
