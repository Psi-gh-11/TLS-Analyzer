# TLS Analyzer — Hybrid Post-Quantum TLS Security & Negotiation Analysis Framework

**Lead Researcher:** Prachi Shankar Inamdar  
**Institution:** Presidency University, Bangalore  
**Platform Version:** 2.0.0-URE  
**OpenSSL Target:** OpenSSL 3.5.9+ (Native FIPS 203 ML-KEM-768 / X25519MLKEM768)

---

## 1. Executive Summary

**TLS Analyzer** is an academic cybersecurity research platform engineered to empirically investigate the security, downgrade resistance, fallback dynamics, and performance overhead of **hybrid post-quantum TLS 1.3 key exchange**.

As the global Internet migrates toward post-quantum cryptography, hybrid key exchange—such as `X25519MLKEM768` combining classical Curve25519 Diffie-Hellman with NIST FIPS 203 ML-KEM-768—is the primary transition mechanism recommended by NIST and IETF. However, introducing dual-algorithm negotiation introduces complex security policy challenges:

- **Unexpected Classical Fallback:** Endpoints intended to enforce post-quantum confidentiality may silently fall back to classical X25519 when connecting to legacy or manipulated servers.
- **Fail-Closed Verification:** Strict policies must reliably refuse connections rather than compromise future confidentiality.
- **Transcript Downgrade Resistance:** Active middleboxes that strip post-quantum extensions in transit must be rejected by TLS 1.3 `Finished` authentication.
- **Performance Overhead:** The key share size increases from 32 bytes (X25519) to ~1,216 bytes (`X25519MLKEM768`), expanding the ClientHello from ~226 bytes to ~1,402 bytes.

The **TLS Analyzer Platform** delivers an independently usable CLI engine (`tlsanalyzer`) and a SOC-grade web research dashboard powered by SQLite and a REST API, preserving historical empirical evidence and providing automated experimental replication.

---

## 2. Research Questions (RQ1 – RQ6)

The framework is structured to collect rigorous empirical evidence answering six central research questions:

- **RQ1: How does hybrid post-quantum TLS negotiation differ from classical X25519 negotiation?**  
  _Finding:_ Hybrid negotiation advertises group `0x11EC` (`X25519MLKEM768`, RFC 10024 §7.1) and sends combined 1,216-byte client key shares. Actual ClientHello sizes depend on the recorded implementation and run.
- **RQ2: Under what conditions does hybrid negotiation fail or result in classical fallback?**  
  _Finding:_ When a client offers both hybrid and classical groups, a classical-only server selects X25519 without error. When a client pins hybrid only, negotiation fails closed (`no shared group`).
- **RQ3: Can a connection successfully establish while violating the application's intended hybrid security policy?**  
  _Finding:_ Yes. Under standard TLS 1.3 stacks without application-layer policy enforcement, the handshake succeeds classically while the application remains vulnerable to Store-Now-Decrypt-Later (SNDL) attacks.
- **RQ4: How effectively can unexpected classical fallback and security-policy violations be identified?**  
  _Finding:_ The policy engine compares offered vs selected parameters, classifying outcomes into `POLICY_COMPLIANT`, `POLICY_VIOLATION`, `PERMITTED_COMPATIBILITY_FALLBACK`, or `UNEXPECTED_FALLBACK`.
- **RQ5: What performance and communication overhead does hybrid negotiation introduce?**  
  _Finding:_ The ClientHello expands by ~520% (226B to 1,402B), with a modest median latency delta (~5–15 ms) dependent on network round-trip time and packet fragmentation.
- **RQ6: Do different TLS implementations exhibit different negotiation, fallback and failure behaviours?**  
  _Finding:_ Implementation capabilities differ significantly; OpenSSL 3.5.9 provides native FIPS 203 provider support, whereas comparative stacks (Rustls, wolfSSL) require specific compilation flags or external providers.

---

## 3. Platform Architecture

The repository is organized into independent, decoupled modules:

```
PQC_LAB/
├── analyzer/
│   ├── cli/                    # CLI commands (doctor, scan, analyze, pqc, fallback, benchmark, experiment, evidence, report)
│   ├── core/                   # Configuration manager, experiment runner, result manager
│   ├── tls/                    # OpenSSL adapter, comparative adapters (Rustls, wolfSSL), scanner, certificate analyzer
│   ├── pqc/                    # Group detector, hybrid analyzer, FIPS 203 validator
│   ├── detection/              # Policy engine, fallback detector, downgrade detector, anomaly detector
│   ├── performance/            # Latency analyzer, benchmarking engine, statistical calculators
│   ├── network/                # Wire packet analyzer, ClientHello record dissector
│   ├── evidence/               # SHA-256 checksum manager, evidence manager, provenance tracker
│   ├── reporting/              # JSON, CSV, HTML, and printable PDF report generators
│   └── models/                 # Dataclasses and schemas for experiments, handshakes, findings, benchmarks
├── dashboard/
│   ├── backend/                # SQLite database manager and multi-endpoint REST API server
│   └── frontend/               # SOC-grade dark research dashboard (Single Page Application)
├── config/
│   ├── policies.yaml           # Security policy definitions (CLASSICAL_ALLOWED, HYBRID_PREFERRED, HYBRID_REQUIRED)
│   ├── implementations.yaml    # OpenSSL, Rustls, and wolfSSL capability configurations
│   └── experiments.yaml        # Standardized scenarios (B1-B5, C1-C8)
├── results/                    # Immutable experiment packages and cryptographic manifests
├── tests/                      # Automated unit and integration test suite
├── tlsanalyzer.py              # CLI launcher
├── run_tests.py                # Test suite runner
└── README.md                   # Platform documentation
```

---

## 4. CLI Usage Guide

The CLI is directly executable via `python tlsanalyzer.py` or `tlsanalyzer.cmd` / `tlsanalyzer.ps1`:

### 4.1 System Health & Capability Check

```bash
python tlsanalyzer.py doctor
```

Verifies Python version, OpenSSL 3.5.9 binary path, detected cryptographic groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, etc.), tshark availability, and directory permissions.

### 4.2 Controlled TLS Scanning

```bash
python tlsanalyzer.py scan 127.0.0.1 --port 443 --out results/scan.json
```

Executes independent controlled probes to assess supported groups, certificate validity, expiration, and cipher suite without conflating authentication with key-exchange.

### 4.3 Deep Handshake Analysis

```bash
python tlsanalyzer.py analyze --input results/baseline.json
```

Dissects TLS version, cipher suite, offered groups, negotiated key exchange, HelloRetryRequest, and ClientHello size.

### 4.4 Post-Quantum Cryptographic Check

```bash
python tlsanalyzer.py pqc-check --input results/baseline.json --policy HYBRID_REQUIRED
```

Verifies classical vs PQC components (FIPS 203 ML-KEM-768), validates against policy, and ensures cipher suite is not confused with key exchange.

### 4.5 Classical Fallback Assessment

```bash
python tlsanalyzer.py fallback-check --input results/fallback.json --policy HYBRID_REQUIRED
```

Identifies unexpected fallback, policy breaches, and generates structured security findings.

### 4.6 Quantitative Benchmarking

```bash
python tlsanalyzer.py benchmark --target 127.0.0.1 --port 443 --iterations 30
```

Runs repeated paired measurements comparing classical X25519 vs hybrid X25519MLKEM768, computing mean, median, P95, standard deviation, ClientHello overhead, and retry counts.

### 4.7 Automated Scenario Execution

```bash
python tlsanalyzer.py experiment run B1
python tlsanalyzer.py experiment run --suite baseline
python tlsanalyzer.py experiment run --suite all
```

Executes standardized research scenarios against controlled local or lab endpoints and saves immutable packages.

### 4.8 Evidence Integrity Verification

```bash
python tlsanalyzer.py evidence list
python tlsanalyzer.py evidence verify --path results/
```

Validates SHA-256 checksums across all stored packages, detecting missing or modified files.

### 4.9 Report Generation

```bash
python tlsanalyzer.py report --format html --out report.html
python tlsanalyzer.py report --format json --out report.json
python tlsanalyzer.py report --format csv --out measurements.csv
```

---

## 5. Web Research Dashboard & REST API

The dashboard runs a high-performance REST API and serves an SOC-grade research interface on `http://127.0.0.1:8000`:

```bash
python -m dashboard.backend.server
```

### Dashboard Modules

1. **Overview:** Global metrics, total trials, success rates, hybrid vs classical negotiations, policy violations, and recent experiment tables.
2. **TLS Scanner:** Interactive target probing, certificate inspection, and group verification.
3. **Handshake Analysis:** Parameter breakdown, key share sizes, and chronological traces.
4. **PQC Analysis:** Dedicated post-quantum transition panel detailing FIPS 203 ML-KEM specifications.
5. **Downgrade & Fallback:** Comprehensive log of fallback events, unexpected classical sessions, and severity classification.
6. **Performance:** Latency and size comparisons (226B classical vs 1,402B hybrid).
7. **Implementations:** OpenSSL, Rustls, and wolfSSL capability comparison matrix.
8. **Experiments:** One-click launcher for scenarios B1-B5 and C1-C8.
9. **Evidence & Integrity:** Live SHA-256 verification and file audit status.
10. **Reports:** Direct export of HTML, JSON, and CSV reports.
11. **Settings:** Lead researcher identity and environment parameters.

The dashboard's interactive scanner accepts loopback targets only (`localhost`, `127.0.0.0/8`, or `::1`); the service itself binds to `127.0.0.1`. Dashboard report files are generated in memory and handed to the browser download flow, not written to the project `reports/` directory. The Settings tab offers Dark, Light, and Follow system themes. Browser-local report history stores export snapshots/metadata; clearing it does not remove files from Downloads. PDF output is provided as **Print / Save as PDF** when using browser printing.

### REST API Endpoints

- `GET /api/health` — API health status.
- `GET /api/overview` — Aggregated experiment statistics and recent records.
- `GET /api/experiments` — Catalog of all stored experiment runs.
- `GET /api/experiments/{id}` — Full details of a specific experiment.
- `POST /api/experiments/run` — Trigger automated scenario execution.
- `POST /api/scan` — Execute multi-probe TLS scan.
- `GET /api/implementations` — Query implementation capabilities.
- `GET /api/evidence` — Query SHA-256 manifests and verification statuses.
- `POST /api/evidence/verify` — Validate manifest integrity.
- `POST /api/reports/export?download=1` — Send a generated report file directly to the browser; omit `download=1` for the preview payload.

---

## 6. Automated Test Suite

Run the complete test suite:

```bash
python run_tests.py
```

Tests cover:

- TLS output parsing and JSON result mapping (`test_parser.py`)
- PQC group identification and FIPS 203 parameter validation (`test_pqc.py`)
- Policy engine, fallback classification, and fail-closed detection (`test_policy.py`)
- SHA-256 checksum manifest generation, modification, and missing file detection (`test_evidence.py`)
- Statistical calculations and Wilson score confidence intervals (`test_stats.py`)
- REST API server health, overview, and implementation endpoints (`test_api.py`)

---

## 7. Research Methodology & Limitations

1. **Measurement Instrumentation:**  
   `latency_ms` measures client process wall time including TCP handshake and process initialization. `tls_handshake_ms` timestamps OpenSSL protocol events between outbound ClientHello and outbound Finished. It is not an isolated cryptographic CPU execution time.
2. **Attack Attribution:**  
   A classical connection alone does NOT prove an active downgrade attack. The platform distinguishes legitimate classical negotiation, permitted compatibility fallback, unexpected policy violations, and experimentally demonstrated downgrade behaviour (such as the C4 stripping proxy).
3. **Controlled Scope:**  
   Experiments are designed for isolated research lab networks. Uncontrolled public network probing or flood testing is strictly avoided.

---

## 8. Project Screenshots and Results

The TLS Analyzer provides a command-line interface and a local web dashboard for examining TLS negotiations, post-quantum key exchange, fallback behaviour, performance, and experimental evidence.

## 1. Command-Line Interface (CLI)

### 1.1 TLS Handshake Analysis

Displays the TLS version, cipher suite, offered groups, negotiated group, handshake status, and timing information from a saved experiment.

![TLS Handshake Analysis](output/1.png)

### 1.2 Environment Diagnostics

Checks the Python runtime, OpenSSL installation, available cryptographic groups, PQC support, packet analysis tools, and directory permissions.

![Environment Diagnostics](output/2.png)

### 1.3 Evidence Integrity Verification

Uses SHA-256 checksums to identify matching, modified, or missing experimental files.

![Evidence Integrity Verification](output/3.png)

### 1.4 Research Report Generation

Generates structured research reports from saved experiments for further analysis and documentation.

![CLI Report Generation](output/4.png)

![Successful Report Export](output/5.png)

## 2. TLS Analyzer Dashboard

### 2.1 Dashboard Overview

Provides an overview of recorded experiments, hybrid and classical outcomes, policy violations, strict rejections, and connection failures.

![Dashboard Overview](output/6.png)

### 2.2 Recorded Experiments

Displays experiment IDs, timestamps, handshake outcomes, negotiated groups, and policy assessments.

![Recorded Experiments](output/7.png)

### 2.3 Multi-Probe TLS Scanner

Performs controlled TLS probes using different key exchange group offers to identify observed server capabilities and evaluate the selected security policy.

![Multi-Probe TLS Scanner](output/8.png)

### 2.4 Interactive Handshake Analysis

Visualizes TLS handshake stages using recorded experiment parameters and illustrative protocol steps.

![Interactive Handshake Analysis](output/9.png)

### 2.5 Post-Quantum Cryptography Analysis

Provides an interactive comparison of classical X25519 and hybrid X25519MLKEM768 key exchange, illustrating their cryptographic components and key share sizes.

![PQC Analysis](output/10.png)

### 2.6 Downgrade and Fallback Analysis

Illustrates classical negotiation, hybrid success, configured fallback, policy violations, and strict rejection. Recorded fallback findings are available through the SQLite database.

![Downgrade and Fallback Analysis](output/11.png)

### 2.7 Performance and Latency Analysis

Compares recorded client process times, TLS trace intervals, available message sizes, and sample counts across classical and hybrid experiments.

![Performance and Latency Analysis](output/12.png)

### 2.8 TLS Implementation Matrix

Displays implementation availability, reported cryptographic capabilities, and recorded experimental results. wolfSSL and rustls are included as candidates for future comparative testing.

![TLS Implementation Matrix](output/13.png)

### 2.9 Controlled Experiment Scenarios

Provides predefined research scenarios covering classical and hybrid negotiation, compatibility fallback, strict policy enforcement, and controlled handshake alteration.

![Experiment Scenarios](output/14.png)

### 2.10 Evidence and Integrity

Allows researchers to verify saved experimental manifests and review matched, missing, and modified evidence files.

![Evidence and Integrity Dashboard](output/15.png)

### 2.11 Research Reports Generator

Allows users to select experiments, preview report contents, and download structured research results directly through the browser.

![Research Reports Generator](output/16.png)

### 2.12 Settings and Download History

Provides environment information, light and dark themes, timestamp preferences, animation controls, researcher details, and previous report export history.

![Dashboard Settings](output/17.png)

---

### License and Research Usage

This project was developed by **Prachi Shankar Inamdar** as part of an individual University Research Experience (URE) at Presidency University, Bengaluru.

Researchers, students, and cybersecurity professionals are welcome to use and adapt this project for academic research, educational purposes, and controlled security testing within their own authorized environments.

The project encourages reproducible research and further exploration of security, downgrade, and fallback challenges in Hybrid-PQC TLS.

Please retain appropriate attribution to the original author when using, modifying, or referencing this work.

**Copyright © 2026 Prachi Shankar Inamdar.**
