(() => {
    "use strict";

    const SETTINGS_KEY = "tlsanalyzer_settings_v4";
    const HISTORY_KEY = "tlsanalyzer_report_history_v4";

    const state = {
        activeTab: "overview",
        allExperiments: [],
        allExperimentsLoaded: false,
        filteredExperiments: [],
        selectedExperimentId: null,
        selectedEvidenceRun: null,
        downgradeSelectionRequest: 0,
        scenarios: [],
        pqc: { mode: "hybrid", step: 0, playing: true, timer: null, selectedPart: null },
        scenarioReplay: { timer: null, step: 0, playing: false, lastResult: null },
        settings: loadSettings(),
        history: loadHistory(),
        historyWarning: "",
    };

    function esc(v) {
        return String(v ?? "")
            .replace(/&/g, "&amp;")
            .replace(/</g, "&lt;")
            .replace(/>/g, "&gt;")
            .replace(/"/g, "&quot;")
            .replace(/'/g, "&#39;");
    }

    function loadSettings() {
        try {
            const raw = JSON.parse(localStorage.getItem(SETTINGS_KEY) || "{}");
            return {
                theme: ["dark", "light", "system"].includes(raw.theme) ? raw.theme : "dark",
                timestamp: raw.timestamp || "utc",
                reducedMotion: raw.reducedMotion == null
                    ? window.matchMedia("(prefers-reduced-motion: reduce)").matches
                    : Boolean(raw.reducedMotion),
                researcher: raw.researcher || "Prachi Shankar Inamdar",
                institution: raw.institution || "Presidency University, Bangalore",
            };
        } catch {
            return {
                theme: "dark",
                timestamp: "utc",
                reducedMotion: window.matchMedia("(prefers-reduced-motion: reduce)").matches,
                researcher: "Prachi Shankar Inamdar",
                institution: "Presidency University, Bangalore",
            };
        }
    }

    function applySettings() {
        document.documentElement.setAttribute("data-theme", state.settings.theme);
        document.documentElement.setAttribute("data-reduced-motion", state.settings.reducedMotion ? "true" : "false");
        const sr = document.getElementById("sidebar-researcher");
        const si = document.getElementById("sidebar-institution");
        const themeButton = document.getElementById("btn-toggle-theme");
        if (sr) sr.textContent = state.settings.researcher;
        if (si) si.textContent = state.settings.institution;
        if (themeButton) {
            const effectiveTheme = state.settings.theme === "system"
                ? (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
                : state.settings.theme;
            const nextTheme = effectiveTheme === "light" ? "dark" : "light";
            themeButton.textContent = `Use ${nextTheme === "light" ? "Light" : "Dark"} Theme`;
            themeButton.setAttribute("aria-label", `Switch to ${nextTheme} theme`);
            themeButton.setAttribute("aria-pressed", String(effectiveTheme === "light"));
        }
        if (state.settings.reducedMotion) {
            state.pqc.playing = false;
            if (state.pqc.timer) {
                clearInterval(state.pqc.timer);
                state.pqc.timer = null;
            }
            state.scenarioReplay.playing = false;
            if (state.scenarioReplay.timer) {
                clearInterval(state.scenarioReplay.timer);
                state.scenarioReplay.timer = null;
            }
        }
    }

    function fmtTs(ts) {
        if (!ts || ts === "N/A") return "N/A";
        if (state.settings.timestamp === "local") {
            const d = new Date(ts);
            if (!isNaN(d.getTime())) return d.toLocaleString();
        }
        return String(ts);
    }

    function loadHistory() {
        try {
            const arr = JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]");
            return Array.isArray(arr) ? arr : [];
        } catch {
            return [];
        }
    }

    function saveHistory() {
        try {
            localStorage.setItem(HISTORY_KEY, JSON.stringify(state.history.slice(0, 40)));
            state.historyWarning = "";
            return true;
        } catch {
            const trimmed = state.history.slice(0, 15).map((h, i) => (i > 2 ? { ...h, content: null } : h));
            try {
                localStorage.setItem(HISTORY_KEY, JSON.stringify(trimmed));
                state.history = trimmed;
                state.historyWarning = "Browser storage was nearly full; older report snapshots were removed.";
                return true;
            } catch {
                state.historyWarning = "Report history could not be saved in this browser. The report download was still initiated.";
                return false;
            }
        }
    }

    function triggerBrowserDownload(filename, mime, content) {
        const blob = new Blob([content], { type: mime + ";charset=utf-8" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = filename;
        document.body.appendChild(a);
        a.click();
        a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    function downloadJsonObject(filename, obj) {
        triggerBrowserDownload(filename, "application/json", JSON.stringify(obj, null, 2));
    }

    function outcomeBadge(outcome) {
        const o = String(outcome || "UNKNOWN").toUpperCase();
        if (o === "HYBRID_SUCCESS") return `<span class="badge badge-cyan">Hybrid Success</span>`;
        if (o === "CLASSICAL_SUCCESS") return `<span class="badge badge-green">Classical Success</span>`;
        if (o === "POLICY_VIOLATION") return `<span class="badge badge-red">Policy Violation</span>`;
        if (o === "FAIL_CLOSED") return `<span class="badge badge-amber">Strict Rejection</span>`;
        if (o === "DOWNGRADE_REJECTED") return `<span class="badge badge-blue">Alteration Rejected</span>`;
        if (o === "CONNECTION_FAILED") return `<span class="badge badge-red">Connection Failed</span>`;
        return `<span class="badge badge-muted">${esc(o)}</span>`;
    }

    function policyBadge(status) {
        const s = String(status || "UNKNOWN").toUpperCase();
        if (s.includes("COMPLIANT")) return `<span class="badge badge-green">${esc(s)}</span>`;
        if (s.includes("FALLBACK")) return `<span class="badge badge-amber">${esc(s)}</span>`;
        if (s.includes("VIOLATION") || s.includes("FAILED")) return `<span class="badge badge-red">${esc(s)}</span>`;
        return `<span class="badge badge-muted">${esc(s)}</span>`;
    }

    function compactError(value) {
        const text = String(value || "").replace(/\s+/g, " ").trim();
        const alert = text.match(/fatal\s+([a-z0-9_-]+)/i);
        if (alert) return `Fatal ${alert[1]}`;
        return text.length > 140 ? `${text.slice(0, 137)}...` : (text || "No error recorded");
    }

    function renderTechDetails(id, obj, filename) {
        const jsonStr = JSON.stringify(obj, null, 2);
        return `
            <details class="tech-details">
                <summary>
                    <span>Technical details (raw JSON)</span>
                    <button type="button" class="btn btn-sm" data-dl-json="${esc(id)}">Download JSON</button>
                </summary>
                <div class="code-block" style="margin-top:8px;">${esc(jsonStr)}</div>
            </details>
        `;
    }

    function wireDownloadJsonButtons(container, payloadMap) {
        container.querySelectorAll("[data-dl-json]").forEach(btn => {
            btn.addEventListener("click", (e) => {
                e.preventDefault();
                e.stopPropagation();
                const key = btn.getAttribute("data-dl-json");
                const entry = payloadMap[key];
                if (entry) downloadJsonObject(entry.filename, entry.data);
            });
        });
    }

    // Navigation
    function switchTab(tabId) {
        state.activeTab = tabId;
        document.querySelectorAll(".tab-pane").forEach(el => { el.style.display = "none"; });
        document.querySelectorAll(".nav-link").forEach(el => {
            const active = el.getAttribute("data-tab") === tabId;
            el.classList.toggle("active", active);
            if (active) document.getElementById("page-title").textContent = el.textContent;
        });
        const pane = document.getElementById("tab-" + tabId);
        if (pane) pane.style.display = "block";

        if (tabId === "overview") loadOverview();
        if (tabId === "handshake") loadHandshakeTab();
        if (tabId === "pqc") renderPqcTab();
        if (tabId === "downgrade") loadDowngradeTab();
        if (tabId === "performance") loadPerformanceTab();
        if (tabId === "implementations") loadImplementationsTab();
        if (tabId === "experiments") loadScenariosTab();
        if (tabId === "evidence") loadEvidenceTab(false);
        if (tabId === "reports") loadReportsTab();
        if (tabId === "settings") loadSettingsTab();
    }

    // 1. OVERVIEW
    function currentOverviewParams() {
        const p = new URLSearchParams();
        const d = document.getElementById("filter-date").value;
        const s = document.getElementById("filter-scenario").value;
        const g = document.getElementById("filter-group").value;
        const o = document.getElementById("filter-outcome").value;
        const pol = document.getElementById("filter-policy").value;
        if (d) p.set("date", d);
        if (s) p.set("scenario", s);
        if (g) p.set("group", g);
        if (o) p.set("outcome", o);
        if (pol) p.set("policy", pol);
        return p;
    }

    function populateSelect(id, values, allLabel) {
        const el = document.getElementById(id);
        const cur = el.value;
        el.innerHTML = `<option value="">${esc(allLabel)}</option>`;
        values.forEach(v => {
            const opt = document.createElement("option");
            opt.value = v;
            opt.textContent = v;
            el.appendChild(opt);
        });
        if (values.includes(cur)) el.value = cur;
    }

    async function loadOverview() {
        try {
            const params = currentOverviewParams().toString();
            const res = await fetch("/api/overview" + (params ? "?" + params : ""));
            const data = await res.json();
            const stats = data.statistics || {};
            const outcomes = data.outcome_breakdown || {};

            document.getElementById("metric-total").textContent = String(stats.total_experiments ?? 0);
            document.getElementById("metric-hybrid").textContent = String(outcomes.HYBRID_SUCCESS ?? 0);
            document.getElementById("metric-classical").textContent = String(outcomes.CLASSICAL_SUCCESS ?? 0);
            document.getElementById("metric-violations").textContent = String(outcomes.POLICY_VIOLATION ?? 0);
            document.getElementById("metric-failclosed").textContent = String(outcomes.FAIL_CLOSED ?? 0);
            document.getElementById("metric-downgrade").textContent = String(outcomes.DOWNGRADE_REJECTED ?? 0);

            const af = data.available_filters || {};
            populateSelect("filter-date", af.dates || [], "All dates");
            populateSelect("filter-scenario", af.scenarios || [], "All scenarios");
            populateSelect("filter-group", af.groups || [], "All groups");
            populateSelect("filter-outcome", af.outcomes || [], "All outcomes");
            populateSelect("filter-policy", af.policies || [], "All policies");

            state.filteredExperiments = data.recent_experiments || [];

            renderOutcomeChart(data.outcome_breakdown || {});
            renderOverviewTable(state.filteredExperiments);
        } catch (err) {
            document.getElementById("overview-table-container").innerHTML =
                `<div class="alert-error">Failed to load overview data: ${esc(err.message)}</div>`;
        }
    }

    async function loadAllExperiments() {
        if (state.allExperimentsLoaded) return state.allExperiments;
        const res = await fetch("/api/experiments");
        const data = await res.json();
        if (!res.ok) throw new Error(data.error || "Failed to load experiment records.");
        state.allExperiments = data.experiments || [];
        state.allExperimentsLoaded = true;
        return state.allExperiments;
    }

    function renderOutcomeChart(breakdown) {
        const el = document.getElementById("overview-chart");
        const entries = [
            { key: "HYBRID_SUCCESS", label: "Hybrid Success", color: "var(--accent-cyan)", val: breakdown.HYBRID_SUCCESS || 0 },
            { key: "CLASSICAL_SUCCESS", label: "Classical Success", color: "var(--accent-green)", val: breakdown.CLASSICAL_SUCCESS || 0 },
            { key: "POLICY_VIOLATION", label: "Policy Violation", color: "var(--accent-red)", val: breakdown.POLICY_VIOLATION || 0 },
            { key: "FAIL_CLOSED", label: "Strict Rejection", color: "var(--accent-amber)", val: breakdown.FAIL_CLOSED || 0 },
            { key: "DOWNGRADE_REJECTED", label: "Alteration Rejected", color: "var(--accent-blue)", val: breakdown.DOWNGRADE_REJECTED || 0 },
            { key: "CONNECTION_FAILED", label: "Connection Failed", color: "var(--text-dim)", val: breakdown.CONNECTION_FAILED || 0 },
        ];
        const max = Math.max(...entries.map(e => e.val), 1);
        const total = entries.reduce((a, b) => a + b.val, 0);
        if (total === 0) {
            el.innerHTML = `<div class="empty-state">No recorded runs match the active filters (0 results). Reset filters or run a scenario.</div>`;
            return;
        }
        el.innerHTML = `
            <div style="display:grid; gap:8px;">
                ${entries.map(e => {
                    const pct = Math.round((e.val / max) * 100);
                    return `
                        <button type="button" class="step-btn" data-chart-outcome="${esc(e.key)}" style="padding:7px 10px;">
                            <span style="min-width:155px; font-size:12px; font-weight:600;">${esc(e.label)}</span>
                            <span style="flex:1; background:var(--border); height:10px; border-radius:99px; overflow:hidden;">
                                <span style="display:block; width:${pct}%; height:100%; background:${e.color};"></span>
                            </span>
                            <span style="min-width:34px; text-align:right; font-weight:700;">${e.val}</span>
                        </button>
                    `;
                }).join("")}
            </div>
        `;
        el.querySelectorAll("[data-chart-outcome]").forEach(btn => {
            btn.addEventListener("click", () => {
                document.getElementById("filter-outcome").value = btn.getAttribute("data-chart-outcome");
                loadOverview();
            });
        });
    }

    function renderOverviewTable(exps) {
        const container = document.getElementById("overview-table-container");
        if (!exps.length) {
            container.innerHTML = `<div class="empty-state">No experiments match the selected filters.</div>`;
            return;
        }
        container.innerHTML = `
            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>Run ID</th>
                            <th>Scenario</th>
                            <th>Timestamp</th>
                            <th>Handshake</th>
                            <th>Selected Group</th>
                            <th>Policy Result</th>
                            <th>Outcome</th>
                            <th>Action</th>
                        </tr>
                    </thead>
                    <tbody>
                        ${exps.map(exp => `
                            <tr class="clickable-row" data-inspect-id="${esc(exp.experiment_id)}">
                                <td><strong>${esc(exp.experiment_id)}</strong><div class="muted-note">${esc(exp.source)}</div></td>
                                <td>${esc(exp.scenario_id)}</td>
                                <td>${esc(fmtTs(exp.date))}</td>
                                <td>${exp.handshake_completed ? '<span class="badge badge-green">Completed</span>' : '<span class="badge badge-red">Failed</span>'}</td>
                                <td>${exp.negotiated_group ? `<code>${esc(exp.negotiated_group)}</code>` : '<span class="muted-note">None</span>'}</td>
                                <td>${policyBadge(exp.security_status)}</td>
                                <td>${outcomeBadge(exp.outcome)}</td>
                                <td>
                                    <button type="button" class="btn btn-sm" data-inspect-btn="${esc(exp.experiment_id)}">Inspect</button>
                                </td>
                            </tr>
                        `).join("")}
                    </tbody>
                </table>
            </div>
        `;
        container.querySelectorAll("[data-inspect-id]").forEach(row => {
            row.addEventListener("click", () => {
                viewExperiment(row.getAttribute("data-inspect-id"));
            });
        });
        container.querySelectorAll("[data-inspect-btn]").forEach(btn => {
            btn.addEventListener("click", (e) => {
                e.stopPropagation();
                viewExperiment(btn.getAttribute("data-inspect-btn"));
            });
        });
    }

    // 2. TLS SCANNER
    async function runScan() {
        const host = document.getElementById("scan-target").value.trim();
        const port = parseInt(document.getElementById("scan-port").value, 10);
        const policy = document.getElementById("scan-policy").value;
        const out = document.getElementById("scan-output");
        out.innerHTML = `<div class="muted-note">Running controlled probes against ${esc(host)}:${esc(port)}...</div>`;
        try {
            const res = await fetch("/api/scan", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ target: host, port, policy }),
            });
            const d = await res.json();
            if (d.error) {
                out.innerHTML = `<div class="alert-error">${esc(d.error)}</div>`;
                return;
            }
            const connected = d.connection_status === "CONNECTED";
            const probes = Object.entries(d.probe_details || {});
            const headerBanner = connected
                ? `<div class="kv-grid">
                        <div class="kv-box"><div class="kv-k">Connection</div><div class="kv-v"><span class="badge badge-green">Connected</span></div></div>
                        <div class="kv-box"><div class="kv-k">Selected Group</div><div class="kv-v">${esc(d.negotiated_group || "None")}</div></div>
                        <div class="kv-box"><div class="kv-k">Policy Evaluated</div><div class="kv-v">${esc(d.evaluated_policy)}</div></div>
                        <div class="kv-box"><div class="kv-k">Assessment</div><div class="kv-v">${policyBadge(d.security_assessment)}</div></div>
                   </div>`
                : `<div class="alert-error">
                        <strong>Connection failed · Group support unknown</strong><br>
                        No TLS connection established to <code>${esc(host)}:${esc(port)}</code> across any probe. Because no ServerHello was received, server group support could not be determined.
                   </div>`;

            const rows = probes.map(([pid, p]) => `
                <tr>
                    <td><strong>${esc(pid)}</strong><div class="muted-note">${esc(p.description)}</div></td>
                    <td><code>${esc(p.offered_groups)}</code></td>
                    <td><span class="badge badge-cyan">Probe returned</span></td>
                    <td>${p.handshake_completed ? '<span class="badge badge-green">Connected</span>' : '<span class="badge badge-red">No TLS connection</span>'}</td>
                    <td>${p.negotiated_group ? `<code>${esc(p.negotiated_group)}</code>` : '<span class="muted-note">Unknown / None</span>'}</td>
                    <td>${p.error ? `<details><summary>${esc(compactError(p.error))}</summary><div class="code-block">${esc(p.error)}</div></details>` : '<span class="muted-note">None</span>'}</td>
                </tr>
            `).join("");

            out.innerHTML = `
                ${headerBanner}
                <p class="muted-note" style="margin-bottom:10px;"><strong>Evaluated Policy (${esc(d.evaluated_policy)}):</strong> ${esc(d.policy_reason || "")}</p>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Probe</th><th>Client Offered</th><th>Probe Result</th><th>Handshake Outcome</th><th>Selected Group</th><th>Recorded Error</th></tr></thead>
                        <tbody>${rows}</tbody>
                    </table>
                </div>
                ${renderTechDetails("scan", d, `scan_${host}_${port}.json`)}
            `;
            wireDownloadJsonButtons(out, { scan: { filename: `scan_${host}_${port}.json`, data: d } });
        } catch (err) {
            out.innerHTML = `<div class="alert-error">Scan failed: ${esc(err.message)}</div>`;
        }
    }

    // 3. HANDSHAKE ANALYSIS
    async function loadHandshakeTab() {
        const sel = document.getElementById("handshake-run-select");
        try {
            await loadAllExperiments();
        } catch (err) {
            document.getElementById("handshake-story").innerHTML =
                `<div class="alert-error">Failed to load runs: ${esc(err.message)}</div>`;
            return;
        }
        sel.innerHTML = "";
        if (!state.allExperiments.length) {
            sel.innerHTML = `<option value="">No recorded runs available</option>`;
            document.getElementById("handshake-story").innerHTML = `<div class="empty-state">No recorded runs found. Run an experiment first.</div>`;
            return;
        }
        state.allExperiments.forEach(e => {
            const opt = document.createElement("option");
            opt.value = e.experiment_id;
            opt.textContent = `${e.experiment_id} (${e.scenario_id} · ${e.negotiated_group || "No group"})`;
            sel.appendChild(opt);
        });
        const targetId = state.selectedExperimentId || state.allExperiments[0].experiment_id;
        sel.value = targetId;
        await renderHandshakeDetails(targetId);
    }

    async function viewExperiment(expId) {
        state.selectedExperimentId = expId;
        switchTab("handshake");
    }

    async function renderHandshakeDetails(expId) {
        const container = document.getElementById("handshake-story");
        if (!expId) return;
        container.innerHTML = `<div class="muted-note">Loading ${esc(expId)}...</div>`;
        try {
            const res = await fetch(`/api/experiments/${encodeURIComponent(expId)}`);
            const d = await res.json();
            if (d.error || !d.experiment) {
                container.innerHTML = `<div class="alert-error">${esc(d.error || "Experiment not found")}</div>`;
                return;
            }
            const exp = d.experiment;
            const md = exp.metadata || {};
            const hs = exp.handshake || {};
            const selectedGroup = hs.negotiated_group && hs.negotiated_group !== "<NULL>" ? hs.negotiated_group : null;
            const an = exp.analysis || {};
            const cert = hs.peer_certificate || null;
            const diag = hs.diagnostic_details || {};

            const steps = [
                {
                    title: "1. ClientHello (Client → Server)",
                    evidence: (hs.offered_groups || []).length || hs.client_hello_size_bytes != null ? "Saved summary fields" : "Not recorded",
                    fields: {
                        "Offered Groups": (hs.offered_groups || []).join(", ") || "Not recorded",
                        "ClientHello Size": hs.client_hello_size_bytes != null
                            ? `${hs.client_hello_size_bytes} bytes (measured)`
                            : diag.bytes_written != null
                                ? `Not measured; OpenSSL total bytes written: ${diag.bytes_written} bytes`
                                : "Not measured",
                        "Key Shares": (hs.offered_key_shares || []).join(", ") || "Not recorded",
                        "Target": `${md.target_host || "N/A"}:${md.target_port || "N/A"}`,
                    }
                },
                {
                    title: "2. ServerHello / Group Selection (Server → Client)",
                    evidence: selectedGroup || hs.cipher_suite ? "Selection summary observed" : "Not observed",
                    fields: {
                        "Handshake Completed": hs.handshake_completed ? "Yes" : "No",
                        "Selected Group": selectedGroup || "None recorded",
                        "Cipher Suite": hs.cipher_suite || "None",
                        "HelloRetryRequest": hs.hello_retry_request_observed ? `Yes (retries: ${hs.retry_count || 0})` : "No",
                    }
                },
                {
                    title: "3. EncryptedExtensions & Certificate (Server → Client)",
                    evidence: cert ? "Certificate metadata · no message trace" : "Illustration · no matching trace",
                    note: cert ? "Certificate fields are from the saved handshake record; packet-level message contents are not stored." : "Standard TLS 1.3 steps shown for orientation only; this run has no matching certificate trace.",
                    fields: cert ? {
                        "Subject": cert.subject || "N/A",
                        "Issuer": cert.issuer || "N/A",
                        "Valid": cert.is_valid ? "Yes" : "No",
                        "Expired": cert.is_expired ? "Yes" : "No",
                        "Public Key": cert.public_key_type ? `${cert.public_key_type}${cert.public_key_bits ? ` (${cert.public_key_bits} bits)` : ""}` : "Not recorded",
                        "Signature Algorithm": cert.signature_algorithm || "Not recorded",
                        "SHA-256 Fingerprint": cert.sha256_fingerprint || "Not recorded",
                    } : { "Standard TLS 1.3 Step": "Server Certificate & CertificateVerify (no trace captured for this step)" }
                },
                {
                    title: "4. Finished & Transcript Authentication (Both Peers)",
                    evidence: hs.handshake_completed || hs.error_message ? "Outcome recorded · no Finished trace" : "Illustration · no matching trace",
                    note: "The result records completion or an error, not a captured TLS Finished message.",
                    fields: {
                        "TLS Version": hs.tls_version || "N/A",
                        "Recorded Alert / Error": compactError(hs.error_message),
                        "Total Process Time": hs.latency_ms != null ? `${hs.latency_ms} ms` : "N/A",
                        "TLS Trace Interval": hs.tls_handshake_ms != null ? `${hs.tls_handshake_ms} ms` : "Not measured",
                    },
                    fullError: hs.error_message || null
                },
                {
                    title: "5. Policy & Fallback Evaluation (TLS Analyzer)",
                    evidence: an.policy_assessment ? "Analysis recorded" : "Not recorded",
                    fields: {
                        "Configured Policy": md.security_policy || "UNKNOWN",
                        "Policy Assessment": an.policy_assessment || "UNKNOWN",
                        "Fallback Classification": an.fallback_classification || "UNKNOWN",
                        "Tamper Proxy Stats": an.tamper_proxy_stats ? JSON.stringify(an.tamper_proxy_stats) : "None",
                    }
                }
            ];

            container.innerHTML = `
                <div class="kv-grid">
                    <div class="kv-box"><div class="kv-k">Run ID</div><div class="kv-v">${esc(md.experiment_id || expId)}</div></div>
                    <div class="kv-box"><div class="kv-k">Handshake</div><div class="kv-v">${hs.handshake_completed ? '<span class="badge badge-green">Completed</span>' : '<span class="badge badge-red">Failed</span>'}</div></div>
                    <div class="kv-box"><div class="kv-k">Selected Group</div><div class="kv-v">${esc(selectedGroup || "None recorded")}${!hs.handshake_completed && selectedGroup ? '<div class="muted-note">Observed before handshake failure; not a completed handshake.</div>' : ""}</div></div>
                    <div class="kv-box"><div class="kv-k">Policy Result</div><div class="kv-v">${policyBadge(an.policy_assessment)}</div></div>
                    <div class="kv-box"><div class="kv-k">Fallback Status</div><div class="kv-v">${esc(an.fallback_classification || "UNKNOWN")}</div></div>
                </div>
                ${hs.error_message ? `<div class="alert-error"><strong>Alert / Failure:</strong> ${esc(compactError(hs.error_message))}<details><summary>Full recorded diagnostic</summary><div class="code-block">${esc(hs.error_message)}</div></details></div>` : ""}
                <p class="muted-note" style="margin-bottom:10px;">The sequence below is organized from saved handshake fields. A step is labeled as an illustration when no matching trace was recorded.</p>
                <div class="split-grid">
                    <div>
                        <div class="muted-note" style="margin-bottom:8px;">Select a step to inspect recorded fields:</div>
                        <div class="step-list" id="hs-step-list">
                            ${steps.map((st, idx) => `
                                <button type="button" class="step-btn ${idx === 0 ? "active" : ""}" data-hs-step="${idx}">
                                    <span>${esc(st.title)}</span>
                                    <span class="badge ${st.evidence.includes("Illustration") || st.evidence === "Not recorded" || st.evidence === "Not observed" ? "badge-muted" : "badge-cyan"}">${esc(st.evidence)}</span>
                                </button>
                            `).join("")}
                        </div>
                    </div>
                    <div>
                        <div class="panel" style="margin-bottom:0;" id="hs-step-detail"></div>
                    </div>
                </div>
                ${renderTechDetails("hs", exp, `${expId}_details.json`)}
            `;

            const renderStep = (idx) => {
                const st = steps[idx];
                const detail = document.getElementById("hs-step-detail");
                detail.innerHTML = `
                    <div class="panel-title" style="margin-bottom:8px;">${esc(st.title)}</div>
                    ${st.note ? `<p class="muted-note" style="margin-bottom:8px;">${esc(st.note)}</p>` : ""}
                    <div class="kv-grid">
                        ${Object.entries(st.fields).map(([k, v]) => `
                            <div class="kv-box"><div class="kv-k">${esc(k)}</div><div class="kv-v">${esc(v)}</div></div>
                        `).join("")}
                    </div>
                    ${st.fullError ? `<details class="tech-details"><summary>Full recorded alert / error</summary><div class="code-block">${esc(st.fullError)}</div></details>` : ""}
                `;
                container.querySelectorAll("[data-hs-step]").forEach(b => {
                    b.classList.toggle("active", Number(b.getAttribute("data-hs-step")) === idx);
                });
            };
            renderStep(0);
            container.querySelectorAll("[data-hs-step]").forEach(b => {
                b.addEventListener("click", () => renderStep(Number(b.getAttribute("data-hs-step"))));
            });
            wireDownloadJsonButtons(container, { hs: { filename: `${expId}_details.json`, data: exp } });
        } catch (err) {
            container.innerHTML = `<div class="alert-error">Failed to load experiment: ${esc(err.message)}</div>`;
        }
    }

    // 4. PQC ANALYSIS
    const PQC_STEPS = {
        classical: [
            { title: "1. ClientHello (X25519)", detail: "Client generates an ephemeral X25519 public key (32 bytes) and offers group X25519 (0x001D)." },
            { title: "2. ServerHello (X25519)", detail: "Server responds with its 32-byte X25519 key share." },
            { title: "3. ECDH Shared Secret", detail: "Both endpoints compute Z = X25519(sk, pk) -> 32-byte shared secret." },
            { title: "4. TLS 1.3 Key Schedule", detail: "HKDF-Extract/Expand derives handshake & traffic keys solely from X25519." },
        ],
        hybrid: [
            { title: "1. ClientHello (X25519MLKEM768 · 0x11EC)", detail: "Client sends X25519 (32 B) + ML-KEM-768 encapsulation key (1,184 B) = 1,216 B key share (RFC 10024, Section 7.1)." },
            { title: "2. ServerHello (X25519MLKEM768 · 0x11EC)", detail: "Server returns X25519 share (32 B) + ML-KEM-768 ciphertext (1,088 B) = 1,120 B." },
            { title: "3. Dual Key Agreement", detail: "Client & Server compute X25519 ECDH secret AND decapsulate/encapsulate ML-KEM-768 shared secret (32 B + 32 B)." },
            { title: "4. TLS 1.3 Key Schedule", detail: "Both secrets are concatenated into HKDF-Extract so session confidentiality holds if either primitive remains unbroken." },
        ]
    };

    function renderPqcTab() {
        const stage = document.getElementById("pqc-interactive-stage");
        const comp = document.getElementById("pqc-comparison-diagram");
        const mode = state.pqc.mode;
        const steps = PQC_STEPS[mode];
        const stepIdx = state.pqc.step % steps.length;
        const parts = {
            x25519: "X25519 contributes an ephemeral Diffie–Hellman shared secret in both modes.",
            mlkem: "ML-KEM-768 contributes a post-quantum shared secret only in Hybrid mode.",
        };
        const selectedPart = mode === "classical" ? "x25519" : (state.pqc.selectedPart || "x25519");
        state.pqc.selectedPart = selectedPart;

        document.getElementById("pqc-mode-classical").classList.toggle("btn-primary", mode === "classical");
        document.getElementById("pqc-mode-hybrid").classList.toggle("btn-primary", mode === "hybrid");
        document.getElementById("pqc-play-pause").textContent = state.pqc.playing ? "Pause" : "Play";

        stage.innerHTML = `
            <svg viewBox="0 0 720 185" width="100%" style="max-height:210px; background:var(--bg-base); border:1px solid var(--border); border-radius:8px;" role="img" aria-label="Classical vs Hybrid TLS Key Exchange Diagram">
                <rect x="24" y="28" width="150" height="125" rx="8" fill="var(--bg-card)" stroke="var(--border-strong)"/>
                <text x="99" y="54" text-anchor="middle" fill="var(--text-main)" font-size="13" font-weight="700">Client</text>
                <text x="99" y="76" text-anchor="middle" fill="var(--accent-cyan)" font-size="11">X25519 (32 B)</text>
                ${mode === "hybrid" ? `<text x="99" y="96" text-anchor="middle" fill="var(--accent-green)" font-size="11">ML-KEM-768 ek (1,184 B)</text>` : ""}

                <rect x="275" y="28" width="170" height="125" rx="8" fill="var(--bg-card)" stroke="var(--accent-blue)"/>
                <text x="360" y="54" text-anchor="middle" fill="var(--text-main)" font-size="12" font-weight="700">Step ${stepIdx + 1} of 4</text>
                <text x="360" y="80" text-anchor="middle" fill="var(--accent-cyan)" font-size="11">${mode === "hybrid" ? "X25519MLKEM768 (0x11EC)" : "X25519 (0x001D)"}</text>
                <text x="360" y="106" text-anchor="middle" fill="var(--text-muted)" font-size="11">${stepIdx >= 2 ? "HKDF Key Schedule" : "Key Share Exchange"}</text>

                <rect x="546" y="28" width="150" height="125" rx="8" fill="var(--bg-card)" stroke="var(--border-strong)"/>
                <text x="621" y="54" text-anchor="middle" fill="var(--text-main)" font-size="13" font-weight="700">Server</text>
                <text x="621" y="76" text-anchor="middle" fill="var(--accent-cyan)" font-size="11">X25519 (32 B)</text>
                ${mode === "hybrid" ? `<text x="621" y="96" text-anchor="middle" fill="var(--accent-green)" font-size="11">ML-KEM-768 ct (1,088 B)</text>` : ""}

                <line x1="176" y1="88" x2="273" y2="88" stroke="${stepIdx === 0 ? "var(--accent-cyan)" : "var(--border-strong)"}" stroke-width="2.5"/>
                <line x1="447" y1="88" x2="544" y2="88" stroke="${stepIdx === 1 ? "var(--accent-green)" : "var(--border-strong)"}" stroke-width="2.5"/>
                <circle cx="${stepIdx === 0 ? 224 : stepIdx === 1 ? 496 : stepIdx === 2 ? 360 : 360}" cy="${stepIdx < 2 ? 88 : 126}" r="5" fill="var(--accent-amber)"/>
            </svg>
            <div class="pqc-component-picker" aria-label="Key exchange components">
                <button type="button" class="btn btn-sm ${selectedPart === "x25519" ? "btn-primary" : ""}" data-pqc-part="x25519" aria-pressed="${selectedPart === "x25519"}">X25519 contribution</button>
                ${mode === "hybrid" ? `<button type="button" class="btn btn-sm ${selectedPart === "mlkem" ? "btn-primary" : ""}" data-pqc-part="mlkem" aria-pressed="${selectedPart === "mlkem"}">ML-KEM-768 contribution</button>` : ""}
            </div>
            <div class="kv-box pqc-component-detail" aria-live="polite">${esc(parts[selectedPart])}</div>
            <div class="muted-note" style="margin-top:8px;">Illustrative key-exchange sequence; standard component sizes are not measurements from a saved run.</div>
            <div class="muted-note" style="margin-top:8px;"><strong>${esc(steps[stepIdx].title)}</strong> — ${esc(steps[stepIdx].detail)}</div>
            <div class="kv-grid" style="margin-top:12px;">
                ${steps.map((s, i) => `
                    <button type="button" class="kv-box" data-pqc-step="${i}" aria-pressed="${i === stepIdx}" style="text-align:left; cursor:pointer; border-color:${i === stepIdx ? "var(--accent-blue)" : "var(--border)"};">
                        <div class="kv-k">${esc(s.title)}</div>
                        <div class="muted-note" style="margin-top:4px;">${esc(s.detail)}</div>
                    </button>
                `).join("")}
            </div>
        `;
        stage.querySelectorAll("[data-pqc-step]").forEach(b => {
            b.addEventListener("click", () => {
                state.pqc.step = Number(b.getAttribute("data-pqc-step"));
                renderPqcTab();
            });
        });
        stage.querySelectorAll("[data-pqc-part]").forEach(button => {
            const selectPart = () => {
                state.pqc.selectedPart = button.getAttribute("data-pqc-part");
                stage.querySelectorAll("[data-pqc-part]").forEach(partButton => {
                    partButton.classList.toggle("btn-primary", partButton === button);
                    partButton.setAttribute("aria-pressed", String(partButton === button));
                });
                stage.querySelector(".pqc-component-detail").textContent = parts[state.pqc.selectedPart];
            };
            button.addEventListener("click", selectPart);
            button.addEventListener("mouseenter", selectPart);
            button.addEventListener("focus", selectPart);
        });

        comp.innerHTML = `
            <div class="kv-grid">
                <div class="kv-box"><div class="kv-k">Group Identifier</div><div class="kv-v">X25519MLKEM768 = 0x11EC (RFC 10024 §7.1)</div><div class="muted-note">Replaces classical-only 0x001D when both peers support hybrid KEM.</div></div>
                <div class="kv-box"><div class="kv-k">Key Share Overhead</div><div class="kv-v">32 B → 1,216 B (Client) / 1,120 B (Server)</div><div class="muted-note">Larger handshake payload; still protected against Store-Now-Decrypt-Later.</div></div>
                <div class="kv-box"><div class="kv-k">Authentication Boundary</div><div class="kv-v">Key exchange only (certificates remain classical)</div><div class="muted-note">Hybrid key exchange does not automatically make certificate signatures post-quantum.</div></div>
            </div>
        `;

        if (state.pqc.playing && !state.settings.reducedMotion && !state.pqc.timer) {
            state.pqc.timer = setInterval(() => {
                if (state.activeTab === "pqc" && state.pqc.playing && !state.settings.reducedMotion) {
                    state.pqc.step = (state.pqc.step + 1) % 4;
                    renderPqcTab();
                }
            }, 2200);
        }
    }

    // 5. DOWNGRADE & FALLBACK
    async function loadDowngradeTab() {
        try {
            await loadAllExperiments();
        } catch (err) {
            document.getElementById("downgrade-decision-map").innerHTML =
                `<div class="alert-error">Failed to load runs: ${esc(err.message)}</div>`;
            return;
        }
        const findRun = (pred) => state.allExperiments.find(pred) || null;
        const mapCases = [
            {
                id: "classical_control",
                label: "Classical Control (B1)",
                illustration: { offered: "X25519", selected: "X25519", policy: "CLASSICAL_ALLOWED", outcome: "CLASSICAL_SUCCESS" },
                explanation: "Expected classical control. The linked run fields below determine what was actually observed.",
                run: findRun(e => e.scenario_id === "B1" && e.handshake_completed),
            },
            {
                id: "hybrid_success",
                label: "Hybrid Success (B2 / C1)",
                illustration: { offered: "X25519MLKEM768:X25519", selected: "X25519MLKEM768", policy: "HYBRID_REQUIRED", outcome: "HYBRID_SUCCESS" },
                explanation: "Expected hybrid control. The linked run fields below determine what was actually observed.",
                run: findRun(e => (e.scenario_id === "B2" || e.scenario_id === "C1") && e.outcome === "HYBRID_SUCCESS"),
            },
            {
                id: "classical_fallback",
                label: "Classical Fallback (B3 / C2)",
                illustration: { offered: "X25519MLKEM768:X25519", selected: "X25519", policy: "HYBRID_PREFERRED or HYBRID_REQUIRED", outcome: "PERMITTED_FALLBACK or POLICY_VIOLATION" },
                explanation: "A classical selection can meet a preferred policy or violate a strict hybrid requirement. Cause is shown only when recorded in evidence.",
                run: findRun(e => e.scenario_id === "C2" || e.scenario_id === "B3"),
            },
            {
                id: "strict_rejection",
                label: "Strict Rejection (B5 / C6)",
                illustration: { offered: "X25519MLKEM768", selected: "No group selected", policy: "HYBRID_REQUIRED", outcome: "FAIL_CLOSED" },
                explanation: "Expected strict rejection. The linked run’s error and policy fields are the supporting evidence.",
                run: findRun(e => e.scenario_id === "B5" || e.scenario_id === "C6"),
            },
            {
                id: "recorded_alteration",
                label: "Recorded Handshake Alteration (C4)",
                illustration: { offered: "X25519MLKEM768:X25519", selected: "No completed handshake", policy: "HYBRID_REQUIRED", outcome: "DOWNGRADE_REJECTED" },
                explanation: "Use the saved C4 analysis and handshake error to verify whether alteration and rejection were actually recorded.",
                run: findRun(e => e.scenario_id === "C4"),
            },
        ];

        const mapEl = document.getElementById("downgrade-decision-map");
        const renderCase = async (idx) => {
            const requestId = ++state.downgradeSelectionRequest;
            const c = mapCases[idx];
            let evidence = null;
            if (c.run) {
                try {
                    const response = await fetch(`/api/experiments/${encodeURIComponent(c.run.experiment_id)}`);
                    const data = await response.json();
                    if (response.ok && data.experiment) evidence = data.experiment;
                } catch {
                    evidence = null;
                }
            }
            if (requestId !== state.downgradeSelectionRequest) return;
            const md = evidence?.metadata || {};
            const hs = evidence?.handshake || {};
            const analysis = evidence?.analysis || {};
            const offered = (hs.offered_groups || c.run?.offered_groups || []).join(" : ") || c.illustration.offered;
            const selected = hs.negotiated_group && hs.negotiated_group !== "<NULL>" ? hs.negotiated_group : c.illustration.selected;
            const policy = md.security_policy || c.run?.security_policy || c.illustration.policy;
            const outcome = c.run?.outcome || c.illustration.outcome;
            const recordedEvidence = [
                hs.error_message ? `Recorded error: ${hs.error_message}` : "",
                analysis.fallback_classification ? `Recorded classification: ${analysis.fallback_classification}` : "",
                (analysis.findings || []).map(f => `${f.title || f.category}: ${f.description || ""}`).join("\n"),
                analysis.tamper_proxy_stats ? `Recorded alteration counters: ${JSON.stringify(analysis.tamper_proxy_stats)}` : "",
            ].filter(Boolean).join("\n\n");
            mapEl.innerHTML = `
                <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:14px;">
                    ${mapCases.map((item, i) => `
                        <button type="button" class="btn ${i === idx ? "btn-primary" : ""}" data-dm-idx="${i}">${esc(item.label)}</button>
                    `).join("")}
                </div>
                <div class="kv-grid">
                    <div class="kv-box"><div class="kv-k">Offered</div><div class="kv-v"><code>${esc(offered)}</code></div></div>
                    <div class="kv-box"><div class="kv-k">Selected</div><div class="kv-v"><code>${esc(selected)}</code>${c.run && !hs.handshake_completed && hs.negotiated_group ? '<div class="muted-note">Observed before handshake failure; not a completed handshake.</div>' : ""}</div></div>
                    <div class="kv-box"><div class="kv-k">Policy</div><div class="kv-v">${esc(policy)}</div></div>
                    <div class="kv-box"><div class="kv-k">Outcome</div><div class="kv-v">${esc(outcome)}</div></div>
                </div>
                <p class="muted-note" style="margin-bottom:10px;">${esc(c.explanation)}</p>
                ${c.run ? `<details class="tech-details"><summary>Recorded evidence · ${esc(c.run.experiment_id)}</summary><div class="code-block">${esc(recordedEvidence || "No error, finding, or alteration detail was recorded for this run.")}</div></details><button type="button" class="btn btn-sm" id="dm-open-run">Inspect Linked Run (${esc(c.run.experiment_id)})</button>` : `<span class="badge badge-muted">Illustration (no saved run matching this case)</span>`}
            `;
            mapEl.querySelectorAll("[data-dm-idx]").forEach(b => {
                b.addEventListener("click", () => renderCase(Number(b.getAttribute("data-dm-idx"))));
            });
            const openBtn = document.getElementById("dm-open-run");
            if (openBtn && c.run) openBtn.addEventListener("click", () => viewExperiment(c.run.experiment_id));
        };
        renderCase(0);

        const fbEl = document.getElementById("fallback-events-container");
        try {
            const res = await fetch("/api/fallback-events");
            const data = await res.json();
            const events = data.fallback_events || [];
            if (!events.length) {
                fbEl.innerHTML = `<div class="empty-state">No fallback events recorded in SQLite.</div>`;
                return;
            }
            fbEl.innerHTML = `
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Timestamp</th><th>Run ID</th><th>Policy</th><th>Expected</th><th>Actual</th><th>Classification</th><th>Severity</th></tr></thead>
                        <tbody>
                            ${events.map(ev => `
                                <tr class="clickable-row" data-fb-run="${esc(ev.experiment_id)}">
                                    <td>${esc(fmtTs(ev.timestamp))}</td>
                                    <td><strong>${esc(ev.experiment_id)}</strong></td>
                                    <td>${esc(ev.policy)}</td>
                                    <td><code>${esc(ev.expected_group || "N/A")}</code></td>
                                    <td><code>${esc(ev.actual_group || "None")}</code></td>
                                    <td>${esc(ev.classification)}</td>
                                    <td><span class="badge ${ev.severity === "HIGH" ? "badge-red" : "badge-amber"}">${esc(ev.severity)}</span></td>
                                </tr>
                            `).join("")}
                        </tbody>
                    </table>
                </div>
            `;
            fbEl.querySelectorAll("[data-fb-run]").forEach(r => {
                r.addEventListener("click", () => viewExperiment(r.getAttribute("data-fb-run")));
            });
        } catch (err) {
            fbEl.innerHTML = `<div class="alert-error">${esc(err.message)}</div>`;
        }
    }

    // 6. PERFORMANCE
    async function loadPerformanceTab() {
        const src = document.getElementById("perf-source-filter").value;
        const runId = document.getElementById("perf-run-filter").value;
        const p = new URLSearchParams();
        if (src) p.set("source", src);
        if (runId) p.set("run_id", runId);

        const out = document.getElementById("performance-content");
        try {
            const res = await fetch("/api/performance" + (p.toString() ? "?" + p.toString() : ""));
            const d = await res.json();
            const runSel = document.getElementById("perf-run-filter");
            if (runSel.options.length <= 1 && (d.runs || []).length) {
                (d.runs || []).forEach(r => {
                    const opt = document.createElement("option");
                    opt.value = r.experiment_id;
                    opt.textContent = `${r.experiment_id} (${r.scenario_id})`;
                    runSel.appendChild(opt);
                });
            }

            if (!d.total_runs) {
                out.innerHTML = `<div class="empty-state">No measured performance runs match the selected filters.</div>`;
                return;
            }
            const c = d.classical || {};
            const h = d.hybrid || {};
            const fmtVal = (v, unit) => (v == null ? "Not measured" : `${v} ${unit}`);

            out.innerHTML = `
                <div class="metrics-grid">
                    <div class="metric-card">
                        <div class="metric-label">Classical Mean Total Process Time</div>
                        <div class="metric-val">${fmtVal(c.total_process_ms_mean, "ms")}</div>
                        <div class="metric-sub">n=${c.total_process_sample_count || 0} measured samples; includes OpenSSL startup</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-label">Hybrid Mean Total Process Time</div>
                        <div class="metric-val" style="color:var(--accent-cyan);">${fmtVal(h.total_process_ms_mean, "ms")}</div>
                        <div class="metric-sub">n=${h.total_process_sample_count || 0} measured samples; includes OpenSSL startup</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-label">Classical TLS Trace Interval</div>
                        <div class="metric-val">${fmtVal(c.tls_trace_ms_mean, "ms")}</div>
                        <div class="metric-sub">n=${c.tls_trace_sample_count || 0} traced</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-label">Hybrid TLS Trace Interval</div>
                        <div class="metric-val" style="color:var(--accent-cyan);">${fmtVal(h.tls_trace_ms_mean, "ms")}</div>
                        <div class="metric-sub">n=${h.tls_trace_sample_count || 0} traced</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-label">Classical ClientHello Size</div>
                        <div class="metric-val">${fmtVal(c.client_hello_bytes_mean, "B")}</div>
                        <div class="metric-sub">Directly measured field; n=${c.client_hello_sample_count || 0}</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-label">Hybrid ClientHello Size</div>
                        <div class="metric-val" style="color:var(--accent-cyan);">${fmtVal(h.client_hello_bytes_mean, "B")}</div>
                        <div class="metric-sub">Directly measured field; n=${h.client_hello_sample_count || 0}</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-label">Classical OpenSSL I/O Totals</div>
                        <div class="metric-val">${c.bytes_written_mean != null ? `${c.bytes_written_mean} / ${c.bytes_read_mean ?? "N/A"} B` : "Not measured"}</div>
                        <div class="metric-sub">Total bytes written / read; n=${c.bytes_written_sample_count || 0} / ${c.bytes_read_sample_count || 0}</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-label">Hybrid OpenSSL I/O Totals</div>
                        <div class="metric-val" style="color:var(--accent-cyan);">${h.bytes_written_mean != null ? `${h.bytes_written_mean} / ${h.bytes_read_mean ?? "N/A"} B` : "Not measured"}</div>
                        <div class="metric-sub">Total bytes written / read; n=${h.bytes_written_sample_count || 0} / ${h.bytes_read_sample_count || 0}</div>
                    </div>
                </div>
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Run ID</th><th>Source</th><th>Group</th><th>Total Process (ms)</th><th>TLS Trace (ms)</th><th>ClientHello (B)</th><th>ServerHello (B)</th><th>OpenSSL Total Written / Read (B)</th><th>Samples</th></tr></thead>
                        <tbody>
                            ${(d.runs || []).map(r => `
                                <tr class="clickable-row" data-perf-run="${esc(r.experiment_id)}">
                                    <td><strong>${esc(r.experiment_id)}</strong></td>
                                    <td>${esc(r.source)}</td>
                                    <td>${esc(r.negotiated_group || "None")}</td>
                                    <td>${r.total_process_ms != null ? r.total_process_ms : "N/A"}</td>
                                    <td>${r.tls_trace_ms != null ? r.tls_trace_ms : "Not measured"}</td>
                                    <td>${r.client_hello_size_bytes != null ? r.client_hello_size_bytes : "Not isolated"}</td>
                                    <td>${r.server_hello_size_bytes != null ? r.server_hello_size_bytes : "Not isolated"}</td>
                                    <td>${r.bytes_written != null ? `${r.bytes_written} / ${r.bytes_read ?? "N/A"} (total I/O)` : "Not recorded"}</td>
                                    <td>${r.sample_count || 0}</td>
                                </tr>
                            `).join("")}
                        </tbody>
                    </table>
                </div>
            `;
            out.querySelectorAll("[data-perf-run]").forEach(r => {
                r.addEventListener("click", () => viewExperiment(r.getAttribute("data-perf-run")));
            });
        } catch (err) {
            out.innerHTML = `<div class="alert-error">${esc(err.message)}</div>`;
        }
    }

    // 7. IMPLEMENTATIONS
    async function loadImplementationsTab() {
        const el = document.getElementById("implementations-container");
        try {
            const res = await fetch("/api/implementations");
            const data = await res.json();
            const impls = data.implementations || [];
            el.innerHTML = `
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Implementation</th><th>Detected</th><th>Capability Reported</th><th>Experiment Recorded</th><th>Version &amp; Details</th><th>Measured Outcome</th></tr></thead>
                        <tbody>
                            ${impls.map(im => `
                                <tr>
                                    <td><strong>${esc(im.name)}</strong></td>
                                    <td>${im.detected ? '<span class="badge badge-green">Detected</span>' : '<span class="badge badge-muted">Not detected</span>'}</td>
                                    <td>${im.capability_reported ? `<span class="badge ${im.supports_pqc_hybrid ? "badge-cyan" : "badge-amber"}">${im.supports_pqc_hybrid ? "Hybrid reported" : "Hybrid not reported"}</span><div class="muted-note">${esc(im.capability_source || "Local capability check")}</div>` : '<span class="badge badge-muted">Not reported</span>'}</td>
                                    <td>${im.experiment_recorded ? `<span class="badge badge-green">Yes (${im.recorded_experiment_count})</span>` : '<span class="badge badge-muted">None</span>'}</td>
                                    <td><div>${esc(im.version)}</div><div class="muted-note">${esc(im.details)}</div></td>
                                    <td>${im.last_outcome ? `${outcomeBadge(im.last_outcome.outcome)}<div class="muted-note">${esc(im.last_outcome.experiment_id)}</div><button type="button" class="btn btn-sm" data-impl-run="${esc(im.last_outcome.experiment_id)}">Inspect Run</button>` : '<span class="muted-note">No measured evidence</span>'}</td>
                                </tr>
                            `).join("")}
                        </tbody>
                    </table>
                </div>
            `;
            el.querySelectorAll("[data-impl-run]").forEach(btn => {
                btn.addEventListener("click", () => viewExperiment(btn.getAttribute("data-impl-run")));
            });
        } catch (err) {
            el.innerHTML = `<div class="alert-error">${esc(err.message)}</div>`;
        }
    }

    // 8. EXPERIMENT SCENARIOS
    async function loadScenariosTab() {
        const el = document.getElementById("scenarios-container");
        if (!state.scenarios.length) {
            const res = await fetch("/api/scenarios");
            state.scenarios = (await res.json()).scenarios || [];
        }
        el.innerHTML = `
            <div class="table-wrap" style="margin-bottom:16px;">
                <table>
                    <thead><tr><th>ID</th><th>Scenario</th><th>Policy</th><th>Expected Behavior &amp; Evidence</th><th>Action</th></tr></thead>
                    <tbody>
                        ${state.scenarios.map(s => `
                            <tr>
                                <td><strong>${esc(s.id)}</strong><div class="muted-note">${esc(s.suite)}</div></td>
                                <td><strong>${esc(s.plain_title)}</strong><div class="muted-note">${esc(s.objective)}</div></td>
                                <td><code>${esc(s.policy)}</code></td>
                                <td><div>${esc(s.expected_result || s.expected_group || "See scenario")}</div><div class="muted-note">${esc(s.evidence_to_check)}</div></td>
                                <td><button type="button" class="btn btn-primary btn-sm" data-run-scen="${esc(s.id)}">Run ${esc(s.id)}</button></td>
                            </tr>
                        `).join("")}
                    </tbody>
                </table>
            </div>
            <div id="scenario-live-panel"></div>
        `;
        el.querySelectorAll("[data-run-scen]").forEach(btn => {
            btn.addEventListener("click", () => startScenarioJob(btn.getAttribute("data-run-scen")));
        });
    }

    async function startScenarioJob(sid) {
        const panel = document.getElementById("scenario-live-panel");
        panel.innerHTML = `
            <div class="panel">
                <div class="panel-title">Running Scenario ${esc(sid)}</div>
                <div class="progress-track"><div class="progress-fill" id="scen-prog-fill" style="width:10%"></div></div>
                <div class="muted-note" id="scen-prog-msg">Starting local OpenSSL 3.5.9 endpoint...</div>
            </div>
        `;
        try {
            const res = await fetch("/api/experiments/run", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ scenario: sid, async: true }),
            });
            const d = await res.json();
            if (!d.job_id) {
                panel.innerHTML = `<div class="alert-error">${esc(d.error || "Failed to start job")}</div>`;
                return;
            }
            const poll = setInterval(async () => {
                const jr = await fetch(`/api/experiments/jobs/${encodeURIComponent(d.job_id)}`);
                const job = await jr.json();
                const fill = document.getElementById("scen-prog-fill");
                const msg = document.getElementById("scen-prog-msg");
                if (fill) fill.style.width = (job.progress || 0) + "%";
                if (msg) msg.textContent = job.message || job.stage;
                if (job.status === "SUCCESS" || job.status === "ERROR") {
                    clearInterval(poll);
                    if (job.status === "ERROR") {
                        panel.innerHTML = `<div class="alert-error">${esc(job.error)}</div>`;
                    } else {
                        state.allExperiments = [];
                        state.allExperimentsLoaded = false;
                        state.scenarioReplay.lastResult = job.result;
                        state.scenarioReplay.step = 0;
                        state.scenarioReplay.playing = !state.settings.reducedMotion;
                        renderScenarioResult(job.result, sid);
                        loadOverview();
                    }
                }
            }, 400);
        } catch (err) {
            panel.innerHTML = `<div class="alert-error">${esc(err.message)}</div>`;
        }
    }

    function renderScenarioResult(result, sid) {
        const panel = document.getElementById("scenario-live-panel");
        const md = result.metadata || {};
        const hs = result.handshake || {};
        const scenMeta = state.scenarios.find(s => s.id === sid) || {};
        const expId = md.experiment_id || "RUN";
        const selectedGroup = hs.negotiated_group && hs.negotiated_group !== "<NULL>" ? hs.negotiated_group : null;
        const replaySteps = [
            `Client offered: ${(hs.offered_groups || []).join(", ")}`,
            `Observed selected group: ${selectedGroup || "None recorded"}${!hs.handshake_completed && selectedGroup ? " (handshake later failed)" : ""}`,
            `Handshake outcome: ${hs.handshake_completed ? "Completed" : "Failed"}${hs.error_message ? ` · ${hs.error_message}` : ""}`,
            `Policy result: ${result.policy_assessment || "Not recorded"} · Fallback: ${result.fallback_classification || "Not recorded"}`,
        ];
        const st = state.scenarioReplay.step % replaySteps.length;

        panel.innerHTML = `
            <div class="panel">
                <div class="panel-header">
                    <div class="panel-title">Recorded Result Replay — ${esc(expId)}</div>
                    <div style="display:flex; gap:8px;">
                        <button type="button" class="btn btn-sm" id="btn-replay-toggle">${state.scenarioReplay.playing ? "Pause" : "Replay"}</button>
                        <button type="button" class="btn btn-sm" id="btn-scen-inspect">Inspect Evidence</button>
                    </div>
                </div>
                <div class="kv-box" style="margin-bottom:12px;">
                    <div class="kv-k">Replay Step ${st + 1} of ${replaySteps.length}</div>
                    <div class="kv-v">${esc(replaySteps[st])}</div>
                </div>
                <div class="kv-grid">
                    <div class="kv-box"><div class="kv-k">Expected</div><div class="kv-v">${esc(scenMeta.expected_group || scenMeta.expected_result || "See scenario")}</div></div>
                    <div class="kv-box"><div class="kv-k">Observed</div><div class="kv-v">Handshake ${hs.handshake_completed ? "completed" : "failed"} · Group ${esc(selectedGroup || "unknown")}</div></div>
                    <div class="kv-box"><div class="kv-k">Policy Result</div><div class="kv-v">${policyBadge(result.policy_assessment)}</div></div>
                </div>
                ${renderTechDetails("scen", result, `${expId}.json`)}
            </div>
        `;
        document.getElementById("btn-scen-inspect").addEventListener("click", () => viewExperiment(expId));
        document.getElementById("btn-replay-toggle").addEventListener("click", () => {
            state.scenarioReplay.playing = !state.scenarioReplay.playing;
            renderScenarioResult(result, sid);
        });
        wireDownloadJsonButtons(panel, { scen: { filename: `${expId}.json`, data: result } });

        if (state.scenarioReplay.timer) clearInterval(state.scenarioReplay.timer);
        if (state.scenarioReplay.playing && !state.settings.reducedMotion) {
            state.scenarioReplay.timer = setInterval(() => {
                if (!state.scenarioReplay.playing || state.settings.reducedMotion || state.activeTab !== "experiments") return;
                state.scenarioReplay.step = (state.scenarioReplay.step + 1) % replaySteps.length;
                renderScenarioResult(result, sid);
            }, 1800);
        }
    }

    // 9. EVIDENCE & INTEGRITY
    async function loadEvidenceTab(verifyNow) {
        const out = document.getElementById("evidence-verification-output");
        const cards = document.getElementById("evidence-summary-cards");
        out.innerHTML = `<div class="muted-note">${verifyNow ? "Verifying SHA-256 checksums..." : "Loading manifest index..."}</div>`;
        try {
            const res = await fetch("/api/evidence?verify=" + (verifyNow ? "1" : "0"));
            const d = await res.json();
            const manifests = d.manifests || [];
            if (!manifests.length) {
                cards.innerHTML = "";
                out.innerHTML = `<div class="empty-state">No SHA-256 manifests found.</div>`;
                return;
            }
            const verifiedCount = manifests.filter(m => m.status === "VERIFIED").length;
            const notCheckedCount = manifests.filter(m => m.status === "NOT_CHECKED").length;
            const issueCount = manifests.filter(m => m.status === "MISSING_FILES" || m.status === "MODIFIED_FILES" || m.status === "VERIFICATION_FAILED").length;
            const checkedManifests = manifests.filter(m => m.status !== "NOT_CHECKED");
            const matchedFiles = checkedManifests.reduce((sum, m) => sum + (Number(m.matched) || 0), 0);
            const missingFiles = checkedManifests.reduce((sum, m) => sum + (Number(m.missing) || 0), 0);
            const modifiedFiles = checkedManifests.reduce((sum, m) => sum + (Number(m.modified) || 0), 0);
            cards.innerHTML = `
                <div class="metrics-grid">
                    <div class="metric-card"><div class="metric-label">Total Manifests</div><div class="metric-val">${manifests.length}</div></div>
                    <div class="metric-card"><div class="metric-label">Verified</div><div class="metric-val" style="color:var(--accent-green);">${verifiedCount}</div></div>
                    <div class="metric-card"><div class="metric-label">Not Checked</div><div class="metric-val" style="color:var(--text-muted);">${notCheckedCount}</div></div>
                    <div class="metric-card"><div class="metric-label">Matched Files</div><div class="metric-val" style="color:var(--accent-green);">${matchedFiles}</div></div>
                    <div class="metric-card"><div class="metric-label">Missing Files</div><div class="metric-val" style="color:var(--accent-red);">${missingFiles}</div></div>
                    <div class="metric-card"><div class="metric-label">Modified Files</div><div class="metric-val" style="color:var(--accent-red);">${modifiedFiles}</div></div>
                    <div class="metric-card"><div class="metric-label">Manifests with Issues</div><div class="metric-val" style="color:var(--accent-red);">${issueCount}</div></div>
                </div>
            `;
            out.innerHTML = `
                <div class="table-wrap">
                    <table>
                        <thead><tr><th>Experiment / Package</th><th>Manifest</th><th>Last Check</th><th>Matched / Missing / Modified</th><th>Status</th><th>Action</th></tr></thead>
                        <tbody>
                            ${manifests.map(m => {
                                const badge = m.status === "VERIFIED" ? "badge-green"
                                    : m.status === "NOT_CHECKED" ? "badge-muted"
                                    : "badge-red";
                                const counts = m.status === "NOT_CHECKED"
                                    ? `${m.total} listed (not checked)`
                                    : `${m.matched ?? 0} / ${m.missing ?? 0} / ${m.modified ?? 0}`;
                                return `
                                    <tr>
                                        <td data-evidence-run="${esc(m.experiment_id)}"><strong>${esc(m.dir)}</strong><div class="muted-note">${esc(m.source)}</div></td>
                                        <td>
                                            <code>${esc(m.manifest_name)}</code>
                                            <details class="tech-details">
                                                <summary>View manifest (${m.details?.length || 0} entries)</summary>
                                                <div class="table-wrap">
                                                    <table>
                                                        <thead><tr><th>File</th><th>Expected SHA-256</th><th>Actual SHA-256</th><th>Status</th></tr></thead>
                                                        <tbody>${(m.details || []).map(entry => `
                                                            <tr>
                                                                <td><code>${esc(entry.file || "")}</code></td>
                                                                <td><code>${esc(entry.expected || "Not recorded")}</code></td>
                                                                <td><code>${esc(entry.actual || "Not checked")}</code></td>
                                                                <td>${esc(entry.status || "Unknown")}</td>
                                                            </tr>
                                                        `).join("")}</tbody>
                                                    </table>
                                                </div>
                                            </details>
                                        </td>
                                        <td>${esc(fmtTs(m.last_checked_utc || "Not checked"))}</td>
                                        <td>${esc(counts)}</td>
                                        <td><span class="badge ${badge}">${esc(m.status)}</span></td>
                                        <td>
                                            ${m.experiment_id && !String(m.experiment_id).startsWith("HIST-") ? `<button type="button" class="btn btn-sm" data-evidence-open="${esc(m.experiment_id)}">Inspect Run</button>` : ""}
                                            <button type="button" class="btn btn-sm" data-verify-one="${esc(m.manifest)}">Verify</button>
                                        </td>
                                    </tr>
                                `;
                            }).join("")}
                        </tbody>
                    </table>
                </div>
            `;
            if (state.selectedEvidenceRun) {
            const match = out.querySelector(`[data-evidence-run="${CSS.escape(state.selectedEvidenceRun)}"]`);
            if (match) {
                match.closest("tr").classList.add("evidence-selected");
                match.scrollIntoView({ block: "center", behavior: state.settings.reducedMotion ? "auto" : "smooth" });
            }
            }
            out.querySelectorAll("[data-evidence-open]").forEach(btn => {
            btn.addEventListener("click", () => viewExperiment(btn.getAttribute("data-evidence-open")));
            });
            out.querySelectorAll("[data-verify-one]").forEach(btn => {
                btn.addEventListener("click", async () => {
                const verifyResponse = await fetch("/api/evidence/verify", {
                        method: "POST",
                        headers: { "Content-Type": "application/json" },
                        body: JSON.stringify({ path: btn.getAttribute("data-verify-one") }),
                    });
                if (!verifyResponse.ok) {
                    const error = await verifyResponse.json();
                    out.insertAdjacentHTML("afterbegin", `<div class="alert-error">${esc(error.error || "Evidence verification failed.")}</div>`);
                    return;
                }
                    loadEvidenceTab(false);
                });
            });
        } catch (err) {
            out.innerHTML = `<div class="alert-error">${esc(err.message)}</div>`;
        }
    }

    // 10. REPORTS GENERATOR
    async function loadReportsTab() {
        const el = document.getElementById("reports-container");
        try {
            await loadAllExperiments();
        } catch (err) {
            el.innerHTML = `<div class="alert-error">Failed to load eligible runs: ${esc(err.message)}</div>`;
            return;
        }
        if (!state.allExperiments.length) {
            el.innerHTML = `<div class="empty-state">No eligible experiment runs available. Run an experiment or import results before exporting.</div>`;
            return;
        }
        el.innerHTML = `
            <div class="form-row">
                <div class="form-group">
                    <label for="rep-fmt">Export Format</label>
                    <select class="form-control" id="rep-fmt">
                        <option value="json">JSON Structured Data</option>
                        <option value="csv">CSV Measurement Series</option>
                        <option value="html">HTML Research Report</option>
                        <option value="print">Print / Save as PDF (Browser Print)</option>
                    </select>
                </div>
                <div class="form-group">
                    <label>Selection</label>
                    <div style="display:flex; gap:8px;">
                        <button type="button" class="btn btn-sm" id="rep-sel-all">Select All</button>
                        <button type="button" class="btn btn-sm" id="rep-sel-none">Clear Selection</button>
                    </div>
                </div>
            </div>
            <div class="table-wrap" style="max-height:240px; overflow-y:auto; margin-bottom:14px;">
                <table>
                    <thead><tr><th>Include</th><th>Run ID</th><th>Scenario</th><th>Group</th><th>Outcome</th></tr></thead>
                    <tbody>
                        ${state.allExperiments.map((e, i) => `
                            <tr>
                                <td><input type="checkbox" class="rep-cb" value="${esc(e.experiment_id)}" ${i < 10 ? "checked" : ""}></td>
                                <td><strong>${esc(e.experiment_id)}</strong></td>
                                <td>${esc(e.scenario_id)}</td>
                                <td>${esc(e.negotiated_group || "None")}</td>
                                <td>${outcomeBadge(e.outcome)}</td>
                            </tr>
                        `).join("")}
                    </tbody>
                </table>
            </div>
            <div id="rep-validation-msg" class="muted-note" style="margin-bottom:10px;"></div>
            <div style="display:flex; gap:10px; flex-wrap:wrap;">
                <button type="button" class="btn" id="btn-rep-preview">Preview &amp; Check Sensitive Fields</button>
                <button type="button" class="btn btn-primary" id="btn-rep-download">Download Report</button>
            </div>
        `;

        const getSelectedIds = () => Array.from(el.querySelectorAll(".rep-cb:checked")).map(c => c.value);
        const updateBtnState = () => {
            const ids = getSelectedIds();
            const disabled = ids.length === 0;
            document.getElementById("btn-rep-preview").disabled = disabled;
            document.getElementById("btn-rep-download").disabled = disabled;
            document.getElementById("rep-validation-msg").textContent = disabled
                ? "Select at least one run above to enable preview and export."
                : `${ids.length} run(s) selected for export.`;
        };
        el.querySelectorAll(".rep-cb").forEach(cb => cb.addEventListener("change", updateBtnState));
        document.getElementById("rep-sel-all").addEventListener("click", () => {
            el.querySelectorAll(".rep-cb").forEach(cb => { cb.checked = true; });
            updateBtnState();
        });
        document.getElementById("rep-sel-none").addEventListener("click", () => {
            el.querySelectorAll(".rep-cb").forEach(cb => { cb.checked = false; });
            updateBtnState();
        });
        updateBtnState();

        const buildExport = async (fmt) => {
            const ids = getSelectedIds();
            const actualFmt = fmt === "print" ? "html" : fmt;
            const res = await fetch("/api/reports/export", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ experiment_ids: ids, format: actualFmt, researcher: state.settings.researcher }),
            });
            const data = await res.json();
            if (!res.ok) throw new Error(data.error || "Report preview failed.");
            return data;
        };

        document.getElementById("btn-rep-preview").addEventListener("click", async () => {
            try {
                const fmt = document.getElementById("rep-fmt").value;
                const data = await buildExport(fmt);
                const exposure = data.exposure_review || {};
                const exposureRows = [
                    ["Local paths", exposure.local_paths_found || []],
                    ["IP addresses", exposure.ip_addresses_found || []],
                    ["Certificate details", exposure.certificate_details_found || []],
                ];
                const exposureHtml = exposureRows.map(([label, found]) => `
                    <div class="kv-box">
                        <div class="kv-k">${esc(label)} found in source</div>
                        <div class="kv-v">${found.length ? esc(JSON.stringify(found, null, 2)) : "None found"}</div>
                    </div>
                `).join("");
                const dlg = document.getElementById("preview-dialog");
                document.getElementById("preview-dialog-title").textContent = `Export Preview (${data.filename || fmt})`;
                document.getElementById("preview-dialog-body").innerHTML = `
                    <div class="alert-error" style="border-color:var(--accent-amber); background:var(--badge-amber-bg); color:var(--badge-amber-fg);">
                        ${esc(exposure.note || "Review the selected data before sharing. Sensitive source fields are excluded from the downloadable report.")}
                    </div>
                    <div class="kv-grid">${exposureHtml}</div>
                    <div class="code-block" style="max-height:360px;">${esc(data.content || "")}</div>
                `;
                dlg.showModal();
            } catch (err) {
                document.getElementById("rep-validation-msg").innerHTML = `<span class="alert-error">${esc(err.message)}</span>`;
            }
        });

        document.getElementById("btn-rep-download").addEventListener("click", async () => {
            const fmt = document.getElementById("rep-fmt").value;
            const printWindow = fmt === "print" ? window.open("", "_blank") : null;
            try {
                if (fmt === "print") {
                    if (!printWindow) throw new Error("The browser blocked the print window. Allow pop-ups for this local dashboard and try again.");
                    const data = await buildExport("html");
                    printWindow.document.write(data.content);
                    printWindow.document.close();
                    printWindow.focus();
                    printWindow.print();
                    state.history.unshift({
                        id: "HIS-" + Date.now(),
                        filename: data.filename || "tlsanalyzer_report.html",
                        format: "Print / Save as PDF",
                        runs: data.source_run_ids || [],
                        initiated_utc: data.generated_utc || new Date().toISOString(),
                        mime: "text/html",
                        content: data.content || null,
                    });
                    saveHistory();
                    renderHistory();
                    return;
                }

                const ids = getSelectedIds();
                const response = await fetch("/api/reports/export?download=1", {
                    method: "POST",
                    headers: { "Content-Type": "application/json" },
                    body: JSON.stringify({ experiment_ids: ids, format: fmt, researcher: state.settings.researcher }),
                });
                if (!response.ok) {
                    const error = await response.json();
                    throw new Error(error.error || "Report download failed.");
                }
                const blob = await response.blob();
                const filename = (response.headers.get("Content-Disposition") || "").match(/filename="([^"]+)"/)?.[1] || `tlsanalyzer_report.${fmt}`;
                const snapshot = await blob.text();
                const initiatedUtc = response.headers.get("X-Report-Generated-UTC") || new Date().toISOString();
                const sourceRuns = (response.headers.get("X-Report-Source-Run-IDs") || ids.join(",")).split(",").filter(Boolean);
                const objectUrl = URL.createObjectURL(blob);
                const anchor = document.createElement("a");
                anchor.href = objectUrl;
                anchor.download = filename;
                document.body.appendChild(anchor);
                anchor.click();
                anchor.remove();
                setTimeout(() => URL.revokeObjectURL(objectUrl), 1000);
                state.history.unshift({
                    id: "HIS-" + Date.now(),
                    filename,
                    format: fmt.toUpperCase(),
                    runs: sourceRuns,
                    initiated_utc: initiatedUtc,
                    mime: response.headers.get("Content-Type") || "application/octet-stream",
                    content: snapshot,
                });
                saveHistory();
                renderHistory();
            } catch (err) {
                if (printWindow && !printWindow.closed) printWindow.close();
                document.getElementById("rep-validation-msg").innerHTML = `<span class="alert-error">${esc(err.message)}</span>`;
            }
        });
    }

    // 11. SETTINGS & HISTORY
    function loadSettingsTab() {
        document.getElementById("setting-theme").value = state.settings.theme;
        document.getElementById("setting-timestamp").value = state.settings.timestamp;
        document.getElementById("setting-reduced-motion").value = String(state.settings.reducedMotion);
        document.getElementById("setting-researcher").value = state.settings.researcher;
        document.getElementById("setting-institution").value = state.settings.institution;
        renderHistory();
    }

    function renderHistory() {
        const container = document.getElementById("report-history-container");
        const q = (document.getElementById("history-search").value || "").trim().toLowerCase();
        const items = state.history.filter(h =>
            !q ||
            String(h.filename).toLowerCase().includes(q) ||
            String(h.format).toLowerCase().includes(q) ||
            (h.runs || []).some(r => String(r).toLowerCase().includes(q))
        );
        if (!items.length) {
            container.innerHTML = `${state.historyWarning ? `<div class="alert-error">${esc(state.historyWarning)}</div>` : ""}<div class="empty-state">No export history recorded yet.</div>`;
            return;
        }
        container.innerHTML = `
            ${state.historyWarning ? `<div class="alert-error">${esc(state.historyWarning)}</div>` : ""}
            <div class="table-wrap">
                <table>
                    <thead><tr><th>Filename</th><th>Format</th><th>Selected Runs</th><th>Export Initiated</th><th>Actions</th></tr></thead>
                    <tbody>
                        ${items.map(h => `
                            <tr>
                                <td><strong>${esc(h.filename)}</strong></td>
                                <td><span class="badge badge-blue">${esc(h.format)}</span></td>
                                <td class="muted-note">${esc((h.runs || []).slice(0, 3).join(", "))}${(h.runs || []).length > 3 ? ` (+${h.runs.length - 3} more)` : ""}</td>
                                <td>${esc(fmtTs(h.initiated_utc))}</td>
                                <td style="display:flex; gap:6px;">
                                    <button type="button" class="btn btn-sm" data-hist-prev="${esc(h.id)}" ${h.content ? "" : "disabled"}>Preview</button>
                                    <button type="button" class="btn btn-sm" data-hist-dl="${esc(h.id)}" ${h.content ? "" : "disabled"}>Re-download</button>
                                </td>
                            </tr>
                        `).join("")}
                    </tbody>
                </table>
            </div>
        `;
        container.querySelectorAll("[data-hist-prev]").forEach(btn => {
            btn.addEventListener("click", () => {
                const item = state.history.find(x => x.id === btn.getAttribute("data-hist-prev"));
                if (!item || !item.content) return;
                const dlg = document.getElementById("preview-dialog");
                document.getElementById("preview-dialog-title").textContent = item.filename;
                document.getElementById("preview-dialog-body").innerHTML = `<div class="code-block" style="max-height:380px;">${esc(item.content)}</div>`;
                dlg.showModal();
            });
        });
        container.querySelectorAll("[data-hist-dl]").forEach(btn => {
            btn.addEventListener("click", () => {
                const item = state.history.find(x => x.id === btn.getAttribute("data-hist-dl"));
                if (item && item.content) triggerBrowserDownload(item.filename, item.mime || "text/plain", item.content);
            });
        });
    }

    // Event Wiring
    function init() {
        applySettings();

        document.querySelectorAll(".nav-link").forEach(btn => {
            btn.addEventListener("click", () => switchTab(btn.getAttribute("data-tab")));
        });

        ["filter-date", "filter-scenario", "filter-group", "filter-outcome", "filter-policy"].forEach(id => {
            document.getElementById(id).addEventListener("change", loadOverview);
        });
        document.getElementById("btn-reset-filters").addEventListener("click", () => {
            ["filter-date", "filter-scenario", "filter-group", "filter-outcome", "filter-policy"].forEach(id => {
                document.getElementById(id).value = "";
            });
            loadOverview();
        });
        document.getElementById("btn-refresh-overview").addEventListener("click", loadOverview);
        document.querySelectorAll("#overview-counters .metric-card").forEach(c => {
            c.addEventListener("click", () => {
                document.getElementById("filter-outcome").value = c.getAttribute("data-outcome-filter") || "";
                loadOverview();
            });
        });

        document.getElementById("btn-run-scan").addEventListener("click", runScan);
        document.getElementById("btn-toggle-theme").addEventListener("click", () => {
            const effectiveTheme = state.settings.theme === "system"
                ? (window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark")
                : state.settings.theme;
            state.settings.theme = effectiveTheme === "light" ? "dark" : "light";
            localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings));
            applySettings();
            const themeSelect = document.getElementById("setting-theme");
            if (themeSelect) themeSelect.value = state.settings.theme;
        });
        document.getElementById("handshake-run-select").addEventListener("change", e => {
            state.selectedExperimentId = e.target.value;
            renderHandshakeDetails(e.target.value);
        });
        document.getElementById("btn-handshake-evidence").addEventListener("click", () => {
            state.selectedEvidenceRun = state.selectedExperimentId;
            switchTab("evidence");
        });

        document.getElementById("pqc-mode-classical").addEventListener("click", () => { state.pqc.mode = "classical"; state.pqc.step = 0; renderPqcTab(); });
        document.getElementById("pqc-mode-hybrid").addEventListener("click", () => { state.pqc.mode = "hybrid"; state.pqc.step = 0; renderPqcTab(); });
        document.getElementById("pqc-step-prev").addEventListener("click", () => { state.pqc.step = (state.pqc.step + 3) % 4; renderPqcTab(); });
        document.getElementById("pqc-step-next").addEventListener("click", () => { state.pqc.step = (state.pqc.step + 1) % 4; renderPqcTab(); });
        document.getElementById("pqc-play-pause").addEventListener("click", () => { state.pqc.playing = !state.pqc.playing; renderPqcTab(); });
        document.getElementById("pqc-replay").addEventListener("click", () => { state.pqc.step = 0; state.pqc.playing = !state.settings.reducedMotion; renderPqcTab(); });

        document.getElementById("perf-source-filter").addEventListener("change", loadPerformanceTab);
        document.getElementById("perf-run-filter").addEventListener("change", loadPerformanceTab);
        document.getElementById("btn-refresh-impls").addEventListener("click", loadImplementationsTab);
        document.getElementById("btn-verify-all-evidence").addEventListener("click", () => loadEvidenceTab(true));

        document.getElementById("btn-save-settings").addEventListener("click", () => {
            state.settings = {
                theme: document.getElementById("setting-theme").value,
                timestamp: document.getElementById("setting-timestamp").value,
                reducedMotion: document.getElementById("setting-reduced-motion").value === "true",
                researcher: document.getElementById("setting-researcher").value.trim() || "Prachi Shankar Inamdar",
                institution: document.getElementById("setting-institution").value.trim() || "Presidency University, Bangalore",
            };
            localStorage.setItem(SETTINGS_KEY, JSON.stringify(state.settings));
            applySettings();
            if (state.activeTab === "overview") loadOverview();
            if (state.activeTab === "settings") renderHistory();
        });

        document.getElementById("history-search").addEventListener("input", renderHistory);
        document.getElementById("btn-clear-history").addEventListener("click", () => {
            state.history = [];
            saveHistory();
            renderHistory();
        });

        document.getElementById("btn-close-dialog").addEventListener("click", () => document.getElementById("preview-dialog").close());
        document.getElementById("btn-go-reports").addEventListener("click", () => switchTab("reports"));
        document.getElementById("btn-download-filtered-json").addEventListener("click", async () => {
            const button = document.getElementById("btn-download-filtered-json");
            button.disabled = true;
            try {
                const params = currentOverviewParams().toString();
                const response = await fetch("/api/experiments" + (params ? "?" + params : ""));
                const data = await response.json();
                if (!response.ok) throw new Error(data.error || "Failed to download the filtered run set.");
                downloadJsonObject("tlsanalyzer_filtered_experiments.json", data.experiments || []);
            } catch (err) {
                document.getElementById("overview-table-container").insertAdjacentHTML("afterbegin", `<div class="alert-error">${esc(err.message)}</div>`);
            } finally {
                button.disabled = false;
            }
        });
        document.getElementById("btn-run-doctor").addEventListener("click", async () => {
            const b = document.getElementById("doctor-banner");
            b.style.display = "block";
            b.innerHTML = `<div class="muted-note">Running environment diagnostics...</div>`;
            try {
                const res = await fetch("/api/doctor");
                const d = await res.json();
                b.innerHTML = `
                    <div class="panel-header">
                        <div class="panel-title">Environment Doctor</div>
                        <button type="button" class="btn btn-sm" id="btn-close-doc">Dismiss</button>
                    </div>
                    <div class="kv-grid">
                        <div class="kv-box"><div class="kv-k">Python</div><div class="kv-v">${esc(d.environment?.python_version || "N/A")}</div></div>
                        <div class="kv-box"><div class="kv-k">OpenSSL</div><div class="kv-v">${esc(d.openssl?.version || "Not found")}</div></div>
                        <div class="kv-box"><div class="kv-k">Hybrid PQC</div><div class="kv-v">${d.openssl?.supports_pqc_hybrid ? "Supported" : "Unavailable"}</div></div>
                    </div>
                `;
                document.getElementById("btn-close-doc").addEventListener("click", () => { b.style.display = "none"; });
            } catch (err) {
                b.innerHTML = `<div class="alert-error">${esc(err.message)}</div>`;
            }
        });

        loadOverview();
    }

    init();
})();
