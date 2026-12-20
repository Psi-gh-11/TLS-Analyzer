"""CLI Experiment runner and scenario suite command."""
from analyzer.core.experiment_runner import ExperimentRunner
from analyzer.core.configuration import ConfigManager
from analyzer.utils.terminal import (
    print_banner,
    print_header,
    print_kv,
    print_table,
    badge,
    Style,
)


def run_experiment_cli(scenario_or_suite: str, target: str = None, port: int = None):
    print_banner()
    runner = ExperimentRunner()
    all_scenarios = runner.scenarios

    # Determine scenarios to run
    to_run = []
    if scenario_or_suite.upper() == "ALL":
        to_run = list(all_scenarios.keys())
    elif scenario_or_suite.lower() in ("baseline", "fallback", "downgrade", "advanced"):
        to_run = [sid for sid, sdata in all_scenarios.items() if sdata.get("suite") == scenario_or_suite.lower()]
    elif scenario_or_suite in all_scenarios:
        to_run = [scenario_or_suite]
    else:
        print(f"{Style.BRIGHT_RED}Unknown scenario or suite:{Style.RESET} {scenario_or_suite}")
        print(f"Available scenarios: {list(all_scenarios.keys())}")
        print(f"Available suites: baseline, fallback, downgrade, advanced, all")
        return

    print_header("Automated Research Experiment Runner", f"Executing {len(to_run)} scenario(s)")

    rows = []
    for sid in to_run:
        sdata = all_scenarios.get(sid, {})
        print(f"{Style.DIM}Executing scenario {sid}: {sdata.get('name')}...{Style.RESET}")
        try:
            res = runner.run_scenario(sid, target_host=target, target_port=port)
            status_b = badge(res.policy_assessment.value, "SUCCESS" if res.policy_assessment.value == "POLICY_COMPLIANT" else "DANGER")
            fb_b = badge(res.fallback_classification.value, "WARN" if "FALLBACK" in res.fallback_classification.value else "SUCCESS" if res.fallback_classification.value == "NO_FALLBACK" else "DANGER")
            rows.append([
                sid,
                sdata.get("name", ""),
                res.handshake.negotiated_group or "None",
                status_b,
                fb_b,
                f"{res.handshake.latency_ms:.1f} ms" if res.handshake.latency_ms else "N/A",
                res.metadata.experiment_id,
            ])
        except Exception as e:
            rows.append([sid, sdata.get("name", ""), "ERROR", badge("ERROR", "DANGER"), str(e)[:30], "N/A", "Failed"])

    print()
    print_table(["Scenario", "Scenario Name", "Negotiated Group", "Policy Assessment", "Fallback Status", "Latency", "Experiment ID"], rows)
    print(f"{Style.DIM}All experiment packages cryptographically signed and stored under results/{Style.RESET}\n")
