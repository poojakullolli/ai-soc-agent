"""
run_investigation_cli.py — Command-Line Runner for the AI SOC Investigation Agent.

Allows running investigations directly from the terminal with real-time trace output:
    python run_investigation_cli.py
    python run_investigation_cli.py --alert "Multiple failed logins from 185.220.101.45" --severity HIGH
"""

import argparse
import json
import os
import sys

# Ensure project root is in sys.path
sys.path.insert(0, os.path.dirname(__file__))

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import config
from agent.graph import run_investigation

DEFAULT_SAMPLE_ALERT = (
    "Multiple failed SSH authentication attempts detected from IP 185.220.101.45. "
    "Target host: 10.0.0.5. 5 failed attempts in 10 seconds followed by a successful "
    "login as user 'deploy'. Unusual commands executed post-login."
)


def main():
    parser = argparse.ArgumentParser(description="AI SOC Alert Investigation Agent CLI")
    parser.add_argument("--alert", "-a", type=str, default="", help="Alert text to investigate")
    parser.add_argument("--severity", "-s", type=str, default="HIGH", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"])
    parser.add_argument("--json", action="store_true", help="Output only the final JSON report")
    args = parser.parse_args()

    alert_text = args.alert.strip() or DEFAULT_SAMPLE_ALERT
    severity = args.severity

    if not config.OPENAI_API_KEY:
        print("[ERROR] OPENAI_API_KEY is not set.")
        print("Please set your OpenAI API key in .env or via environment variable:")
        print("  $env:OPENAI_API_KEY = 'sk-...' (PowerShell)")
        print("  export OPENAI_API_KEY='sk-...' (Linux/macOS)")
        sys.exit(1)

    print("=" * 70)
    print("  AI SOC Alert Investigation Agent — Autonomous Run")
    print("=" * 70)
    print(f"Model       : {config.OPENAI_MODEL}")
    print(f"Severity    : {severity}")
    print(f"Alert Text  :\n{alert_text}\n")
    print("=" * 70)
    print("Starting Autonomous Investigation...\n")

    try:
        final_state = run_investigation(alert_text, severity)
    except Exception as exc:
        print(f"\n[ERROR] Investigation failed: {exc}")
        sys.exit(1)

    # If user requested only raw JSON
    if args.json:
        print(final_state.get("final_report_json", "{}"))
        return

    # Print investigation trace
    steps = final_state.get("investigation_steps", [])
    print("\n" + "=" * 70)
    print(f"  Investigation Execution Trace ({len(steps)} Steps Recorded)")
    print("=" * 70)
    for s in steps:
        action = s.get("action_type", "")
        num = s.get("step_number", "")
        desc = s.get("description", "")
        print(f"\n[Step {num}] [{action}]")
        print(f"  Description : {desc}")
        if s.get("tool_name"):
            print(f"  Tool        : {s.get('tool_name')}")
            print(f"  Tool Input  : {s.get('tool_input')}")
        if s.get("tool_output_summary"):
            print(f"  Output      : {s.get('tool_output_summary')}")
        if s.get("reasoning"):
            print(f"  Reasoning   : {s.get('reasoning')[:300]}...")

    # Print tool results
    tool_results = final_state.get("tool_results", [])
    print("\n" + "=" * 70)
    print(f"  Executed Tool Results ({len(tool_results)} Tools Executed)")
    print("=" * 70)
    for i, tr in enumerate(tool_results, 1):
        status = "SUCCESS" if tr.get("success") else "FAILED"
        print(f"\n({i}) {tr['tool_name']} [{status}]")
        print(f"    Input   : {json.dumps(tr.get('tool_input', {}))}")
        summary = tr["tool_output"].get("analysis_summary", tr["tool_output"].get("message", ""))
        print(f"    Summary : {summary}")
        findings = tr["tool_output"].get("findings", [])
        if findings:
            print("    Findings:")
            for f in findings:
                print(f"      - {f}")

    # Print report summary
    report_json_str = final_state.get("final_report_json")
    if report_json_str:
        report = json.loads(report_json_str)
        print("\n" + "=" * 70)
        print("  Final Investigation Report Summary")
        print("=" * 70)
        print(f"Report ID    : {report.get('report_id')}")
        print(f"Summary      : {report.get('alert_summary')}")
        risk = report.get("risk_assessment", {})
        print(f"Risk Level   : {risk.get('overall_risk_level')} (Score: {risk.get('risk_score')}/100)")
        print(f"Attack Vector: {risk.get('attack_vector')}")
        print(f"Impact       : {risk.get('potential_impact')}")

        findings = report.get("findings", [])
        if findings:
            print("\nFindings:")
            for f in findings:
                confirmed = "[CONFIRMED]" if f.get("is_confirmed") else "[SUSPECTED]"
                print(f"  - [{f.get('severity')}] {f.get('title')} {confirmed}")
                print(f"    {f.get('description')}")

        actions = report.get("recommended_actions", [])
        if actions:
            print("\nRecommended Actions:")
            for a in actions:
                print(f"  - [{a.get('priority')}] {a.get('action')} ({a.get('responsible_team', 'SOC')})")

        print(f"\nAnalyst Note : {report.get('final_analyst_summary')}")
        print("=" * 70)
        print("\n[SUCCESS] Autonomous investigation completed successfully.\n")


if __name__ == "__main__":
    main()
