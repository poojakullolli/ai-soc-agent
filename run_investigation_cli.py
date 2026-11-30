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
    parser.add_argument("--goal", "-g", type=str, default="", help="Natural language investigation goal for autonomous decomposition")
    parser.add_argument("--severity", "-s", type=str, default="HIGH", choices=["LOW", "MEDIUM", "HIGH", "CRITICAL", "UNKNOWN"])
    parser.add_argument("--json", action="store_true", help="Output only the final JSON report")
    parser.add_argument("--markdown", "-m", action="store_true", help="Output only the final Markdown report")
    parser.add_argument("--simulate-failure", action="store_true", help="Simulate a tool failure (Xiarch assessment mode)")
    parser.add_argument(
        "--fail-tool",
        type=str,
        default="lookup_ip_reputation",
        choices=["lookup_ip_reputation", "analyze_logs", "investigate_domain", "analyze_security_evidence"],
        help="Tool to fail when simulation is enabled",
    )
    parser.add_argument(
        "--failure-type",
        type=str,
        default="TIMEOUT",
        choices=["TIMEOUT", "RATE_LIMIT", "SERVICE_UNAVAILABLE", "INVALID_RESPONSE"],
        help="Type of simulated failure to inject",
    )
    parser.add_argument("--demo", action="store_true", help="Run in autonomous demonstration mode (no API key required)")
    parser.add_argument(
        "--scenario",
        type=str,
        default="ssh_brute_force",
        choices=["ssh_brute_force", "phishing", "c2_malware"],
        help="Preset scenario to run in demonstration mode",
    )
    args = parser.parse_args()

    alert_text = args.alert.strip() or DEFAULT_SAMPLE_ALERT
    severity = args.severity
    goal = args.goal.strip()

    has_real_key = bool(config.OPENAI_API_KEY and not config.OPENAI_API_KEY.startswith("sk-your"))
    if args.demo or not has_real_key:
        if not has_real_key and not args.demo:
            print("[INFO] OPENAI_API_KEY not configured. Running in Autonomous Demonstration Mode.")
            print("       (To run live against OpenAI API, set a valid key in .env or via OPENAI_API_KEY)\n")
        from demo_investigation import run_scenario

        scenario_key = args.scenario
        alert_lower = alert_text.lower()
        if "phish" in alert_lower or "bank" in alert_lower or "link" in alert_lower:
            scenario_key = "phishing"
        elif "c2" in alert_lower or "payload" in alert_lower or "curl" in alert_lower or "outbound" in alert_lower or "malicious-c2" in alert_lower:
            scenario_key = "c2_malware"

        run_scenario(
            scenario_key=scenario_key,
            simulate_failure=args.simulate_failure,
            fail_tool=args.fail_tool if args.simulate_failure else "",
            failure_type=args.failure_type,
            show_markdown=args.markdown,
        )
        return

    sim_config = {
        "fail_tool": args.fail_tool,
        "failure_type": args.failure_type,
        "trigger_count": 1,
    } if args.simulate_failure else None

    print("=" * 70)
    print("  AI SOC Alert Investigation Agent — Autonomous Run")
    print("=" * 70)
    print(f"Model       : {config.OPENAI_MODEL}")
    print(f"Severity    : {severity}")
    if goal:
        print(f"Goal        : {goal}")
    if sim_config:
        print(f"Simulation  : INJECTING {sim_config['failure_type']} on '{sim_config['fail_tool']}'")
    print(f"Alert Text  :\n{alert_text}\n")
    print("=" * 70)
    print("Starting Autonomous Investigation...\n")

    try:
        final_state = run_investigation(
            alert_text,
            severity,
            investigation_goal=goal,
            simulation_config=sim_config,
        )
    except Exception as exc:
        print(f"\n[ERROR] Investigation failed: {exc}")
        sys.exit(1)

    # If user requested only raw JSON
    if args.json:
        print(final_state.get("final_report_json", "{}"))
        return

    # If user requested only Markdown
    if args.markdown:
        print(final_state.get("final_report_markdown", ""))
        return


    # Print Autonomous Investigation Plan
    plan = final_state.get("investigation_plan")
    if plan:
        print("\n" + "=" * 70)
        print("  🎯 Autonomous Investigation Plan & Goal Decomposition")
        print("=" * 70)
        print(f"Goal        : {final_state.get('investigation_goal')}")
        print(f"Hypothesis  : {plan.get('primary_hypothesis')}")
        iocs = plan.get("key_iocs", [])
        if iocs:
            print(f"Key IoCs    : {', '.join(iocs)}")
        antic_tools = plan.get("anticipated_tools", [])
        if antic_tools:
            print(f"Tools Plan  : {', '.join(antic_tools)}")
        sub_goals = plan.get("sub_goals", [])
        if sub_goals:
            print("\nMilestones & Sub-Goals:")
            for sg in sub_goals:
                status = f"[{sg.get('status', 'PENDING')}]"
                print(f"  {status:<14} [{sg.get('id')}] {sg.get('description')} (Tool: {sg.get('target_tool')})")

    # Print investigation trace
    steps = final_state.get("investigation_steps", [])
    print("\n" + "=" * 70)
    print(f"  Investigation Execution Trace ({len(steps)} Steps Recorded)")
    print("=" * 70)
    for s in steps:
        action = s.get("action_type", "")
        num = s.get("step_number", "")
        desc = s.get("description", "")
        icon = {
            "PLANNING": "🎯",
            "TOOL_CALL": "🔧",
            "TOOL_FAILURE": "⚠️",
            "FAILURE_RECOVERY": "🛡️",
            "LLM_REASONING": "🧠",
            "DECISION": "⚖️",
            "REPORT": "📋",
        }.get(action, "•")

        if action == "PLANNING":
            print(f"\n[Step {num}] [{icon} PLANNING] Autonomous Goal Decomposition")
            print(f"  Action      : {desc}")
            print(f"  Summary     : {s.get('tool_output_summary')}")
        elif action == "TOOL_FAILURE":
            print(f"\n[Step {num}] [{icon} TOOL_FAILURE] Simulated Tool Disruption Injected")
            print(f"  Disruption  : {desc}")
            if s.get("tool_name"):
                print(f"  Failed Tool : {s.get('tool_name')}")
            if s.get("tool_output_summary"):
                print(f"  Error Detail: {s.get('tool_output_summary')}")
        elif action == "FAILURE_RECOVERY":
            print(f"\n[Step {num}] [{icon} FAILURE_RECOVERY] Autonomous Agent Recovery")
            print(f"  Resolution  : {desc}")
            if s.get("reasoning"):
                print(f"  Strategy    : {s.get('reasoning')}")
        else:
            print(f"\n[Step {num}] [{icon} {action}]")
            print(f"  Description : {desc}")
            if s.get("tool_name"):
                print(f"  Tool        : {s.get('tool_name')}")
                print(f"  Tool Input  : {s.get('tool_input')}")
            if s.get("tool_output_summary"):
                print(f"  Output      : {s.get('tool_output_summary')}")
            if s.get("reasoning"):
                print(f"  Reasoning   : {s.get('reasoning')[:300]}...")

    # Print tool failure audit if any
    failures = final_state.get("tool_failure_events", [])
    if failures:
        print("\n" + "=" * 70)
        print(f"  🛠️ Tool Failure Simulation & Autonomous Recovery Audit ({len(failures)} Event(s))")
        print("=" * 70)
        for idx, fe in enumerate(failures, 1):
            stat = fe.get("recovery_status", "UNKNOWN")
            strat = fe.get("recovery_strategy", "N/A")
            print(f"\n[DISRUPTION #{idx}] Tool: '{fe.get('tool_name')}' ({fe.get('failure_type')}) -> [{stat}] via {strat}")
            print(f"  Simulated Error  : {fe.get('error_message')}")
            print(f"  Recovery Strategy: {strat}")
            print(f"  Recovery Action  : {fe.get('recovery_action') or fe.get('recovery_details')}")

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
        if report.get("investigation_goal"):
            print(f"Goal         : {report.get('investigation_goal')}")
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
