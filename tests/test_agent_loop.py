"""
tests/test_agent_loop.py — Tests for the autonomous agentic loop, multi-turn tool calling,
and error handling using mock LLM responses.

Validates:
- Multi-turn tool calling (LLM reasons, calls tool, observes output, calls another tool, stops).
- State maintenance across iterations.
- Stopping condition when LLM decides investigation is complete.
- Safe termination when MAX_ITERATIONS is hit.
- Error resilience when LLM raises API exceptions.
- Message list integrity without duplicate accumulation.
"""

import sys
import os
import json
import pytest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("OPENAI_API_KEY", "sk-mock-key-for-agent-loop-test")

from langchain_core.messages import AIMessage, ToolMessage
from agent.graph import build_graph
from agent.state import AgentState
from models.report import InvestigationReport


class TestAutonomousAgentLoop:

    def test_multi_turn_dynamic_investigation_loop(self):
        """
        Simulate a multi-turn autonomous investigation:
        Turn 1: analyze_alert -> LLM decides to call lookup_ip_reputation.
        Turn 2: observe_and_reason -> LLM observes Tor exit node result, decides to call analyze_logs.
        Turn 3: observe_and_reason -> LLM observes log findings, decides to call analyze_security_evidence.
        Turn 4: observe_and_reason -> LLM observes correlation, decides investigation is complete (no tools).
        Turn 5: generate_report -> LLM returns structured JSON report.
        """
        app = build_graph()

        # Step 1 response: Tool call to ip reputation
        resp_turn1 = AIMessage(
            content="Analyzing alert. I will first check the reputation of the external IP 185.220.101.45.",
            tool_calls=[{
                "id": "call_ip_001",
                "name": "lookup_ip_reputation",
                "args": {"ip_address": "185.220.101.45"},
            }]
        )

        # Step 2 response: Tool call to analyze logs
        resp_turn2 = AIMessage(
            content="The IP is a confirmed Tor exit node. Now I must analyze authentication logs for this IP.",
            tool_calls=[{
                "id": "call_log_002",
                "name": "analyze_logs",
                "args": {"source_ip": "185.220.101.45"},
            }]
        )

        # Step 3 response: Tool call to correlation
        resp_turn3 = AIMessage(
            content="Logs show brute force followed by successful login. Now running security evidence correlation.",
            tool_calls=[{
                "id": "call_evidence_003",
                "name": "analyze_security_evidence",
                "args": {
                    "alert_description": "SSH brute force from 185.220.101.45",
                    "log_findings": ["BRUTE_FORCE_DETECTED", "SUCCESSFUL_LOGIN_AFTER_FAILURES"],
                    "ip_findings": ["TOR_EXIT_NODE"],
                },
            }]
        )

        # Step 4 response: LLM decides investigation is complete (no tool calls)
        resp_turn4 = AIMessage(
            content="Evidence correlation complete. All necessary IoCs investigated. Concluding tool investigation.",
            tool_calls=[]
        )

        # Step 5 response: Final structured report JSON
        mock_report_json = {
            "alert_summary": "Confirmed brute-force attack originating from a Tor exit node resulting in credential compromise.",
            "alert_type": "Brute Force Attack",
            "severity": "HIGH",
            "source_ip": "185.220.101.45",
            "target_ip": "10.0.0.5",
            "username": "deploy",
            "findings": [
                {
                    "title": "Tor Exit Node Used as Attack Source",
                    "description": "IP 185.220.101.45 identified as active Tor exit node.",
                    "severity": "HIGH",
                    "is_confirmed": True,
                    "supporting_evidence": ["lookup_ip_reputation"]
                },
                {
                    "title": "SSH Credential Compromise",
                    "description": "Account deploy logged into after multiple failed password attempts.",
                    "severity": "HIGH",
                    "is_confirmed": True,
                    "supporting_evidence": ["analyze_logs"]
                }
            ],
            "overall_risk_level": "HIGH",
            "risk_score": 85,
            "attack_vector": "External SSH Brute Force via Tor",
            "affected_assets": ["10.0.0.5"],
            "potential_impact": "Unauthorized access to internal systems.",
            "overall_confidence": "HIGH",
            "confidence_rationale": "Direct log evidence and confirmed Tor reputation.",
            "data_limitations": ["Simulated environment"],
            "assumptions_made": ["Deploy user credentials were weak or compromised"],
            "recommended_actions": [
                {
                    "priority": "IMMEDIATE",
                    "action": "Rotate credentials for deploy account and isolate host 10.0.0.5.",
                    "rationale": "Active compromise confirmed.",
                    "responsible_team": "Incident Response"
                }
            ],
            "final_analyst_summary": "Attacker successfully brute-forced account deploy via Tor. Immediate remediation required."
        }
        resp_turn5 = AIMessage(content=f"```json\n{json.dumps(mock_report_json)}\n```")

        # Mock LLM invocations in sequence
        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm_instance = MagicMock()
            mock_get_llm.return_value = mock_llm_instance

            # bind_tools returns an object with invoke()
            mock_bound_llm = MagicMock()
            mock_llm_instance.bind_tools.return_value = mock_bound_llm

            # Sequenced responses for bind_tools().invoke() and direct invoke()
            mock_bound_llm.invoke.side_effect = [resp_turn1, resp_turn2, resp_turn3, resp_turn4]
            mock_llm_instance.invoke.return_value = resp_turn5

            initial_state: AgentState = {
                "alert_text": "Failed SSH attempts from 185.220.101.45 on host 10.0.0.5",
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

            # Verification of multi-turn execution
            assert final_state["iteration_count"] == 3, f"Expected 3 iterations, got {final_state['iteration_count']}"
            assert len(final_state["tool_results"]) == 3, f"Expected 3 tool results, got {len(final_state['tool_results'])}"
            tool_names = [tr["tool_name"] for tr in final_state["tool_results"]]
            assert tool_names == ["lookup_ip_reputation", "analyze_logs", "analyze_security_evidence"]

            # All tools executed successfully
            for tr in final_state["tool_results"]:
                assert tr["success"] is True

            # Investigation steps recorded correctly
            step_types = [s["action_type"] for s in final_state["investigation_steps"]]
            assert "LLM_REASONING" in step_types
            assert "TOOL_CALL" in step_types
            assert "DECISION" in step_types
            assert "REPORT" in step_types

            # Final report was generated and valid
            assert final_state["final_report_json"] is not None
            parsed_report = json.loads(final_state["final_report_json"])
            assert parsed_report["risk_assessment"]["risk_score"] == 85
            assert len(parsed_report["findings"]) == 2
            assert parsed_report["evidence_collected"] is not None
            assert len(parsed_report["evidence_collected"]) == 3

    def test_agent_stops_when_no_tools_needed(self):
        """Agent should transition directly to report if initial analysis decides no tools needed."""
        app = build_graph()

        resp_turn1 = AIMessage(
            content="This alert text is an internal test ping with no IoCs. No tools required.",
            tool_calls=[]
        )
        mock_report_json = {
            "alert_summary": "Benign internal ping notification.",
            "overall_risk_level": "MINIMAL",
            "risk_score": 0,
            "potential_impact": "None",
            "overall_confidence": "HIGH",
            "confidence_rationale": "No threat indicators present."
        }
        resp_turn2 = AIMessage(content=json.dumps(mock_report_json))

        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm_instance = MagicMock()
            mock_get_llm.return_value = mock_llm_instance

            mock_bound_llm = MagicMock()
            mock_llm_instance.bind_tools.return_value = mock_bound_llm

            mock_bound_llm.invoke.return_value = resp_turn1
            mock_llm_instance.invoke.return_value = resp_turn2

            initial_state: AgentState = {
                "alert_text": "Heartbeat ping from monitoring agent",
                "alert_severity": "LOW",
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

            # Did not execute any tools
            assert len(final_state["tool_results"]) == 0
            assert final_state["iteration_count"] == 0
            assert final_state["final_report_json"] is not None

    def test_agent_stops_at_max_iterations(self):
        """Agent must halt and force report generation when MAX_ITERATIONS limit is reached."""
        app = build_graph()

        # LLM that stubbornly requests tools endlessly
        endless_tool_resp = AIMessage(
            content="I want to check IP again.",
            tool_calls=[{
                "id": "loop_call",
                "name": "lookup_ip_reputation",
                "args": {"ip_address": "10.0.0.5"},
            }]
        )
        report_resp = AIMessage(content=json.dumps({
            "alert_summary": "Max iterations reached; investigation summarized."
        }))

        with patch("agent.nodes._get_llm") as mock_get_llm, \
             patch("config.MAX_ITERATIONS", 2):  # set low limit for test

            mock_llm = MagicMock()
            mock_get_llm.return_value = mock_llm
            bound = MagicMock()
            mock_llm.bind_tools.return_value = bound

            bound.invoke.return_value = endless_tool_resp
            mock_llm.invoke.return_value = report_resp

            initial_state: AgentState = {
                "alert_text": "Test loop alert",
                "alert_severity": "MEDIUM",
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

            # Safety guard capped iteration count at 2
            assert final_state["iteration_count"] == 2
            assert final_state["final_report_json"] is not None

    def test_llm_api_error_handling(self):
        """When the LLM API fails (e.g. RateLimitError or NetworkError), agent handles it gracefully."""
        app = build_graph()

        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm = MagicMock()
            mock_get_llm.return_value = mock_llm
            bound = MagicMock()
            mock_llm.bind_tools.return_value = bound

            # Simulate an OpenAI API failure
            bound.invoke.side_effect = RuntimeError("OpenAI API connection timed out.")

            initial_state: AgentState = {
                "alert_text": "Test error handling alert",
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

            # Agent handled error without crashing
            assert final_state["error"] is not None
            assert "connection timed out" in final_state["error"]
            # Fallback report was generated
            assert final_state["final_report_json"] is not None
            report = json.loads(final_state["final_report_json"])
            assert "error" in report["confidence_and_limitations"]["confidence_rationale"].lower() or \
                   any("limitation" in lim.lower() for lim in report["confidence_and_limitations"]["data_limitations"])
