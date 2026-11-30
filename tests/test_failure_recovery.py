"""
tests/test_failure_recovery.py — Tests for Phase 3: Failure Simulation Mode & Autonomous Recovery Tracking.

Validates:
1. Tool execution failure interceptor triggered by simulation_config.
2. Failure event creation with PENDING_RECOVERY status.
3. Max trigger limits (allowing retries to succeed).
4. Autonomous recovery classification:
   - ALTERNATIVE_TOOL_SELECTED (pivot to different tool)
   - RETRY (retrying the same tool)
   - GRACEFUL_DEGRADATION (concluding with available data)
5. FAILURE_RECOVERY step recording in the execution trace.
6. End-to-end LangGraph execution with simulated failure and report embedding.
"""

import json
import os
import sys
from unittest.mock import MagicMock, patch

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("OPENAI_API_KEY", "sk-mock-key-for-failure-tests")

from langchain_core.messages import AIMessage, HumanMessage
from agent.graph import build_graph, run_investigation
from agent.nodes import execute_tools, observe_and_reason
from agent.state import AgentState, InvestigationStepRecord, ToolResult


class TestFailureSimulationAndRecovery:

    def test_simulation_interceptor_triggers_failure(self):
        """execute_tools must intercept calls to the simulated tool and mark as error."""
        ai_msg = AIMessage(
            content="Looking up IP reputation.",
            tool_calls=[
                {"id": "call_ip_sim", "name": "lookup_ip_reputation", "args": {"ip_address": "185.220.101.45"}}
            ],
        )

        state: AgentState = {
            "investigation_goal": "Test goal",
            "alert_text": "Failed login",
            "alert_severity": "HIGH",
            "investigation_plan": None,
            "messages": [ai_msg],
            "tool_results": [],
            "investigation_steps": [],
            "iteration_count": 0,
            "should_continue": True,
            "tool_failure_events": [],
            "simulation_config": {
                "fail_tool": "lookup_ip_reputation",
                "failure_type": "TIMEOUT",
                "trigger_count": 1,
            },
            "report_data": None,
            "final_report_json": None,
            "error": None,
        }

        update = execute_tools(state)

        # Tool result should record simulated error
        assert len(update["tool_results"]) == 1
        tr = update["tool_results"][0]
        assert tr["success"] is False
        assert tr["tool_name"] == "lookup_ip_reputation"
        assert "SIMULATED_TEST_FAILURE" in tr["error"]

        # Failure event should be logged with PENDING_RECOVERY
        assert len(update["tool_failure_events"]) == 1
        fe = update["tool_failure_events"][0]
        assert fe["tool_name"] == "lookup_ip_reputation"
        assert fe["failure_type"] == "TIMEOUT"
        assert fe["recovery_status"] == "PENDING_RECOVERY"

        # TOOL_FAILURE step should be in execution trace
        steps = update["investigation_steps"]
        assert any(s["action_type"] == "TOOL_FAILURE" for s in steps)

    def test_simulation_trigger_count_permits_retry_success(self):
        """When trigger_count=1, a subsequent call (retry) to the tool should succeed."""
        ai_msg = AIMessage(
            content="Retrying IP reputation lookup.",
            tool_calls=[
                {"id": "call_ip_retry", "name": "lookup_ip_reputation", "args": {"ip_address": "185.220.101.45"}}
            ],
        )

        state: AgentState = {
            "investigation_goal": "Test goal",
            "alert_text": "Failed login",
            "alert_severity": "HIGH",
            "investigation_plan": None,
            "messages": [ai_msg],
            "tool_results": [],
            "investigation_steps": [],
            "iteration_count": 1,
            "should_continue": True,
            # Already one simulated failure recorded
            "tool_failure_events": [
                {
                    "event_id": "FAIL-1",
                    "tool_name": "lookup_ip_reputation",
                    "failure_type": "TIMEOUT",
                    "simulated": True,
                    "recovery_status": "PENDING_RECOVERY",
                }
            ],
            "simulation_config": {
                "fail_tool": "lookup_ip_reputation",
                "failure_type": "TIMEOUT",
                "trigger_count": 1,  # Only fail once
            },
            "report_data": None,
            "final_report_json": None,
            "error": None,
        }

        update = execute_tools(state)

        assert len(update["tool_results"]) == 1
        tr = update["tool_results"][0]
        # Second call should execute the actual tool successfully
        assert tr["success"] is True
        assert tr["tool_output"].get("status") == "success"

    def test_observe_and_reason_tracks_alternative_pivot(self):
        """When the LLM calls a different tool after a failure, it records ALTERNATIVE_TOOL_SELECTED."""
        state: AgentState = {
            "investigation_goal": "Test goal",
            "alert_text": "Failed login",
            "alert_severity": "HIGH",
            "investigation_plan": None,
            "messages": [],
            "tool_results": [
                {
                    "tool_name": "lookup_ip_reputation",
                    "tool_input": {"ip_address": "185.220.101.45"},
                    "tool_output": {"status": "error", "message": "SIMULATED_TEST_FAILURE: TIMEOUT"},
                    "success": False,
                    "error": "SIMULATED_TEST_FAILURE: TIMEOUT",
                }
            ],
            "investigation_steps": [],
            "iteration_count": 1,
            "should_continue": True,
            "tool_failure_events": [
                {
                    "event_id": "FAIL-1",
                    "tool_name": "lookup_ip_reputation",
                    "failure_type": "TIMEOUT",
                    "simulated": True,
                    "recovery_status": "PENDING_RECOVERY",
                }
            ],
            "simulation_config": None,
            "report_data": None,
            "final_report_json": None,
            "error": None,
        }

        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm = MagicMock()
            mock_get_llm.return_value = mock_llm
            bound = MagicMock()
            mock_llm.bind_tools.return_value = bound

            # LLM pivots to analyze_logs
            bound.invoke.return_value = AIMessage(
                content="IP lookup timed out; pivoting to host logs to inspect IP activity.",
                tool_calls=[
                    {"id": "call_log_01", "name": "analyze_logs", "args": {"source_ip": "185.220.101.45"}}
                ],
            )

            update = observe_and_reason(state)

            events = update["tool_failure_events"]
            assert len(events) == 1
            assert events[0]["recovery_status"] == "RECOVERED"
            assert events[0]["recovery_strategy"] == "ALTERNATIVE_TOOL_SELECTED"
            assert "analyze_logs" in events[0]["recovery_action"]

            # Trace should contain FAILURE_RECOVERY step
            steps = update["investigation_steps"]
            rec_step = next(s for s in steps if s["action_type"] == "FAILURE_RECOVERY")
            assert "ALTERNATIVE_TOOL_SELECTED" in rec_step["description"]

    def test_observe_and_reason_tracks_graceful_degradation(self):
        """When the LLM concludes investigation after failure, it records GRACEFUL_DEGRADATION."""
        state: AgentState = {
            "investigation_goal": "Test goal",
            "alert_text": "Failed login",
            "alert_severity": "HIGH",
            "investigation_plan": None,
            "messages": [],
            "tool_results": [],
            "investigation_steps": [],
            "iteration_count": 1,
            "should_continue": True,
            "tool_failure_events": [
                {
                    "event_id": "FAIL-1",
                    "tool_name": "investigate_domain",
                    "failure_type": "RATE_LIMIT",
                    "simulated": True,
                    "recovery_status": "PENDING_RECOVERY",
                }
            ],
            "simulation_config": None,
            "report_data": None,
            "final_report_json": None,
            "error": None,
        }

        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm = MagicMock()
            mock_get_llm.return_value = mock_llm
            bound = MagicMock()
            mock_llm.bind_tools.return_value = bound

            # LLM concludes with no tool calls
            bound.invoke.return_value = AIMessage(
                content="Domain query failed. Concluding with existing evidence.",
                tool_calls=[],
            )

            update = observe_and_reason(state)

            events = update["tool_failure_events"]
            assert events[0]["recovery_status"] == "RECOVERED"
            assert events[0]["recovery_strategy"] == "GRACEFUL_DEGRADATION"

    def test_end_to_end_graph_simulated_failure_and_recovery(self):
        """Full LangGraph execution handles simulated failure, recovers, and embeds in report."""
        app = build_graph()

        planning_plan = {
            "primary_hypothesis": "Test intrusion hypothesis",
            "key_iocs": ["185.220.101.45"],
            "sub_goals": [
                {"id": "SG-1", "description": "Check IP reputation", "target_tool": "lookup_ip_reputation", "status": "PENDING"},
                {"id": "SG-2", "description": "Analyze logs", "target_tool": "analyze_logs", "status": "PENDING"},
            ],
            "anticipated_tools": ["lookup_ip_reputation", "analyze_logs"],
        }
        resp_plan = AIMessage(content=f"```json\n{json.dumps(planning_plan)}\n```")

        # Turn 1: calls lookup_ip_reputation (will be intercepted & fail)
        resp_turn1 = AIMessage(
            content="Calling lookup_ip_reputation.",
            tool_calls=[{"id": "c1", "name": "lookup_ip_reputation", "args": {"ip_address": "185.220.101.45"}}],
        )

        # Turn 2: observes failure, pivots to analyze_logs
        resp_turn2 = AIMessage(
            content="IP lookup timed out. Pivoting to analyze_logs.",
            tool_calls=[{"id": "c2", "name": "analyze_logs", "args": {"source_ip": "185.220.101.45"}}],
        )

        # Turn 3: concludes
        resp_turn3 = AIMessage(content="Evidence gathered. Concluding.", tool_calls=[])

        # Report turn
        report_data = {
            "alert_summary": "Test alert with recovery",
            "alert_type": "Brute Force",
            "severity": "HIGH",
            "findings": [],
            "overall_risk_level": "HIGH",
            "risk_score": 80,
            "attack_vector": "SSH",
            "affected_assets": ["10.0.0.5"],
            "potential_impact": "Compromise",
            "threat_actor_assessment": "Scanner",
            "overall_confidence": "HIGH",
            "confidence_rationale": "High fidelity",
            "data_limitations": [],
            "assumptions_made": [],
            "recommended_actions": [],
            "final_analyst_summary": "Recovered from IP lookup timeout.",
        }
        resp_report = AIMessage(content=f"```json\n{json.dumps(report_data)}\n```")

        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm = MagicMock()
            mock_get_llm.return_value = mock_llm
            bound = MagicMock()
            mock_llm.bind_tools.return_value = bound

            mock_llm.invoke.side_effect = [resp_plan, resp_report]
            bound.invoke.side_effect = [resp_turn1, resp_turn2, resp_turn3]

            initial_state: AgentState = {
                "investigation_goal": "Investigate SSH intrusion",
                "alert_text": "Failed logins from 185.220.101.45",
                "alert_severity": "HIGH",
                "investigation_plan": None,
                "messages": [],
                "tool_results": [],
                "investigation_steps": [],
                "iteration_count": 0,
                "should_continue": True,
                "tool_failure_events": [],
                "simulation_config": {
                    "fail_tool": "lookup_ip_reputation",
                    "failure_type": "TIMEOUT",
                    "trigger_count": 1,
                },
                "report_data": None,
                "final_report_json": None,
                "error": None,
            }

            final_state = app.invoke(initial_state)

            # Failure event must be recorded and recovered
            events = final_state.get("tool_failure_events", [])
            assert len(events) == 1
            assert events[0]["tool_name"] == "lookup_ip_reputation"
            assert events[0]["recovery_status"] == "RECOVERED"
            assert events[0]["recovery_strategy"] == "ALTERNATIVE_TOOL_SELECTED"

            # Report must include tool_failures_and_recoveries
            assert final_state.get("final_report_json") is not None
            report = json.loads(final_state["final_report_json"])
            assert "tool_failures_and_recoveries" in report
            assert len(report["tool_failures_and_recoveries"]) == 1
            assert report["tool_failures_and_recoveries"][0]["recovery_status"] == "RECOVERED"
