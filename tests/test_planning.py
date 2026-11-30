"""
tests/test_planning.py — Tests for Phase 1: Autonomous Goal Decomposition & Planning.

Validates:
- High-level natural-language goal input ingestion.
- Autonomous goal decomposition into sub-goals, hypotheses, and milestones.
- Plan generation and sub-goal schema verification.
- Fallback planning mechanism when LLM output is malformed.
- Full LangGraph execution incorporating planning node into the report.
"""

import sys
import os
import json
import pytest
from unittest.mock import MagicMock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("OPENAI_API_KEY", "sk-mock-key-for-planning-tests")

from langchain_core.messages import AIMessage
from agent.graph import build_graph, run_investigation
from agent.nodes import plan_investigation
from agent.prompts import build_planning_prompt, build_initial_message
from agent.state import AgentState


class TestAutonomousPlanning:

    def test_planning_prompt_contains_goal_and_alert(self):
        """Planning prompt must present both the high-level goal and alert details."""
        goal = "Determine if external attacker established persistence on database server."
        alert = "Repeated failed logins followed by sudo command on host 10.0.0.5"
        prompt = build_planning_prompt(goal, alert, "HIGH")

        assert goal in prompt
        assert alert in prompt
        assert "sub_goals" in prompt
        assert "primary_hypothesis" in prompt

    def test_initial_message_incorporates_goal(self):
        """Initial message must include high-level goal section when provided."""
        goal = "Identify root cause of phishing click."
        msg = build_initial_message("User clicked link", "MEDIUM", investigation_goal=goal)
        assert goal in msg
        assert "High-Level Goal" in msg

    def test_plan_investigation_node_fallback(self):
        """When LLM returns non-JSON or fails, node falls back to heuristic decomposition."""
        mock_state: AgentState = {
            "investigation_goal": "Investigate SSH brute-force attempt",
            "alert_text": "Failed logins from 185.220.101.45",
            "alert_severity": "HIGH",
            "investigation_plan": None,
            "messages": [],
            "tool_results": [],
            "investigation_steps": [],
            "iteration_count": 0,
            "should_continue": True,
            "tool_failure_events": [],
            "simulation_config": None,
            "report_data": None,
            "final_report_json": None,
            "error": None,
        }

        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm = MagicMock()
            mock_get_llm.return_value = mock_llm
            # LLM returns plain text without JSON
            mock_llm.invoke.return_value = AIMessage(content="I am unable to format as JSON right now.")

            update = plan_investigation(mock_state)

            assert "investigation_plan" in update
            plan = update["investigation_plan"]
            assert "primary_hypothesis" in plan
            assert "sub_goals" in plan
            assert len(plan["sub_goals"]) >= 3
            # Check milestone structure
            for sg in plan["sub_goals"]:
                assert "id" in sg
                assert "description" in sg
                assert "target_tool" in sg
                assert sg["status"] == "PENDING"

            # Check that PLANNING step was recorded
            steps = update["investigation_steps"]
            assert len(steps) == 1
            assert steps[0]["action_type"] == "PLANNING"

    def test_plan_investigation_node_llm_json(self):
        """When LLM returns structured JSON plan, it parses and stores correctly."""
        mock_state: AgentState = {
            "investigation_goal": "Validate whether phishing email led to credential theft",
            "alert_text": "User jsmith visited phishing-bank-secure.xyz",
            "alert_severity": "HIGH",
            "investigation_plan": None,
            "messages": [],
            "tool_results": [],
            "investigation_steps": [],
            "iteration_count": 0,
            "should_continue": True,
            "tool_failure_events": [],
            "simulation_config": None,
            "report_data": None,
            "final_report_json": None,
            "error": None,
        }

        mock_plan = {
            "primary_hypothesis": "Spearphishing credential harvesting attack against corporate banking portal.",
            "key_iocs": ["phishing-bank-secure.xyz", "jsmith"],
            "sub_goals": [
                {
                    "id": "SG-1",
                    "description": "Inspect domain age, blocklist status, and registrar details for phishing-bank-secure.xyz",
                    "target_tool": "investigate_domain",
                    "status": "PENDING"
                },
                {
                    "id": "SG-2",
                    "description": "Audit web proxy logs for user jsmith to confirm credential submission",
                    "target_tool": "analyze_logs",
                    "status": "PENDING"
                }
            ],
            "anticipated_tools": ["investigate_domain", "analyze_logs"]
        }

        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm = MagicMock()
            mock_get_llm.return_value = mock_llm
            mock_llm.invoke.return_value = AIMessage(content=f"```json\n{json.dumps(mock_plan)}\n```")

            update = plan_investigation(mock_state)

            plan = update["investigation_plan"]
            assert plan["primary_hypothesis"] == mock_plan["primary_hypothesis"]
            assert len(plan["sub_goals"]) == 2
            assert plan["sub_goals"][0]["id"] == "SG-1"
            assert plan["sub_goals"][0]["target_tool"] == "investigate_domain"

    def test_full_graph_includes_planning_and_embeds_in_report(self):
        """End-to-end graph run must execute plan_investigation and include goal/plan in final report."""
        app = build_graph()

        # Step 0: Plan response
        resp_plan = AIMessage(content=json.dumps({
            "primary_hypothesis": "External unauthorized access attempt",
            "sub_goals": [
                {"id": "SG-1", "description": "Check IP reputation", "target_tool": "lookup_ip_reputation", "status": "PENDING"}
            ],
            "anticipated_tools": ["lookup_ip_reputation"]
        }))

        # Step 1: Initial tool selection based on plan
        resp_analyze = AIMessage(
            content="Following milestone SG-1, checking IP reputation.",
            tool_calls=[{"id": "call_1", "name": "lookup_ip_reputation", "args": {"ip_address": "185.220.101.45"}}]
        )

        # Step 2: Observe and decide done
        resp_observe = AIMessage(content="IP reputation gathered. Investigation complete.", tool_calls=[])

        # Step 3: Final report JSON
        resp_report = AIMessage(content=json.dumps({
            "alert_summary": "Attack from Tor exit node verified.",
            "overall_risk_level": "HIGH",
            "risk_score": 80,
            "potential_impact": "Host compromise",
            "overall_confidence": "HIGH",
            "confidence_rationale": "Direct IP threat feed match."
        }))

        with patch("agent.nodes._get_llm") as mock_get_llm:
            mock_llm = MagicMock()
            mock_get_llm.return_value = mock_llm
            bound = MagicMock()
            mock_llm.bind_tools.return_value = bound

            # Invocations:
            # 1. plan_investigation uses mock_llm.invoke
            # 2. analyze_alert uses bound.invoke
            # 3. observe_and_reason uses bound.invoke
            # 4. generate_report uses mock_llm.invoke
            mock_llm.invoke.side_effect = [resp_plan, resp_report]
            bound.invoke.side_effect = [resp_analyze, resp_observe]

            custom_goal = "Determine whether IP 185.220.101.45 is a malicious actor targeting internal hosts."
            final_state = run_investigation(
                alert_text="Failed logins from 185.220.101.45",
                alert_severity="HIGH",
                investigation_goal=custom_goal
            )

            # Verification
            assert final_state["investigation_goal"] == custom_goal
            assert final_state["investigation_plan"] is not None
            assert final_state["investigation_plan"]["primary_hypothesis"] == "External unauthorized access attempt"

            # Check that PLANNING step was recorded first in the trace
            steps = final_state["investigation_steps"]
            assert len(steps) >= 3
            assert steps[0]["action_type"] == "PLANNING"

            # Check that final report contains goal and plan
            report = json.loads(final_state["final_report_json"])
            assert report["investigation_goal"] == custom_goal
            assert report["investigation_plan"] is not None
            assert "sub_goals" in report["investigation_plan"]
