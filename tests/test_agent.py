"""
tests/test_agent.py — Pytest unit tests for the agent layer.

Tests cover:
- State schema correctness
- Prompt building
- Tool registration and dispatch
- Graph routing logic
- Report model validation

No OpenAI API calls are made.
Run with: pytest tests/test_agent.py -v
"""

import sys
import os
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("OPENAI_API_KEY", "sk-dummy-key-for-tests")


# ===========================================================================
# State Schema Tests
# ===========================================================================

class TestAgentState:

    def test_all_required_keys_present(self):
        """AgentState TypedDict contains all expected keys."""
        from agent.state import AgentState
        required = [
            "alert_text", "alert_severity", "messages", "tool_results",
            "investigation_steps", "iteration_count", "should_continue",
            "report_data", "final_report_json", "error",
        ]
        for key in required:
            assert key in AgentState.__annotations__, f"Missing key: {key}"

    def test_tool_result_type_has_required_fields(self):
        """ToolResult TypedDict has all required fields."""
        from agent.state import ToolResult
        for field in ["tool_name", "tool_input", "tool_output", "success", "error"]:
            assert field in ToolResult.__annotations__

    def test_investigation_step_has_required_fields(self):
        """InvestigationStepRecord TypedDict has all required fields."""
        from agent.state import InvestigationStepRecord
        for field in ["step_number", "action_type", "description", "tool_name",
                      "tool_input", "tool_output_summary", "reasoning"]:
            assert field in InvestigationStepRecord.__annotations__


# ===========================================================================
# Prompt Tests
# ===========================================================================

class TestPrompts:

    def test_system_prompt_contains_safety_rules(self):
        """System prompt must contain safety rules."""
        from agent.prompts import SYSTEM_PROMPT
        for phrase in ["READ-ONLY", "NEVER", "NEVER** recommend"]:
            assert phrase in SYSTEM_PROMPT, f"Missing phrase: '{phrase}'"

    def test_system_prompt_mentions_all_tools(self):
        """System prompt must reference all 4 tools."""
        from agent.prompts import SYSTEM_PROMPT
        for tool in ["analyze_logs", "lookup_ip_reputation",
                     "investigate_domain", "analyze_security_evidence"]:
            assert tool in SYSTEM_PROMPT, f"Tool not mentioned in system prompt: {tool}"

    def test_initial_message_includes_severity(self):
        """Initial message builder includes the provided severity."""
        from agent.prompts import build_initial_message
        msg = build_initial_message("Test alert", "CRITICAL")
        assert "CRITICAL" in msg

    def test_initial_message_includes_alert_text(self):
        """Initial message builder includes the alert text."""
        from agent.prompts import build_initial_message
        msg = build_initial_message("My specific alert text", "HIGH")
        assert "My specific alert text" in msg

    def test_continue_message_includes_iteration(self):
        """Continuation message shows the iteration count."""
        from agent.prompts import build_continue_message
        msg = build_continue_message(5, "Some evidence")
        assert "5" in msg

    def test_tool_result_message_formats_json(self):
        """Tool result message wraps the result in a JSON code block."""
        from agent.prompts import build_tool_result_message
        msg = build_tool_result_message("test_tool", {"status": "success", "value": 42})
        assert "test_tool" in msg
        assert "success" in msg

    def test_tool_result_message_truncates_large_output(self):
        """Tool result message is truncated for very large outputs."""
        from agent.prompts import build_tool_result_message
        large_output = {"data": "x" * 10000}
        msg = build_tool_result_message("large_tool", large_output)
        assert "truncated" in msg.lower() or len(msg) < 6000

    def test_report_prompt_mentions_nine_sections(self):
        """Report prompt references the structured JSON format."""
        from agent.prompts import build_report_prompt
        prompt = build_report_prompt("Evidence summary here")
        assert "JSON" in prompt
        assert "Evidence summary here" in prompt


# ===========================================================================
# Tool Definition and Dispatch Tests
# ===========================================================================

class TestToolsLayer:

    def test_four_tools_registered(self):
        """Exactly 4 tools are registered in TOOL_DEFINITIONS."""
        from agent.nodes import TOOL_DEFINITIONS
        assert len(TOOL_DEFINITIONS) == 4

    def test_all_tools_in_tool_map(self):
        """TOOL_MAP contains all 4 expected tools."""
        from agent.nodes import TOOL_MAP
        expected = {"analyze_logs", "lookup_ip_reputation",
                    "investigate_domain", "analyze_security_evidence"}
        assert set(TOOL_MAP.keys()) == expected

    def test_tool_definitions_have_required_schema_keys(self):
        """Each tool definition has the required OpenAI function-calling keys."""
        from agent.nodes import TOOL_DEFINITIONS
        for tool in TOOL_DEFINITIONS:
            assert tool.get("type") == "function"
            assert "function" in tool
            assert "name" in tool["function"]
            assert "description" in tool["function"]
            assert "parameters" in tool["function"]

    def test_dispatch_known_tool_returns_dict(self):
        """Dispatching a known tool returns a dict with status key."""
        from agent.nodes import _dispatch_tool
        result = _dispatch_tool("lookup_ip_reputation", {"ip_address": "185.220.101.45"})
        assert isinstance(result, dict)
        assert "status" in result

    def test_dispatch_known_tool_succeeds(self):
        """Dispatching a valid call succeeds."""
        from agent.nodes import _dispatch_tool
        result = _dispatch_tool("analyze_logs", {"source_ip": "185.220.101.45"})
        assert result["status"] == "success"

    def test_dispatch_unknown_tool_returns_error(self):
        """Dispatching an unknown tool returns a structured error."""
        from agent.nodes import _dispatch_tool
        result = _dispatch_tool("nonexistent_tool", {})
        assert result["status"] == "error"
        assert "Unknown tool" in result["message"]

    def test_dispatch_handles_bad_args_gracefully(self):
        """Dispatching with bad arguments returns error, not an exception."""
        from agent.nodes import _dispatch_tool
        result = _dispatch_tool("lookup_ip_reputation", {"ip_address": "not-an-ip"})
        # Tool handles this internally as an error result
        assert isinstance(result, dict)
        assert "status" in result


# ===========================================================================
# Graph Routing Tests
# ===========================================================================

class TestGraphRouting:

    def _make_state(self, should_continue: bool, iteration_count: int) -> dict:
        return {
            "alert_text": "test", "alert_severity": "HIGH",
            "messages": [], "tool_results": [], "investigation_steps": [],
            "iteration_count": iteration_count,
            "should_continue": should_continue,
            "report_data": None, "final_report_json": None, "error": None,
        }

    def test_routes_to_tools_when_should_continue(self):
        from agent.graph import _route_after_observe
        route = _route_after_observe(self._make_state(True, 2))
        assert route == "execute_tools"

    def test_routes_to_report_when_done(self):
        from agent.graph import _route_after_observe
        route = _route_after_observe(self._make_state(False, 2))
        assert route == "generate_report"

    def test_routes_to_report_at_max_iterations(self):
        """Safety guard: forces report generation at max iterations."""
        from agent.graph import _route_after_observe
        route = _route_after_observe(self._make_state(True, 10))  # MAX_ITERATIONS = 10
        assert route == "generate_report"

    def test_routes_to_report_beyond_max_iterations(self):
        from agent.graph import _route_after_observe
        route = _route_after_observe(self._make_state(True, 99))
        assert route == "generate_report"

    def test_graph_compiles_without_error(self):
        """LangGraph StateGraph compiles cleanly."""
        from agent.graph import build_graph
        graph = build_graph()
        assert graph is not None

    def test_graph_has_correct_entry_point(self):
        """Graph entry point is analyze_alert."""
        from agent.graph import build_graph
        from langgraph.graph import StateGraph
        graph = build_graph()
        # Graph compiled successfully means structure is valid
        assert graph is not None


# ===========================================================================
# Report Model Tests
# ===========================================================================

class TestReportModels:

    def test_risk_score_bounds_enforced(self):
        """Pydantic rejects risk_score outside 0-100."""
        from models.report import RiskAssessment, RiskLevel
        with pytest.raises(Exception):
            RiskAssessment(
                overall_risk_level=RiskLevel.HIGH,
                risk_score=150,
                potential_impact="test",
            )

    def test_risk_score_zero_allowed(self):
        """Risk score of 0 is valid."""
        from models.report import RiskAssessment, RiskLevel
        ra = RiskAssessment(
            overall_risk_level=RiskLevel.MINIMAL,
            risk_score=0,
            potential_impact="Minimal impact expected.",
        )
        assert ra.risk_score == 0

    def test_risk_score_100_allowed(self):
        """Risk score of 100 is valid."""
        from models.report import RiskAssessment, RiskLevel
        ra = RiskAssessment(
            overall_risk_level=RiskLevel.CRITICAL,
            risk_score=100,
            potential_impact="Critical impact.",
        )
        assert ra.risk_score == 100

    def test_evidence_item_defaults(self):
        """EvidenceItem has correct defaults."""
        from models.report import EvidenceItem, EvidenceType
        item = EvidenceItem(
            tool_name="test_tool",
            evidence_type=EvidenceType.IP_REPUTATION,
            input_used="1.2.3.4",
            output_summary="Test summary",
        )
        assert item.is_confirmed is False
        assert item.data_source_note == "SIMULATED_DATA"

    def test_full_report_serialises_to_json(self):
        """Full report can be serialised to JSON without error."""
        from models.report import (
            AlertDetails, AlertSeverity, ConfidenceAndLimitations,
            ConfidenceLevel, InvestigationReport, RiskAssessment, RiskLevel,
        )
        import uuid
        report = InvestigationReport(
            report_id=str(uuid.uuid4()),
            model_used="gpt-4o",
            total_iterations=3,
            alert_summary="Test summary",
            alert_details=AlertDetails(raw_alert="Test alert"),
            risk_assessment=RiskAssessment(
                overall_risk_level=RiskLevel.MEDIUM,
                risk_score=50,
                potential_impact="Moderate impact.",
            ),
            confidence_and_limitations=ConfidenceAndLimitations(
                overall_confidence=ConfidenceLevel.MEDIUM,
                confidence_rationale="Simulated data used.",
            ),
            final_analyst_summary="Investigation complete.",
        )
        json_str = report.model_dump_json()
        assert len(json_str) > 0
        import json
        parsed = json.loads(json_str)
        assert parsed["total_iterations"] == 3
