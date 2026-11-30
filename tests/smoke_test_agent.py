"""
Agent structure smoke test — validates that the LangGraph graph builds
correctly, all nodes are registered, and imports work without an API key.

Run with:
    python tests/smoke_test_agent.py
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

# Set a dummy API key so config doesn't raise on import
os.environ.setdefault("OPENAI_API_KEY", "sk-dummy-key-for-structure-test")


def test_state_import():
    from agent.state import AgentState, ToolResult, InvestigationStepRecord
    # Verify TypedDict keys exist
    hints = AgentState.__annotations__
    required_keys = [
        "alert_text", "alert_severity", "messages", "tool_results",
        "investigation_steps", "iteration_count", "should_continue",
        "report_data", "final_report_json", "error",
    ]
    for key in required_keys:
        assert key in hints, f"Missing key in AgentState: {key}"
    print("  [PASS] AgentState has all required keys")


def test_prompts_import():
    from agent.prompts import (
        SYSTEM_PROMPT,
        build_initial_message,
        build_tool_result_message,
        build_continue_message,
        build_report_prompt,
    )
    assert "READ-ONLY" in SYSTEM_PROMPT, "Safety rules must be in system prompt"
    assert "NEVER" in SYSTEM_PROMPT, "Prohibitions must be in system prompt"

    msg = build_initial_message("Test alert text", "HIGH")
    assert "HIGH" in msg
    assert "Test alert text" in msg
    print("  [PASS] Prompts import and build correctly")
    print(f"  [INFO] System prompt length: {len(SYSTEM_PROMPT)} chars")


def test_nodes_import():
    from agent.nodes import (
        TOOL_DEFINITIONS,
        TOOL_MAP,
        analyze_alert,
        execute_tools,
        observe_and_reason,
        generate_report,
        _dispatch_tool,
    )
    # All 4 tools must be registered
    assert len(TOOL_DEFINITIONS) == 4, f"Expected 4 tool definitions, got {len(TOOL_DEFINITIONS)}"
    expected_tools = {"analyze_logs", "lookup_ip_reputation", "investigate_domain", "analyze_security_evidence"}
    registered = {t["function"]["name"] for t in TOOL_DEFINITIONS}
    assert registered == expected_tools, f"Tool mismatch: {registered}"
    assert set(TOOL_MAP.keys()) == expected_tools

    # Test tool dispatch works
    result = _dispatch_tool("lookup_ip_reputation", {"ip_address": "185.220.101.45"})
    assert result["status"] == "success"
    assert result["is_malicious"] is True
    print(f"  [PASS] All {len(TOOL_DEFINITIONS)} tool definitions registered")
    print("  [PASS] Tool dispatch works correctly")

    # Test unknown tool error handling
    err = _dispatch_tool("nonexistent_tool", {})
    assert err["status"] == "error"
    print("  [PASS] Unknown tool error handled gracefully")


def test_graph_builds():
    from agent.graph import build_graph, _route_after_observe
    from agent.state import AgentState

    graph = build_graph()
    assert graph is not None
    print("  [PASS] LangGraph StateGraph compiled successfully")

    # Test routing logic without LLM
    mock_state_continue: AgentState = {
        "alert_text": "test", "alert_severity": "HIGH",
        "messages": [], "tool_results": [], "investigation_steps": [],
        "iteration_count": 2, "should_continue": True,
        "report_data": None, "final_report_json": None, "error": None,
    }
    route = _route_after_observe(mock_state_continue)
    assert route == "execute_tools", f"Expected execute_tools, got {route}"
    print("  [PASS] Router correctly routes to execute_tools when should_continue=True")

    mock_state_done: AgentState = {**mock_state_continue, "should_continue": False}
    route2 = _route_after_observe(mock_state_done)
    assert route2 == "generate_report", f"Expected generate_report, got {route2}"
    print("  [PASS] Router correctly routes to generate_report when should_continue=False")

    mock_state_maxed: AgentState = {**mock_state_continue, "iteration_count": 10}
    route3 = _route_after_observe(mock_state_maxed)
    assert route3 == "generate_report", f"Expected generate_report at max iterations, got {route3}"
    print("  [PASS] Max iteration safety guard routes to generate_report")


if __name__ == "__main__":
    print("\n=== Agent Structure Smoke Tests (Stage 3) ===\n")
    test_state_import()
    test_prompts_import()
    test_nodes_import()
    test_graph_builds()
    print("\n[ALL PASS] All agent structure tests passed.\n")
    print("NOTE: Full end-to-end agent test requires a valid OPENAI_API_KEY in .env")
