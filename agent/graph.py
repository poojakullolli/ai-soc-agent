"""
agent/graph.py — LangGraph StateGraph definition for the SOC investigation agent.

Graph topology:
                    ┌──────────────────┐
                    │  analyze_alert   │  ← entry point
                    └────────┬─────────┘
                             │
                    ┌────────▼─────────┐
                    │  execute_tools   │  ← runs tool calls from LLM
                    └────────┬─────────┘
                             │
                    ┌────────▼──────────┐
                    │ observe_and_reason│  ← LLM reviews evidence, decides next step
                    └────────┬──────────┘
                             │
              ┌──────────────┴──────────────┐
              │ should_continue?            │
              │                             │
         YES  ▼                       NO   ▼
    ┌──────────────────┐      ┌──────────────────┐
    │  execute_tools   │      │  generate_report  │  ← final output
    └──────────────────┘      └──────────────────┘
     (loops back up)

Safety guard: if iteration_count >= MAX_ITERATIONS, force-route to generate_report
              regardless of should_continue.
"""

from __future__ import annotations

import logging
from typing import Literal, Optional

from langgraph.graph import END, StateGraph

import config
from agent.nodes import (
    analyze_alert,
    execute_tools,
    generate_report,
    observe_and_reason,
    plan_investigation,
)
from agent.state import AgentState

logger = logging.getLogger("soc_agent.graph")


# ---------------------------------------------------------------------------
# Conditional edge router
# ---------------------------------------------------------------------------

def _route_after_observe(
    state: AgentState,
) -> Literal["execute_tools", "generate_report"]:
    """
    Decides where to route after observe_and_reason.

    Routes to execute_tools if:
    - The LLM requested more tool calls (should_continue=True)
    - AND we haven't hit the max iteration limit
    - AND no unrecoverable error has occurred

    Routes to generate_report if:
    - The LLM decided investigation is complete (should_continue=False)
    - OR we've hit the max iteration safety limit
    - OR an unrecoverable error occurred
    """
    if state.get("error"):
        logger.warning("Error detected in state (%s) — routing to generate_report.", state["error"])
        return "generate_report"

    iteration = state.get("iteration_count", 0)
    should_continue = state.get("should_continue", False)

    if iteration >= config.MAX_ITERATIONS:
        logger.warning(
            "Max iterations (%d) reached — forcing report generation.", config.MAX_ITERATIONS
        )
        return "generate_report"

    if should_continue:
        logger.info("Routing back to execute_tools (iteration %d)", iteration)
        return "execute_tools"

    logger.info("Routing to generate_report (iteration %d)", iteration)
    return "generate_report"


def _route_after_analyze(
    state: AgentState,
) -> Literal["execute_tools", "generate_report"]:
    """
    After the initial analysis, route to execute_tools if the LLM
    requested tool calls, otherwise skip straight to generate_report.
    """
    if state.get("error"):
        logger.warning("Error in analyze_alert — routing to generate_report.")
        return "generate_report"

    from langchain_core.messages import AIMessage

    messages = state.get("messages", [])
    for msg in reversed(messages):
        if isinstance(msg, AIMessage) and msg.tool_calls:
            return "execute_tools"
    return "generate_report"


# ---------------------------------------------------------------------------
# Graph builder
# ---------------------------------------------------------------------------

def build_graph() -> StateGraph:
    """
    Build and compile the LangGraph StateGraph for the SOC agent.

    Returns:
        A compiled LangGraph graph ready to invoke.
    """
    graph = StateGraph(AgentState)

    # Register nodes
    graph.add_node("plan_investigation", plan_investigation)
    graph.add_node("analyze_alert", analyze_alert)
    graph.add_node("execute_tools", execute_tools)
    graph.add_node("observe_and_reason", observe_and_reason)
    graph.add_node("generate_report", generate_report)

    # Set entry point to autonomous planning
    graph.set_entry_point("plan_investigation")

    # plan_investigation → analyze_alert
    graph.add_edge("plan_investigation", "analyze_alert")

    # analyze_alert → execute_tools OR generate_report (if no tool calls)
    graph.add_conditional_edges(
        "analyze_alert",
        _route_after_analyze,
        {
            "execute_tools": "execute_tools",
            "generate_report": "generate_report",
        },
    )

    # execute_tools → always goes to observe_and_reason
    graph.add_edge("execute_tools", "observe_and_reason")

    # observe_and_reason → execute_tools (loop) OR generate_report (done)
    graph.add_conditional_edges(
        "observe_and_reason",
        _route_after_observe,
        {
            "execute_tools": "execute_tools",
            "generate_report": "generate_report",
        },
    )

    # generate_report → END
    graph.add_edge("generate_report", END)

    return graph.compile()


# ---------------------------------------------------------------------------
# Convenience runner
# ---------------------------------------------------------------------------

def run_investigation(
    alert_text: str,
    alert_severity: str = "UNKNOWN",
    investigation_goal: str = "",
    simulation_config: Optional[dict] = None,
) -> AgentState:
    """
    Run a full investigation for a given alert.

    Args:
        alert_text:         The raw alert text from the analyst.
        alert_severity:     Optional severity level string.
        investigation_goal: Optional natural language high-level goal.
        simulation_config:  Optional failure simulation configuration.

    Returns:
        The final AgentState after the investigation completes.
    """
    config.validate_config()

    app = build_graph()

    goal = (
        investigation_goal.strip()
        if investigation_goal and investigation_goal.strip()
        else f"Investigate alert, identify root cause, evaluate threat severity, and formulate mitigation actions."
    )

    initial_state: AgentState = {
        "investigation_goal": goal,
        "alert_text": alert_text,
        "alert_severity": alert_severity,
        "investigation_plan": None,
        "messages": [],
        "tool_results": [],
        "investigation_steps": [],
        "iteration_count": 0,
        "should_continue": True,
        "tool_failure_events": [],
        "simulation_config": simulation_config,
        "report_data": None,
        "final_report_json": None,
        "final_report_markdown": None,
        "error": None,
    }

    logger.info("Starting investigation for goal: '%s', alert: %s...", goal[:60], alert_text[:80])
    final_state = app.invoke(initial_state)
    logger.info(
        "Investigation complete — %d steps, %d tool calls, report generated: %s",
        len(final_state.get("investigation_steps", [])),
        len(final_state.get("tool_results", [])),
        "YES" if final_state.get("final_report_json") else "NO",
    )
    return final_state
