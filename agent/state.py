"""
agent/state.py — Agent state schema for the LangGraph investigation graph.

AgentState is a TypedDict that travels through every node of the graph.
LangGraph merges individual key updates returned by each node into the
shared state automatically.
"""

from __future__ import annotations

from typing import Annotated, Any, Dict, List, Optional, Sequence
from typing_extensions import TypedDict

from langchain_core.messages import BaseMessage
from langgraph.graph.message import add_messages


class ToolResult(TypedDict):
    """Structured result from one tool execution."""
    tool_name: str
    tool_input: Dict[str, Any]
    tool_output: Dict[str, Any]
    success: bool
    error: Optional[str]


class InvestigationStepRecord(TypedDict):
    """Human-readable trace record for one agent step."""
    step_number: int
    action_type: str          # "LLM_REASONING" | "TOOL_CALL" | "DECISION" | "REPORT"
    description: str
    tool_name: Optional[str]
    tool_input: Optional[str]
    tool_output_summary: Optional[str]
    reasoning: Optional[str]


class AgentState(TypedDict):
    """
    Shared state that flows through the LangGraph agent.

    Fields:
        investigation_goal:   Natural language high-level goal set by the user or analyst.
        alert_text:           Raw alert text submitted by the user.
        alert_severity:       User-supplied severity (LOW/MEDIUM/HIGH/CRITICAL/UNKNOWN).
        investigation_plan:   Decomposed sub-goals, hypotheses, and execution plan.
        messages:             Full LangChain message history (auto-merged by add_messages).
        tool_results:         Accumulated list of tool execution results.
        investigation_steps:  Human-readable trace of agent actions.
        iteration_count:      Number of tool-calling cycles completed.
        should_continue:      Flag set by the LLM to request more tools.
        tool_failure_events:  List of detected tool failures and recovery attempts.
        simulation_config:    Configuration for Failure Simulation Mode.
        report_data:          Raw dict data for building the final report.
        final_report_json:    Serialised JSON string of the InvestigationReport.
        error:                Set if an unrecoverable error occurred.
    """

    # Input & Goal
    investigation_goal: str
    alert_text: str
    alert_severity: str

    # Autonomous Planning & Goal Decomposition
    investigation_plan: Optional[Dict[str, Any]]

    # LangChain message history — LangGraph merges lists automatically
    messages: Annotated[Sequence[BaseMessage], add_messages]

    # Accumulated investigation data
    tool_results: List[ToolResult]
    investigation_steps: List[InvestigationStepRecord]

    # Control flow & Failure Simulation / Recovery
    iteration_count: int
    should_continue: bool
    tool_failure_events: List[Dict[str, Any]]
    simulation_config: Optional[Dict[str, Any]]

    # Output
    report_data: Optional[Dict[str, Any]]
    final_report_json: Optional[str]
    final_report_markdown: Optional[str]
    error: Optional[str]

