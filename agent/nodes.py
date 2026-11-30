"""
agent/nodes.py — LangGraph node functions for the SOC investigation agent.

Each function receives the full AgentState, performs its work,
and returns a dict of state keys to update. LangGraph merges these
updates into the shared state automatically.

Node flow:
    analyze_alert  →  execute_tools  →  observe_and_reason
                           ↑                    |
                           └────────────────────┘ (loop until done)
                                                |
                                         generate_report
"""

from __future__ import annotations

import json
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
from langchain_openai import ChatOpenAI

import config
from agent.prompts import (
    SYSTEM_PROMPT,
    build_continue_message,
    build_initial_message,
    build_planning_prompt,
    build_report_prompt,
    build_tool_result_message,
)
from agent.state import AgentState, InvestigationStepRecord, ToolResult
from tools.domain_investigation import investigate_domain
from tools.ip_reputation import lookup_ip_reputation
from tools.log_analysis import analyze_logs
from tools.security_evidence import analyze_security_evidence

logger = logging.getLogger("soc_agent.nodes")

# ---------------------------------------------------------------------------
# LangChain tool definitions (OpenAI function-calling schema)
# ---------------------------------------------------------------------------

TOOL_DEFINITIONS = [
    {
        "type": "function",
        "function": {
            "name": "analyze_logs",
            "description": (
                "Search and analyse security log data for suspicious patterns. "
                "Use to find authentication failures, suspicious commands, lateral movement, "
                "and off-hours activity. Provide at least one filter parameter."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "source_ip": {
                        "type": "string",
                        "description": "Filter logs by source IP address.",
                    },
                    "username": {
                        "type": "string",
                        "description": "Filter logs by username.",
                    },
                    "target_host": {
                        "type": "string",
                        "description": "Filter logs by target host or IP.",
                    },
                    "event_type": {
                        "type": "string",
                        "description": "Filter by event type, e.g. 'authentication_failure'.",
                    },
                    "keyword": {
                        "type": "string",
                        "description": "Free-text keyword to search in log messages.",
                    },
                },
                "required": [],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "lookup_ip_reputation",
            "description": (
                "Look up threat intelligence for an IP address. Returns abuse score, "
                "Tor/VPN/proxy status, geolocation, ASN, and campaign associations."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "ip_address": {
                        "type": "string",
                        "description": "The IPv4 or IPv6 address to investigate.",
                    },
                },
                "required": ["ip_address"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "investigate_domain",
            "description": (
                "Investigate a domain name for malicious activity. Returns WHOIS data, "
                "DNS records, blocklist status, reputation score, and phishing indicators."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "domain": {
                        "type": "string",
                        "description": "The fully-qualified domain name (FQDN) to investigate.",
                    },
                },
                "required": ["domain"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "analyze_security_evidence",
            "description": (
                "Cross-correlate all collected evidence to identify attack patterns, "
                "MITRE ATT&CK techniques, reconstruct the attack chain, and produce a "
                "risk assessment. Call this after evidence has been gathered from other tools."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "alert_description": {
                        "type": "string",
                        "description": "The original alert text or summary.",
                    },
                    "log_findings": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of finding strings from the analyze_logs tool.",
                    },
                    "ip_findings": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of finding strings from the lookup_ip_reputation tool.",
                    },
                    "domain_findings": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "List of finding strings from the investigate_domain tool.",
                    },
                    "additional_context": {
                        "type": "string",
                        "description": "Any additional free-text context.",
                    },
                },
                "required": ["alert_description"],
            },
        },
    },
]

# ---------------------------------------------------------------------------
# Tool dispatcher
# ---------------------------------------------------------------------------

TOOL_MAP = {
    "analyze_logs": analyze_logs,
    "lookup_ip_reputation": lookup_ip_reputation,
    "investigate_domain": investigate_domain,
    "analyze_security_evidence": analyze_security_evidence,
}


def _dispatch_tool(tool_name: str, tool_args: Dict[str, Any]) -> Dict[str, Any]:
    """Call the appropriate tool function and return its result dict."""
    fn = TOOL_MAP.get(tool_name)
    if fn is None:
        return {
            "status": "error",
            "message": f"Unknown tool: '{tool_name}'",
        }
    try:
        return fn(**tool_args)
    except Exception as exc:
        logger.exception("Tool %s raised an exception", tool_name)
        return {
            "status": "error",
            "message": f"Tool '{tool_name}' raised an error: {exc}",
        }


def _get_llm() -> ChatOpenAI:
    """Return a configured ChatOpenAI instance."""
    return ChatOpenAI(
        api_key=config.OPENAI_API_KEY,
        model=config.OPENAI_MODEL,
        temperature=config.LLM_TEMPERATURE,
    )


def _next_step_number(steps: List[InvestigationStepRecord]) -> int:
    return len(steps) + 1


def _summarise_tool_results(tool_results: List[ToolResult]) -> str:
    """Create a concise text summary of all tool results collected so far."""
    if not tool_results:
        return "No tool results collected yet."
    lines: List[str] = []
    for tr in tool_results:
        status = "SUCCESS" if tr["success"] else "ERROR"
        summary = tr["tool_output"].get("analysis_summary", "") or tr["tool_output"].get("message", "")
        findings = tr["tool_output"].get("findings", [])
        lines.append(
            f"- [{status}] {tr['tool_name']}({json.dumps(tr['tool_input'], default=str)[:80]}): "
            f"{summary[:200]}"
            + (f" | Findings: {'; '.join(findings[:3])}" if findings else "")
        )
    return "\n".join(lines)


def _extract_json_from_text(text: str) -> Dict[str, Any]:
    """Robustly extract a JSON object from text, handling markdown fences and extra commentary."""
    text = text.strip()
    # 1. Direct JSON parse
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass

    # 2. Extract code block (```json ... ``` or ``` ... ```)
    code_block = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if code_block:
        try:
            return json.loads(code_block.group(1))
        except json.JSONDecodeError:
            pass

    # 3. Extract outermost curly brackets
    first_brace = text.find("{")
    last_brace = text.rfind("}")
    if first_brace != -1 and last_brace != -1 and last_brace > first_brace:
        try:
            return json.loads(text[first_brace:last_brace + 1])
        except json.JSONDecodeError:
            pass

    return {}


# ---------------------------------------------------------------------------
# Node: plan_investigation
# ---------------------------------------------------------------------------

def plan_investigation(state: AgentState) -> Dict[str, Any]:
    """
    Node 0 — Autonomous Goal Decomposition & Planning.

    Takes the high-level natural language investigation goal (or derives one),
    uses the LLM to autonomously decompose the goal into sub-goals and milestones,
    and establishes the initial investigation plan before tool execution begins.
    """
    goal = state.get("investigation_goal")
    if not goal or not goal.strip():
        goal = "Investigate alert, identify root cause, evaluate threat severity, and formulate mitigation actions."

    logger.info("Node: plan_investigation — goal=%s...", goal[:80])

    planning_prompt = build_planning_prompt(
        investigation_goal=goal,
        alert_text=state["alert_text"],
        alert_severity=state.get("alert_severity", "UNKNOWN"),
    )

    plan: Dict[str, Any] = {}
    try:
        llm = _get_llm()
        response = llm.invoke([
            SystemMessage(content=SYSTEM_PROMPT),
            HumanMessage(content=planning_prompt),
        ])
        plan_raw = response.content if isinstance(response.content, str) else str(response.content)
        plan = _extract_json_from_text(plan_raw)
    except Exception as exc:
        logger.warning("plan_investigation LLM call failed, using fallback decomposition: %s", exc)
        plan = {}

    # Robust fallback plan if LLM call failed or returned unparseable content
    if not plan or not plan.get("sub_goals"):
        plan = {
            "primary_hypothesis": f"Investigate suspicious security indicators in alert: {state['alert_text'][:100]}",
            "key_iocs": [],
            "sub_goals": [
                {
                    "id": "SG-1",
                    "description": "Assess external reputation of identified IP addresses and domains",
                    "target_tool": "lookup_ip_reputation",
                    "status": "PENDING",
                },
                {
                    "id": "SG-2",
                    "description": "Audit authentication and host command logs for suspicious activity",
                    "target_tool": "analyze_logs",
                    "status": "PENDING",
                },
                {
                    "id": "SG-3",
                    "description": "Cross-correlate all gathered evidence and map to MITRE ATT&CK",
                    "target_tool": "analyze_security_evidence",
                    "status": "PENDING",
                },
            ],
            "anticipated_tools": ["lookup_ip_reputation", "analyze_logs", "analyze_security_evidence"],
        }

    step: InvestigationStepRecord = {
        "step_number": _next_step_number(state.get("investigation_steps", [])),
        "action_type": "PLANNING",
        "description": f"Autonomous goal decomposition: {plan.get('primary_hypothesis', 'Formulated investigation plan.')}",
        "tool_name": None,
        "tool_input": None,
        "tool_output_summary": f"Decomposed into {len(plan.get('sub_goals', []))} sub-goal(s) using {len(plan.get('anticipated_tools', []))} anticipated tool(s).",
        "reasoning": json.dumps(plan, indent=2),
    }

    return {
        "investigation_goal": goal,
        "investigation_plan": plan,
        "investigation_steps": [*state.get("investigation_steps", []), step],
        "tool_results": state.get("tool_results", []),
        "tool_failure_events": state.get("tool_failure_events", []),
        "simulation_config": state.get("simulation_config"),
        "iteration_count": 0,
        "should_continue": True,
    }


# ---------------------------------------------------------------------------
# Node: analyze_alert
# ---------------------------------------------------------------------------

def analyze_alert(state: AgentState) -> Dict[str, Any]:
    """
    Node 1 — Initial alert analysis and tool selection based on plan.

    Sends the alert, goal, and plan to the LLM with tool definitions.
    The LLM selects the first tools to execute according to the decomposed plan.
    """
    logger.info("Node: analyze_alert — alert=%s...", state["alert_text"][:80])

    messages = [
        SystemMessage(content=SYSTEM_PROMPT),
        HumanMessage(content=build_initial_message(
            state["alert_text"],
            state.get("alert_severity", "UNKNOWN"),
            investigation_goal=state.get("investigation_goal", ""),
        )),
    ]

    try:
        llm = _get_llm()
        response = llm.bind_tools(TOOL_DEFINITIONS).invoke(messages)
    except Exception as exc:
        logger.exception("analyze_alert failed to invoke LLM: %s", exc)
        step: InvestigationStepRecord = {
            "step_number": _next_step_number(state.get("investigation_steps", [])),
            "action_type": "ERROR",
            "description": f"Failed to analyze alert due to LLM error: {exc}",
            "tool_name": None,
            "tool_input": None,
            "tool_output_summary": None,
            "reasoning": str(exc),
        }
        return {
            "messages": messages,
            "investigation_steps": [*state.get("investigation_steps", []), step],
            "tool_results": state.get("tool_results", []),
            "iteration_count": 0,
            "should_continue": False,
            "error": str(exc),
        }

    has_tool_calls = bool(getattr(response, "tool_calls", None))
    step: InvestigationStepRecord = {
        "step_number": _next_step_number(state.get("investigation_steps", [])),
        "action_type": "LLM_REASONING",
        "description": (
            "Initial alert analysis — LLM parsed the alert and selected tools: "
            + (", ".join([t["name"] for t in response.tool_calls]) if has_tool_calls else "no tools called.")
        ),
        "tool_name": None,
        "tool_input": None,
        "tool_output_summary": None,
        "reasoning": response.content if isinstance(response.content, str) else str(response.content),
    }

    return {
        "messages": [*messages, response],
        "investigation_steps": [*state.get("investigation_steps", []), step],
        "tool_results": state.get("tool_results", []),
        "iteration_count": 0,
        "should_continue": has_tool_calls,
    }


# ---------------------------------------------------------------------------
# Node: execute_tools
# ---------------------------------------------------------------------------

def execute_tools(state: AgentState) -> Dict[str, Any]:
    """
    Node 2 — Tool execution.

    Reads the tool calls requested by the LLM from the last AIMessage,
    executes each one safely, and appends results to state.
    """
    messages = list(state.get("messages", []))
    last_ai_msg = None
    for msg in reversed(messages):
        if isinstance(msg, AIMessage) and msg.tool_calls:
            last_ai_msg = msg
            break

    if last_ai_msg is None:
        logger.warning("execute_tools: No tool calls found in last AIMessage")
        return {
            "should_continue": False,
            "investigation_steps": state.get("investigation_steps", []),
        }

    new_tool_results: List[ToolResult] = []
    new_steps: List[InvestigationStepRecord] = []
    new_messages: List[ToolMessage] = []
    new_failure_events: List[Dict[str, Any]] = []

    simulation_config = state.get("simulation_config")

    for tool_call in last_ai_msg.tool_calls:
        tool_name: str = tool_call["name"]
        tool_args: Dict[str, Any] = tool_call["args"]
        tool_call_id: str = tool_call.get("id", str(uuid.uuid4()))

        logger.info("Executing tool: %s with args: %s", tool_name, tool_args)

        # Check for simulated failure trigger
        should_simulate_failure = False
        failure_type = "TIMEOUT"
        simulated_err_msg = ""
        if simulation_config:
            target_tool = simulation_config.get("fail_tool", "*")
            failure_type = simulation_config.get("failure_type", "TIMEOUT")
            max_triggers = simulation_config.get("trigger_count", 1)
            past_failures = [
                f for f in state.get("tool_failure_events", []) + new_failure_events
                if f.get("tool_name") == tool_name and f.get("simulated", False)
            ]
            if len(past_failures) < max_triggers and (target_tool in ("*", tool_name)):
                should_simulate_failure = True
                simulated_err_msg = simulation_config.get("error_message") or (
                    f"SIMULATED_TEST_FAILURE: {failure_type} error: Request to '{tool_name}' failed "
                    f"(simulated error: connection timed out after 10000ms)."
                )
                if not simulated_err_msg.startswith("SIMULATED_TEST_FAILURE:"):
                    simulated_err_msg = f"SIMULATED_TEST_FAILURE: {simulated_err_msg}"

        if should_simulate_failure:
            logger.warning("Triggering simulated failure for tool '%s': %s", tool_name, simulated_err_msg)
            result = {
                "status": "error",
                "error_type": "SIMULATED_TEST_FAILURE",
                "failure_type": failure_type,
                "message": simulated_err_msg,
                "tool_name": tool_name,
            }
            success = False

            failure_event = {
                "event_id": f"FAIL-{len(state.get('tool_failure_events', [])) + len(new_failure_events) + 1}",
                "tool_name": tool_name,
                "failure_type": failure_type,
                "error_message": simulated_err_msg,
                "simulated": True,
                "iteration": state.get("iteration_count", 0) + 1,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "recovery_status": "PENDING_RECOVERY",
                "recovery_strategy": None,
                "recovery_action": None,
            }
            new_failure_events.append(failure_event)

            step: InvestigationStepRecord = {
                "step_number": _next_step_number(state.get("investigation_steps", []) + new_steps),
                "action_type": "TOOL_FAILURE",
                "description": f"Tool '{tool_name}' failed ({failure_type}): {simulated_err_msg[:120]}",
                "tool_name": tool_name,
                "tool_input": json.dumps(tool_args, default=str)[:300],
                "tool_output_summary": simulated_err_msg[:300],
                "reasoning": f"Simulated test failure triggered for '{tool_name}'. Autonomous recovery required.",
            }
        else:
            result = _dispatch_tool(tool_name, tool_args)
            success = result.get("status") == "success"

            step: InvestigationStepRecord = {
                "step_number": _next_step_number(state.get("investigation_steps", []) + new_steps),
                "action_type": "TOOL_CALL",
                "description": f"Executed tool '{tool_name}' — {'success' if success else 'error'}.",
                "tool_name": tool_name,
                "tool_input": json.dumps(tool_args, default=str)[:300],
                "tool_output_summary": result.get("analysis_summary", result.get("message", ""))[:300],
                "reasoning": None,
            }

        tool_result: ToolResult = {
            "tool_name": tool_name,
            "tool_input": tool_args,
            "tool_output": result,
            "success": success,
            "error": result.get("message") if not success else None,
        }
        new_tool_results.append(tool_result)

        # Feed result back as a ToolMessage (standard multi-turn tool calling)
        tool_msg_content = build_tool_result_message(tool_name, result)
        new_messages.append(
            ToolMessage(
                content=tool_msg_content,
                tool_call_id=tool_call_id,
                name=tool_name,
            )
        )
        new_steps.append(step)

    return {
        "messages": new_messages,
        "tool_results": [*state.get("tool_results", []), *new_tool_results],
        "tool_failure_events": [*state.get("tool_failure_events", []), *new_failure_events],
        "investigation_steps": [*state.get("investigation_steps", []), *new_steps],
        "iteration_count": state.get("iteration_count", 0) + 1,
    }


# ---------------------------------------------------------------------------
# Node: observe_and_reason
# ---------------------------------------------------------------------------

def observe_and_reason(state: AgentState) -> Dict[str, Any]:
    """
    Node 3 — Observation and reasoning.

    Feeds tool results back to the LLM and asks it to decide:
    - Should we call more tools? → returns tool_calls → loop back to execute_tools
    - Is investigation complete? → returns no tool_calls → route to generate_report
    Also tracks autonomous recovery actions when prior tool failures occurred.
    """
    iteration = state.get("iteration_count", 0)
    logger.info("Node: observe_and_reason — iteration=%d", iteration)

    evidence_summary = _summarise_tool_results(state.get("tool_results", []))
    continuation_msg = HumanMessage(
        content=build_continue_message(iteration, evidence_summary)
    )
    prompt_messages = [*state.get("messages", []), continuation_msg]

    try:
        llm = _get_llm()
        response = llm.bind_tools(TOOL_DEFINITIONS).invoke(prompt_messages)
    except Exception as exc:
        logger.exception("observe_and_reason failed to invoke LLM: %s", exc)
        step: InvestigationStepRecord = {
            "step_number": _next_step_number(state.get("investigation_steps", [])),
            "action_type": "ERROR",
            "description": f"Observation reasoning interrupted due to LLM error: {exc}",
            "tool_name": None,
            "tool_input": None,
            "tool_output_summary": None,
            "reasoning": str(exc),
        }
        return {
            "messages": [continuation_msg],
            "investigation_steps": [*state.get("investigation_steps", []), step],
            "should_continue": False,
            "error": str(exc),
        }

    has_tool_calls = bool(getattr(response, "tool_calls", None))
    next_tools = [t["name"] for t in response.tool_calls] if has_tool_calls else []

    step: InvestigationStepRecord = {
        "step_number": _next_step_number(state.get("investigation_steps", [])),
        "action_type": "DECISION",
        "description": (
            f"LLM reviewed evidence after iteration {iteration}. "
            + (f"Decided to call more tools: {', '.join([t['name'] for t in response.tool_calls])}."
               if has_tool_calls
               else "Decided investigation is complete — proceeding to report generation.")
        ),
        "tool_name": None,
        "tool_input": None,
        "tool_output_summary": None,
        "reasoning": response.content if isinstance(response.content, str) else str(response.content),
    }

    # Check for unrecovered failure events in state to track recovery actions
    current_failure_events = [dict(e) for e in state.get("tool_failure_events", [])]
    recovery_steps: List[InvestigationStepRecord] = []

    for event in current_failure_events:
        if event.get("recovery_status") == "PENDING_RECOVERY":
            failed_tool = event.get("tool_name")
            if has_tool_calls:
                if failed_tool in next_tools:
                    strategy = "RETRY"
                    action_desc = f"Autonomous retry initiated for '{failed_tool}'."
                else:
                    strategy = "ALTERNATIVE_TOOL_SELECTED"
                    action_desc = f"Dynamically pivoted from failed '{failed_tool}' to alternative tool(s): {', '.join(next_tools)}."
            else:
                strategy = "GRACEFUL_DEGRADATION"
                action_desc = f"Gracefully degraded investigation using remaining evidence after failure of '{failed_tool}'."

            event["recovery_status"] = "RECOVERED"
            event["recovery_strategy"] = strategy
            event["recovery_action"] = action_desc
            event["recovery_iteration"] = iteration

            rec_step: InvestigationStepRecord = {
                "step_number": _next_step_number(state.get("investigation_steps", []) + [step] + recovery_steps),
                "action_type": "FAILURE_RECOVERY",
                "description": f"Autonomous Recovery [{strategy}]: {action_desc}",
                "tool_name": failed_tool,
                "tool_input": None,
                "tool_output_summary": f"Recovery Strategy: {strategy} — Status: RECOVERED",
                "reasoning": f"Observed failure event '{event.get('event_id')}'. Agent executed recovery strategy: {action_desc}",
            }
            recovery_steps.append(rec_step)

    # Return only the new messages to avoid duplicating history in add_messages
    return {
        "messages": [continuation_msg, response],
        "investigation_steps": [*state.get("investigation_steps", []), step, *recovery_steps],
        "tool_failure_events": current_failure_events,
        "should_continue": has_tool_calls,
    }


# ---------------------------------------------------------------------------
# Node: generate_report
# ---------------------------------------------------------------------------

def generate_report(state: AgentState) -> Dict[str, Any]:
    """
    Node 4 — Final report generation.

    Asks the LLM to synthesise all evidence into the structured JSON report.
    Parses the JSON and builds the full InvestigationReport Pydantic model.
    Falls back gracefully if LLM error occurred.
    """
    logger.info("Node: generate_report — building final report")

    from models.report import (
        AlertDetails,
        AlertSeverity,
        ConfidenceAndLimitations,
        ConfidenceLevel,
        EvidenceItem,
        EvidenceType,
        Finding,
        InvestigationReport,
        InvestigationStep,
        RecommendedAction,
        RiskAssessment,
        RiskLevel,
    )

    evidence_summary = _summarise_tool_results(state.get("tool_results", []))
    report_prompt = HumanMessage(content=build_report_prompt(evidence_summary))
    prompt_messages = [*state.get("messages", []), report_prompt]

    raw_content = ""
    report_dict: Dict[str, Any] = {}
    llm_error: Optional[str] = state.get("error")

    # If no prior unrecoverable error, invoke LLM for final report
    if not llm_error:
        try:
            llm = _get_llm()
            response = llm.invoke(prompt_messages)
            raw_content = response.content if isinstance(response.content, str) else str(response.content)
            report_dict = _extract_json_from_text(raw_content)
        except Exception as exc:
            logger.exception("generate_report LLM invocation failed: %s", exc)
            llm_error = str(exc)
            response = AIMessage(content=f"Report generation error: {exc}")
    else:
        response = AIMessage(content=f"Report generated from collected evidence (LLM error: {llm_error})")

    # --- Build EvidenceItems from tool results ---------------------------
    evidence_items: List[EvidenceItem] = []
    for tr in state.get("tool_results", []):
        evidence_type_map = {
            "analyze_logs": EvidenceType.LOG_ANALYSIS,
            "lookup_ip_reputation": EvidenceType.IP_REPUTATION,
            "investigate_domain": EvidenceType.DOMAIN_INVESTIGATION,
            "analyze_security_evidence": EvidenceType.SECURITY_EVIDENCE,
        }
        evidence_items.append(EvidenceItem(
            tool_name=tr["tool_name"],
            evidence_type=evidence_type_map.get(tr["tool_name"], EvidenceType.LLM_INFERENCE),
            input_used=json.dumps(tr["tool_input"], default=str)[:200],
            output_summary=tr["tool_output"].get(
                "analysis_summary", tr["tool_output"].get("message", "No summary available")
            )[:500],
            raw_output=json.dumps(tr["tool_output"], default=str)[:2000],
            is_confirmed=tr["success"],
            data_source_note=tr["tool_output"].get("data_source", "SIMULATED_DATA"),
        ))

    # --- Build InvestigationSteps from trace ----------------------------
    inv_steps: List[InvestigationStep] = []
    for s in state.get("investigation_steps", []):
        inv_steps.append(InvestigationStep(
            step_number=s["step_number"],
            action_type=s["action_type"],
            description=s["description"],
            tool_name=s.get("tool_name"),
            tool_input=s.get("tool_input"),
            tool_output_summary=s.get("tool_output_summary"),
            reasoning=s.get("reasoning"),
        ))

    # --- Parse findings from LLM output or derive from tool results -----
    findings: List[Finding] = []
    for f in report_dict.get("findings", []):
        try:
            findings.append(Finding(
                title=f.get("title", "Unnamed Finding"),
                description=f.get("description", ""),
                severity=AlertSeverity(f.get("severity", "MEDIUM").upper()),
                is_confirmed=f.get("is_confirmed", False),
                supporting_evidence=f.get("supporting_evidence", []),
            ))
        except Exception:
            pass

    # If LLM didn't return findings or failed, populate from tool findings
    if not findings:
        for tr in state.get("tool_results", []):
            for f_text in tr["tool_output"].get("findings", []):
                findings.append(Finding(
                    title=f_text[:60],
                    description=f_text,
                    severity=AlertSeverity.MEDIUM,
                    is_confirmed=tr["success"],
                    supporting_evidence=[tr["tool_name"]],
                ))

    # --- Parse recommended actions ---------------------------------------
    recommended_actions: List[RecommendedAction] = []
    for a in report_dict.get("recommended_actions", []):
        try:
            recommended_actions.append(RecommendedAction(
                priority=a.get("priority", "SHORT_TERM"),
                action=a.get("action", ""),
                rationale=a.get("rationale", ""),
                responsible_team=a.get("responsible_team"),
            ))
        except Exception:
            pass

    if not recommended_actions:
        recommended_actions.append(RecommendedAction(
            priority="SHORT_TERM",
            action="Conduct manual SOC analyst review of identified IoCs and log trails.",
            rationale="Automated read-only investigation concluded; manual review required for remediation.",
            responsible_team="SOC Operations",
        ))

    # --- Severity / risk / confidence parsing ---------------------------
    def _safe_severity(v: str) -> AlertSeverity:
        try:
            return AlertSeverity(v.upper())
        except (ValueError, AttributeError):
            return AlertSeverity.UNKNOWN

    def _safe_risk(v: str) -> RiskLevel:
        try:
            return RiskLevel(v.upper())
        except (ValueError, AttributeError):
            return RiskLevel.MEDIUM

    def _safe_confidence(v: str) -> ConfidenceLevel:
        try:
            return ConfidenceLevel(v.upper())
        except (ValueError, AttributeError):
            return ConfidenceLevel.MEDIUM

    risk_score = report_dict.get("risk_score", 50)
    try:
        risk_score = max(0, min(100, int(risk_score)))
    except (TypeError, ValueError):
        risk_score = 50

    # Data limitations
    limitations = list(report_dict.get("data_limitations", []))
    if llm_error:
        limitations.append(f"LLM processing limitation: {llm_error}")
    for fail_ev in state.get("tool_failure_events", []):
        strat = fail_ev.get("recovery_strategy", "DEGRADATION")
        limitations.append(
            f"Tool '{fail_ev.get('tool_name')}' experienced {fail_ev.get('failure_type')}; "
            f"agent recovered via {strat}."
        )
    if not limitations:
        limitations.append("Threat intelligence was gathered from simulated databases.")

    # --- Assemble final Pydantic report ---------------------------------
    report = InvestigationReport(
        report_id=f"RPT-{uuid.uuid4().hex[:8].upper()}",
        agent_version="1.0.0",
        model_used=config.OPENAI_MODEL,
        total_iterations=state.get("iteration_count", 0),
        investigation_goal=state.get(
            "investigation_goal",
            "Investigate alert, identify root cause, evaluate threat level, and formulate response."
        ),
        investigation_plan=state.get("investigation_plan"),
        tool_failures_and_recoveries=state.get("tool_failure_events", []),
        alert_summary=report_dict.get(
            "alert_summary",
            f"Autonomous investigation of alert: '{state['alert_text'][:120]}'. "
            f"Collected {len(evidence_items)} evidence item(s) across {state.get('iteration_count', 0)} tool cycle(s)."
        ),
        alert_details=AlertDetails(
            raw_alert=state["alert_text"],
            severity=_safe_severity(
                report_dict.get("severity", state.get("alert_severity", "UNKNOWN"))
            ),
            alert_type=report_dict.get("alert_type", "Security Alert"),
            source_ip=report_dict.get("source_ip"),
            target_ip=report_dict.get("target_ip"),
            domain=report_dict.get("domain"),
            username=report_dict.get("username"),
            additional_iocs=report_dict.get("additional_iocs", []),
        ),
        evidence_collected=evidence_items,
        investigation_steps=inv_steps,
        findings=findings,
        risk_assessment=RiskAssessment(
            overall_risk_level=_safe_risk(report_dict.get("overall_risk_level", "MEDIUM")),
            risk_score=risk_score,
            attack_vector=report_dict.get("attack_vector", "External Network / Host Activity"),
            affected_assets=report_dict.get("affected_assets", []),
            potential_impact=report_dict.get(
                "potential_impact", "Potential security impact identified in gathered evidence."
            ),
            threat_actor_assessment=report_dict.get("threat_actor_assessment"),
        ),
        confidence_and_limitations=ConfidenceAndLimitations(
            overall_confidence=_safe_confidence(
                report_dict.get("overall_confidence", "MEDIUM" if not llm_error else "LOW")
            ),
            confidence_rationale=report_dict.get(
                "confidence_rationale",
                "Assessed based on tool findings and correlation." if not llm_error else "Report synthesized from evidence after LLM error."
            ),
            data_limitations=limitations,
            assumptions_made=report_dict.get("assumptions_made", ["Simulated IOC reputation reflects actual threat state."]),
            recommended_additional_data=report_dict.get("recommended_additional_data", ["Endpoint detection and response (EDR) telemetry."]),
        ),
        recommended_actions=recommended_actions,
        final_analyst_summary=report_dict.get(
            "final_analyst_summary",
            "Autonomous investigation concluded. All gathered evidence and findings are summarized above."
        ),
    )

    final_json = report.model_dump_json(indent=2)
    final_markdown = report.export_markdown()

    step: InvestigationStepRecord = {
        "step_number": _next_step_number(state.get("investigation_steps", [])),
        "action_type": "REPORT",
        "description": "Generated final structured investigation report.",
        "tool_name": None,
        "tool_input": None,
        "tool_output_summary": f"Report contains {len(findings)} finding(s), {len(evidence_items)} evidence item(s).",
        "reasoning": None,
    }

    return {
        "messages": [report_prompt, response],
        "investigation_steps": [*state.get("investigation_steps", []), step],
        "report_data": report.model_dump(),
        "final_report_json": final_json,
        "final_report_markdown": final_markdown,
        "should_continue": False,
    }

