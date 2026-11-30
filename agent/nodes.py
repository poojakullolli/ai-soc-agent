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
                "risk assessment. Call this LAST, after all other tools have been used."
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


# ---------------------------------------------------------------------------
# Node: analyze_alert
# ---------------------------------------------------------------------------

def analyze_alert(state: AgentState) -> Dict[str, Any]:
    """
    Node 1 — Initial alert analysis.

    Sends the alert to the LLM with tool definitions.
    The LLM analyses the alert and selects the first tools to call.
    """
    logger.info("Node: analyze_alert — alert=%s...", state["alert_text"][:80])

    llm = _get_llm()

    messages = [
        SystemMessage(content=SYSTEM_PROMPT),
        HumanMessage(content=build_initial_message(
            state["alert_text"],
            state["alert_severity"],
        )),
    ]

    response = llm.bind_tools(TOOL_DEFINITIONS).invoke(messages)

    step: InvestigationStepRecord = {
        "step_number": _next_step_number(state.get("investigation_steps", [])),
        "action_type": "LLM_REASONING",
        "description": "Initial alert analysis — LLM parsed the alert and selected first investigation tools.",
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
        "should_continue": True,
    }


# ---------------------------------------------------------------------------
# Node: execute_tools
# ---------------------------------------------------------------------------

def execute_tools(state: AgentState) -> Dict[str, Any]:
    """
    Node 2 — Tool execution.

    Reads the tool calls requested by the LLM from the last AIMessage,
    executes each one, and appends results to state.
    """
    messages = list(state["messages"])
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
    new_messages = []

    for tool_call in last_ai_msg.tool_calls:
        tool_name: str = tool_call["name"]
        tool_args: Dict[str, Any] = tool_call["args"]
        tool_call_id: str = tool_call.get("id", str(uuid.uuid4()))

        logger.info("Executing tool: %s with args: %s", tool_name, tool_args)

        result = _dispatch_tool(tool_name, tool_args)
        success = result.get("status") == "success"

        tool_result: ToolResult = {
            "tool_name": tool_name,
            "tool_input": tool_args,
            "tool_output": result,
            "success": success,
            "error": result.get("message") if not success else None,
        }
        new_tool_results.append(tool_result)

        # Feed result back as a ToolMessage (required for multi-turn tool calling)
        tool_msg_content = build_tool_result_message(tool_name, result)
        new_messages.append(
            ToolMessage(
                content=tool_msg_content,
                tool_call_id=tool_call_id,
                name=tool_name,
            )
        )

        step: InvestigationStepRecord = {
            "step_number": _next_step_number(
                state.get("investigation_steps", []) + new_steps
            ),
            "action_type": "TOOL_CALL",
            "description": f"Executed tool '{tool_name}' — {'success' if success else 'error'}.",
            "tool_name": tool_name,
            "tool_input": json.dumps(tool_args, default=str)[:300],
            "tool_output_summary": result.get("analysis_summary", result.get("message", ""))[:300],
            "reasoning": None,
        }
        new_steps.append(step)

    return {
        "messages": new_messages,
        "tool_results": [*state.get("tool_results", []), *new_tool_results],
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
    """
    logger.info(
        "Node: observe_and_reason — iteration=%d", state.get("iteration_count", 0)
    )

    llm = _get_llm()
    iteration = state.get("iteration_count", 0)
    evidence_summary = _summarise_tool_results(state.get("tool_results", []))

    # Append the continuation prompt
    continuation_msg = HumanMessage(
        content=build_continue_message(iteration, evidence_summary)
    )
    messages = [*state["messages"], continuation_msg]

    response = llm.bind_tools(TOOL_DEFINITIONS).invoke(messages)

    has_tool_calls = bool(getattr(response, "tool_calls", None))

    step: InvestigationStepRecord = {
        "step_number": _next_step_number(state.get("investigation_steps", [])),
        "action_type": "DECISION",
        "description": (
            f"LLM reviewed evidence after iteration {iteration}. "
            + ("Decided to call more tools." if has_tool_calls
               else "Decided investigation is complete — proceeding to report generation.")
        ),
        "tool_name": None,
        "tool_input": None,
        "tool_output_summary": None,
        "reasoning": response.content if isinstance(response.content, str) else str(response.content),
    }

    return {
        "messages": [*messages, response],
        "investigation_steps": [*state.get("investigation_steps", []), step],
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

    llm = _get_llm()
    evidence_summary = _summarise_tool_results(state.get("tool_results", []))

    report_prompt = HumanMessage(content=build_report_prompt(evidence_summary))
    messages = [*state["messages"], report_prompt]

    response = llm.invoke(messages)
    raw_content = response.content if isinstance(response.content, str) else str(response.content)

    # --- Parse LLM JSON output ------------------------------------------
    report_dict: Dict[str, Any] = {}
    try:
        # Strip markdown fences if the LLM added them
        clean = raw_content.strip()
        if clean.startswith("```"):
            clean = "\n".join(clean.split("\n")[1:])
        if clean.endswith("```"):
            clean = "\n".join(clean.split("\n")[:-1])
        report_dict = json.loads(clean.strip())
    except json.JSONDecodeError as exc:
        logger.warning("Failed to parse LLM report JSON: %s", exc)
        report_dict = {}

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

    # --- Parse findings from LLM output ---------------------------------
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

    # --- Assemble final Pydantic report ---------------------------------
    try:
        report = InvestigationReport(
            report_id=f"RPT-{uuid.uuid4().hex[:8].upper()}",
            agent_version="1.0.0",
            model_used=config.OPENAI_MODEL,
            total_iterations=state.get("iteration_count", 0),
            alert_summary=report_dict.get(
                "alert_summary",
                f"Investigation of alert: {state['alert_text'][:200]}"
            ),
            alert_details=AlertDetails(
                raw_alert=state["alert_text"],
                severity=_safe_severity(
                    report_dict.get("severity", state.get("alert_severity", "UNKNOWN"))
                ),
                alert_type=report_dict.get("alert_type"),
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
                attack_vector=report_dict.get("attack_vector"),
                affected_assets=report_dict.get("affected_assets", []),
                potential_impact=report_dict.get(
                    "potential_impact", "Potential security impact — see findings."
                ),
                threat_actor_assessment=report_dict.get("threat_actor_assessment"),
            ),
            confidence_and_limitations=ConfidenceAndLimitations(
                overall_confidence=_safe_confidence(
                    report_dict.get("overall_confidence", "MEDIUM")
                ),
                confidence_rationale=report_dict.get(
                    "confidence_rationale", "Based on simulated threat intelligence data."
                ),
                data_limitations=report_dict.get("data_limitations", []),
                assumptions_made=report_dict.get("assumptions_made", []),
                recommended_additional_data=report_dict.get("recommended_additional_data", []),
            ),
            recommended_actions=recommended_actions,
            final_analyst_summary=report_dict.get(
                "final_analyst_summary",
                "Investigation complete. See findings and recommendations above."
            ),
        )

        final_json = report.model_dump_json(indent=2)

    except Exception as exc:
        logger.exception("Failed to build InvestigationReport model")
        final_json = json.dumps({
            "error": f"Report generation failed: {exc}",
            "raw_llm_output": raw_content[:2000],
            "evidence_summary": evidence_summary,
        }, indent=2)
        report_dict = {"error": str(exc)}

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
        "messages": [*messages, response],
        "investigation_steps": [*state.get("investigation_steps", []), step],
        "report_data": report_dict,
        "final_report_json": final_json,
        "should_continue": False,
    }
