"""
models/report.py — Pydantic models for the structured investigation report.

The InvestigationReport is the canonical output of the agent.  Every field
maps to one of the nine required report sections.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field, ConfigDict


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class AlertSeverity(str, Enum):
    """Severity level as supplied by the original alert source."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"
    UNKNOWN = "UNKNOWN"


class RiskLevel(str, Enum):
    """Overall risk level determined by the agent's investigation."""
    MINIMAL = "MINIMAL"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ConfidenceLevel(str, Enum):
    """Agent confidence in its conclusions."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class EvidenceType(str, Enum):
    """Source / type of a piece of evidence."""
    LOG_ANALYSIS = "LOG_ANALYSIS"
    IP_REPUTATION = "IP_REPUTATION"
    DOMAIN_INVESTIGATION = "DOMAIN_INVESTIGATION"
    SECURITY_EVIDENCE = "SECURITY_EVIDENCE"
    LLM_INFERENCE = "LLM_INFERENCE"


# ---------------------------------------------------------------------------
# Sub-models
# ---------------------------------------------------------------------------

class AlertDetails(BaseModel):
    """Parsed details extracted from the raw alert text."""

    raw_alert: str = Field(..., description="The original alert text as entered by the analyst.")
    severity: AlertSeverity = Field(AlertSeverity.UNKNOWN, description="Determined or supplied severity.")
    alert_type: Optional[str] = Field(None, description="Category of the alert, e.g. 'Brute Force', 'Phishing'.")
    source_ip: Optional[str] = Field(None, description="Source IP address extracted from the alert, if any.")
    target_ip: Optional[str] = Field(None, description="Target/destination IP address, if any.")
    domain: Optional[str] = Field(None, description="Domain name involved in the alert, if any.")
    username: Optional[str] = Field(None, description="User account involved in the alert, if any.")
    timestamp: Optional[str] = Field(None, description="Timestamp of the original event, if extractable.")
    additional_iocs: List[str] = Field(
        default_factory=list,
        description="Any additional Indicators of Compromise (IoCs) found in the alert.",
    )


class EvidenceItem(BaseModel):
    """A single piece of evidence collected during investigation."""

    tool_name: str = Field(..., description="Name of the tool that produced this evidence.")
    evidence_type: EvidenceType = Field(..., description="Category of evidence.")
    input_used: str = Field(..., description="The input / query passed to the tool.")
    output_summary: str = Field(..., description="Human-readable summary of the tool output.")
    raw_output: Optional[str] = Field(None, description="Full raw output from the tool (may be large).")
    is_confirmed: bool = Field(
        False,
        description="True if this is confirmed data; False if simulated/inferred.",
    )
    data_source_note: str = Field(
        "SIMULATED_DATA",
        description="Tag indicating data provenance: SIMULATED_DATA | REAL_DATA | LLM_INFERENCE.",
    )
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class InvestigationStep(BaseModel):
    """One step in the agent's reasoning / action trace."""

    step_number: int = Field(..., description="Sequential step index (1-based).")
    action_type: str = Field(..., description="'TOOL_CALL' | 'LLM_REASONING' | 'DECISION'.")
    description: str = Field(..., description="Human-readable description of what happened in this step.")
    tool_name: Optional[str] = Field(None, description="Tool invoked, if action_type is TOOL_CALL.")
    tool_input: Optional[str] = Field(None, description="Input passed to the tool.")
    tool_output_summary: Optional[str] = Field(None, description="Summary of tool output.")
    reasoning: Optional[str] = Field(None, description="LLM reasoning text, if available.")


class Finding(BaseModel):
    """A specific finding produced by the investigation."""

    title: str = Field(..., description="Short title of the finding.")
    description: str = Field(..., description="Detailed description of the finding.")
    severity: AlertSeverity = Field(..., description="Severity of this individual finding.")
    is_confirmed: bool = Field(False, description="Whether the finding is confirmed vs. suspected.")
    supporting_evidence: List[str] = Field(
        default_factory=list,
        description="References to EvidenceItem.tool_name entries that support this finding.",
    )


class RiskAssessment(BaseModel):
    """Overall risk assessment produced by the agent."""

    overall_risk_level: RiskLevel = Field(..., description="Aggregate risk rating.")
    risk_score: int = Field(..., ge=0, le=100, description="Numeric risk score 0–100.")
    attack_vector: Optional[str] = Field(None, description="Likely attack vector (e.g., 'External network').")
    affected_assets: List[str] = Field(default_factory=list, description="Assets identified as impacted.")
    potential_impact: str = Field(..., description="Description of potential business/security impact.")
    threat_actor_assessment: Optional[str] = Field(
        None, description="Assessment of likely threat actor or category."
    )


class ConfidenceAndLimitations(BaseModel):
    """Confidence in the report and known limitations."""

    overall_confidence: ConfidenceLevel = Field(..., description="Confidence in the investigation conclusions.")
    confidence_rationale: str = Field(..., description="Why this confidence level was assigned.")
    data_limitations: List[str] = Field(
        default_factory=list,
        description="Gaps in data that could affect accuracy.",
    )
    assumptions_made: List[str] = Field(
        default_factory=list,
        description="Assumptions the agent made during investigation.",
    )
    recommended_additional_data: List[str] = Field(
        default_factory=list,
        description="Data sources that would improve confidence if available.",
    )


class RecommendedAction(BaseModel):
    """A single recommended remediation or follow-up action."""

    priority: str = Field(..., description="'IMMEDIATE' | 'SHORT_TERM' | 'LONG_TERM'.")
    action: str = Field(..., description="Description of the recommended action.")
    rationale: str = Field(..., description="Why this action is recommended.")
    responsible_team: Optional[str] = Field(None, description="Team or role responsible for action.")


# ---------------------------------------------------------------------------
# Top-level report
# ---------------------------------------------------------------------------

class InvestigationReport(BaseModel):
    """
    Full structured investigation report.

    Maps directly to the nine required report sections:
        1. Alert Summary
        2. Alert Details
        3. Evidence Collected
        4. Investigation Steps
        5. Findings
        6. Risk Assessment
        7. Confidence & Limitations
        8. Recommended Actions
        9. Final Analyst Summary
    """

    # Metadata
    report_id: str = Field(..., description="Unique identifier for this report.")
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    agent_version: str = Field("1.0.0")
    model_used: str = Field(..., description="LLM model used for investigation.")
    total_iterations: int = Field(..., description="Number of tool-calling iterations performed.")

    # Goal & Autonomous Planning (Assessment Requirements)
    investigation_goal: str = Field(
        default="Investigate alert, identify root cause, evaluate threat level, and formulate response.",
        description="High-level natural language goal of the investigation.",
    )
    investigation_plan: Optional[Dict[str, Any]] = Field(
        default=None,
        description="Autonomous goal decomposition, hypotheses, and milestones.",
    )
    tool_failures_and_recoveries: List[Dict[str, Any]] = Field(
        default_factory=list,
        description="Audit log of any tool execution failures, retries, and recovery outcomes.",
    )

    # Section 1 — Alert Summary
    alert_summary: str = Field(..., description="One-paragraph executive summary of the alert and outcome.")

    # Section 2 — Alert Details
    alert_details: AlertDetails

    # Section 3 — Evidence Collected
    evidence_collected: List[EvidenceItem] = Field(default_factory=list)

    # Section 4 — Investigation Steps
    investigation_steps: List[InvestigationStep] = Field(default_factory=list)

    # Section 5 — Findings
    findings: List[Finding] = Field(default_factory=list)

    # Section 6 — Risk Assessment
    risk_assessment: RiskAssessment

    # Section 7 — Confidence & Limitations
    confidence_and_limitations: ConfidenceAndLimitations

    # Section 8 — Recommended Actions
    recommended_actions: List[RecommendedAction] = Field(default_factory=list)

    # Section 9 — Final Analyst Summary
    final_analyst_summary: str = Field(
        ...,
        description="Narrative closing statement from the agent summarising the investigation.",
    )

    model_config = ConfigDict(arbitrary_types_allowed=True)

    def export_markdown(self) -> str:
        """
        Export the full investigation report as a clean, professionally formatted Markdown document.
        Covers all 10 sections including goal formulation, failure recovery audits, findings, and remediation.
        """
        lines = []
        lines.append(f"# AI SOC Alert Investigation Report: {self.report_id}")
        lines.append("")
        gen_str = self.generated_at.strftime('%Y-%m-%d %H:%M:%S UTC') if hasattr(self.generated_at, 'strftime') else str(self.generated_at)
        lines.append(f"**Generated At:** {gen_str}  ")
        lines.append(f"**Agent Version:** {self.agent_version} | **Model:** {self.model_used} | **Iterations:** {self.total_iterations}  ")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Section 0: Autonomous Goal & Plan
        lines.append("## 0. Autonomous Investigation Goal & Decomposition")
        lines.append("")
        lines.append(f"**Natural Language Goal:** {self.investigation_goal}")
        lines.append("")
        if self.investigation_plan:
            plan = self.investigation_plan
            if plan.get("primary_hypothesis"):
                lines.append(f"**Primary Hypothesis:** {plan['primary_hypothesis']}")
                lines.append("")
            iocs = plan.get("key_iocs", [])
            if iocs:
                lines.append(f"**Identified IoCs:** {', '.join(f'`{ioc}`' for ioc in iocs)}")
                lines.append("")
            tools = plan.get("anticipated_tools", [])
            if tools:
                lines.append(f"**Anticipated Tools:** {', '.join(f'`{t}`' for t in tools)}")
                lines.append("")
            sub_goals = plan.get("sub_goals", [])
            if sub_goals:
                lines.append("### Milestones & Sub-Goals")
                lines.append("")
                lines.append("| ID | Status | Description | Target Tool |")
                lines.append("| :--- | :--- | :--- | :--- |")
                for sg in sub_goals:
                    status = sg.get("status", "PENDING")
                    status_badge = "✅ COMPLETED" if status == "COMPLETED" else f"⏳ {status}"
                    lines.append(f"| {sg.get('id', 'SG')} | {status_badge} | {sg.get('description', '')} | `{sg.get('target_tool', 'N/A')}` |")
                lines.append("")
        lines.append("---")
        lines.append("")

        # Section 0.5: Tool Failures & Recovery Audit (if any)
        if self.tool_failures_and_recoveries:
            lines.append("## 🛠️ Tool Failure Simulation & Autonomous Recovery Audit")
            lines.append("")
            lines.append(f"> [!WARNING]")
            lines.append(f"> **Xiarch Assessment Failure Simulation Active**: The agent encountered {len(self.tool_failures_and_recoveries)} simulated tool disruption(s) and executed autonomous recovery strategies.")
            lines.append("")
            for idx, event in enumerate(self.tool_failures_and_recoveries, 1):
                rec_status = event.get("recovery_status", "UNKNOWN")
                badge = "🛡️ RECOVERED" if rec_status == "RECOVERED" else "⚠️ PENDING"
                lines.append(f"### Disruption #{idx}: `{event.get('tool_name')}` [{badge}]")
                lines.append(f"- **Failure Type:** `{event.get('failure_type')}`")
                lines.append(f"- **Simulated Error:** `{event.get('error_message')}`")
                lines.append(f"- **Recovery Strategy:** `{event.get('recovery_strategy', 'N/A')}`")
                lines.append(f"- **Recovery Details:** {event.get('recovery_details', 'N/A')}")
                lines.append("")
            lines.append("---")
            lines.append("")

        # Section 1: Alert Summary
        lines.append("## 1. Alert Summary")
        lines.append("")
        lines.append(self.alert_summary)
        lines.append("")
        lines.append("---")
        lines.append("")

        # Section 2: Alert Details
        lines.append("## 2. Alert Details")
        lines.append("")
        details = self.alert_details
        lines.append("| Field | Value |")
        lines.append("| :--- | :--- |")
        lines.append(f"| **Alert Type** | {details.alert_type or 'N/A'} |")
        lines.append(f"| **Severity** | {details.severity.value if hasattr(details.severity, 'value') else details.severity} |")
        lines.append(f"| **Source IP** | `{details.source_ip or 'N/A'}` |")
        lines.append(f"| **Target IP** | `{details.target_ip or 'N/A'}` |")
        lines.append(f"| **Domain** | `{details.domain or 'N/A'}` |")
        lines.append(f"| **Username** | `{details.username or 'N/A'}` |")
        if details.additional_iocs:
            lines.append(f"| **Additional IoCs** | {', '.join(f'`{i}`' for i in details.additional_iocs)} |")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Section 3: Evidence Collected
        lines.append("## 3. Evidence Collected")
        lines.append("")
        if self.evidence_collected:
            for ev in self.evidence_collected:
                confirmed = "✅ Confirmed" if ev.is_confirmed else "⚠️ Simulated"
                lines.append(f"### Tool: `{ev.tool_name}` ({confirmed} - `{ev.data_source_note}`)")
                lines.append(f"- **Input Used:** `{ev.input_used}`")
                lines.append(f"- **Output Summary:** {ev.output_summary}")
                lines.append("")
        else:
            lines.append("*No evidence collected.*")
            lines.append("")
        lines.append("---")
        lines.append("")

        # Section 4: Investigation Steps Trace
        lines.append("## 4. Investigation Steps Trace")
        lines.append("")
        for step in self.investigation_steps:
            lines.append(f"**Step {step.step_number} [{step.action_type}]:** {step.description}  ")
            if step.tool_name:
                lines.append(f"- Tool: `{step.tool_name}`  ")
            if step.tool_input:
                lines.append(f"- Input: `{step.tool_input}`  ")
            if step.tool_output_summary:
                lines.append(f"- Output: {step.tool_output_summary}  ")
            if step.reasoning:
                lines.append(f"- Reasoning: *{step.reasoning}*  ")
            lines.append("")
        lines.append("---")
        lines.append("")

        # Section 5: Findings
        lines.append("## 5. Key Findings")
        lines.append("")
        if self.findings:
            for f in self.findings:
                conf = "CONFIRMED" if f.is_confirmed else "SUSPECTED"
                sev_val = f.severity.value if hasattr(f.severity, 'value') else f.severity
                lines.append(f"### [{sev_val}] {f.title} ({conf})")
                lines.append(f"{f.description}")
                lines.append("")
                if f.supporting_evidence:
                    lines.append(f"*Supporting Evidence: {', '.join(f'`{e}`' for e in f.supporting_evidence)}*")
                    lines.append("")
        else:
            lines.append("*No findings recorded.*")
            lines.append("")
        lines.append("---")
        lines.append("")

        # Section 6: Risk Assessment
        lines.append("## 6. Risk Assessment")
        lines.append("")
        risk = self.risk_assessment
        risk_lvl = risk.overall_risk_level.value if hasattr(risk.overall_risk_level, 'value') else risk.overall_risk_level
        lines.append(f"- **Overall Risk Level:** `{risk_lvl}` (Risk Score: **{risk.risk_score}/100**)")
        lines.append(f"- **Attack Vector:** {risk.attack_vector or 'N/A'}")
        lines.append(f"- **Potential Impact:** {risk.potential_impact}")
        if risk.affected_assets:
            lines.append(f"- **Affected Assets:** {', '.join(risk.affected_assets)}")
        if risk.threat_actor_assessment:
            lines.append(f"- **Threat Actor Assessment:** {risk.threat_actor_assessment}")
        lines.append("")
        lines.append("---")
        lines.append("")

        # Section 7: Confidence & Limitations
        lines.append("## 7. Confidence & Limitations")
        lines.append("")
        conf = self.confidence_and_limitations
        conf_lvl = conf.overall_confidence.value if hasattr(conf.overall_confidence, 'value') else conf.overall_confidence
        lines.append(f"- **Overall Confidence:** `{conf_lvl}` — {conf.confidence_rationale}")
        lines.append("")
        if conf.data_limitations:
            lines.append("**Data Limitations:**")
            for lim in conf.data_limitations:
                lines.append(f"- {lim}")
            lines.append("")
        if conf.assumptions_made:
            lines.append("**Assumptions Made:**")
            for asm in conf.assumptions_made:
                lines.append(f"- {asm}")
            lines.append("")
        if conf.recommended_additional_data:
            lines.append("**Recommended Additional Data:**")
            for rad in conf.recommended_additional_data:
                lines.append(f"- {rad}")
            lines.append("")
        lines.append("---")
        lines.append("")

        # Section 8: Recommended Actions
        lines.append("## 8. Recommended Actions")
        lines.append("")
        if self.recommended_actions:
            for act in self.recommended_actions:
                team = f" (Assignee: {act.responsible_team})" if act.responsible_team else ""
                lines.append(f"- **[{act.priority}]** {act.action}{team}")
                lines.append(f"  - *Rationale:* {act.rationale}")
            lines.append("")
        else:
            lines.append("*No actions recommended.*")
            lines.append("")
        lines.append("---")
        lines.append("")

        # Section 9: Final Analyst Summary
        lines.append("## 9. Final Analyst Summary")
        lines.append("")
        lines.append(self.final_analyst_summary)
        lines.append("")
        lines.append("---")
        lines.append("*Report generated autonomously by AI SOC Alert Investigation Agent.*")

        return "\n".join(lines)
