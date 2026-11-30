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
