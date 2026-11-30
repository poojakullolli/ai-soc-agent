"""
tests/test_report_export.py — Unit tests for Markdown report export and formatting.
"""

from datetime import datetime, timezone
import pytest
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


@pytest.fixture
def sample_report():
    """Build a comprehensive sample InvestigationReport for testing export."""
    return InvestigationReport(
        report_id="RPT-TEST1234",
        generated_at=datetime(2026, 11, 30, 12, 0, 0, tzinfo=timezone.utc),
        agent_version="1.0.0",
        model_used="gpt-4o",
        total_iterations=2,
        investigation_goal="Identify root cause and containment strategy for brute-force alert.",
        investigation_plan={
            "primary_hypothesis": "External attacker brute-forcing SSH credentials.",
            "key_iocs": ["185.220.101.45", "10.0.0.5"],
            "anticipated_tools": ["lookup_ip_reputation", "analyze_logs"],
            "sub_goals": [
                {
                    "id": "SG-1",
                    "description": "Check IP reputation on threat feed",
                    "target_tool": "lookup_ip_reputation",
                    "status": "COMPLETED",
                },
                {
                    "id": "SG-2",
                    "description": "Inspect host authentication logs",
                    "target_tool": "analyze_logs",
                    "status": "COMPLETED",
                },
            ],
        },
        tool_failures_and_recoveries=[
            {
                "event_id": "FAIL-1",
                "tool_name": "lookup_ip_reputation",
                "failure_type": "TIMEOUT",
                "error_message": "SIMULATED_TEST_FAILURE: TIMEOUT after 10000ms",
                "recovery_status": "RECOVERED",
                "recovery_strategy": "ALTERNATIVE_TOOL_SELECTED",
                "recovery_details": "Pivoted dynamically to analyze_logs",
            }
        ],
        alert_summary="Brute-force attack from 185.220.101.45 successfully mitigated.",
        alert_details=AlertDetails(
            raw_alert="Failed SSH attempts from 185.220.101.45 targeting user deploy.",
            severity=AlertSeverity.HIGH,
            alert_type="SSH Brute Force",
            source_ip="185.220.101.45",
            target_ip="10.0.0.5",
            username="deploy",
            additional_iocs=["185.220.101.45"],
        ),
        evidence_collected=[
            EvidenceItem(
                tool_name="analyze_logs",
                evidence_type=EvidenceType.LOG_ANALYSIS,
                input_used='{"source_ip": "185.220.101.45"}',
                output_summary="Found 5 authentication failures followed by login.",
                is_confirmed=True,
                data_source_note="SIMULATED_DATA",
            )
        ],
        investigation_steps=[
            InvestigationStep(
                step_number=1,
                action_type="PLANNING",
                description="Goal decomposition complete",
            ),
            InvestigationStep(
                step_number=2,
                action_type="TOOL_CALL",
                description="Executed analyze_logs",
                tool_name="analyze_logs",
                tool_input='{"source_ip": "185.220.101.45"}',
                tool_output_summary="5 failures detected",
            ),
        ],
        findings=[
            Finding(
                title="Credential Compromise Confirmed",
                description="User account deploy was breached via password spray.",
                severity=AlertSeverity.HIGH,
                is_confirmed=True,
                supporting_evidence=["analyze_logs"],
            )
        ],
        risk_assessment=RiskAssessment(
            overall_risk_level=RiskLevel.HIGH,
            risk_score=85,
            attack_vector="External SSH",
            affected_assets=["10.0.0.5", "deploy"],
            potential_impact="Unauthorized administrative access",
            threat_actor_assessment="Automated scanner botnet",
        ),
        confidence_and_limitations=ConfidenceAndLimitations(
            overall_confidence=ConfidenceLevel.HIGH,
            confidence_rationale="Direct log correlation",
            data_limitations=["Packet capture not available"],
            assumptions_made=["Deploy account password was weak"],
            recommended_additional_data=["EDR process telemetry"],
        ),
        recommended_actions=[
            RecommendedAction(
                priority="IMMEDIATE",
                action="Isolate host 10.0.0.5",
                rationale="Prevent lateral movement",
                responsible_team="Incident Response",
            )
        ],
        final_analyst_summary="Investigation confirmed compromise. Containment initiated.",
    )


def test_export_markdown_sections_present(sample_report):
    """Verify that all core sections are present in exported markdown."""
    md = sample_report.export_markdown()

    assert "# AI SOC Alert Investigation Report: RPT-TEST1234" in md
    assert "## 0. Autonomous Investigation Goal & Decomposition" in md
    assert "## 🛠️ Tool Failure Simulation & Autonomous Recovery Audit" in md
    assert "## 1. Alert Summary" in md
    assert "## 2. Alert Details" in md
    assert "## 3. Evidence Collected" in md
    assert "## 4. Investigation Steps Trace" in md
    assert "## 5. Key Findings" in md
    assert "## 6. Risk Assessment" in md
    assert "## 7. Confidence & Limitations" in md
    assert "## 8. Recommended Actions" in md
    assert "## 9. Final Analyst Summary" in md


def test_export_markdown_goal_and_milestones(sample_report):
    """Verify that goal decomposition and milestone table render properly."""
    md = sample_report.export_markdown()

    assert "**Natural Language Goal:** Identify root cause and containment strategy for brute-force alert." in md
    assert "**Primary Hypothesis:** External attacker brute-forcing SSH credentials." in md
    assert "`185.220.101.45`" in md
    assert "| SG-1 | ✅ COMPLETED | Check IP reputation on threat feed | `lookup_ip_reputation` |" in md


def test_export_markdown_failure_audit_rendering(sample_report):
    """Verify that tool failure simulation and recovery audit renders with badges."""
    md = sample_report.export_markdown()

    assert "Disruption #1: `lookup_ip_reputation` [🛡️ RECOVERED]" in md
    assert "**Failure Type:** `TIMEOUT`" in md
    assert "**Recovery Strategy:** `ALTERNATIVE_TOOL_SELECTED`" in md


def test_export_markdown_without_failures():
    """Verify that reports without tool failures omit Section 0.5 cleanly."""
    clean_report = InvestigationReport(
        report_id="RPT-CLEAN",
        model_used="gpt-4o",
        total_iterations=1,
        alert_summary="Clean scan completed.",
        alert_details=AlertDetails(raw_alert="Scan detected", severity=AlertSeverity.LOW),
        risk_assessment=RiskAssessment(
            overall_risk_level=RiskLevel.LOW,
            risk_score=15,
            potential_impact="None",
        ),
        confidence_and_limitations=ConfidenceAndLimitations(
            overall_confidence=ConfidenceLevel.HIGH,
            confidence_rationale="Direct analysis",
        ),
        final_analyst_summary="No action required.",
    )

    md = clean_report.export_markdown()
    assert "## 🛠️ Tool Failure Simulation & Autonomous Recovery Audit" not in md
    assert "## 1. Alert Summary" in md
    assert "Clean scan completed." in md
