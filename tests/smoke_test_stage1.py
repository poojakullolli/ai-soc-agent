"""
Stage 1 smoke test — validates that the Pydantic report model can be instantiated
correctly without any OpenAI API calls.

Run with:
    python tests/smoke_test_stage1.py
"""

import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from datetime import datetime
from models.report import (
    AlertSeverity,
    RiskLevel,
    ConfidenceLevel,
    AlertDetails,
    EvidenceItem,
    EvidenceType,
    InvestigationStep,
    Finding,
    RiskAssessment,
    ConfidenceAndLimitations,
    RecommendedAction,
    InvestigationReport,
)


def test_alert_details():
    """AlertDetails can be constructed with minimal required fields."""
    details = AlertDetails(
        raw_alert="Multiple failed SSH logins from IP 185.220.101.45",
        severity=AlertSeverity.HIGH,
        alert_type="Brute Force",
        source_ip="185.220.101.45",
        target_ip="10.0.0.5",
    )
    assert details.raw_alert != ""
    assert details.severity == AlertSeverity.HIGH
    print("  [PASS] AlertDetails instantiation")


def test_evidence_item():
    """EvidenceItem is correctly created with defaults."""
    item = EvidenceItem(
        tool_name="ip_reputation_tool",
        evidence_type=EvidenceType.IP_REPUTATION,
        input_used="185.220.101.45",
        output_summary="IP flagged as Tor exit node with 95 abuse score.",
        is_confirmed=False,
        data_source_note="SIMULATED_DATA",
    )
    assert item.tool_name == "ip_reputation_tool"
    assert item.is_confirmed is False
    print("  [PASS] EvidenceItem instantiation")


def test_investigation_step():
    """InvestigationStep is correctly numbered and typed."""
    step = InvestigationStep(
        step_number=1,
        action_type="TOOL_CALL",
        description="Called ip_reputation_tool on 185.220.101.45",
        tool_name="ip_reputation_tool",
        tool_input="185.220.101.45",
        tool_output_summary="High-risk Tor exit node detected.",
    )
    assert step.step_number == 1
    print("  [PASS] InvestigationStep instantiation")


def test_full_report():
    """Full InvestigationReport can be built and serialised."""
    report = InvestigationReport(
        report_id="RPT-TEST-001",
        agent_version="1.0.0",
        model_used="gpt-4o",
        total_iterations=3,
        alert_summary="A potential brute-force attack was detected from a known Tor exit node.",
        alert_details=AlertDetails(
            raw_alert="Multiple failed SSH logins from IP 185.220.101.45",
            severity=AlertSeverity.HIGH,
            alert_type="Brute Force",
            source_ip="185.220.101.45",
            target_ip="10.0.0.5",
        ),
        evidence_collected=[
            EvidenceItem(
                tool_name="ip_reputation_tool",
                evidence_type=EvidenceType.IP_REPUTATION,
                input_used="185.220.101.45",
                output_summary="Tor exit node with high abuse score.",
                data_source_note="SIMULATED_DATA",
            )
        ],
        investigation_steps=[
            InvestigationStep(
                step_number=1,
                action_type="TOOL_CALL",
                description="IP reputation lookup",
                tool_name="ip_reputation_tool",
                tool_input="185.220.101.45",
            )
        ],
        findings=[
            Finding(
                title="Tor Exit Node Detected as Source",
                description="The source IP is a known Tor exit node commonly used to anonymise attack traffic.",
                severity=AlertSeverity.HIGH,
                is_confirmed=False,
                supporting_evidence=["ip_reputation_tool"],
            )
        ],
        risk_assessment=RiskAssessment(
            overall_risk_level=RiskLevel.HIGH,
            risk_score=78,
            attack_vector="External network via Tor",
            affected_assets=["10.0.0.5 (SSH service)"],
            potential_impact="Credential compromise and unauthorized system access.",
        ),
        confidence_and_limitations=ConfidenceAndLimitations(
            overall_confidence=ConfidenceLevel.MEDIUM,
            confidence_rationale="Simulated threat intel used; real API would increase confidence.",
            data_limitations=["No SIEM logs available", "Threat intel is simulated"],
            assumptions_made=["All login failures are from the same actor"],
        ),
        recommended_actions=[
            RecommendedAction(
                priority="IMMEDIATE",
                action="Block the source IP at the perimeter firewall.",
                rationale="High-abuse Tor exit node with brute-force behaviour confirmed.",
                responsible_team="Network Security",
            )
        ],
        final_analyst_summary=(
            "The investigation identified a likely brute-force attack originating from a Tor exit node. "
            "Immediate firewall action is recommended. Confidence is medium due to simulated data."
        ),
    )

    # Serialise to JSON and back
    json_str = report.model_dump_json(indent=2)
    assert "RPT-TEST-001" in json_str
    print("  [PASS] Full InvestigationReport instantiation and JSON serialisation")
    return report


def test_risk_score_bounds():
    """Risk score must be 0–100; Pydantic should reject out-of-range values."""
    try:
        RiskAssessment(
            overall_risk_level=RiskLevel.HIGH,
            risk_score=150,  # invalid
            potential_impact="Test",
        )
        print("  [FAIL] RiskAssessment should have rejected risk_score=150")
        sys.exit(1)
    except Exception:
        print("  [PASS] Pydantic correctly rejects risk_score > 100")


if __name__ == "__main__":
    print("\n=== Stage 1 Smoke Tests ===\n")
    test_alert_details()
    test_evidence_item()
    test_investigation_step()
    test_full_report()
    test_risk_score_bounds()
    print("\n[ALL PASS] All Stage 1 smoke tests passed.\n")
