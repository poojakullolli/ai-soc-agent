"""
tools/security_evidence.py — Security Evidence Analysis Tool

Cross-correlates collected evidence from multiple investigation sources to:
- Identify patterns across log, IP, and domain findings
- Assess attack chain reconstruction
- Score the overall threat level
- Identify missing evidence gaps
- Produce a synthesised threat assessment

This tool is READ-ONLY. It analyses and synthesises data only.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

logger = logging.getLogger("soc_agent.tools.security_evidence")

# ---------------------------------------------------------------------------
# Attack pattern library
# ---------------------------------------------------------------------------

_ATTACK_PATTERNS: List[Dict[str, Any]] = [
    {
        "id": "PATTERN-001",
        "name": "Brute Force followed by Compromise",
        "description": "Multiple authentication failures followed by a successful login from the same source.",
        "indicators": ["authentication_failure", "authentication_success", "same_source"],
        "mitre_tactic": "TA0006 - Credential Access",
        "mitre_technique": "T1110 - Brute Force",
        "risk_contribution": 35,
    },
    {
        "id": "PATTERN-002",
        "name": "Tor Exit Node Attack Source",
        "description": "Attack traffic originating from a known Tor exit node, indicating deliberate anonymisation.",
        "indicators": ["is_tor", "is_malicious"],
        "mitre_tactic": "TA0005 - Defense Evasion",
        "mitre_technique": "T1090.003 - Multi-hop Proxy",
        "risk_contribution": 20,
    },
    {
        "id": "PATTERN-003",
        "name": "Command & Control Beacon",
        "description": "Outbound connection to known C2 infrastructure, possibly downloading a payload.",
        "indicators": ["c2_domain", "curl_command", "malicious_domain"],
        "mitre_tactic": "TA0011 - Command and Control",
        "mitre_technique": "T1071 - Application Layer Protocol",
        "risk_contribution": 30,
    },
    {
        "id": "PATTERN-004",
        "name": "Lateral Movement via SSH",
        "description": "Internal host-to-host SSH connections following external compromise.",
        "indicators": ["lateral_movement", "internal_ssh", "post_compromise"],
        "mitre_tactic": "TA0008 - Lateral Movement",
        "mitre_technique": "T1021.004 - Remote Services: SSH",
        "risk_contribution": 25,
    },
    {
        "id": "PATTERN-005",
        "name": "Phishing with Credential Harvesting",
        "description": "User visited a known phishing domain and submitted credentials.",
        "indicators": ["phishing_domain", "credential_submission", "blocklisted_domain"],
        "mitre_tactic": "TA0001 - Initial Access",
        "mitre_technique": "T1566.002 - Phishing: Spearphishing Link",
        "risk_contribution": 25,
    },
    {
        "id": "PATTERN-006",
        "name": "Privilege Escalation Attempt",
        "description": "Commands suggesting an attempt to escalate privileges after initial access.",
        "indicators": ["sudo_check", "passwd_read", "privilege_commands"],
        "mitre_tactic": "TA0004 - Privilege Escalation",
        "mitre_technique": "T1548 - Abuse Elevation Control Mechanism",
        "risk_contribution": 20,
    },
]

# ---------------------------------------------------------------------------
# Public tool function
# ---------------------------------------------------------------------------

def analyze_security_evidence(
    alert_description: str,
    log_findings: Optional[List[str]] = None,
    ip_findings: Optional[List[str]] = None,
    domain_findings: Optional[List[str]] = None,
    additional_context: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Cross-correlate all collected investigation evidence and produce a
    synthesised threat assessment.

    Args:
        alert_description:  The original alert text or summary.
        log_findings:       List of finding strings from log_analysis tool.
        ip_findings:        List of finding strings from ip_reputation tool.
        domain_findings:    List of finding strings from domain_investigation tool.
        additional_context: Any additional free-text context from the analyst.

    Returns:
        A dict containing matched attack patterns, MITRE ATT&CK mappings,
        a risk score, evidence gaps, and a synthesised threat assessment.
    """
    if not isinstance(alert_description, str):
        alert_description = str(alert_description) if alert_description is not None else ""
    if not isinstance(additional_context, str):
        additional_context = str(additional_context) if additional_context is not None else ""

    logger.info("security_evidence analysis called — alert=%s...", alert_description[:80])

    if isinstance(log_findings, str):
        log_findings = [log_findings]
    elif not isinstance(log_findings, list):
        log_findings = [str(log_findings)] if log_findings is not None else []
    else:
        log_findings = [str(f) for f in log_findings]

    if isinstance(ip_findings, str):
        ip_findings = [ip_findings]
    elif not isinstance(ip_findings, list):
        ip_findings = [str(ip_findings)] if ip_findings is not None else []
    else:
        ip_findings = [str(f) for f in ip_findings]

    if isinstance(domain_findings, str):
        domain_findings = [domain_findings]
    elif not isinstance(domain_findings, list):
        domain_findings = [str(domain_findings)] if domain_findings is not None else []
    else:
        domain_findings = [str(f) for f in domain_findings]

    all_findings: List[str] = log_findings + ip_findings + domain_findings
    all_text = " ".join(all_findings + [alert_description, additional_context]).lower()


    # ---- Match attack patterns --------------------------------------------
    matched_patterns: List[Dict[str, Any]] = []
    total_risk_score = 0

    for pattern in _ATTACK_PATTERNS:
        # Simple keyword-based matching against all collected evidence text
        match_score = 0
        matched_indicators: List[str] = []

        indicator_keywords = {
            "authentication_failure": ["brute_force", "failed", "failure", "authentication_failure"],
            "authentication_success": ["successful_login", "authentication_success", "accepted"],
            "same_source": ["from", "source_ip"],
            "is_tor": ["tor", "exit node", "tor_exit_node"],
            "is_malicious": ["malicious", "abuse score", "malicious_ip"],
            "c2_domain": ["c2", "command & control", "c2_infrastructure"],
            "curl_command": ["curl", "wget", "payload.sh"],
            "malicious_domain": ["malicious-c2", "blocklist", "blocklisted"],
            "lateral_movement": ["lateral_movement", "lateral movement", "internal"],
            "internal_ssh": ["10.0.0.", "ssh"],
            "post_compromise": ["after", "login", "credential"],
            "phishing_domain": ["phishing", "phishing_domain", "phishing-bank"],
            "credential_submission": ["credential", "post", "login", "submit"],
            "blocklisted_domain": ["blocklist", "phishtank", "openphish"],
            "sudo_check": ["sudo", "sudo -l", "privilege"],
            "passwd_read": ["/etc/passwd", "/etc/shadow", "cat /etc"],
            "privilege_commands": ["whoami", "id", "sudo", "privilege"],
        }

        for indicator in pattern["indicators"]:
            keywords = indicator_keywords.get(indicator, [indicator])
            for kw in keywords:
                if kw in all_text:
                    match_score += 1
                    matched_indicators.append(indicator)
                    break

        if match_score >= 1:
            matched_patterns.append({
                "pattern_id": pattern["id"],
                "pattern_name": pattern["name"],
                "description": pattern["description"],
                "matched_indicators": list(set(matched_indicators)),
                "mitre_tactic": pattern["mitre_tactic"],
                "mitre_technique": pattern["mitre_technique"],
                "risk_contribution": pattern["risk_contribution"],
                "confidence": "HIGH" if match_score >= 2 else "MEDIUM",
            })
            total_risk_score += pattern["risk_contribution"]

    # Cap risk score at 100
    total_risk_score = min(total_risk_score, 100)

    # ---- Determine overall risk level -------------------------------------
    if total_risk_score >= 80:
        risk_level = "CRITICAL"
    elif total_risk_score >= 60:
        risk_level = "HIGH"
    elif total_risk_score >= 35:
        risk_level = "MEDIUM"
    elif total_risk_score >= 15:
        risk_level = "LOW"
    else:
        risk_level = "MINIMAL"

    # ---- Evidence gap analysis --------------------------------------------
    evidence_gaps: List[str] = []
    if not log_findings:
        evidence_gaps.append("No log analysis findings provided — log data could strengthen the assessment.")
    if not ip_findings:
        evidence_gaps.append("No IP reputation findings — recommend running IP lookup on all IPs in the alert.")
    if not domain_findings:
        evidence_gaps.append("No domain investigation findings — if domains are present, investigate them.")
    if "tor" not in all_text and "vpn" not in all_text:
        evidence_gaps.append("Attacker anonymisation method not determined — consider checking proxy/VPN indicators.")
    if len(matched_patterns) == 0:
        evidence_gaps.append("No attack patterns matched — may need more evidence or alert is a false positive.")

    # ---- MITRE ATT&CK summary --------------------------------------------
    mitre_tactics = list({p["mitre_tactic"] for p in matched_patterns})
    mitre_techniques = [p["mitre_technique"] for p in matched_patterns]

    # ---- Attack chain reconstruction -------------------------------------
    attack_chain: List[str] = []
    tactic_order = [
        "TA0001", "TA0002", "TA0003", "TA0004", "TA0005",
        "TA0006", "TA0007", "TA0008", "TA0009", "TA0010", "TA0011",
    ]
    sorted_patterns = sorted(
        matched_patterns,
        key=lambda p: tactic_order.index(p["mitre_tactic"][:6])
        if p["mitre_tactic"][:6] in tactic_order else 99,
    )
    for p in sorted_patterns:
        attack_chain.append(f"{p['mitre_tactic']} -> {p['pattern_name']}")

    return {
        "status": "success",
        "data_source": "SIMULATED_DATA",
        "alert_description": alert_description,
        "evidence_summary": {
            "log_findings_count": len(log_findings),
            "ip_findings_count": len(ip_findings),
            "domain_findings_count": len(domain_findings),
            "total_findings": len(all_findings),
        },
        "matched_attack_patterns": matched_patterns,
        "attack_chain": attack_chain,
        "mitre_coverage": {
            "tactics": mitre_tactics,
            "techniques": mitre_techniques,
        },
        "risk_assessment": {
            "total_risk_score": total_risk_score,
            "risk_level": risk_level,
        },
        "evidence_gaps": evidence_gaps,
        "findings": [
            f"PATTERN_MATCH: {p['pattern_name']} ({p['mitre_technique']}) — confidence: {p['confidence']}"
            for p in matched_patterns
        ],
        "analysis_summary": (
            f"Cross-correlation of {len(all_findings)} evidence items matched {len(matched_patterns)} "
            f"attack pattern(s) with a total risk score of {total_risk_score}/100 ({risk_level}). "
            + (f"Attack chain: {' -> '.join([p['pattern_name'] for p in sorted_patterns][:3])}." if attack_chain else "No clear attack chain identified.")
            + (f" Evidence gaps: {len(evidence_gaps)}." if evidence_gaps else "")
        ),
    }

