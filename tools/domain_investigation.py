"""
tools/domain_investigation.py — Domain Investigation Tool

Investigates a domain name and returns:
- WHOIS registration data
- DNS record simulation
- Domain age and reputation score
- Phishing / typosquatting indicators
- Blocklist status
- Associated IP addresses

This tool is READ-ONLY. It never modifies DNS, domains or any external data.
"""

from __future__ import annotations

import logging
import re
from typing import Any, Dict, List, Optional

logger = logging.getLogger("soc_agent.tools.domain_investigation")

# ---------------------------------------------------------------------------
# Simulated domain intelligence database
# ---------------------------------------------------------------------------

_DOMAIN_DATABASE: Dict[str, Dict[str, Any]] = {
    "phishing-bank-secure.xyz": {
        "registrar": "NameCheap, Inc.",
        "registration_date": "2026-11-25",
        "expiration_date": "2027-11-25",
        "domain_age_days": 5,
        "registrant_country": "RU",
        "registrant_email": "privacy@whoisguard.com",  # privacy-protected
        "privacy_protected": True,
        "is_blocklisted": True,
        "blocklists": ["PhishTank", "OpenPhish", "Google Safe Browsing"],
        "reputation_score": 8,  # 0–100, higher = more trustworthy
        "categories": ["Phishing", "Financial Fraud"],
        "dns_records": {
            "A": ["198.51.100.22"],
            "MX": ["mail.phishing-bank-secure.xyz"],
            "NS": ["ns1.namecheap.com", "ns2.namecheap.com"],
            "TXT": [],
        },
        "ssl_certificate": {
            "issuer": "Let's Encrypt",
            "valid_from": "2026-11-25",
            "valid_to": "2027-02-25",
            "subject": "phishing-bank-secure.xyz",
        },
        "similar_to_legitimate": ["bankofamerica.com", "chase.com"],
        "phishing_indicators": [
            "Domain registered very recently (5 days ago)",
            "Contains 'bank' and 'secure' keywords — common phishing pattern",
            "Unusual TLD (.xyz) for a financial institution",
            "Listed on PhishTank and OpenPhish",
            "Registrant is privacy-protected",
        ],
        "confidence": "HIGH",
    },
    "malicious-c2.ru": {
        "registrar": "REG.RU LLC",
        "registration_date": "2024-01-10",
        "expiration_date": "2027-01-10",
        "domain_age_days": 1055,
        "registrant_country": "RU",
        "registrant_email": "privacy@reg.ru",
        "privacy_protected": True,
        "is_blocklisted": True,
        "blocklists": ["Spamhaus", "MalwareBazaar", "URLhaus"],
        "reputation_score": 2,
        "categories": ["Command & Control", "Malware Distribution", "Botnet"],
        "dns_records": {
            "A": ["198.51.100.22"],
            "MX": [],
            "NS": ["ns1.reg.ru", "ns2.reg.ru"],
            "TXT": [],
        },
        "ssl_certificate": None,
        "similar_to_legitimate": [],
        "phishing_indicators": [
            "Known C2 domain used in multiple malware campaigns",
            "Listed on Spamhaus DROP list",
            "Hosts malware payloads (payload.sh referenced in log)",
        ],
        "confidence": "HIGH",
    },
    "google.com": {
        "registrar": "MarkMonitor Inc.",
        "registration_date": "1997-09-15",
        "expiration_date": "2028-09-14",
        "domain_age_days": 10637,
        "registrant_country": "US",
        "registrant_email": "dns-admin@google.com",
        "privacy_protected": False,
        "is_blocklisted": False,
        "blocklists": [],
        "reputation_score": 100,
        "categories": ["Search Engine", "Legitimate Business"],
        "dns_records": {
            "A": ["142.250.80.46"],
            "MX": ["aspmx.l.google.com"],
            "NS": ["ns1.google.com", "ns2.google.com"],
            "TXT": ["v=spf1 include:_spf.google.com ~all"],
        },
        "ssl_certificate": {
            "issuer": "Google Trust Services",
            "valid_from": "2026-10-01",
            "valid_to": "2026-12-31",
            "subject": "google.com",
        },
        "similar_to_legitimate": [],
        "phishing_indicators": [],
        "confidence": "HIGH",
    },
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_SUSPICIOUS_TLD = {".xyz", ".top", ".ru", ".cn", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw"}
_SUSPICIOUS_KEYWORDS = ["bank", "secure", "login", "account", "verify", "update", "paypal",
                        "amazon", "microsoft", "apple", "google", "support", "service"]


def _extract_tld(domain: str) -> str:
    parts = domain.lower().split(".")
    return f".{parts[-1]}" if len(parts) > 1 else ""


def _typosquat_check(domain: str) -> List[str]:
    """Very simple heuristic: flag if the domain contains suspicious keywords."""
    flags: List[str] = []
    lower = domain.lower()
    for kw in _SUSPICIOUS_KEYWORDS:
        if kw in lower:
            flags.append(f"Contains suspicious keyword: '{kw}'")
    tld = _extract_tld(domain)
    if tld in _SUSPICIOUS_TLD:
        flags.append(f"Uses suspicious TLD: '{tld}'")
    return flags


# ---------------------------------------------------------------------------
# Public tool function
# ---------------------------------------------------------------------------

def investigate_domain(domain: str) -> Dict[str, Any]:
    """
    Investigate a domain name for malicious activity and reputation.

    Args:
        domain: The fully-qualified domain name (FQDN) to investigate.
                e.g. 'phishing-bank-secure.xyz' or 'malicious-c2.ru'

    Returns:
        A dict with WHOIS data, DNS records, blocklist status, reputation score,
        and phishing indicators.
    """
    logger.info("domain_investigation called — domain=%s", domain)

    if isinstance(domain, dict):
        domain = domain.get("domain", "")
    if not isinstance(domain, str):
        domain = str(domain) if domain is not None else ""

    # Normalise — remove protocol and trailing slashes
    domain = re.sub(r"^https?://", "", domain, flags=re.IGNORECASE).split("/")[0].strip().lower()

    if not domain or "." not in domain:
        return {
            "status": "error",
            "message": f"Invalid domain name: '{domain}'. Domain must be a valid hostname with an extension (e.g., example.com).",
            "data_source": "SIMULATED_DATA",
        }

    data = _DOMAIN_DATABASE.get(domain)

    # Heuristic analysis even for unknown domains
    heuristic_flags = _typosquat_check(domain)

    if data is None:
        return {
            "status": "success",
            "domain": domain,
            "data_source": "SIMULATED_DATA",
            "found_in_threat_feeds": False,
            "is_blocklisted": False,
            "blocklists": [],
            "reputation_score": 50,
            "risk_level": "UNKNOWN",
            "heuristic_flags": heuristic_flags,
            "phishing_indicators": heuristic_flags,
            "confidence": "LOW",
            "note": (
                "Domain not found in simulated threat feed. "
                "In production, query VirusTotal, URLVoid, or PhishTank APIs."
            ),
            "analysis_summary": (
                f"Domain '{domain}' was not found in threat intelligence feeds. "
                + (f"Heuristic flags: {', '.join(heuristic_flags)}." if heuristic_flags else "No heuristic flags raised.")
            ),
        }

    # Determine risk level from reputation score
    score = data["reputation_score"]
    if score <= 15:
        risk_level = "CRITICAL"
    elif score <= 30:
        risk_level = "HIGH"
    elif score <= 50:
        risk_level = "MEDIUM"
    elif score <= 75:
        risk_level = "LOW"
    else:
        risk_level = "CLEAN"

    all_indicators = data["phishing_indicators"] + heuristic_flags

    findings: List[str] = []
    if data["is_blocklisted"]:
        findings.append(f"BLOCKLISTED: Domain appears on {len(data['blocklists'])} blocklists: {', '.join(data['blocklists'])}")
    if data["domain_age_days"] < 30:
        findings.append(f"NEWLY_REGISTERED: Domain is only {data['domain_age_days']} days old — high risk indicator.")
    if data.get("similar_to_legitimate"):
        findings.append(f"BRAND_IMPERSONATION: May be impersonating: {', '.join(data['similar_to_legitimate'])}")
    if data["privacy_protected"]:
        findings.append("WHOIS_PRIVACY: Registrant identity hidden — common in malicious registrations.")
    if "Command & Control" in data.get("categories", []):
        findings.append("C2_INFRASTRUCTURE: Domain classified as Command & Control server.")

    return {
        "status": "success",
        "domain": domain,
        "data_source": "SIMULATED_DATA",
        "found_in_threat_feeds": True,
        "whois": {
            "registrar": data["registrar"],
            "registration_date": data["registration_date"],
            "expiration_date": data["expiration_date"],
            "domain_age_days": data["domain_age_days"],
            "registrant_country": data["registrant_country"],
            "registrant_email": data["registrant_email"],
            "privacy_protected": data["privacy_protected"],
        },
        "dns_records": data["dns_records"],
        "ssl_certificate": data.get("ssl_certificate"),
        "reputation": {
            "score": score,
            "risk_level": risk_level,
            "categories": data["categories"],
        },
        "blocklist_status": {
            "is_blocklisted": data["is_blocklisted"],
            "blocklists": data["blocklists"],
        },
        "threat_indicators": all_indicators,
        "similar_to_legitimate_domains": data.get("similar_to_legitimate", []),
        "confidence": data["confidence"],
        "findings": findings,
        "analysis_summary": (
            f"Domain '{domain}' has a reputation score of {score}/100 (risk: {risk_level}). "
            f"Age: {data['domain_age_days']} days. "
            f"Blocklists: {', '.join(data['blocklists']) if data['blocklists'] else 'None'}. "
            + (f"Threat indicators: {'; '.join(all_indicators[:3])}." if all_indicators else "No threat indicators found.")
        ),
    }
