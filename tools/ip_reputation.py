"""
tools/ip_reputation.py — IP Reputation Lookup Tool

Looks up an IP address against simulated threat intelligence feeds and
returns reputation data including:
- Abuse score
- Known threat categories
- Geolocation
- ASN info
- Historical abuse reports
- Tor/VPN/proxy detection

This tool is READ-ONLY. It never blocks or modifies any network configuration.
"""

from __future__ import annotations

import ipaddress
import logging
from typing import Any, Dict, Optional

logger = logging.getLogger("soc_agent.tools.ip_reputation")

# ---------------------------------------------------------------------------
# Simulated threat intelligence database
# ---------------------------------------------------------------------------

_IP_DATABASE: Dict[str, Dict[str, Any]] = {
    # Known Tor exit nodes / attack infrastructure
    "185.220.101.45": {
        "abuse_score": 95,
        "is_malicious": True,
        "threat_categories": ["Tor Exit Node", "Brute Force", "SSH Scanner"],
        "country": "Germany",
        "city": "Frankfurt",
        "asn": "AS205100 F3 Netze e.V.",
        "isp": "F3 Netze e.V.",
        "is_tor": True,
        "is_vpn": False,
        "is_proxy": False,
        "is_datacenter": True,
        "total_reports": 1247,
        "last_reported": "2026-11-29T22:14:00Z",
        "first_seen_malicious": "2023-03-15",
        "known_campaigns": ["SSH-Bruteforce-Campaign-2026", "Mirai Botnet"],
        "open_ports_observed": [22, 80, 443, 3389],
        "associated_domains": ["tor-exit-45.example.net"],
        "confidence": "HIGH",
    },
    "192.168.1.50": {
        "abuse_score": 0,
        "is_malicious": False,
        "threat_categories": [],
        "country": "PRIVATE",
        "city": "N/A",
        "asn": "RFC1918 Private Range",
        "isp": "Internal Network",
        "is_tor": False,
        "is_vpn": False,
        "is_proxy": False,
        "is_datacenter": False,
        "total_reports": 0,
        "last_reported": None,
        "first_seen_malicious": None,
        "known_campaigns": [],
        "open_ports_observed": [],
        "associated_domains": [],
        "confidence": "HIGH",
        "note": "RFC1918 private address — internal host.",
    },
    "10.0.0.5": {
        "abuse_score": 0,
        "is_malicious": False,
        "threat_categories": [],
        "country": "PRIVATE",
        "city": "N/A",
        "asn": "RFC1918 Private Range",
        "isp": "Internal Network",
        "is_tor": False,
        "is_vpn": False,
        "is_proxy": False,
        "is_datacenter": False,
        "total_reports": 0,
        "last_reported": None,
        "first_seen_malicious": None,
        "known_campaigns": [],
        "open_ports_observed": [22, 80, 443],
        "associated_domains": [],
        "confidence": "HIGH",
        "note": "RFC1918 private address — target web/SSH server.",
    },
    "198.51.100.22": {
        "abuse_score": 72,
        "is_malicious": True,
        "threat_categories": ["Phishing Host", "Malware Distribution"],
        "country": "Russia",
        "city": "Moscow",
        "asn": "AS12345 BadHost LLC",
        "isp": "BadHost LLC",
        "is_tor": False,
        "is_vpn": False,
        "is_proxy": True,
        "is_datacenter": True,
        "total_reports": 334,
        "last_reported": "2026-11-28T10:00:00Z",
        "first_seen_malicious": "2024-07-01",
        "known_campaigns": ["Phishing-Kit-2024"],
        "open_ports_observed": [80, 443, 8080],
        "associated_domains": ["phishing-bank-secure.xyz", "malicious-c2.ru"],
        "confidence": "MEDIUM",
    },
    "203.0.113.100": {
        "abuse_score": 15,
        "is_malicious": False,
        "threat_categories": ["Suspicious"],
        "country": "China",
        "city": "Beijing",
        "asn": "AS4134 CHINANET-BACKBONE",
        "isp": "China Telecom",
        "is_tor": False,
        "is_vpn": False,
        "is_proxy": False,
        "is_datacenter": False,
        "total_reports": 12,
        "last_reported": "2026-10-01T00:00:00Z",
        "first_seen_malicious": None,
        "known_campaigns": [],
        "open_ports_observed": [],
        "associated_domains": [],
        "confidence": "LOW",
        "note": "Low abuse score but geolocation is atypical for this org.",
    },
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_private_ip(ip: str) -> bool:
    """Return True if the IP is in an RFC1918 or loopback range."""
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _risk_label(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 30:
        return "MEDIUM"
    if score >= 10:
        return "LOW"
    return "CLEAN"


# ---------------------------------------------------------------------------
# Public tool function
# ---------------------------------------------------------------------------

def lookup_ip_reputation(ip_address: str) -> Dict[str, Any]:
    """
    Look up the reputation of an IP address.

    Args:
        ip_address: The IPv4 or IPv6 address to investigate.

    Returns:
        A dict containing reputation data, threat categories, geolocation,
        and a risk assessment.
    """
    logger.info("ip_reputation lookup — ip=%s", ip_address)

    if isinstance(ip_address, dict):
        ip_address = ip_address.get("ip_address", "")
    if not isinstance(ip_address, str):
        ip_address = str(ip_address) if ip_address is not None else ""
    ip_address = ip_address.strip()

    # Validate the IP address format
    try:
        ipaddress.ip_address(ip_address)
    except (ValueError, TypeError):
        return {
            "status": "error",
            "ip_address": ip_address,
            "message": f"'{ip_address}' is not a valid IP address.",
            "data_source": "SIMULATED_DATA",
        }


    # Look up in simulated database
    data = _IP_DATABASE.get(ip_address)

    if data is None:
        # Unknown IP — return a neutral/unknown response
        is_private = _is_private_ip(ip_address)
        return {
            "status": "success",
            "ip_address": ip_address,
            "data_source": "SIMULATED_DATA",
            "found_in_threat_feeds": False,
            "abuse_score": 0,
            "risk_level": "UNKNOWN",
            "is_malicious": False,
            "is_private": is_private,
            "threat_categories": [],
            "country": "PRIVATE" if is_private else "UNKNOWN",
            "asn": "RFC1918 Private Range" if is_private else "UNKNOWN",
            "is_tor": False,
            "is_vpn": False,
            "is_proxy": False,
            "total_reports": 0,
            "known_campaigns": [],
            "confidence": "LOW",
            "note": (
                "IP not found in simulated threat feeds. "
                "In production, query AbuseIPDB, VirusTotal, or Shodan."
            ),
            "analysis_summary": (
                f"IP {ip_address} was not found in threat intelligence feeds. "
                f"{'This is a private IP address.' if is_private else 'No threat data available.'}"
            ),
        }

    risk_level = _risk_label(data.get("abuse_score", 0))
    findings: list[str] = []

    if data.get("is_malicious"):
        findings.append(f"MALICIOUS_IP: Confirmed malicious with abuse score {data['abuse_score']}/100.")
    if data.get("is_tor"):
        findings.append("TOR_EXIT_NODE: IP is a known Tor exit node — attacker likely anonymised.")
    if data.get("is_proxy"):
        findings.append("PROXY_DETECTED: IP operates as an open proxy — real attacker origin unknown.")
    if data.get("known_campaigns"):
        findings.append(f"KNOWN_CAMPAIGNS: Associated with: {', '.join(data['known_campaigns'])}")
    if data.get("associated_domains"):
        findings.append(f"ASSOCIATED_DOMAINS: {', '.join(data['associated_domains'])}")

    return {
        "status": "success",
        "ip_address": ip_address,
        "data_source": "SIMULATED_DATA",
        "found_in_threat_feeds": True,
        "abuse_score": data["abuse_score"],
        "risk_level": risk_level,
        "is_malicious": data["is_malicious"],
        "is_private": _is_private_ip(ip_address),
        "threat_categories": data["threat_categories"],
        "geolocation": {
            "country": data["country"],
            "city": data["city"],
        },
        "network_info": {
            "asn": data["asn"],
            "isp": data["isp"],
        },
        "anonymisation": {
            "is_tor": data["is_tor"],
            "is_vpn": data["is_vpn"],
            "is_proxy": data["is_proxy"],
            "is_datacenter": data.get("is_datacenter", False),
        },
        "historical_data": {
            "total_abuse_reports": data["total_reports"],
            "last_reported": data["last_reported"],
            "first_seen_malicious": data["first_seen_malicious"],
        },
        "known_campaigns": data["known_campaigns"],
        "associated_domains": data["associated_domains"],
        "open_ports_observed": data.get("open_ports_observed", []),
        "confidence": data["confidence"],
        "note": data.get("note", ""),
        "findings": findings,
        "analysis_summary": (
            f"IP {ip_address} has an abuse score of {data['abuse_score']}/100 (risk: {risk_level}). "
            f"Location: {data['city']}, {data['country']}. "
            + (f"Threat categories: {', '.join(data['threat_categories'])}. " if data['threat_categories'] else "")
            + (f"Tor exit node: Yes. " if data.get("is_tor") else "")
            + (f"Associated campaigns: {', '.join(data['known_campaigns'])}." if data.get('known_campaigns') else "No known campaigns.")
        ),
    }
