"""MITRE ATT&CK (Enterprise) techniques referenced by ForenSight rules.

IDs and names are taken from https://attack.mitre.org (ATT&CK v16). Only the techniques
ForenSight can actually observe in network metadata are listed; this is a deliberately
small, honest coverage set, not a claim of broad ATT&CK coverage.
"""

from __future__ import annotations

TECHNIQUES: dict[str, dict[str, str]] = {
    "T1046": {"name": "Network Service Discovery", "tactic": "Discovery"},
    "T1018": {"name": "Remote System Discovery", "tactic": "Discovery"},
    "T1110": {"name": "Brute Force", "tactic": "Credential Access"},
    "T1498.001": {"name": "Network Denial of Service: Direct Network Flood", "tactic": "Impact"},
    "T1071": {"name": "Application Layer Protocol", "tactic": "Command and Control"},
    "T1571": {"name": "Non-Standard Port", "tactic": "Command and Control"},
    "T1090.003": {"name": "Proxy: Multi-hop Proxy", "tactic": "Command and Control"},
    "T1021.001": {"name": "Remote Services: Remote Desktop Protocol", "tactic": "Lateral Movement"},
    "T1021.002": {
        "name": "Remote Services: SMB/Windows Admin Shares",
        "tactic": "Lateral Movement",
    },
}

TACTIC_ORDER = [
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

RECOMMENDATIONS: dict[str, str] = {
    "T1046": "Review exposed services; restrict reachable ports with host/perimeter firewalls.",
    "T1018": "Segment the network and alert on internal host sweeps from unexpected sources.",
    "T1110": "Enforce MFA and account lockout; disable password auth for SSH; restrict "
    "admin services to a VPN or bastion.",
    "T1498.001": "Engage upstream/ISP DDoS mitigation; enable SYN cookies and rate limiting.",
    "T1071": "Isolate the internal host, collect memory and disk images, and hunt for the "
    "implant; block the C2 address at the egress firewall.",
    "T1571": "Block unneeded egress ports; investigate the process that opened the connection.",
    "T1090.003": "Check whether Tor use is permitted; block Tor entry nodes if not.",
    "T1021.001": "Never expose RDP to the internet; require VPN plus NLA and MFA.",
    "T1021.002": "Block SMB (445) at the perimeter in both directions.",
}


def technique_name(tid: str) -> str:
    return TECHNIQUES.get(tid, {}).get("name", tid)


def tactic_of(tid: str) -> str:
    return TECHNIQUES.get(tid, {}).get("tactic", "Unknown")
