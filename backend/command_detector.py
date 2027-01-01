
"""
HoneyHive Hybrid Command Detection Engine — Phase 1

Analyzes captured Cowrie command text without executing it.
Rule-based baseline, designed for later Ollama investigation.
"""

import re


DETECTION_RULES = [
    {
        "id": "PRIV-001",
        "pattern": r"(?<!\w)(?:sudo\s+su|sudo\s+-i|su\s+-)(?!\w)",
        "category": "Privilege Escalation Attempt",
        "risk": "High",
    },
    {
        "id": "EXEC-001",
        "pattern": r"(?:^|[;&|]\s*)(?:python3?|perl|bash|sh)\s+\S+",
        "category": "Script Execution",
        "risk": "Medium",
    },
    {
        "id": "EXEC-002",
        "pattern": r"\bchmod\s+\+x\b",
        "category": "Permission Modification",
        "risk": "Medium",
    },
    {
        "id": "NET-001",
        "pattern": r"\b(?:wget|curl)\s+(?:-\S+\s+)*https?://",
        "category": "Network Retrieval",
        "risk": "Medium",
    },
    {
        "id": "NET-002",
        "pattern": r"\b(?:nc|ncat|netcat)\s+(?:-\S+\s+)*\S+",
        "category": "Network Utility",
        "risk": "Medium",
    },
    {
        "id": "FILE-001",
        "pattern": r"\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+",
        "category": "Recursive File Deletion",
        "risk": "High",
    },
    {
        "id": "DISC-001",
        "pattern": r"\b(?:cat|less|head|tail)\s+/etc/(?:passwd|shadow)\b",
        "category": "Account Enumeration",
        "risk": "Medium",
    },
    {
        "id": "DISC-002",
        "pattern": r"\b(?:ps\s+aux|netstat\s+-|ss\s+-)",
        "category": "System Enumeration",
        "risk": "Low",
    },
]


ROUTINE_COMMANDS = {
    "pwd",
    "whoami",
    "id",
    "ls",
    "ls -la",
    "ls -l",
    "date",
    "exit",
    "uname -a",
    "echo hello",
}


RISK_ORDER = {
    "Low": 0,
    "Medium": 1,
    "High": 2,
}


def classify_command(command):
    """
    Classify command text using explicit detection rules.

    Returns:
        category, risk_level, confidence,
        investigation_status, matched_rules.
    """

    if not isinstance(command, str):
        raise TypeError("Command must be a string.")

    normalized = command.strip()
    lowered = normalized.lower()

    if not normalized:
        return {
            "category": "Empty Command",
            "risk_level": "Low",
            "confidence": "High",
            "investigation_status": "Analyzed",
            "matched_rules": [],
        }

    matched = []

    for rule in DETECTION_RULES:
        if re.search(
            rule["pattern"],
            lowered,
            flags=re.IGNORECASE,
        ):
            matched.append(rule)

    if matched:
        highest = max(
            matched,
            key=lambda rule: RISK_ORDER[rule["risk"]],
        )

        return {
            "category": highest["category"],
            "risk_level": highest["risk"],
            "confidence": "Medium",
            "investigation_status": "Analyzed",
            "matched_rules": [
                rule["id"] for rule in matched
            ],
        }

    if lowered in ROUTINE_COMMANDS:
        return {
            "category": "Routine Command",
            "risk_level": "Low",
            "confidence": "High",
            "investigation_status": "Analyzed",
            "matched_rules": [],
        }

    return {
        "category": "Unclassified",
        "risk_level": "Undetermined",
        "confidence": "Low",
        "investigation_status": "Pending Investigation",
        "matched_rules": [],
    }
