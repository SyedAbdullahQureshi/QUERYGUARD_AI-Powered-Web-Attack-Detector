from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List


@dataclass
class ThreatReport:
    attack_type: str
    severity: str
    action: str
    confidence: float
    matched_patterns: List[str]
    timestamp: str
    ip: str


_PRIORITY = ["SQLI", "RCE", "XSS", "SSRF", "LFI", "RFI"]
_SEVERITY_MAP = {
    "SQLI": "CRITICAL",
    "RCE": "CRITICAL",
    "XSS": "HIGH",
    "SSRF": "HIGH",
    "LFI": "MEDIUM",
    "RFI": "MEDIUM",
    "CLEAN": "SAFE",
}


def _pick_attack_type(matched_patterns: List[str], is_attack: bool) -> str:
    if not is_attack or not matched_patterns:
        return "CLEAN"

    normalized = {p.upper() for p in matched_patterns}
    for attack_type in _PRIORITY:
        if attack_type in normalized:
            return attack_type
    return "RCE" if "COMMAND_INJECTION" in normalized else "RCE"


def _decide_action(confidence: float) -> str:
    if confidence > 0.85:
        return "BLOCK"
    if 0.50 <= confidence <= 0.85:
        return "ALERT"
    return "ALLOW"


def classify_threat(
    matched_patterns: List[str],
    detection_result: Dict[str, object],
    ip: str,
    timestamp: str | None = None,
) -> ThreatReport:
    is_attack = bool(detection_result.get("is_attack", False))
    confidence = float(detection_result.get("confidence", 0.0))

    attack_type = _pick_attack_type(matched_patterns, is_attack)
    severity = _SEVERITY_MAP.get(attack_type, "LOW")

    if attack_type == "CLEAN":
        action = "ALLOW"
        confidence = min(confidence, 0.49)
    else:
        action = _decide_action(confidence)

    report = ThreatReport(
        attack_type=attack_type,
        severity=severity,
        action=action,
        confidence=round(max(0.0, min(1.0, confidence)), 4),
        matched_patterns=matched_patterns,
        timestamp=timestamp or datetime.now(timezone.utc).isoformat(),
        ip=ip,
    )
    return report
