from __future__ import annotations

from queryguard.threat_classifier import classify_threat


def test_classifier_marks_clean_payload() -> None:
    report = classify_threat(
        matched_patterns=[],
        detection_result={"is_attack": False, "confidence": 0.2},
        ip="10.0.0.1",
        timestamp="2026-01-01T00:00:00+00:00",
    )

    assert report.attack_type == "CLEAN"
    assert report.severity == "SAFE"
    assert report.action == "ALLOW"


def test_classifier_blocks_high_confidence_attack() -> None:
    report = classify_threat(
        matched_patterns=["SQLI"],
        detection_result={"is_attack": True, "confidence": 0.93},
        ip="10.0.0.2",
        timestamp="2026-01-01T00:00:00+00:00",
    )

    assert report.attack_type == "SQLI"
    assert report.severity == "CRITICAL"
    assert report.action == "BLOCK"


def test_classifier_alerts_medium_confidence_attack() -> None:
    report = classify_threat(
        matched_patterns=["XSS"],
        detection_result={"is_attack": True, "confidence": 0.75},
        ip="10.0.0.3",
        timestamp="2026-01-01T00:00:00+00:00",
    )

    assert report.attack_type == "XSS"
    assert report.severity == "HIGH"
    assert report.action == "ALERT"
