from __future__ import annotations

from pathlib import Path

import numpy as np

from queryguard.payload_analyzer import PayloadAnalyzer


PATTERNS = Path("config/attack_patterns.json")


def test_payload_analyzer_detects_sqli_and_extracts_features() -> None:
    analyzer = PayloadAnalyzer(PATTERNS)
    request_payload = {
        "method": "POST",
        "url": "http://localhost/login",
        "params": {"id": "1' OR '1'='1 --"},
        "body": "username=admin&password=test",
        "headers": {"user-agent": "pytest"},
        "cookies": {},
        "ip": "127.0.0.1",
        "timestamp": "2026-01-01T00:00:00+00:00",
    }

    vector, matches = analyzer.analyze(request_payload)

    assert isinstance(vector, np.ndarray)
    assert vector.shape[0] == 10
    assert "SQLI" in matches
    assert vector[0] > 0


def test_payload_analyzer_clean_payload_returns_no_matches() -> None:
    analyzer = PayloadAnalyzer(PATTERNS)
    request_payload = {
        "method": "GET",
        "url": "http://localhost/home",
        "params": {"q": "books"},
        "body": "",
        "headers": {"user-agent": "browser"},
        "cookies": {"sid": "abc"},
        "ip": "127.0.0.1",
        "timestamp": "2026-01-01T00:00:00+00:00",
    }

    vector, matches = analyzer.analyze(request_payload)

    assert vector.shape[0] == 10
    assert matches == []


def test_payload_analyzer_entropy_is_non_negative() -> None:
    analyzer = PayloadAnalyzer(PATTERNS)
    payload = {
        "method": "POST",
        "url": "http://localhost/test",
        "params": {"x": "aaaaaaaaaaaa"},
        "body": "bbbbbbbbbb",
        "headers": {},
        "cookies": {},
        "ip": "127.0.0.1",
        "timestamp": "2026-01-01T00:00:00+00:00",
    }

    vector, _ = analyzer.analyze(payload)
    entropy_score = vector[3]

    assert entropy_score >= 0
