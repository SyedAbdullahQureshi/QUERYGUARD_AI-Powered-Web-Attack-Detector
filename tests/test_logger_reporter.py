from __future__ import annotations

from pathlib import Path

from queryguard.logger_reporter import export_csv, export_pdf, get_recent_threats, log_threat
from queryguard.threat_classifier import ThreatReport


def _sample_report() -> ThreatReport:
    return ThreatReport(
        attack_type="SQLI",
        severity="CRITICAL",
        action="BLOCK",
        confidence=0.94,
        matched_patterns=["SQLI"],
        timestamp="2026-01-01T00:00:00+00:00",
        ip="192.168.1.10",
    )


def test_logger_inserts_and_reads_records(tmp_path: Path) -> None:
    db_path = tmp_path / "queryguard_logs.db"

    log_threat(_sample_report(), db_path=db_path)
    results = get_recent_threats(limit=10, db_path=db_path)

    assert len(results) == 1
    assert results[0]["attack_type"] == "SQLI"
    assert results[0]["patterns"] == ["SQLI"]


def test_export_csv_creates_file(tmp_path: Path) -> None:
    db_path = tmp_path / "queryguard_logs.db"
    csv_path = tmp_path / "out.csv"

    log_threat(_sample_report(), db_path=db_path)
    export_csv(csv_path, db_path=db_path)

    assert csv_path.exists()
    assert csv_path.stat().st_size > 0


def test_export_pdf_creates_file(tmp_path: Path) -> None:
    db_path = tmp_path / "queryguard_logs.db"
    pdf_path = tmp_path / "out.pdf"

    log_threat(_sample_report(), db_path=db_path)
    export_pdf(pdf_path, db_path=db_path)

    assert pdf_path.exists()
    assert pdf_path.stat().st_size > 0
