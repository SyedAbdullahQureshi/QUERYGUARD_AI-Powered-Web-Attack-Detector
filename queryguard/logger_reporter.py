from __future__ import annotations

import csv
import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from queryguard.threat_classifier import ThreatReport

DB_PATH = Path("data/queryguard_logs.db")


def _get_connection(db_path: str | Path = DB_PATH) -> sqlite3.Connection:
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    return conn


def init_db(db_path: str | Path = DB_PATH) -> None:
    with _get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS threat_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                ip TEXT NOT NULL,
                attack_type TEXT NOT NULL,
                severity TEXT NOT NULL,
                action TEXT NOT NULL,
                confidence REAL NOT NULL,
                patterns TEXT NOT NULL
            )
            """
        )
        conn.commit()


def log_threat(report: ThreatReport, db_path: str | Path = DB_PATH) -> None:
    init_db(db_path)
    patterns = json.dumps(report.matched_patterns)

    with _get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO threat_logs (timestamp, ip, attack_type, severity, action, confidence, patterns)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.timestamp,
                report.ip,
                report.attack_type,
                report.severity,
                report.action,
                report.confidence,
                patterns,
            ),
        )
        conn.commit()


def get_recent_threats(limit: int = 50, db_path: str | Path = DB_PATH) -> List[Dict[str, object]]:
    init_db(db_path)
    with _get_connection(db_path) as conn:
        cursor = conn.execute(
            """
            SELECT id, timestamp, ip, attack_type, severity, action, confidence, patterns
            FROM threat_logs
            ORDER BY id DESC
            LIMIT ?
            """,
            (int(limit),),
        )
        rows = cursor.fetchall()

    threats: List[Dict[str, object]] = []
    for row in rows:
        threat = dict(row)
        threat["patterns"] = json.loads(threat.get("patterns", "[]"))
        threats.append(threat)
    return threats


def export_csv(filepath: str | Path, db_path: str | Path = DB_PATH) -> None:
    records = get_recent_threats(limit=10_000_000, db_path=db_path)
    target = Path(filepath)
    target.parent.mkdir(parents=True, exist_ok=True)

    with target.open("w", encoding="utf-8", newline="") as fp:
        writer = csv.DictWriter(
            fp,
            fieldnames=["id", "timestamp", "ip", "attack_type", "severity", "action", "confidence", "patterns"],
        )
        writer.writeheader()
        for row in records:
            writable = row.copy()
            writable["patterns"] = ";".join(writable.get("patterns", []))
            writer.writerow(writable)


def _build_summary(threats: List[Dict[str, object]]) -> Dict[str, object]:
    attack_only = [t for t in threats if t["attack_type"] != "CLEAN"]
    by_type = Counter(t["attack_type"] for t in attack_only)
    by_severity = Counter(t["severity"] for t in threats)
    by_ip = Counter(t["ip"] for t in attack_only)
    return {
        "total_attacks": len(attack_only),
        "by_type": by_type,
        "by_severity": by_severity,
        "top_ips": by_ip.most_common(10),
    }


def export_pdf(filepath: str | Path, db_path: str | Path = DB_PATH) -> None:
    threats = get_recent_threats(limit=10_000_000, db_path=db_path)
    summary = _build_summary(threats)

    target = Path(filepath)
    target.parent.mkdir(parents=True, exist_ok=True)

    doc = SimpleDocTemplate(str(target), pagesize=A4)
    styles = getSampleStyleSheet()
    elements = []

    generated_at = datetime.now(timezone.utc).isoformat()
    elements.append(Paragraph("QueryGuard Threat Report", styles["Title"]))
    elements.append(Spacer(1, 12))
    elements.append(Paragraph(f"Generated at: {generated_at}", styles["Normal"]))
    elements.append(Spacer(1, 12))

    summary_table_data = [["Metric", "Value"], ["Total attacks", str(summary["total_attacks"])]]
    for attack_type, count in sorted(summary["by_type"].items()):
        summary_table_data.append([f"Attack type: {attack_type}", str(count)])
    for severity, count in sorted(summary["by_severity"].items()):
        summary_table_data.append([f"Severity: {severity}", str(count)])

    summary_table = Table(summary_table_data, colWidths=[250, 180])
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                ("GRID", (0, 0), (-1, -1), 1, colors.black),
                ("ALIGN", (1, 1), (-1, -1), "RIGHT"),
            ]
        )
    )
    elements.append(summary_table)
    elements.append(Spacer(1, 16))

    top_ip_data = [["Top 10 attacker IPs", "Attack count"]]
    for ip, count in summary["top_ips"]:
        top_ip_data.append([ip, str(count)])
    if len(top_ip_data) == 1:
        top_ip_data.append(["N/A", "0"])

    top_ip_table = Table(top_ip_data, colWidths=[250, 180])
    top_ip_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.lightgrey),
                ("GRID", (0, 0), (-1, -1), 1, colors.black),
                ("ALIGN", (1, 1), (-1, -1), "RIGHT"),
            ]
        )
    )
    elements.append(top_ip_table)

    doc.build(elements)
