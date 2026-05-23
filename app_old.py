from __future__ import annotations

import os
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from flask import Flask, Response, g, jsonify, render_template_string

from queryguard.input_interceptor import install_interceptor
from queryguard.logger_reporter import export_csv, export_pdf, get_recent_threats, log_threat
from queryguard.ml_detection_engine import MLEngine
from queryguard.payload_analyzer import PayloadAnalyzer
from queryguard.threat_classifier import classify_threat

app = Flask(__name__)

patterns_path = Path("config/attack_patterns.json")
analyzer = PayloadAnalyzer(patterns_path)
engine = MLEngine(model_path="models/queryguard_model.pkl")
startup_test_summary: Dict[str, Any] = {
    "ran": False,
    "cases": 0,
    "blocked": 0,
    "alerts": 0,
    "allow": 0,
    "timestamp": "",
}

install_interceptor(app)


def _detect_with_fallback(feature_vector: Any, matched_patterns: List[str]) -> Dict[str, Any]:
    try:
        return engine.detect(feature_vector)
    except FileNotFoundError:
        # Safe fallback if model has not been trained yet.
        return {
            "is_attack": bool(matched_patterns),
            "confidence": 0.9 if matched_patterns else 0.1,
            "raw_scores": {"0": 0.1, "1": 0.9} if matched_patterns else {"0": 0.9, "1": 0.1},
        }


def process_request_payload(request_payload: Dict[str, Any]) -> Any:
    feature_vector, matched_patterns = analyzer.analyze(request_payload)
    detection_result = _detect_with_fallback(feature_vector, matched_patterns)

    report = classify_threat(
        matched_patterns=matched_patterns,
        detection_result=detection_result,
        ip=request_payload.get("ip", "0.0.0.0"),
        timestamp=request_payload.get("timestamp"),
    )
    log_threat(report)
    return report


def _startup_test_payloads() -> List[Dict[str, Any]]:
    now = datetime.now(timezone.utc).isoformat()
    base: Dict[str, Any] = {
        "headers": {"content-type": "application/x-www-form-urlencoded", "user-agent": "QueryGuard-AutoTester/1.0"},
        "cookies": {"session": "autotest"},
        "timestamp": now,
        "method": "POST",
    }

    return [
        {**base, "url": "http://localhost/search", "params": {"q": "laptop"}, "body": "sort=latest", "ip": "172.16.0.10"},
        {**base, "url": "http://localhost/login", "params": {}, "body": "username=admin' OR '1'='1 --&password=x", "ip": "103.44.21.9"},
        {**base, "url": "http://localhost/comment", "params": {}, "body": "message=<script>alert(1)</script>", "ip": "188.25.10.44"},
        {**base, "url": "http://localhost/file", "params": {}, "body": "path=../../../../etc/passwd", "ip": "45.66.1.2"},
        {**base, "url": "http://localhost/fetch", "params": {}, "body": "target=http://169.254.169.254/latest/meta-data", "ip": "91.131.22.7"},
        {**base, "url": "http://localhost/run", "params": {}, "body": "cmd=;cat /etc/passwd", "ip": "77.88.19.200"},
        {**base, "url": "http://localhost/profile", "params": {"name": "alice"}, "body": "bio=hello", "ip": "172.16.0.11"},
    ]


def run_startup_auto_testing() -> Dict[str, Any]:
    summary: Dict[str, Any] = {
        "ran": True,
        "cases": 0,
        "blocked": 0,
        "alerts": 0,
        "allow": 0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }

    for payload in _startup_test_payloads():
        report = process_request_payload(payload)
        summary["cases"] += 1
        if report.action == "BLOCK":
            summary["blocked"] += 1
        elif report.action == "ALERT":
            summary["alerts"] += 1
        else:
            summary["allow"] += 1

    return summary


@app.before_request
def _attach_pipeline() -> None:
    if not hasattr(g, "request_payload"):
        return

    g.threat_report = process_request_payload(g.request_payload)


app.before_request(_attach_pipeline)


@app.route("/")
def dashboard() -> str:
        rows = get_recent_threats(limit=100)
        total = len(rows)
        blocked = sum(1 for r in rows if r["action"] == "BLOCK")
        alerts = sum(1 for r in rows if r["action"] == "ALERT")
        safe = sum(1 for r in rows if r["attack_type"] == "CLEAN")
        attack_total = max(1, total - safe)
        attack_counter = Counter(r["attack_type"] for r in rows if r["attack_type"] != "CLEAN")
        severity_counter = Counter(r["severity"] for r in rows)

        max_attack_count = max(attack_counter.values(), default=1)
        attack_breakdown: List[Dict[str, Any]] = [
                {"name": name, "count": count, "pct": int((count / max_attack_count) * 100)}
                for name, count in sorted(attack_counter.items(), key=lambda item: item[1], reverse=True)
        ]
        severity_order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "SAFE"]
        severity_breakdown: List[Dict[str, Any]] = [
                {"name": severity, "count": severity_counter.get(severity, 0)}
                for severity in severity_order
        ]

        template = """
        <!doctype html>
        <html lang="en">
        <head>
                <meta charset="UTF-8" />
                <meta name="viewport" content="width=device-width, initial-scale=1.0" />
                <meta http-equiv="refresh" content="8" />
                <title>QueryGuard Dashboard</title>
                <style>
                        :root {
                                --bg: #050816;
                                --bg-soft: #0c1021;
                                --panel: #171b35;
                                --panel-2: #1f2446;
                                --line: rgba(255, 255, 255, 0.08);
                                --text: #f5f7ff;
                                --muted: #9da6c8;
                                --accent: #6e7af7;
                                --accent-2: #30c5b7;
                                --danger: #ff6d6d;
                                --warn: #ffb15c;
                                --safe: #34d399;
                        }
                        * { box-sizing: border-box; }
                        body {
                                margin: 0;
                                color: var(--text);
                                font-family: "Segoe UI", "Trebuchet MS", sans-serif;
                                background:
                                        radial-gradient(circle at 10% 10%, rgba(110, 122, 247, 0.23), transparent 32%),
                                        radial-gradient(circle at 92% 16%, rgba(48, 197, 183, 0.18), transparent 28%),
                                        linear-gradient(180deg, #080b17 0%, var(--bg) 100%);
                                min-height: 100vh;
                        }
                        a { color: inherit; }
                        .wrap {
                                max-width: 1500px;
                                margin: 0 auto;
                                padding: 0 14px 20px;
                        }
                        .topbar {
                                display: flex;
                                align-items: center;
                                justify-content: space-between;
                                gap: 16px;
                                padding: 14px 0;
                                flex-wrap: wrap;
                        }
                        .brand {
                                display: flex;
                                align-items: center;
                                gap: 10px;
                                font-weight: 900;
                                font-size: 1.15rem;
                        }
                        .brand-badge {
                                width: 42px;
                                height: 42px;
                                border-radius: 12px;
                                display: grid;
                                place-items: center;
                                background: linear-gradient(135deg, var(--accent), var(--accent-2));
                                box-shadow: 0 10px 22px rgba(110, 122, 247, 0.34);
                        }
                        .brand-sub {
                                display: block;
                                color: var(--muted);
                                font-size: 0.7rem;
                                letter-spacing: 0.8px;
                                text-transform: uppercase;
                                margin-top: 2px;
                        }
                        .nav { display: flex; gap: 18px; align-items: center; flex-wrap: wrap; font-weight: 700; }
                        .nav a { text-decoration: none; opacity: 0.92; }
                        .nav a.active { color: #60e8ff; }
                        .nav-right { display: flex; gap: 10px; flex-wrap: wrap; }
                        .pill-btn {
                                border: 1px solid rgba(255,255,255,0.14);
                                border-radius: 14px;
                                padding: 9px 16px;
                                text-decoration: none;
                                font-weight: 800;
                                background: rgba(255,255,255,0.02);
                        }
                        .pill-btn.primary { border: none; background: linear-gradient(90deg, var(--accent), #7d8cff); }
                        .shell {
                                display: grid;
                                grid-template-columns: 270px minmax(0, 1fr) 324px;
                                gap: 14px;
                                align-items: start;
                        }
                        .sidebar, .rightbar {
                                position: sticky;
                                top: 12px;
                                background: var(--panel);
                                border: 1px solid var(--line);
                                border-radius: 16px;
                                overflow: hidden;
                                box-shadow: 0 18px 32px rgba(0, 0, 0, 0.28);
                        }
                        .sidebar-head, .right-head {
                                padding: 14px 16px;
                                font-weight: 900;
                                border-bottom: 1px solid var(--line);
                                background: rgba(255,255,255,0.02);
                        }
                        .filter-group { padding: 12px 16px 2px; }
                        .filter-title {
                                color: var(--muted);
                                font-size: 0.85rem;
                                font-weight: 800;
                                margin-bottom: 10px;
                        }
                        .filter-item {
                                display: flex;
                                align-items: center;
                                justify-content: space-between;
                                gap: 10px;
                                margin-bottom: 10px;
                                color: #ecf0ff;
                                font-size: 0.9rem;
                        }
                        .filter-dot {
                                display: inline-block;
                                width: 9px;
                                height: 9px;
                                border-radius: 50%;
                                margin-right: 10px;
                                border: 1px solid rgba(255,255,255,0.45);
                                background: rgba(255,255,255,0.18);
                        }
                        .count { color: var(--muted); font-size: 0.82rem; }
                        .content { min-width: 0; }
                        .hero {
                                border-radius: 14px;
                                min-height: 310px;
                                padding: 28px 26px;
                                color: #0d1022;
                                background: linear-gradient(180deg, #f6f9ff 0%, #dcecff 100%);
                                border: 1px solid rgba(255,255,255,0.75);
                                box-shadow: 0 24px 46px rgba(0,0,0,0.22);
                        }
                        .hero-top {
                                display: flex;
                                justify-content: space-between;
                                align-items: center;
                                gap: 12px;
                                margin-bottom: 20px;
                        }
                        .hero-left {
                                display: flex;
                                align-items: center;
                                gap: 14px;
                        }
                        .hero-badge {
                                width: 46px;
                                height: 46px;
                                border-radius: 50%;
                                display: grid;
                                place-items: center;
                                background: linear-gradient(135deg, #7d85ff, #5f74f7);
                                color: white;
                                font-size: 1.1rem;
                                font-weight: 800;
                                box-shadow: 0 10px 20px rgba(95, 116, 247, 0.34);
                        }
                        .hero-pill {
                                border-radius: 12px;
                                padding: 10px 16px;
                                color: #2a3060;
                                font-weight: 900;
                                text-decoration: none;
                                background: rgba(255,255,255,0.74);
                                border: 1px solid rgba(68, 77, 145, 0.2);
                        }
                        .hero-grid {
                                display: grid;
                                grid-template-columns: minmax(0, 1fr) 360px;
                                gap: 18px;
                        }
                        .hero-title {
                                margin: 0 0 12px;
                                font-size: clamp(2rem, 3vw, 3.2rem);
                                line-height: 1.02;
                                letter-spacing: -0.85px;
                        }
                        .hero-copy {
                                color: #5b657f;
                                font-size: 1rem;
                                line-height: 1.5;
                                font-weight: 600;
                                max-width: 760px;
                                margin: 0 0 18px;
                        }
                        .hero-cta {
                                display: inline-flex;
                                align-items: center;
                                gap: 10px;
                                padding: 14px 22px;
                                border-radius: 14px;
                                text-decoration: none;
                                color: white;
                                font-weight: 900;
                                background: linear-gradient(90deg, #6675ef, #7184ff);
                                box-shadow: 0 14px 26px rgba(103, 116, 239, 0.34);
                        }
                        .hero-side {
                                display: grid;
                                gap: 10px;
                        }
                        .mini-panel {
                                background: #1a1d3b;
                                color: white;
                                border-radius: 14px;
                                padding: 16px;
                                box-shadow: 0 16px 30px rgba(0,0,0,0.18);
                        }
                        .mini-panel h4 { margin: 0 0 10px; }
                        .mini-list {
                                margin: 0;
                                padding-left: 18px;
                                color: #d5daf2;
                                line-height: 1.5;
                                font-size: 0.92rem;
                        }
                        .cards {
                                display: grid;
                                grid-template-columns: repeat(4, minmax(0, 1fr));
                                gap: 12px;
                                margin: 14px 0;
                        }
                        .card {
                                background: var(--panel-2);
                                border: 1px solid var(--line);
                                border-radius: 16px;
                                padding: 14px;
                                min-height: 92px;
                                box-shadow: 0 14px 22px rgba(0, 0, 0, 0.18);
                        }
                        .label { color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.7px; font-weight: 800; }
                        .value { color: white; font-size: 1.7rem; font-weight: 900; margin-top: 8px; }
                        .subgrid {
                                display: grid;
                                grid-template-columns: minmax(0, 1fr) 324px;
                                gap: 14px;
                        }
                        .section {
                                background: var(--panel);
                                border: 1px solid var(--line);
                                border-radius: 16px;
                                overflow: hidden;
                                box-shadow: 0 16px 30px rgba(0, 0, 0, 0.22);
                        }
                        .section-head {
                                display: flex;
                                justify-content: space-between;
                                align-items: center;
                                padding: 16px 18px 10px;
                                font-weight: 900;
                        }
                        .section-body { padding: 0 18px 18px; }
                        .metric-line {
                                display: grid;
                                grid-template-columns: 110px 1fr 46px;
                                gap: 10px;
                                align-items: center;
                                color: #eef2ff;
                                margin-bottom: 10px;
                                font-size: 0.88rem;
                        }
                        .bar {
                                height: 8px;
                                border-radius: 99px;
                                background: rgba(255,255,255,0.08);
                                overflow: hidden;
                        }
                        .bar > span {
                                display: block;
                                height: 100%;
                                border-radius: 99px;
                                background: linear-gradient(90deg, var(--accent), #8a93ff);
                        }
                        .chips { display: flex; flex-wrap: wrap; gap: 8px; }
                        .chip {
                                border-radius: 999px;
                                padding: 5px 10px;
                                font-size: 0.78rem;
                                color: #f7f9ff;
                                background: rgba(255,255,255,0.06);
                                border: 1px solid var(--line);
                        }
                        .actions {
                                display: flex;
                                gap: 10px;
                                flex-wrap: wrap;
                                margin: 14px 0;
                        }
                        .btn {
                                text-decoration: none;
                                color: white;
                                font-weight: 900;
                                border-radius: 12px;
                                padding: 10px 16px;
                                background: linear-gradient(90deg, #5965ed, #7a86ff);
                                box-shadow: 0 12px 18px rgba(89, 101, 237, 0.18);
                                border: 1px solid rgba(255,255,255,0.08);
                        }
                        .btn.secondary { background: linear-gradient(90deg, #2aa89d, #3fd0c2); }
                        .table-shell {
                                background: var(--panel);
                                border: 1px solid var(--line);
                                border-radius: 16px;
                                overflow: hidden;
                                box-shadow: 0 16px 30px rgba(0,0,0,0.22);
                                margin-top: 14px;
                        }
                        .table-head {
                                display: flex;
                                justify-content: space-between;
                                align-items: center;
                                padding: 16px 18px 10px;
                                font-weight: 900;
                        }
                        table { width: 100%; border-collapse: collapse; }
                        th, td {
                                padding: 12px 14px;
                                text-align: left;
                                border-bottom: 1px solid var(--line);
                                font-size: 0.86rem;
                        }
                        th {
                                color: #c8d0f8;
                                background: rgba(255,255,255,0.03);
                                text-transform: uppercase;
                                letter-spacing: 0.65px;
                                font-size: 0.73rem;
                        }
                        .mono { font-family: Consolas, "Courier New", monospace; }
                        .badge {
                                display: inline-block;
                                border-radius: 999px;
                                padding: 4px 10px;
                                background: rgba(255,255,255,0.08);
                                border: 1px solid var(--line);
                                color: white;
                                font-size: 0.74rem;
                        }
                        .sev-CRITICAL { color: var(--danger); font-weight: 900; }
                        .sev-HIGH { color: var(--warn); font-weight: 900; }
                        .sev-MEDIUM { color: #ffd66d; font-weight: 900; }
                        .sev-LOW { color: #67d1ff; font-weight: 900; }
                        .sev-SAFE { color: var(--safe); font-weight: 900; }
                        .muted { color: var(--muted); }
                        @media (max-width: 1280px) {
                                .shell, .subgrid, .hero-grid { grid-template-columns: 1fr; }
                                .cards { grid-template-columns: repeat(2, minmax(0, 1fr)); }
                                .sidebar, .rightbar { position: static; }
                        }
                        @media (max-width: 760px) {
                                .topbar { flex-direction: column; align-items: stretch; }
                                .nav, .nav-right { justify-content: center; }
                                .cards { grid-template-columns: 1fr; }
                                .hero-title { font-size: 1.85rem; }
                                .metric-line { grid-template-columns: 85px 1fr 36px; }
                                th, td { font-size: 0.72rem; padding: 8px 10px; }
                        }
                </style>
        </head>
        <body>
            <div class="wrap">
                <div class="topbar">
                    <div class="brand">
                        <div class="brand-badge">QG</div>
                        <div>
                            QueryGuard
                            <span class="brand-sub">AI Powered Web Attack Detector</span>
                        </div>
                    </div>
                    <div class="nav">
                        <a class="active" href="/">Home</a>
                        <a href="#learn">Learn</a>
                        <a href="#practice">Practice</a>
                        <a href="#challenge">Challenge</a>
                        <a href="#pricing">Pricing ▾</a>
                    </div>
                    <div class="nav-right">
                        <a class="pill-btn" href="/health">Login</a>
                        <a class="pill-btn primary" href="/autotest">Try Now →</a>
                    </div>
                </div>

                <div class="shell">
                    <aside class="sidebar">
                        <div class="sidebar-head">Filters</div>
                        <div class="filter-group">
                            <div class="filter-title">Attack Type</div>
                            {% if attack_breakdown %}
                                {% for item in attack_breakdown %}
                                    <div class="filter-item"><span><span class="filter-dot"></span>{{ item.name }}</span><span class="count">{{ item.count }}</span></div>
                                {% endfor %}
                            {% else %}
                                <div class="filter-item"><span><span class="filter-dot"></span>CLEAN</span><span class="count">{{ safe }}</span></div>
                            {% endif %}
                        </div>
                        <div class="filter-group">
                            <div class="filter-title">Severity</div>
                            {% for item in severity_breakdown %}
                                <div class="filter-item"><span><span class="filter-dot"></span>{{ item.name }}</span><span class="count">{{ item.count }}</span></div>
                            {% endfor %}
                        </div>
                        <div class="filter-group">
                            <div class="filter-title">Action Policy</div>
                            <div class="filter-item"><span><span class="filter-dot"></span>BLOCK</span><span class="count">{{ blocked }}</span></div>
                            <div class="filter-item"><span><span class="filter-dot"></span>ALERT</span><span class="count">{{ alerts }}</span></div>
                            <div class="filter-item"><span><span class="filter-dot"></span>ALLOW</span><span class="count">{{ safe }}</span></div>
                        </div>
                    </aside>

                    <main class="content">
                        <div class="hero">
                            <div class="hero-top">
                                <div class="hero-left">
                                    <div class="hero-badge">11</div>
                                    <div>
                                        <div style="font-size:1.05rem;font-weight:900;">Spring4Shell Path</div>
                                        <div class="muted" style="font-size:0.9rem;margin-top:4px;">8 Lesson, 10 Question</div>
                                    </div>
                                </div>
                                <a class="hero-pill" href="/autotest">View →</a>
                            </div>

                            <div class="hero-grid">
                                <div>
                                    <h1 class="hero-title">Web Attack Detection and Analysis</h1>
                                    <p class="hero-copy">Learn to detect and analyze web attacks effectively with QueryGuard’s request interception, regex signatures, ML scoring, and automated threat policy. The interface now follows a darker cybersecurity training style with stronger visual hierarchy.</p>
                                    <a class="hero-cta" href="/autotest">Start This Path Today →</a>
                                </div>
                                <div class="hero-side">
                                    <div class="mini-panel">
                                        <h4>Prerequisites</h4>
                                        <ul class="mini-list">
                                            <li>Basic understanding of web technologies</li>
                                            <li>Familiarity with common web vulnerabilities</li>
                                            <li>Experience with network security concepts</li>
                                        </ul>
                                    </div>
                                    <div class="mini-panel">
                                        <h4>Auto-Test Status</h4>
                                        <div class="chips">
                                            <span class="chip">Ran: {{ startup.ran }}</span>
                                            <span class="chip">Cases: {{ startup.cases }}</span>
                                            <span class="chip">Blocked: {{ startup.blocked }}</span>
                                            <span class="chip">Alerts: {{ startup.alerts }}</span>
                                        </div>
                                    </div>
                                </div>
                            </div>
                        </div>

                        <div class="cards">
                            <div class="card"><div class="label">Total Events</div><div class="value">{{ total }}</div></div>
                            <div class="card"><div class="label">Blocked</div><div class="value">{{ blocked }}</div></div>
                            <div class="card"><div class="label">Alerts</div><div class="value">{{ alerts }}</div></div>
                            <div class="card"><div class="label">Clean</div><div class="value">{{ safe }}</div></div>
                        </div>

                        <div class="subgrid">
                            <div class="section">
                                <div class="section-head">
                                    <span>Attack Distribution</span>
                                    <span class="muted">Live coverage</span>
                                </div>
                                <div class="section-body">
                                    {% if attack_breakdown %}
                                        {% for item in attack_breakdown %}
                                        <div class="metric-line">
                                            <span>{{ item.name }}</span>
                                            <div class="bar"><span style="width: {{ item.pct }}%;"></span></div>
                                            <strong>{{ item.count }}</strong>
                                        </div>
                                        {% endfor %}
                                    {% else %}
                                        <div class="muted">No recent attack patterns detected.</div>
                                    {% endif %}
                                </div>
                            </div>

                            <aside class="rightbar">
                                <div class="right-head">Your Progress</div>
                                <div class="section-body">
                                    <div class="summary-block" style="background:rgba(255,255,255,0.03);border:1px solid var(--line);border-radius:14px;padding:12px;margin-bottom:12px;">
                                        <h4 style="margin:0 0 10px;">Steps</h4>
                                        <div class="metric-line" style="margin-bottom:10px;grid-template-columns:80px 1fr 80px;">
                                            <span>Steps</span><span class="muted">QueryGuard live</span><strong>0 of 11</strong>
                                        </div>
                                        <div class="bar"><span style="width: 6%;"></span></div>
                                    </div>
                                    <div class="summary-block" style="background:rgba(255,255,255,0.03);border:1px solid var(--line);border-radius:14px;padding:12px;margin-bottom:12px;">
                                        <h4 style="margin:0 0 10px;">Achievements</h4>
                                        <div class="muted">"Web Attack Detection and Analysis" Certificate</div>
                                    </div>
                                    <div class="summary-block" style="background:rgba(255,255,255,0.03);border:1px solid var(--line);border-radius:14px;padding:12px;">
                                        <h4 style="margin:0 0 10px;">Severity Snapshot</h4>
                                        <div class="chips">
                                            {% for item in severity_breakdown %}
                                                <span class="chip">{{ item.name }}: {{ item.count }}</span>
                                            {% endfor %}
                                        </div>
                                    </div>
                                </div>
                            </aside>
                        </div>

                        <div class="actions">
                            <a class="btn" href="/export/csv">Export CSV</a>
                            <a class="btn secondary" href="/export/pdf">Export PDF</a>
                            <a class="btn" href="/health">Health</a>
                            <a class="btn secondary" href="/autotest">Run Auto-Test</a>
                        </div>

                        <div class="table-shell">
                            <div class="table-head">
                                <span>Threat Log</span>
                                <span class="muted">Recent {{ total }} events</span>
                            </div>
                            <table>
                                <thead>
                                    <tr>
                                        <th>ID</th><th>Time</th><th>IP</th><th>Attack</th><th>Severity</th><th>Action</th><th>Confidence</th><th>Patterns</th>
                                    </tr>
                                </thead>
                                <tbody>
                                    {% for r in rows %}
                                    <tr>
                                        <td>{{ r.id }}</td>
                                        <td class="mono">{{ r.timestamp }}</td>
                                        <td class="mono">{{ r.ip }}</td>
                                        <td><span class="badge">{{ r.attack_type }}</span></td>
                                        <td class="sev-{{ r.severity }}">{{ r.severity }}</td>
                                        <td><span class="badge">{{ r.action }}</span></td>
                                        <td>{{ "%.2f"|format(r.confidence) }}</td>
                                        <td>{{ ", ".join(r.patterns) }}</td>
                                    </tr>
                                    {% endfor %}
                                </tbody>
                            </table>
                        </div>
                    </main>

                    <aside class="rightbar">
                        <div class="right-head">Overview</div>
                        <div class="section-body">
                            <div class="summary-block" style="background:rgba(255,255,255,0.03);border:1px solid var(--line);border-radius:14px;padding:12px;margin-bottom:12px;">
                                <h4 style="margin:0 0 10px;">QueryGuard Shield</h4>
                                <div class="muted">Current runtime coverage and startup auto-test certification state.</div>
                            </div>
                            <div class="summary-block" style="background:rgba(255,255,255,0.03);border:1px solid var(--line);border-radius:14px;padding:12px;margin-bottom:12px;">
                                <h4 style="margin:0 0 10px;">Threat Mix</h4>
                                <div class="chips">
                                    <span class="chip">Attack total: {{ attack_total }}</span>
                                    <span class="chip">Safe: {{ safe }}</span>
                                    <span class="chip">Blocked: {{ blocked }}</span>
                                </div>
                            </div>
                            <div class="summary-block" style="background:rgba(255,255,255,0.03);border:1px solid var(--line);border-radius:14px;padding:12px;">
                                <h4 style="margin:0 0 10px;">Latest Activity</h4>
                                <div class="muted">Auto-test summary is available from startup and the /autotest route.</div>
                            </div>
                        </div>
                    </aside>
                </div>
            </div>
        </body>
        </html>
        """

        return render_template_string(
                template,
                rows=rows,
                total=total,
                blocked=blocked,
                alerts=alerts,
                safe=safe,
                attack_total=attack_total,
                attack_breakdown=attack_breakdown,
                severity_breakdown=severity_breakdown,
                startup=startup_test_summary,
        )


@app.route("/health")
def health() -> Response:
    payload = getattr(g, "request_payload", {})
    report = getattr(g, "threat_report", None)
    return jsonify(
        {
            "status": "ok",
            "request_payload_sample": payload,
            "latest_action": report.action if report else "N/A",
        }
    )


@app.route("/export/csv")
def export_csv_route() -> Response:
    output = Path("data/queryguard_export.csv")
    export_csv(output)
    return jsonify({"status": "exported", "path": str(output)})


@app.route("/export/pdf")
def export_pdf_route() -> Response:
    output = Path("data/queryguard_report.pdf")
    export_pdf(output)
    return jsonify({"status": "exported", "path": str(output)})


@app.route("/autotest")
def autotest_route() -> Response:
    global startup_test_summary
    startup_test_summary = run_startup_auto_testing()
    return jsonify({"status": "ok", "startup_auto_test": startup_test_summary})


if __name__ == "__main__":
    if os.environ.get("QUERYGUARD_AUTO_TEST_ON_START", "1") == "1":
        startup_test_summary = run_startup_auto_testing()
    app.run(host="0.0.0.0", port=5000, debug=False)
