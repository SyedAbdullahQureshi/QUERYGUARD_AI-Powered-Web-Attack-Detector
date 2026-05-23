from __future__ import annotations

import csv
import hashlib
import io
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from flask import Flask, Response, g, jsonify, render_template_string, request, session, redirect, url_for
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from queryguard.input_interceptor import install_interceptor
from queryguard.logger_reporter import get_recent_threats, log_threat
from queryguard.ml_detection_engine import MLEngine
from queryguard.payload_analyzer import PayloadAnalyzer
from queryguard.threat_classifier import classify_threat

app = Flask(__name__)
app.secret_key = "queryguard-secret-key-2026-production-v1"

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

# ============================================================================
# USER DATABASE INITIALIZATION
# ============================================================================

def init_user_db() -> None:
    """Initialize user database with users table."""
    db_path = Path("data/queryguard_users.db")
    db_path.parent.mkdir(parents=True, exist_ok=True)
    
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            email TEXT UNIQUE NOT NULL,
            registration_date TEXT NOT NULL,
            last_login TEXT
        )
    """)
    
    conn.commit()
    conn.close()

init_user_db()

def hash_password(password: str) -> str:
    """Hash a password using SHA256."""
    return hashlib.sha256(password.encode()).hexdigest()

def get_user(username: str) -> Optional[Dict[str, Any]]:
    """Get user by username."""
    db_path = Path("data/queryguard_users.db")
    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    user = cursor.fetchone()
    conn.close()
    
    return dict(user) if user else None

def create_user(username: str, email: str, password: str) -> bool:
    """Create a new user."""
    db_path = Path("data/queryguard_users.db")
    conn = sqlite3.connect(str(db_path))
    cursor = conn.cursor()
    
    try:
        password_hash = hash_password(password)
        now = datetime.now(timezone.utc).isoformat()
        cursor.execute(
            "INSERT INTO users (username, email, password_hash, registration_date) VALUES (?, ?, ?, ?)",
            (username, email, password_hash, now)
        )
        conn.commit()
        conn.close()
        return True
    except sqlite3.IntegrityError:
        conn.close()
        return False

def verify_user(username: str, password: str) -> bool:
    """Verify user credentials."""
    user = get_user(username)
    if not user:
        return False
    return user["password_hash"] == hash_password(password)

# ============================================================================
# GLOBAL STYLES & NAVIGATION
# ============================================================================

GLOBAL_STYLES = """
* {
    margin: 0;
    padding: 0;
    box-sizing: border-box;
}

:root {
    --primary: #4A6FA5;
    --primary-dark: #2C4563;
    --primary-light: #6B8FBF;
    --accent: #00D4FF;
    --accent-2: #7B61FF;
    --bg: #F8FAFC;
    --bg-dark: #1A1F36;
    --text: #2D3748;
    --text-light: #718096;
    --border: #E2E8F0;
    --danger: #F56565;
    --success: #48BB78;
    --warning: #ED8936;
}

body {
    font-family: 'Segoe UI', Trebuchet MS, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.6;
}

.navbar {
    display: flex;
    justify-content: space-between;
    align-items: center;
    padding: 1rem 2rem;
    background: white;
    box-shadow: 0 2px 10px rgba(0,0,0,0.05);
    position: sticky;
    top: 0;
    z-index: 100;
}

.nav-brand {
    display: flex;
    align-items: center;
    gap: 10px;
    font-weight: 900;
    font-size: 1.3rem;
    color: var(--primary);
}

.nav-brand-badge {
    width: 45px;
    height: 45px;
    border-radius: 10px;
    background: linear-gradient(135deg, var(--primary), var(--accent-2));
    display: flex;
    align-items: center;
    justify-content: center;
    color: white;
    font-weight: bold;
}

.nav-menu {
    display: flex;
    gap: 2rem;
    align-items: center;
}

.nav-menu a, .nav-menu button {
    color: var(--text);
    text-decoration: none;
    font-weight: 500;
    padding: 0.5rem 1rem;
    border-radius: 5px;
    transition: all 0.3s ease;
    border: none;
    background: none;
    cursor: pointer;
}

.nav-menu a:hover, .nav-menu button:hover {
    color: var(--primary);
    background: rgba(74, 111, 165, 0.1);
}

.btn-primary {
    background: linear-gradient(135deg, var(--primary), var(--primary-light));
    color: white;
    padding: 0.6rem 1.5rem;
    border-radius: 25px;
    border: none;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.3s ease;
}

.btn-primary:hover {
    transform: translateY(-2px);
    box-shadow: 0 8px 20px rgba(74, 111, 165, 0.3);
}

.btn-secondary {
    background: white;
    color: var(--primary);
    padding: 0.6rem 1.5rem;
    border: 2px solid var(--primary);
    border-radius: 25px;
    font-weight: 600;
    cursor: pointer;
    transition: all 0.3s ease;
}

.btn-secondary:hover {
    background: var(--primary);
    color: white;
}

.container {
    max-width: 1200px;
    margin: 0 auto;
    padding: 0 2rem;
}

.hero {
    background: linear-gradient(135deg, #F0F4F8 0%, #E8EDF5 100%);
    padding: 6rem 2rem;
    text-align: center;
}

.hero-content {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 3rem;
    align-items: center;
    max-width: 1200px;
    margin: 0 auto;
}

.hero-text h1 {
    font-size: 3rem;
    color: var(--primary-dark);
    margin-bottom: 1.5rem;
    line-height: 1.2;
}

.hero-text p {
    font-size: 1.1rem;
    color: var(--text-light);
    margin-bottom: 2rem;
    line-height: 1.8;
}

.hero-buttons {
    display: flex;
    gap: 1rem;
}

.hero-image {
    width: 100%;
    height: 400px;
    background: linear-gradient(135deg, var(--accent-2), var(--accent));
    border-radius: 15px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: white;
    font-size: 1.2rem;
    font-weight: 600;
}

.feature-section {
    padding: 5rem 2rem;
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 3rem;
    align-items: center;
    max-width: 1200px;
    margin: 0 auto;
}

.feature-section.reverse {
    direction: rtl;
}

.feature-section.reverse > * {
    direction: ltr;
}

.feature-text h2 {
    font-size: 2.5rem;
    color: var(--primary-dark);
    margin-bottom: 1rem;
}

.feature-tag {
    display: inline-block;
    background: rgba(74, 111, 165, 0.1);
    color: var(--primary);
    padding: 0.4rem 1rem;
    border-radius: 20px;
    font-size: 0.85rem;
    font-weight: 600;
    margin-bottom: 1rem;
}

.feature-list {
    list-style: none;
    margin: 2rem 0;
}

.feature-list li {
    padding: 0.8rem 0;
    padding-left: 2rem;
    position: relative;
    color: var(--text-light);
}

.feature-list li:before {
    content: "✓";
    position: absolute;
    left: 0;
    color: var(--success);
    font-weight: bold;
    font-size: 1.2rem;
}

.feature-image {
    width: 100%;
    height: 350px;
    background: linear-gradient(135deg, #667EEA 0%, #764BA2 100%);
    border-radius: 15px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: white;
    font-size: 1.2rem;
}

.testimonials {
    background: var(--bg-dark);
    padding: 5rem 2rem;
    text-align: center;
    color: white;
}

.testimonials h2 {
    font-size: 2.5rem;
    margin-bottom: 1rem;
    color: white;
}

.testimonials-subtitle {
    color: #A0AEC0;
    margin-bottom: 3rem;
    font-size: 1.1rem;
}

.testimonials-carousel {
    max-width: 1200px;
    margin: 0 auto;
    position: relative;
    height: 300px;
    overflow: hidden;
}

.testimonials-track {
    display: flex;
    gap: 2rem;
    animation: scroll-testimonials 15s linear infinite;
}

@keyframes scroll-testimonials {
    0% {
        transform: translateX(0);
    }
    100% {
        transform: translateX(-101%);
    }
}

.testimonials-track:hover {
    animation-play-state: paused;
}

.testimonial-card {
    background: white;
    color: var(--text);
    padding: 2rem;
    border-radius: 15px;
    min-width: 300px;
    box-shadow: 0 10px 30px rgba(0,0,0,0.2);
    flex-shrink: 0;
}

.testimonial-card p {
    margin-bottom: 1.5rem;
    font-style: italic;
    color: var(--text-light);
    line-height: 1.6;
}

.testimonial-author {
    font-weight: 600;
    color: var(--primary);
    margin-bottom: 0.3rem;
}

.testimonial-role {
    font-size: 0.9rem;
    color: var(--text-light);
}

.cta-section {
    background: linear-gradient(135deg, var(--primary) 0%, var(--primary-dark) 100%);
    padding: 4rem 2rem;
    text-align: center;
    color: white;
}

.cta-section h2 {
    font-size: 2.5rem;
    margin-bottom: 1rem;
}

.cta-section p {
    font-size: 1.1rem;
    margin-bottom: 2rem;
    opacity: 0.9;
}

.footer {
    background: #1A1F36;
    color: #A0AEC0;
    padding: 4rem 2rem;
    margin-top: 5rem;
}

.footer-content {
    max-width: 1200px;
    margin: 0 auto;
    display: grid;
    grid-template-columns: 1fr 1fr 1fr 1fr;
    gap: 2rem;
    margin-bottom: 2rem;
}

.footer-section h3 {
    color: white;
    margin-bottom: 1rem;
    font-weight: 600;
}

.footer-section a {
    display: block;
    color: #A0AEC0;
    text-decoration: none;
    margin-bottom: 0.5rem;
    transition: color 0.3s;
}

.footer-section a:hover {
    color: var(--accent);
}

.footer-bottom {
    border-top: 1px solid rgba(255,255,255,0.1);
    padding-top: 2rem;
    text-align: center;
    font-size: 0.9rem;
}

@media (max-width: 768px) {
    .hero-content, .feature-section {
        grid-template-columns: 1fr;
    }
    .hero-text h1 {
        font-size: 2rem;
    }
    .hero-image {
        height: 300px;
    }
    .testimonials-track {
        animation: scroll-testimonials 20s linear infinite;
    }
    .nav-menu {
        gap: 1rem;
    }
    .footer-content {
        grid-template-columns: 1fr 1fr;
    }
}
"""

NAV_HTML = """
<nav class="navbar">
    <div class="nav-brand">
        <div class="nav-brand-badge">QG</div>
        <span>QueryGuard</span>
    </div>
    <div class="nav-menu">
        <a href="/">Home</a>
        <a href="/features">Features</a>
        <a href="/products">Products</a>
        <a href="/blog">Blog</a>
        <a href="/dashboard">Dashboard</a>
        {% if session.get('user') %}
            <span style="color: var(--primary); font-weight: 600;">{{ session['user'] }}</span>
            <a href="/logout" class="btn-secondary" style="padding: 0.4rem 1rem; font-size: 0.9rem;">Logout</a>
        {% else %}
            <a href="/login" class="btn-secondary">Login</a>
            <a href="/register" class="btn-primary">Sign Up</a>
        {% endif %}
    </div>
</nav>
"""

# ============================================================================
# ROUTES - LANDING PAGES
# ============================================================================

def process_request_payload() -> Dict[str, Any]:
    """Process incoming request through detection pipeline."""
    payload = g.get("request_payload")
    if not payload:
        return {
            "is_attack": False,
            "confidence": 0.0,
            "attack_type": "CLEAN",
            "severity": "SAFE",
            "action": "ALLOW",
        }
    
    features, patterns = analyzer.analyze(payload)
    detection = engine.detect(features)
    report = classify_threat(patterns, detection, payload.get("ip"), payload.get("timestamp"))
    
    log_threat(report)
    
    return {
        "is_attack": detection["is_attack"],
        "confidence": detection["confidence"],
        "attack_type": report.attack_type,
        "severity": report.severity,
        "action": report.action,
        "matched_patterns": report.matched_patterns,
    }

def run_startup_auto_testing() -> Dict[str, Any]:
    """Run auto-test on startup."""
    test_payloads = [
        {"method": "GET", "url": "/normal", "params": {}, "body": "", "headers": {}, "cookies": {}, "ip": "127.0.0.1", "timestamp": datetime.now().isoformat()},
        {"method": "POST", "url": "/login", "params": {}, "body": "admin' OR '1'='1", "headers": {}, "cookies": {}, "ip": "192.168.1.1", "timestamp": datetime.now().isoformat()},
        {"method": "GET", "url": "/search", "params": {"q": "<script>alert(1)</script>"}, "body": "", "headers": {}, "cookies": {}, "ip": "192.168.1.2", "timestamp": datetime.now().isoformat()},
    ]
    
    results = {"cases": 0, "blocked": 0, "alerts": 0, "allow": 0}
    
    for payload in test_payloads:
        features, patterns = analyzer.analyze(payload)
        detection = engine.detect(features)
        report = classify_threat(patterns, detection, payload["ip"], payload["timestamp"])
        log_threat(report)
        
        results["cases"] += 1
        if report.action == "BLOCK":
            results["blocked"] += 1
        elif report.action == "ALERT":
            results["alerts"] += 1
        else:
            results["allow"] += 1
    
    return {**results, "ran": True, "timestamp": datetime.now().isoformat()}

startup_test_summary = run_startup_auto_testing()

@app.route("/")
def landing_home():
    """Home/Landing page."""
    template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>QueryGuard - AI-Powered Web Attack Detection</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body>
    {NAV_HTML}
    
    <!-- HERO SECTION -->
    <div class="hero">
        <div class="hero-content">
            <div class="hero-text">
                <h1><i class="fas fa-shield-halved" style="color: var(--primary); margin-right: 15px;"></i>Detect Web Attacks Before They Strike</h1>
                <p>QueryGuard uses advanced ML to intercept and block malicious web requests in real-time. SQL injections, XSS, LFI, and more—detected and neutralized instantly.</p>
                <div class="hero-buttons">
                    <button class="btn-primary" onclick="window.location='/register'"><i class="fas fa-rocket" style="margin-right: 8px;"></i>Get Started Free</button>
                    <button class="btn-secondary" onclick="window.location='/features'"><i class="fas fa-play" style="margin-right: 8px;"></i>Learn More</button>
                </div>
            </div>
            <div class="hero-image" style="background: transparent; padding: 0; overflow: hidden;">
                <img src="https://i.ibb.co/TDSxJmRq/images-2.jpg" alt="Detect Web Attacks Before They Strike" style="width: 100%; height: 100%; object-fit: contain; display: block; border-radius: 20px; background: #f3f6fb;">
            </div>
        </div>
    </div>
    
    <!-- FEATURE: REAL-TIME DETECTION -->
    <div class="feature-section">
        <div class="feature-text">
            <div class="feature-tag"><i class="fas fa-bolt" style="margin-right: 8px;"></i>Real-Time Detection</div>
            <h2>Detect Threats Instantly</h2>
            <p>QueryGuard analyzes every incoming request using an ensemble of machine learning models, identifying malicious patterns before they reach your application.</p>
            <ul class="feature-list">
                <li>Sub-millisecond response times</li>
                <li>10-dimensional feature extraction</li>
                <li>Ensemble ML (RandomForest + SVC)</li>
                <li>Confidence scoring (0.0-1.0)</li>
            </ul>
            <button class="btn-primary"><i class="fas fa-arrow-right" style="margin-right: 8px;"></i>Explore Detection</button>
        </div>
        <div class="feature-image" style="background: transparent; padding: 0; overflow: hidden;">
            <img src="https://i.ibb.co/QvT2WcfG/Screenshot-2026-05-16-141733.png" alt="Detect Threats Instantly" style="width: 100%; height: 100%; object-fit: contain; display: block; border-radius: 20px; background: #f3f6fb;">
        </div>
    </div>
    
    <!-- FEATURE: COMPREHENSIVE PROTECTION -->
    <div class="feature-section reverse">
        <div class="feature-image" style="background: transparent; padding: 0; overflow: hidden;">
            <img src="https://i.ibb.co/kgNd28bB/images.jpg" alt="Protection from 7 Attack Types" style="width: 100%; height: 100%; object-fit: contain; display: block; border-radius: 20px; background: #f3f6fb;">
        </div>
        <div class="feature-text">
            <div class="feature-tag"><i class="fas fa-shield" style="margin-right: 8px;"></i>Security</div>
            <h2>Protection from 7 Attack Types</h2>
            <p>Comprehensive defense against the most common web vulnerabilities. From SQL Injection to Remote Code Execution—QueryGuard blocks them all.</p>
            <ul class="feature-list">
                <li><i class="fas fa-database" style="margin-right: 8px;"></i> SQL Injection (SQLi)</li>
                <li><i class="fas fa-code" style="margin-right: 8px;"></i> Cross-Site Scripting (XSS)</li>
                <li><i class="fas fa-folder" style="margin-right: 8px;"></i> Local File Inclusion (LFI)</li>
                <li><i class="fas fa-globe" style="margin-right: 8px;"></i> Server-Side Request Forgery (SSRF)</li>
            </ul>
            <button class="btn-primary"><i class="fas fa-arrow-right" style="margin-right: 8px;"></i>View Protections</button>
        </div>
    </div>
    
    <!-- FEATURE: ADVANCED ANALYTICS -->
    <div class="feature-section">
        <div class="feature-text">
            <div class="feature-tag"><i class="fas fa-chart-bar" style="margin-right: 8px;"></i>Analytics</div>
            <h2>Detailed Threat Intelligence</h2>
            <p>Get actionable insights with real-time dashboards, threat trend analysis, and IP-based attack patterns. Export reports in CSV or PDF.</p>
            <ul class="feature-list">
                <li>Real-time dashboard visualization</li>
                <li>Top attacker IP tracking</li>
                <li>Attack pattern analytics</li>
                <li>CSV & PDF export capabilities</li>
            </ul>
            <button class="btn-primary"><i class="fas fa-arrow-right" style="margin-right: 8px;"></i>View Analytics</button>
        </div>
        <div class="feature-image" style="background: transparent; padding: 0; overflow: hidden;">
            <img src="https://i.ibb.co/1tBpNGh6/images-1.jpg" alt="Detailed Threat Intelligence" style="width: 100%; height: 100%; object-fit: contain; display: block; border-radius: 20px; background: #f3f6fb;">
        </div>
    </div>
    
    <!-- FEATURE: EDUCATIONAL PLATFORM -->
    <div class="feature-section reverse">
        <div class="feature-image" style="background: transparent; padding: 0; overflow: hidden;">
            <img src="https://i.ibb.co/hx0YRzhw/ISD-Teaser-CISA-Exercises.jpg" alt="Learn Security Best Practices" style="width: 100%; height: 100%; object-fit: contain; display: block; border-radius: 20px; background: #f3f6fb;">
        </div>
        <div class="feature-text">
            <div class="feature-tag"><i class="fas fa-book" style="margin-right: 8px;"></i>Education</div>
            <h2>Learn Security Best Practices</h2>
            <p>Interactive tutorials, CTF challenges, and hands-on practice playground. Perfect for security teams and developers.</p>
            <ul class="feature-list">
                <li>7 attack type tutorials</li>
                <li>Interactive practice sandbox</li>
                <li>6-level CTF challenges</li>
                <li>Real-time feedback</li>
            </ul>
            <button class="btn-primary"><i class="fas fa-arrow-right" style="margin-right: 8px;"></i>Start Learning</button>
        </div>
    </div>
    
    <!-- TESTIMONIALS SECTION -->
    <div class="testimonials">
        <h2>Trusted by Security Teams</h2>
        <p class="testimonials-subtitle">See how companies are protecting their applications with QueryGuard</p>
        <div class="testimonials-carousel">
            <div class="testimonials-track">
                <div class="testimonial-card">
                    <p>"QueryGuard stopped a major SQL injection attack on our API. The detection was instant and the confidence scoring helped us understand the threat level perfectly."</p>
                    <div class="testimonial-author">Abdullah</div>
                    <div class="testimonial-role">Security Engineer - Tech Startup</div>
                </div>
                <div class="testimonial-card">
                    <p>"The educational platform helped our team understand web vulnerabilities better. The CTF challenges are engaging and practically relevant."</p>
                    <div class="testimonial-author">Ali hassan</div>
                    <div class="testimonial-role">DevOps Lead - Enterprise Corp</div>
                </div>
                <div class="testimonial-card">
                    <p>"We integrated QueryGuard into our pipeline and reduced XSS attacks by 99%. The false positive rate is remarkably low."</p>
                    <div class="testimonial-author">Ahmad Ali</div>
                    <div class="testimonial-role">CTO - FinTech Solutions</div>
                </div>
                <div class="testimonial-card">
                    <p>"Outstanding support and the ML model is incredibly accurate. QueryGuard is now essential to our infrastructure security."</p>
                    <div class="testimonial-author">Abdullah Rana</div>
                    <div class="testimonial-role">Security Manager - SaaS Platform</div>
                </div>
                <div class="testimonial-card">
                    <p>"The real-time threat intelligence dashboard gives us complete visibility. We caught 5 attack attempts in the first week alone."</p>
                    <div class="testimonial-author">MAhad Asif</div>
                    <div class="testimonial-role">Security Analyst - Web Services</div>
                </div>
                <!-- Duplicate for infinite scroll -->
                <div class="testimonial-card">
                    <p>"QueryGuard stopped a major SQL injection attack on our API. The detection was instant and the confidence scoring helped us understand the threat level perfectly."</p>
                    <div class="testimonial-author">Abdullah</div>
                    <div class="testimonial-role">Security Engineer - Tech Startup</div>
                </div>
            </div>
        </div>
    </div>
    
    <!-- CTA SECTION -->
    <div class="cta-section">
        <h2>Protect Your Web Applications Today</h2>
        <p>Join hundreds of organizations using QueryGuard to detect and prevent web attacks in real-time.</p>
        <button class="btn-primary" onclick="window.location='/register'" style="background: white; color: var(--primary); font-weight: 600; padding: 0.8rem 2rem; border-radius: 25px; border: none; cursor: pointer; font-size: 1rem;">
            <i class="fas fa-star" style="margin-right: 8px;"></i>Start Free Trial
        </button>
    </div>
    
    <!-- FOOTER -->
    <footer class="footer">
        <div class="footer-content">
            <div class="footer-section">
                <h3><i class="fas fa-shield-halved" style="margin-right: 8px;"></i>QueryGuard</h3>
                <p style="margin-top: 1rem;">AI-powered web attack detection</p>
            </div>
            <div class="footer-section">
                <h3>Features</h3>
                <a href="/features#detection">Real-Time Detection</a>
                <a href="/features#security">Security Protection</a>
                <a href="/features#analytics">Analytics</a>
                <a href="/features#education">Education</a>
            </div>
            <div class="footer-section">
                <h3>Company</h3>
                <a href="/blog">Blog</a>
                <a href="#">About Us</a>
                <a href="#">Careers</a>
                <a href="#">Contact</a>
            </div>
            <div class="footer-section">
                <h3>Legal</h3>
                <a href="#">Privacy Policy</a>
                <a href="#">Terms of Service</a>
                <a href="#">Cookies</a>
                <a href="#">Status</a>
            </div>
        </div>
        <div class="footer-bottom">
            <p>&copy; 2026 QueryGuard. All rights reserved. Protecting the web, one request at a time.</p>
        </div>
    </footer>
</body>
</html>"""
    return render_template_string(template)

@app.route("/features")
def features_page():
    """Features page."""
    template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Features - QueryGuard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body>
    {NAV_HTML}
    
    <div class="hero" style="padding: 4rem 2rem; text-align: center;">
        <h1 style="color: var(--primary-dark); font-size: 2.5rem; margin-bottom: 1rem;"><i class="fas fa-star" style="color: var(--accent); margin-right: 10px;"></i>Powerful Features</h1>
        <p style="color: var(--text-light); max-width: 600px; margin: 0 auto;">Everything you need to detect, analyze, and prevent web attacks</p>
    </div>
    
    <div class="container" style="padding: 4rem 2rem;">
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 2rem; margin-bottom: 4rem;">
            <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 20px rgba(0,0,0,0.08);">
                <div style="font-size: 2.5rem; color: var(--primary); margin-bottom: 1rem;"><i class="fas fa-bolt"></i></div>
                <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">Real-Time Detection</h3>
                <p style="color: var(--text-light);">Sub-millisecond threat detection using ensemble ML models with confidence scoring</p>
            </div>
            <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 20px rgba(0,0,0,0.08);">
                <div style="font-size: 2.5rem; color: var(--accent-2); margin-bottom: 1rem;"><i class="fas fa-shield"></i></div>
                <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">7 Attack Types</h3>
                <p style="color: var(--text-light);">Comprehensive protection against SQLi, XSS, LFI, RFI, SSRF, RCE, and Command Injection</p>
            </div>
            <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 20px rgba(0,0,0,0.08);">
                <div style="font-size: 2.5rem; color: var(--success); margin-bottom: 1rem;"><i class="fas fa-chart-bar"></i></div>
                <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">Advanced Analytics</h3>
                <p style="color: var(--text-light);">Real-time dashboards with threat trends, attacker IPs, and pattern analysis</p>
            </div>
            <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 20px rgba(0,0,0,0.08);">
                <div style="font-size: 2.5rem; color: var(--warning); margin-bottom: 1rem;"><i class="fas fa-graduation-cap"></i></div>
                <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">Educational Platform</h3>
                <p style="color: var(--text-light);">Learn attack types, practice in sandbox, complete CTF challenges</p>
            </div>
            <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 20px rgba(0,0,0,0.08);">
                <div style="font-size: 2.5rem; color: var(--danger); margin-bottom: 1rem;"><i class="fas fa-lock"></i></div>
                <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">Security First</h3>
                <p style="color: var(--text-light);">SHA256 password hashing, SQLite persistence, encrypted session management</p>
            </div>
            <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 20px rgba(0,0,0,0.08);">
                <div style="font-size: 2.5rem; color: var(--primary); margin-bottom: 1rem;"><i class="fas fa-file-export"></i></div>
                <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">Export Reports</h3>
                <p style="color: var(--text-light);">CSV and PDF export with threat summaries, statistics, and compliance data</p>
            </div>
        </div>
    </div>
    
    <div class="footer">
        <div class="footer-content">
            <div class="footer-section">
                <h3><i class="fas fa-shield-halved" style="margin-right: 8px;"></i>QueryGuard</h3>
            </div>
            <div class="footer-section">
                <h3>Features</h3>
                <a href="/">Home</a>
            </div>
            <div class="footer-section">
                <h3>Company</h3>
                <a href="/blog">Blog</a>
            </div>
            <div class="footer-section">
                <h3>Legal</h3>
                <a href="#">Privacy Policy</a>
            </div>
        </div>
        <div class="footer-bottom">
            <p>&copy; 2026 QueryGuard. Protecting the web, one request at a time.</p>
        </div>
    </div>
</body>
</html>"""
    return render_template_string(template)

@app.route("/blog")
def blog_page():
    """Blog page."""
    template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Blog - QueryGuard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body>
    {NAV_HTML}
    
    <div class="hero" style="padding: 4rem 2rem; text-align: center;">
        <h1 style="color: var(--primary-dark); font-size: 2.5rem; margin-bottom: 1rem;"><i class="fas fa-newspaper" style="color: var(--accent); margin-right: 10px;"></i>Security Blog</h1>
        <p style="color: var(--text-light); max-width: 600px; margin: 0 auto;">Latest insights on web security, threat detection, and best practices</p>
    </div>
    
    <div class="container" style="padding: 4rem 2rem;">
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 2rem; margin-bottom: 4rem;">
            <article style="background: white; border-radius: 15px; overflow: hidden; box-shadow: 0 4px 20px rgba(0,0,0,0.08);">
                <div style="height: 200px; overflow: hidden;">
                    <img src="https://i.ibb.co/JjcLHHJz/software-developer-6521720-1920.jpg" alt="Understanding SQL Injection Attacks" style="width: 100%; height: 100%; object-fit: contain; display: block; background: #f3f6fb;">
                </div>
                <div style="padding: 2rem;">
                    <div style="color: var(--primary); font-size: 0.85rem; margin-bottom: 0.5rem;"><i class="fas fa-calendar" style="margin-right: 5px;"></i>May 15, 2026</div>
                    <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">Understanding SQL Injection Attacks</h3>
                    <p style="color: var(--text-light);">Deep dive into SQL injection vulnerabilities, how attackers exploit them, and best practices for prevention.</p>
                </div>
            </article>
            <article style="background: white; border-radius: 15px; overflow: hidden; box-shadow: 0 4px 20px rgba(0,0,0,0.08);">
                <div style="height: 200px; overflow: hidden;">
                    <img src="https://i.ibb.co/6Rs4BXK5/Screenshot-2026-05-16-150644.png" alt="XSS: The Silent Threat" style="width: 100%; height: 100%; object-fit: contain; display: block; background: #f3f6fb;">
                </div>
                <div style="padding: 2rem;">
                    <div style="color: var(--accent-2); font-size: 0.85rem; margin-bottom: 0.5rem;"><i class="fas fa-calendar" style="margin-right: 5px;"></i>May 10, 2026</div>
                    <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">XSS: The Silent Threat</h3>
                    <p style="color: var(--text-light);">Exploring cross-site scripting vulnerabilities and how modern detection systems like QueryGuard stop them.</p>
                </div>
            </article>
            <article style="background: white; border-radius: 15px; overflow: hidden; box-shadow: 0 4px 20px rgba(0,0,0,0.08);">
                <div style="height: 200px; overflow: hidden;">
                    <img src="https://i.ibb.co/3mQv3fKN/01.jpg" alt="Machine Learning in Security" style="width: 100%; height: 100%; object-fit: contain; display: block; background: #f3f6fb;">
                </div>
                <div style="padding: 2rem;">
                    <div style="color: var(--success); font-size: 0.85rem; margin-bottom: 0.5rem;"><i class="fas fa-calendar" style="margin-right: 5px;"></i>May 5, 2026</div>
                    <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">Machine Learning in Security</h3>
                    <p style="color: var(--text-light);">How ensemble ML models improve threat detection accuracy and reduce false positives significantly.</p>
                </div>
            </article>
        </div>
    </div>
    
    <div class="footer">
        <div class="footer-content">
            <div class="footer-section">
                <h3><i class="fas fa-shield-halved" style="margin-right: 8px;"></i>QueryGuard</h3>
            </div>
            <div class="footer-section">
                <h3>Features</h3>
                <a href="/features">Features</a>
            </div>
            <div class="footer-section">
                <h3>Company</h3>
                <a href="/">Home</a>
            </div>
            <div class="footer-section">
                <h3>Legal</h3>
                <a href="#">Privacy</a>
            </div>
        </div>
        <div class="footer-bottom">
            <p>&copy; 2026 QueryGuard. Protecting the web, one request at a time.</p>
        </div>
    </div>
</body>
</html>"""
    return render_template_string(template)

@app.route("/products")
def products_page():
    """Products page."""
    template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Products - QueryGuard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body>
    {NAV_HTML}

    <div class="hero" style="padding: 4rem 2rem; text-align: center;">
        <h1 style="color: var(--primary-dark); font-size: 2.75rem; margin-bottom: 1rem;"><i class="fas fa-box-open" style="color: var(--accent); margin-right: 10px;"></i>QueryGuard Products</h1>
        <p style="color: var(--text-light); max-width: 700px; margin: 0 auto; font-size: 1.05rem; line-height: 1.8;">A complete security product suite for web applications, with live detection, analytics, education, and compliance reporting built in.</p>
    </div>

    <div class="container" style="padding: 2rem;">
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 1.5rem; margin-bottom: 3rem;">
            <div style="background: white; border-radius: 20px; padding: 2rem; box-shadow: 0 10px 30px rgba(0,0,0,0.08);">
                <div style="font-size: 2rem; color: var(--primary); margin-bottom: 1rem;"><i class="fas fa-bolt"></i></div>
                <h3 style="margin-bottom: 0.75rem; color: var(--primary-dark);">Real-Time Detection</h3>
                <p style="color: var(--text-light); line-height: 1.8;">Monitor each request with machine learning detection. Block attacks as they arrive, before they reach your stack.</p>
                <button class="btn-secondary" style="margin-top: 1.5rem;" onclick="window.location='/dashboard'">Live Dashboard</button>
            </div>
            <div style="background: white; border-radius: 20px; padding: 2rem; box-shadow: 0 10px 30px rgba(0,0,0,0.08);">
                <div style="font-size: 2rem; color: var(--accent-2); margin-bottom: 1rem;"><i class="fas fa-shield-alt"></i></div>
                <h3 style="margin-bottom: 0.75rem; color: var(--primary-dark);">7 Attack Types</h3>
                <p style="color: var(--text-light); line-height: 1.8;">Protect against SQLi, XSS, LFI, RFI, SSRF, RCE, and Command Injection with one unified product.</p>
                <button class="btn-secondary" style="margin-top: 1.5rem;" onclick="window.location='/features'">See Protections</button>
            </div>
            <div style="background: white; border-radius: 20px; padding: 2rem; box-shadow: 0 10px 30px rgba(0,0,0,0.08);">
                <div style="font-size: 2rem; color: var(--success); margin-bottom: 1rem;"><i class="fas fa-chart-line"></i></div>
                <h3 style="margin-bottom: 0.75rem; color: var(--primary-dark);">Advanced Analytics</h3>
                <p style="color: var(--text-light); line-height: 1.8;">Track attacker IPs, threat trends, and score severity in real time. Export detection logs instantly.</p>
                <button class="btn-secondary" style="margin-top: 1.5rem;" onclick="window.location='/dashboard'">Open Analytics</button>
            </div>
            <div style="background: white; border-radius: 20px; padding: 2rem; box-shadow: 0 10px 30px rgba(0,0,0,0.08);">
                <div style="font-size: 2rem; color: var(--warning); margin-bottom: 1rem;"><i class="fas fa-graduation-cap"></i></div>
                <h3 style="margin-bottom: 0.75rem; color: var(--primary-dark);">Educational Platform</h3>
                <p style="color: var(--text-light); line-height: 1.8;">Use interactive tutorials and CTF labs to learn how attacks work and how to stop them.</p>
                <button class="btn-secondary" style="margin-top: 1.5rem;" onclick="window.location='/features'">Explore Education</button>
            </div>
            <div style="background: white; border-radius: 20px; padding: 2rem; box-shadow: 0 10px 30px rgba(0,0,0,0.08);">
                <div style="font-size: 2rem; color: var(--danger); margin-bottom: 1rem;"><i class="fas fa-lock"></i></div>
                <h3 style="margin-bottom: 0.75rem; color: var(--primary-dark);">Security First</h3>
                <p style="color: var(--text-light); line-height: 1.8;">Secure user accounts, encrypted sessions, and safe data persistence for product users.</p>
                <button class="btn-secondary" style="margin-top: 1.5rem;" onclick="window.location='/register'">Create Account</button>
            </div>
            <div style="background: white; border-radius: 20px; padding: 2rem; box-shadow: 0 10px 30px rgba(0,0,0,0.08);">
                <div style="font-size: 2rem; color: var(--primary); margin-bottom: 1rem;"><i class="fas fa-file-export"></i></div>
                <h3 style="margin-bottom: 0.75rem; color: var(--primary-dark);">Export Reports</h3>
                <p style="color: var(--text-light); line-height: 1.8;">Download compliance-ready CSV and PDF reports from the product dashboard.</p>
                <button class="btn-secondary" style="margin-top: 1.5rem;" onclick="window.location='/dashboard'">Generate Reports</button>
            </div>
        </div>

        <div style="display: grid; grid-template-columns: 1.2fr 0.8fr; gap: 2rem; align-items: center; margin-bottom: 3rem;">
            <div>
                <h2 style="color: var(--primary-dark); margin-bottom: 1rem;">Product Use Cases</h2>
                <p style="color: var(--text-light); line-height: 1.8; margin-bottom: 1.5rem;">QueryGuard is built to show your product capability in action. From active threat blocking to analytics and education, every feature is ready to use.</p>
                <ul style="list-style: none; padding: 0; color: var(--text-light); line-height: 2;">
                    <li><strong>Deploy the engine</strong> and intercept web requests in real time.</li>
                    <li><strong>See attack detections</strong> in the dashboard live.</li>
                    <li><strong>Export reports</strong> for security reviews and compliance.</li>
                    <li><strong>Train teams</strong> with built-in educational labs and challenges.</li>
                </ul>
                <div style="margin-top: 2rem; display: flex; gap: 1rem; flex-wrap: wrap;">
                    <button class="btn-primary" onclick="window.location='/register'">Get Started</button>
                    <button class="btn-secondary" onclick="window.location='/dashboard'">View Dashboard</button>
                </div>
            </div>
            <div style="background: white; border-radius: 20px; padding: 2rem; box-shadow: 0 12px 35px rgba(0,0,0,0.08);">
                <h3 style="color: var(--primary-dark); margin-bottom: 1rem;">Why QueryGuard Product?</h3>
                <p style="color: var(--text-light); margin-bottom: 1rem; line-height: 1.8;">This is not just a website demo. It is a working product concept with a real ML detection engine, logging, threat dashboards, and user workflows.</p>
                <div style="display: grid; gap: 1rem;">
                    <div style="background: var(--bg-dark); border-radius: 15px; padding: 1rem;">
                        <strong>Live Detection</strong><br>See threats as they happen in the dashboard.
                    </div>
                    <div style="background: var(--bg-dark); border-radius: 15px; padding: 1rem;">
                        <strong>Product Features</strong><br>6 core security modules plus export and analytics.
                    </div>
                    <div style="background: var(--bg-dark); border-radius: 15px; padding: 1rem;">
                        <strong>Easy Setup</strong><br>Register, login, and start using the product immediately.</div>
                </div>
            </div>
        </div>
    </div>
</body>
</html>"""
    return render_template_string(template)

# ============================================================================
# AUTHENTICATION ROUTES
# ============================================================================

@app.route("/register", methods=["GET", "POST"])
def register():
    """User registration."""
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "").strip()
        
        if len(username) < 3 or len(password) < 6:
            error = "Username (3+ chars) and password (6+ chars) required"
        elif "@" not in email:
            error = "Valid email required"
        elif not create_user(username, email, password):
            error = "Username or email already exists"
        else:
            session["user"] = username
            return redirect("/dashboard")
        
        template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign Up - QueryGuard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body>
    {NAV_HTML}
    <div style="display: flex; align-items: center; justify-content: center; min-height: 70vh; padding: 2rem;">
        <div style="background: white; padding: 3rem; border-radius: 15px; box-shadow: 0 10px 40px rgba(0,0,0,0.1); width: 100%; max-width: 400px;">
            <h1 style="color: var(--primary-dark); margin-bottom: 0.5rem; text-align: center;"><i class="fas fa-user-plus" style="margin-right: 10px;"></i>Create Account</h1>
            <p style="color: var(--text-light); text-align: center; margin-bottom: 2rem;">Join thousands of security teams</p>
            <div style="color: var(--danger); background: rgba(245, 101, 101, 0.1); padding: 1rem; border-radius: 10px; margin-bottom: 1.5rem; text-align: center; border-left: 4px solid var(--danger);">{error}</div>
            <form method="post">
                <div style="margin-bottom: 1.5rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Username</label>
                    <input type="text" name="username" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Email</label>
                    <input type="email" name="email" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <div style="margin-bottom: 2rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Password</label>
                    <input type="password" name="password" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <button type="submit" class="btn-primary" style="width: 100%; padding: 0.8rem; font-size: 1rem;"><i class="fas fa-arrow-right" style="margin-right: 8px;"></i>Sign Up</button>
            </form>
            <p style="color: var(--text-light); text-align: center; margin-top: 1.5rem;">Already have an account? <a href="/login" style="color: var(--primary); font-weight: 600; text-decoration: none;">Login</a></p>
        </div>
    </div>
</body>
</html>"""
        return render_template_string(template)
    
    template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign Up - QueryGuard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body>
    {NAV_HTML}
    <div style="display: flex; align-items: center; justify-content: center; min-height: 70vh; padding: 2rem;">
        <div style="background: white; padding: 3rem; border-radius: 15px; box-shadow: 0 10px 40px rgba(0,0,0,0.1); width: 100%; max-width: 400px;">
            <h1 style="color: var(--primary-dark); margin-bottom: 0.5rem; text-align: center;"><i class="fas fa-user-plus" style="margin-right: 10px;"></i>Create Account</h1>
            <p style="color: var(--text-light); text-align: center; margin-bottom: 2rem;">Join thousands of security teams</p>
            <form method="post">
                <div style="margin-bottom: 1.5rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Username</label>
                    <input type="text" name="username" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <div style="margin-bottom: 1.5rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Email</label>
                    <input type="email" name="email" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <div style="margin-bottom: 2rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Password</label>
                    <input type="password" name="password" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <button type="submit" class="btn-primary" style="width: 100%; padding: 0.8rem; font-size: 1rem;"><i class="fas fa-arrow-right" style="margin-right: 8px;"></i>Sign Up</button>
            </form>
            <p style="color: var(--text-light); text-align: center; margin-top: 1.5rem;">Already have an account? <a href="/login" style="color: var(--primary); font-weight: 600; text-decoration: none;">Login</a></p>
        </div>
    </div>
</body>
</html>"""
    return render_template_string(template)

@app.route("/login", methods=["GET", "POST"])
def login():
    """User login."""
    bg_image_url = "https://i.ibb.co/DHjTWQc6/Screenshot-2026-05-16-135248.png"
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        
        if verify_user(username, password):
            session["user"] = username
            return redirect("/dashboard")
        else:
            error = "Invalid username or password"
            template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - QueryGuard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body style="background: linear-gradient(180deg, rgba(6, 10, 14, 0.85), rgba(6, 10, 14, 0.85)), url({bg_image_url}); background-size: cover; background-position: center; background-attachment: fixed;">
    <div style="min-height: 100vh; background: rgba(6, 10, 14, 0.55);">
        {NAV_HTML}
        <div style="display: flex; align-items: center; justify-content: center; min-height: 70vh; padding: 2rem;">
            <div style="background: white; padding: 3rem; border-radius: 15px; box-shadow: 0 10px 40px rgba(0,0,0,0.1); width: 100%; max-width: 400px;">
            <h1 style="color: var(--primary-dark); margin-bottom: 0.5rem; text-align: center;"><i class="fas fa-lock" style="margin-right: 10px;"></i>Login</h1>
            <p style="color: var(--text-light); text-align: center; margin-bottom: 2rem;">Welcome back to QueryGuard</p>
            <div style="color: var(--danger); background: rgba(245, 101, 101, 0.1); padding: 1rem; border-radius: 10px; margin-bottom: 1.5rem; text-align: center; border-left: 4px solid var(--danger);">{error}</div>
            <form method="post">
                <div style="margin-bottom: 1.5rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Username</label>
                    <input type="text" name="username" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <div style="margin-bottom: 2rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Password</label>
                    <input type="password" name="password" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <button type="submit" class="btn-primary" style="width: 100%; padding: 0.8rem; font-size: 1rem;"><i class="fas fa-sign-in-alt" style="margin-right: 8px;"></i>Login</button>
            </form>
            <p style="color: var(--text-light); text-align: center; margin-top: 1.5rem;">Don't have an account? <a href="/register" style="color: var(--primary); font-weight: 600; text-decoration: none;">Sign up</a></p>
            </div>
        </div>
    </div>
</body>
</html>"""
            return render_template_string(template)
    
    template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Login - QueryGuard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body style="background: linear-gradient(180deg, rgba(6, 10, 14, 0.85), rgba(6, 10, 14, 0.85)), url({bg_image_url}); background-size: cover; background-position: center; background-attachment: fixed;">
    <div style="min-height: 100vh; background: rgba(6, 10, 14, 0.55);">
        {NAV_HTML}
        <div style="display: flex; align-items: center; justify-content: center; min-height: 70vh; padding: 2rem;">
            <div style="background: white; padding: 3rem; border-radius: 15px; box-shadow: 0 10px 40px rgba(0,0,0,0.1); width: 100%; max-width: 400px;">
            <h1 style="color: var(--primary-dark); margin-bottom: 0.5rem; text-align: center;"><i class="fas fa-lock" style="margin-right: 10px;"></i>Login</h1>
            <p style="color: var(--text-light); text-align: center; margin-bottom: 2rem;">Welcome back to QueryGuard</p>
            <form method="post">
                <div style="margin-bottom: 1.5rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Username</label>
                    <input type="text" name="username" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <div style="margin-bottom: 2rem;">
                    <label style="color: var(--primary-dark); font-weight: 600; display: block; margin-bottom: 0.5rem;">Password</label>
                    <input type="password" name="password" required style="width: 100%; padding: 0.8rem; border: 2px solid var(--border); border-radius: 8px; font-size: 1rem;">
                </div>
                <button type="submit" class="btn-primary" style="width: 100%; padding: 0.8rem; font-size: 1rem;"><i class="fas fa-sign-in-alt" style="margin-right: 8px;"></i>Login</button>
            </form>
            <p style="color: var(--text-light); text-align: center; margin-top: 1.5rem;">Don't have an account? <a href="/register" style="color: var(--primary); font-weight: 600; text-decoration: none;">Sign up</a></p>
            </div>
        </div>
    </div>
</body>
</html>"""
    return render_template_string(template)

@app.route("/logout")
def logout():
    """User logout."""
    session.clear()
    return redirect("/")

# ============================================================================
# DASHBOARD & APP ROUTES (kept from old app)
# ============================================================================

@app.route("/dashboard")
def dashboard():
    """Dashboard with threat logs."""
    if not session.get("user"):
        return redirect("/login")

    bg_image_url = "https://i.ibb.co/DHjTWQc6/Screenshot-2026-05-16-135248.png"
    
    rows = get_recent_threats(100)
    total = len(rows)
    blocked = sum(1 for r in rows if r["action"] == "BLOCK")
    alerts = sum(1 for r in rows if r["action"] == "ALERT")
    safe = sum(1 for r in rows if r["attack_type"] == "CLEAN")
    
    # Build table rows
    severity_colors = {
        'CRITICAL': 'var(--danger)',
        'HIGH': 'var(--warning)',
        'MEDIUM': 'var(--accent)',
        'LOW': 'var(--primary-light)',
        'SAFE': 'var(--success)'
    }
    
    table_rows = ""
    for r in rows[:20]:
        color = severity_colors.get(r['severity'], 'var(--text-light)')
        table_rows += f"""
        <tr style="border-bottom: 1px solid var(--border);">
            <td style="padding: 1rem; color: var(--text);">{r['attack_type']}</td>
            <td style="padding: 1rem; color: var(--text);"><span style="background: {color}; color: white; padding: 0.3rem 0.8rem; border-radius: 5px; font-size: 0.85rem; font-weight: 600;">{r['severity']}</span></td>
            <td style="padding: 1rem; color: var(--text);">{r['action']}</td>
            <td style="padding: 1rem; color: var(--text);">{r['ip']}</td>
            <td style="padding: 1rem; color: var(--text); font-size: 0.9rem;">{r['timestamp'][:19]}</td>
        </tr>
        """
    
    template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dashboard - QueryGuard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body style="background: linear-gradient(180deg, rgba(6, 10, 14, 0.85), rgba(6, 10, 14, 0.85)), url({bg_image_url}); background-size: cover; background-position: center; background-attachment: fixed;">
    <div style="min-height: 100vh; background: rgba(6, 10, 14, 0.55);">
        {NAV_HTML}
        <div class="container" style="padding: 2rem;">
        <h1 style="color: var(--primary-dark); margin-bottom: 2rem;"><i class="fas fa-gauge" style="margin-right: 10px;"></i>Dashboard</h1>
        
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 1.5rem; margin-bottom: 2rem;">
            <div style="background: white; padding: 1.5rem; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); border-left: 4px solid var(--primary);">
                <div style="color: var(--text-light); font-size: 0.9rem; margin-bottom: 0.5rem;">Total Events</div>
                <div style="font-size: 2rem; font-weight: 700; color: var(--primary);">{total}</div>
            </div>
            <div style="background: white; padding: 1.5rem; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); border-left: 4px solid var(--danger);">
                <div style="color: var(--text-light); font-size: 0.9rem; margin-bottom: 0.5rem;">Blocked</div>
                <div style="font-size: 2rem; font-weight: 700; color: var(--danger);">{blocked}</div>
            </div>
            <div style="background: white; padding: 1.5rem; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); border-left: 4px solid var(--warning);">
                <div style="color: var(--text-light); font-size: 0.9rem; margin-bottom: 0.5rem;">Alerts</div>
                <div style="font-size: 2rem; font-weight: 700; color: var(--warning);">{alerts}</div>
            </div>
            <div style="background: white; padding: 1.5rem; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.1); border-left: 4px solid var(--success);">
                <div style="color: var(--text-light); font-size: 0.9rem; margin-bottom: 0.5rem;">Clean</div>
                <div style="font-size: 2rem; font-weight: 700; color: var(--success);">{safe}</div>
            </div>
        </div>
        <div style="display: flex; flex-wrap: wrap; gap: 0.75rem; margin-bottom: 2rem;">
            <a href="/export/csv" class="btn-secondary" style="text-decoration: none; display: inline-flex; align-items: center; justify-content: center;">Download CSV</a>
            <a href="/export/pdf" class="btn-secondary" style="text-decoration: none; display: inline-flex; align-items: center; justify-content: center;">Download PDF</a>
        </div>
        
        <div style="background: white; padding: 2rem; border-radius: 10px; box-shadow: 0 4px 15px rgba(0,0,0,0.1);">
            <h2 style="color: var(--primary-dark); margin-bottom: 1.5rem;">Recent Threats</h2>
            <div style="overflow-x: auto;">
                <table style="width: 100%; border-collapse: collapse;">
                    <thead>
                        <tr style="border-bottom: 2px solid var(--border);">
                            <th style="text-align: left; padding: 1rem; color: var(--primary-dark); font-weight: 600;">Attack Type</th>
                            <th style="text-align: left; padding: 1rem; color: var(--primary-dark); font-weight: 600;">Severity</th>
                            <th style="text-align: left; padding: 1rem; color: var(--primary-dark); font-weight: 600;">Action</th>
                            <th style="text-align: left; padding: 1rem; color: var(--primary-dark); font-weight: 600;">IP Address</th>
                            <th style="text-align: left; padding: 1rem; color: var(--primary-dark); font-weight: 600;">Timestamp</th>
                        </tr>
                    </thead>
                    <tbody>
                        {table_rows}
                    </tbody>
                </table>
            </div>
        </div>
        </div>
    </div>
</body>
</html>"""
    return render_template_string(template)

@app.route("/export/csv")
def export_csv_route():
    if not session.get("user"):
        return redirect("/login")

    records = get_recent_threats(limit=10_000_000)
    output = io.StringIO()
    writer = csv.DictWriter(
        output,
        fieldnames=["id", "timestamp", "ip", "attack_type", "severity", "action", "confidence", "patterns"],
    )
    writer.writeheader()
    for row in records:
        writable = row.copy()
        writable["patterns"] = ";".join(writable.get("patterns", []))
        writer.writerow(writable)

    output.seek(0)
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=queryguard_threats.csv"},
    )

@app.route("/export/pdf")
def export_pdf_route():
    if not session.get("user"):
        return redirect("/login")

    threats = get_recent_threats(limit=10_000_000)
    attack_only = [t for t in threats if t["attack_type"] != "CLEAN"]
    summary = {
        "total_attacks": len(attack_only),
        "by_type": Counter(t["attack_type"] for t in attack_only),
        "by_severity": Counter(t["severity"] for t in threats),
        "top_ips": Counter(t["ip"] for t in attack_only).most_common(10),
    }

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=A4)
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
    buffer.seek(0)

    return Response(
        buffer.getvalue(),
        mimetype="application/pdf",
        headers={"Content-Disposition": "attachment; filename=queryguard_threat_report.pdf"},
    )

@app.route("/pricing")
def pricing():
    """Pricing page."""
    template = f"""<!doctype html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pricing - QueryGuard</title>
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.6.0/css/all.min.css">
    <style>{GLOBAL_STYLES}</style>
</head>
<body>
    {NAV_HTML}
    
    <div class="hero" style="padding: 4rem 2rem; text-align: center;">
        <h1 style="color: var(--primary-dark); font-size: 2.5rem; margin-bottom: 1rem;"><i class="fas fa-tag" style="color: var(--accent); margin-right: 10px;"></i>Simple, Transparent Pricing</h1>
        <p style="color: var(--text-light); max-width: 600px; margin: 0 auto;">Choose the perfect plan for your organization</p>
    </div>
    
    <div class="container" style="padding: 4rem 2rem;">
        <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 2rem;">
            <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 20px rgba(0,0,0,0.08); border-top: 4px solid var(--primary);">
                <h3 style="color: var(--primary-dark); margin-bottom: 0.5rem; font-size: 1.5rem;"><i class="fas fa-rocket" style="margin-right: 8px; color: var(--primary);"></i>Starter</h3>
                <div style="font-size: 2rem; font-weight: 700; color: var(--primary); margin-bottom: 0.5rem;">Free</div>
                <p style="color: var(--text-light); margin-bottom: 2rem;">Perfect for learning</p>
                <ul style="list-style: none; margin-bottom: 2rem;">
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>Basic threat detection</li>
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>1,000 requests/month</li>
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>CSV export</li>
                </ul>
                <button class="btn-primary" style="width: 100%;">Get Started</button>
            </div>
            
            <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 8px 30px rgba(74, 111, 165, 0.2); border-top: 4px solid var(--accent-2); position: relative;">
                <div style="position: absolute; top: -15px; right: 20px; background: var(--accent-2); color: white; padding: 0.4rem 1rem; border-radius: 20px; font-size: 0.85rem; font-weight: 600;">POPULAR</div>
                <h3 style="color: var(--primary-dark); margin-bottom: 0.5rem; font-size: 1.5rem; margin-top: 1rem;"><i class="fas fa-star" style="margin-right: 8px; color: var(--accent-2);"></i>Professional</h3>
                <div style="font-size: 2rem; font-weight: 700; color: var(--accent-2); margin-bottom: 0.5rem;">$99<span style="font-size: 1rem; color: var(--text-light);">/month</span></div>
                <p style="color: var(--text-light); margin-bottom: 2rem;">For growing businesses</p>
                <ul style="list-style: none; margin-bottom: 2rem;">
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>Advanced detection</li>
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>100,000 requests/month</li>
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>CSV & PDF export</li>
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>24/7 email support</li>
                </ul>
                <button class="btn-primary" style="width: 100%; background: var(--accent-2); border: none;">Start Free Trial</button>
            </div>
            
            <div style="background: white; padding: 2rem; border-radius: 15px; box-shadow: 0 4px 20px rgba(0,0,0,0.08); border-top: 4px solid var(--primary);">
                <h3 style="color: var(--primary-dark); margin-bottom: 0.5rem; font-size: 1.5rem;"><i class="fas fa-building" style="margin-right: 8px; color: var(--primary);"></i>Enterprise</h3>
                <div style="font-size: 2rem; font-weight: 700; color: var(--primary); margin-bottom: 0.5rem;">Custom</div>
                <p style="color: var(--text-light); margin-bottom: 2rem;">Large-scale deployment</p>
                <ul style="list-style: none; margin-bottom: 2rem;">
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>Unlimited requests</li>
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>All export formats</li>
                    <li style="padding: 0.5rem 0; color: var(--text-light);"><i class="fas fa-check" style="color: var(--success); margin-right: 8px;"></i>Dedicated support</li>
                </ul>
                <button class="btn-secondary" style="width: 100%;">Contact Sales</button>
            </div>
        </div>
    </div>
    
    <div class="footer">
        <div class="footer-content">
            <div class="footer-section">
                <h3><i class="fas fa-shield-halved" style="margin-right: 8px;"></i>QueryGuard</h3>
            </div>
            <div class="footer-section">
                <h3>Features</h3>
                <a href="/features">All Features</a>
            </div>
            <div class="footer-section">
                <h3>Company</h3>
                <a href="/">Home</a>
            </div>
            <div class="footer-section">
                <h3>Legal</h3>
                <a href="#">Privacy</a>
            </div>
        </div>
        <div class="footer-bottom">
            <p>&copy; 2026 QueryGuard. Protecting the web, one request at a time.</p>
        </div>
    </div>
</body>
</html>"""
    return render_template_string(template)

@app.route("/health")
def health():
    """Health check endpoint."""
    return jsonify({"status": "healthy", "timestamp": datetime.now().isoformat()})

if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
