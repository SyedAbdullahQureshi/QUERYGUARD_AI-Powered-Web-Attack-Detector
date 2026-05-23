# QueryGuard Project Proposal

## Overview
This proposal describes the main modules of the QueryGuard Python project, what each module does, and how the complete system is structured. This file is designed to help you explain the project clearly and present it as a professional proposal.

## Modules Used in the Project
The project includes 6 main Python modules:

1. `app.py`
   - Main Flask web application
   - Handles web pages, routing, user login, and registration
   - Provides dashboard, products, blog, features, and pricing pages
   - Enables threat report download through browser routes (`/export/csv`, `/export/pdf`)
   - Integrates the internal `queryguard` security modules

2. `queryguard/input_interceptor.py`
   - Intercepts HTTP request payloads
   - Captures request data for analysis
   - Provides input monitoring for security evaluation

3. `queryguard/logger_reporter.py`
   - Manages SQLite threat log database
   - Stores logs and retrieves recent threat events
   - Supports report export functionality (CSV and PDF)

4. `queryguard/ml_detection_engine.py`
   - Loads and uses the machine learning model
   - Detects attacks using feature vectors
   - Includes utilities for model training and prediction

5. `queryguard/payload_analyzer.py`
   - Normalizes and flattens request payload data
   - Matches content against attack patterns
   - Extracts features such as length, special character count, entropy, and keyword hits

6. `queryguard/threat_classifier.py`
   - Determines threat type, severity, and action
   - Builds the `ThreatReport` data structure
   - Uses matched patterns and ML results to decide block, alert, or allow

## Supporting Files
- `config/attack_patterns.json`
  - Contains attack pattern definitions
  - Includes regex patterns for each attack category

- `models/queryguard_model.pkl`
  - Pre-trained machine learning model file
  - Loaded by `queryguard/ml_detection_engine.py`

- `data/`
  - Stores SQLite database files (`queryguard_logs.db`, `queryguard_users.db`)

## Project Workflow
1. The user logs in through `app.py`
2. The request interceptor captures the request payload
3. `PayloadAnalyzer` converts the request into a feature vector and finds matched patterns
4. `MLEngine` evaluates whether the request is malicious
5. `ThreatClassifier` assigns severity and action
6. `LoggerReporter` saves results to SQLite and retrieves data for the dashboard
7. The user can download CSV or PDF reports directly from the dashboard

## Key Features
- Full Python + Flask application
- Real dashboard with threat event listing
- User authentication flow
- In-memory CSV/PDF download directly to browser
- Machine learning detection plus attack pattern analysis
- SQLite logging and report generation

## Summary
This project is a modular security platform comprised of:
- Frontend web UI (`app.py`)
- Security payload analysis (`payload_analyzer.py`)
- ML detection engine (`ml_detection_engine.py`)
- Threat classification (`threat_classifier.py`)
- Logging and reporting (`logger_reporter.py`)
- HTTP payload interception (`input_interceptor.py`)

This document presents the project structure, module responsibilities, and workflow in a proposal-style format.