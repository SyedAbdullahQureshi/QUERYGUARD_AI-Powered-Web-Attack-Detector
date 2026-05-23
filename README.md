# QueryGuard - AI Powered Web Attack Detector

QueryGuard is a self-contained Python IDS that intercepts incoming HTTP requests, performs payload analysis, runs ML-based attack detection, classifies threats, stores logs in SQLite, and visualizes results in a Flask dashboard.

## Features
- Middleware interception of all Flask requests
- Payload analysis with configurable regex signatures
- Feature extraction for ML scoring
- Ensemble model with RandomForest + SVC (soft voting)
- Threat classification with severity and action policy
- SQLite logging with CSV and PDF reporting
- Unit tests for all core modules

## Project Structure
- `queryguard/input_interceptor.py`
- `queryguard/payload_analyzer.py`
- `queryguard/ml_detection_engine.py`
- `queryguard/threat_classifier.py`
- `queryguard/logger_reporter.py`
- `config/attack_patterns.json`
- `train_model.py`
- `app.py`
- `tests/`

## Setup
```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
```

## Train Model
```bash
python train_model.py
```

## Run App
```bash
python app.py
```

## Run Tests
```bash
pytest -q
```
