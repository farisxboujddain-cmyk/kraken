# Kraken Cyber Defense Platform

Multi-Language Vulnerability and Code Analysis Engineering Map.

## Quick Start

```bash
cd kraken-cyber-defense
pip install -r requirements.txt
python -m kraken.cli scan ./tests/
python -m kraken.cli serve --port 8080
```

Open http://127.0.0.1:8080 for the dashboard.

## Architecture

Ingestion -> Pre-processing -> Core Engine -> Triage -> Remediation -> Integration -> Reporting

Supported languages: Python, Java, C++, JavaScript, PHP, Go

Engines: SAST, SCA, API Scanner, ML Detector, Knowledge Base
