# SSH Brute Force Detector

A Python tool to detect SSH brute force attacks by analyzing authentication logs.

## Features

- Parse standard Linux auth.log files
- Detect brute force using sliding time window
- Classify severity (LOW, MEDIUM, HIGH, CRITICAL)
- MITRE ATT&CK technique mapping (T1110.001)

## Quick Start

Setup virtual environment:
    python3 -m venv venv
    source venv/bin/activate

Generate sample log:
    python3 samples/generate_sample.py

Run detector:
    python3 main.py --log samples/sample_auth.log

## Status

Tier 1 (MVP)