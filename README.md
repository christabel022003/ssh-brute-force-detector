# SSH Brute Force Detector

A Python-based SSH brute force detection tool with threat intelligence enrichment and multi-format reporting. Built for SOC analysts and security engineers who need actionable insights from authentication logs.

## Features

**Detection Engine**
- Sliding time window algorithm for accurate detection
- Context-aware severity classification with 8 risk factors
- MITRE ATT&CK framework mapping (T1110.001)

**Threat Intelligence**
- AbuseIPDB integration for IP reputation
- IOC enrichment: country, ISP, Tor detection, abuse score
- File-based caching with 24h TTL for API efficiency

**Reporting**
- 4 output formats: JSON, Markdown, Excel multi-sheet, HTML
- Severity-colored Excel with filter and sort
- Executive summary plus technical detail layers

**Operations**
- Batch mode for offline log analysis
- Watch mode for real-time monitoring
- Graceful shutdown with signal handling
- Configurable logging verbosity

## Quick Start

### Prerequisites

- Python 3.10+
- AbuseIPDB API key (free at [abuseipdb.com](https://www.abuseipdb.com/register))

### Setup

```bash
# Clone repository
git clone https://github.com/christabel022003/ssh-brute-force-detector.git
cd ssh-brute-force-detector

# Setup virtual environment
python3 -m venv venv
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Configure API key
cp .env.example .env
# Edit .env with your AbuseIPDB API key
```

### Usage

**Quick run with helper script:**

```bash
./run.sh           # Batch mode (default)
./run.sh watch     # Real-time monitoring
./run.sh attack    # Simulate attack for testing
```

**Direct command:**

```bash
# Generate sample log first
python3 samples/generate_sample.py

# Run detection
python3 main.py --log samples/sample_auth.log

# Real-time monitoring
python3 main.py --log /var/log/auth.log --watch
```

## How It Works
Log File -> Parser -> Detector -> Enrichment -> Context Adjustment -> Reports
|
Sliding Window
Severity Classification

1. **Parser** extracts failed login attempts from auth.log
2. **Detector** applies sliding time window to identify brute force patterns
3. **Enrichment** queries AbuseIPDB for IP reputation and metadata
4. **Context adjustment** upgrades severity based on threat factors
5. **Reporter** generates output in 4 formats for different audiences

## Detection Logic

Base severity classification:

| Severity | Trigger |
|----------|---------|
| LOW | 5+ attempts in window |
| MEDIUM | 10+ attempts in window |
| HIGH | 20+ attempts in window |
| CRITICAL | 50+ attempts in window |

Context multipliers (can upgrade severity):

- Critical user targeted (root, admin, oracle, postgres): +2
- IP from Tor exit node: +2
- High abuse score 75+: +2
- Spray attack with 5+ unique users: +1
- Datacenter/hosting IP: +1

Total score 4+ upgrades severity 2 levels. Total 2+ upgrades 1 level.

## Project Structure

ssh-brute-force-detector/
├── main.py                    # Entry point
├── src/
│   ├── parser.py              # Log parsing with regex
│   ├── detector.py            # Detection engine
│   ├── enrichment.py          # AbuseIPDB integration
│   ├── reporter.py            # Multi-format reports
│   └── watcher.py             # Real-time monitoring
├── samples/
│   └── generate_sample.py     # Synthetic log generator
├── run.sh                     # Quick run script
├── simulate_attack.sh         # Attack simulator
├── requirements.txt
└── .env.example

## CLI Reference

python3 main.py [OPTIONS] --log LOG_FILE
Options:
--log PATH             Path to auth.log file (required)
--window MINUTES       Detection window (default: 5)
--threshold N          Min attempts to trigger (default: 5)
--no-enrichment        Skip AbuseIPDB lookup
--output-dir PATH      Report output directory (default: output/)
--no-report            Skip generating report files
--verbose, -v          Enable debug logging
--watch, -w            Real-time monitoring mode

## Sample Output

[!] 3 brute force attacks detected:
SEVERITY     IP                 ATTEMPTS   COUNTRY  ABUSE   TOR   TARGETS
HIGH*        103.45.78.122      10         CN       0       no    postgres, test (+2)
HIGH*        45.142.212.61      9          MD       0       no    admin, oracle (+2)
HIGH*        185.220.101.45     9          DE       100     YES   admin, oracle (+4)

= severity upgraded based on threat context (3 alerts)

## Roadmap

- HTML dashboard with historical scan view
- Telegram/Discord webhook integration
- Custom YAML detection rules
- Multi-source log support
- Unit test suite

## Tech Stack

- **Language:** Python 3.10+
- **HTTP Client:** requests
- **Excel Generation:** openpyxl
- **Config Management:** python-dotenv
- **Threat Intelligence:** AbuseIPDB API
- **Framework Reference:** MITRE ATT&CK

## Author

Built by a developer with IT audit background, transitioning to cybersecurity engineering. The combination of audit thinking, dev skills, and security knowledge informed the design, particularly the multi-format reporting and context-aware severity assessment.

## License

MIT License — feel free to use, modify, and distribute.

