# ThreatHunterX

> **Threat Hunting & Threat Intelligence Investigation Platform**

ThreatHunterX is a modular, open-source Security Operations Center (SOC) platform developed as a final-year Security Engineering capstone project. The platform is designed to assist security analysts with threat hunting, detection engineering, threat intelligence enrichment, incident investigation, and AI-assisted incident summarization.

The project follows a production-inspired architecture where security logs from multiple sources are collected, parsed, normalized into a common schema, stored, analyzed using Sigma detection rules, enriched with open-source threat intelligence, mapped to the MITRE ATT&CK framework, and finally summarized using a locally hosted Large Language Model (LLM).

Unlike traditional log viewers, ThreatHunterX aims to provide a complete analyst workflow—from log ingestion to investigation—using only open-source technologies.

---

# Project Goals

The primary objectives of ThreatHunterX are:

- Build a modular threat hunting platform.
- Support multiple security log sources.
- Normalize heterogeneous log formats into a canonical event schema.
- Detect suspicious activity using Sigma rules.
- Enrich Indicators of Compromise (IOCs) using open-source Threat Intelligence.
- Map detections to the MITRE ATT&CK framework.
- Generate AI-assisted investigation summaries using a local LLM.
- Demonstrate practical Blue Team workflows.

---

# Key Features

## Log Collection

ThreatHunterX is designed to ingest security logs from multiple platforms.

### Windows

- Sysmon (EVTX)

### Linux (Planned)

- Auditd

### Network (Planned)

- Suricata IDS

---

## Parsing

Each log source has its own dedicated parser.

Examples:

- EVTX Parser
- JSON Parser
- Auditd Parser (planned)

---

## Event Normalization

All parsed events are converted into a common ThreatHunterX event schema.

This allows every downstream module to operate independently of the original log source.

Example:

```
Sysmon
        \
Auditd ----> Canonical ThreatHunterX Event
        /
Suricata
```

---

## Threat Detection

ThreatHunterX uses Sigma rules for vendor-neutral detection engineering.

Planned capabilities include:

- Rule loading
- Rule validation
- Rule matching
- Alert generation
- Severity scoring

---

## Threat Intelligence

Indicators extracted from events will be enriched using:

- AlienVault OTX
- AbuseIPDB
- URLhaus
- PhishTank

No commercial APIs are required.

---

## MITRE ATT&CK Mapping

Detected techniques will be mapped to:

- Tactics
- Techniques
- Sub-techniques

This helps analysts understand attacker behavior.

---

## AI Incident Assistant

ThreatHunterX will integrate with a locally hosted Ollama Large Language Model.

The AI assistant will generate:

- Incident summaries
- IOC explanations
- Detection explanations
- Investigation recommendations

No cloud-based AI services are required.

---

# Technology Stack

| Category | Technology |
|-----------|------------|
| Language | Python 3.12 |
| Backend | FastAPI |
| ORM | SQLAlchemy |
| Database | SQLite (initially) |
| Logging | Loguru |
| Configuration | Pydantic Settings |
| Windows Logs | Sysmon EVTX |
| EVTX Parsing | python-evtx |
| XML Parsing | xmltodict |
| Detection | Sigma |
| Threat Intelligence | OTX, AbuseIPDB, URLhaus, PhishTank |
| ATT&CK | MITRE ATT&CK |
| AI | Ollama |
| Deployment | Docker (planned) |
| Version Control | Git + GitHub |

---

# High-Level Architecture

```
                    Windows Sysmon
                    Linux Auditd
                    Suricata IDS
                           │
                           ▼
                     Log Collectors
                           │
                           ▼
                        Parsers
                           │
                           ▼
                     Normalizers
                           │
                           ▼
              Canonical ThreatHunterX Event
                           │
                           ▼
                     SQLite Database
                           │
          ┌────────────────┴────────────────┐
          ▼                                 ▼
    Sigma Detection                IOC Extraction
          │                                 │
          └────────────────┬────────────────┘
                           ▼
              Threat Intelligence Enrichment
                           │
                           ▼
                MITRE ATT&CK Mapping
                           │
                           ▼
               AI Incident Summarization
                           │
                           ▼
                REST API & Dashboard
```

---

# Current Repository Structure

```
ThreatHunterX/

backend/
│
├── app/
│   ├── api/
│   ├── collectors/
│   ├── core/
│   ├── db/
│   ├── detection/
│   ├── ingestion/
│   ├── investigation/
│   ├── models/
│   ├── normalizers/
│   ├── parsers/
│   ├── schemas/
│   ├── services/
│   ├── utils/
│   └── main.py
│
├── scripts/
│
├── storage/
│
└── requirements.txt

frontend/

docs/

sample_logs/
```

---

# Current Implementation Status

## Completed

- Project architecture
- FastAPI backend
- Centralized logging
- Configuration management
- Filesystem management
- SQLite initialization
- SQLAlchemy integration
- ORM models
- Collector framework
- Parser framework
- Normalizer framework
- EVTX parser
- Sysmon collector
- Canonical event normalization
- Ingestion pipeline

---

## Currently In Progress

- SQLite persistence
- Event repository layer

---

## Planned

- Sigma Detection Engine
- IOC Extraction
- Threat Intelligence Enrichment
- MITRE ATT&CK Mapping
- AI Incident Summaries
- REST API
- Dashboard
- Docker Deployment

---

# Supported Log Sources

ThreatHunterX follows a modular ingestion architecture where each log source has an independent collector, parser, and normalizer. This design allows new log sources to be added with minimal impact on the rest of the platform.

## Currently Supported

### Windows Sysmon (EVTX)

Current implementation supports the following Sysmon Event IDs:

| Event ID | Event | Purpose |
|----------|-------|---------|
| 1 | Process Creation | Detect process execution, PowerShell, LOLBins, malware execution |
| 3 | Network Connection | Detect outbound communication, C2, beaconing |
| 7 | Image Loaded | Detect DLL hijacking, DLL sideloading, unsigned modules |
| 13 | Registry Value Set | Detect persistence mechanisms and registry modifications |
| 22 | DNS Query | Detect suspicious domain lookups and malware communication |

These five events were selected because they provide broad coverage of common attacker behaviors while keeping the project realistic for a final-year engineering implementation.

---

## Planned Log Sources

### Linux Auditd

Planned support includes:

- Process Execution
- Authentication
- Privilege Escalation
- File Access
- Command Execution

---

### Suricata IDS

Planned support includes:

- Network Alerts
- HTTP Logs
- DNS Logs
- TLS Logs
- Flow Logs

---

# ThreatHunterX Event Pipeline

Every log source follows the same processing pipeline.

```
          Raw Logs
             │
             ▼
        Collector
             │
             ▼
          Parser
             │
             ▼
        Normalizer
             │
             ▼
Canonical ThreatHunterX Event
             │
             ▼
        Database
             │
             ▼
      Detection Engine
             │
             ▼
 IOC Extraction & Enrichment
             │
             ▼
 MITRE ATT&CK Mapping
             │
             ▼
 AI Incident Assistant
```

This architecture ensures that every downstream module operates on a common event schema regardless of the original log source.

---

# Installation

## Prerequisites

- Python 3.12 or newer
- Git
- Windows 11 (recommended for Sysmon testing)
- Visual Studio Code (recommended)

Future requirements:

- Docker Desktop
- Ollama
- Elasticsearch/OpenSearch (optional future enhancement)

---

## Clone the Repository

```bash
git clone https://github.com/<username>/ThreatHunterX.git

cd ThreatHunterX
```

---

## Create Virtual Environment

Windows

```powershell
python -m venv .venv

.venv\Scripts\activate
```

Linux

```bash
python3 -m venv .venv

source .venv/bin/activate
```

---

## Install Dependencies

```bash
pip install -r backend/requirements.txt
```

---

## Verify Installation

```bash
python --version
```

Expected

```
Python 3.12.x
```

---

# Running the Project

Navigate to the backend directory.

```bash
cd backend
```

Run FastAPI.

```bash
uvicorn app.main:app --reload
```

Expected output:

```
INFO:     Uvicorn running on http://127.0.0.1:8000
```

Open

```
http://127.0.0.1:8000/docs
```

to access the interactive API documentation.

---

# Running Tests

ThreatHunterX provides standalone scripts for validating individual modules.

Examples

Collector

```bash
python scripts/test_collector.py
```

Parser

```bash
python scripts/test_parser.py
```

Normalizer

```bash
python scripts/test_normalizer.py
```

Pipeline

```bash
python scripts/test_pipeline.py
```

Filesystem

```bash
python scripts/test_paths.py
```

Each script validates a specific component independently, making debugging easier during development.

---

# Development Workflow

The recommended workflow is:

```
Feature

↓

Collector

↓

Parser

↓

Normalizer

↓

Pipeline

↓

Database

↓

Detection

↓

Threat Intelligence

↓

MITRE

↓

AI

↓

REST API
```

Each module should be tested independently before integration.

---

# Branch Strategy

Although ThreatHunterX currently uses a single development branch, the recommended workflow is:

```
main
│
├── feature/parser
├── feature/normalizer
├── feature/sigma
├── feature/mitre
└── feature/dashboard
```

This makes future collaboration easier.

---

# Current Progress

| Module | Status |
|---------|--------|
| Project Setup | ✅ Complete |
| Logging | ✅ Complete |
| Configuration | ✅ Complete |
| Filesystem | ✅ Complete |
| SQLite Setup | ✅ Complete |
| ORM Models | ✅ Complete |
| Collector Framework | ✅ Complete |
| Parser Framework | ✅ Complete |
| EVTX Parser | ✅ Complete |
| Sysmon Collector | ✅ Complete |
| Sysmon Normalizer | ✅ Complete |
| Canonical Event Schema | ✅ Complete |
| Ingestion Pipeline | ✅ Complete |
| SQLite Persistence | 🚧 In Progress |
| Sigma Engine | ⏳ Planned |
| IOC Enrichment | ⏳ Planned |
| MITRE ATT&CK Mapping | ⏳ Planned |
| AI Assistant | ⏳ Planned |
| Dashboard | ⏳ Planned |
| Docker Deployment | ⏳ Planned |

---

# Documentation

Detailed project documentation is available in the `docs/` directory.

| Document | Description |
|----------|-------------|
| ROADMAP.md | Complete implementation roadmap |
| ARCHITECTURE.md | System architecture and design |
| DEVELOPMENT.md | Development guide |
| DECISIONS.md | Architectural decisions |
| TESTING.md | Testing strategy |
| CODING_STANDARDS.md | Coding conventions |

These documents provide implementation details beyond the scope of this README.

---

# Contributing

ThreatHunterX is currently an academic capstone project. Contributions are not actively accepted during development, but suggestions and issue reports are welcome.

When contributing in the future:

- Follow the coding standards.
- Write modular code.
- Include tests for new functionality.
- Update documentation when appropriate.
- Keep architecture consistent with the existing design.

---

# License

This project is intended for educational and research purposes.

A suitable open-source license (such as the MIT License) may be added in future releases.

---

# Acknowledgements

ThreatHunterX builds upon several excellent open-source projects and standards, including:

- Sysinternals Sysmon
- Sigma
- MITRE ATT&CK
- FastAPI
- SQLAlchemy
- Loguru
- python-evtx
- xmltodict
- Ollama
- AlienVault OTX
- AbuseIPDB
- URLhaus
- PhishTank

Their contributions to the security community make projects like ThreatHunterX possible.

---

# Contact

Project Name:

**ThreatHunterX**

Project Type:

Final-Year Security Engineering Capstone Project

Focus Areas:

- Threat Hunting
- Detection Engineering
- Incident Response
- Threat Intelligence
- Digital Forensics
- Blue Team Operations

---

> **ThreatHunterX is being developed incrementally using modular software engineering principles with a strong emphasis on maintainability, extensibility, and practical SOC workflows.**