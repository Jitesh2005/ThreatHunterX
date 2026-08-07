# ThreatHunterX Development Roadmap

> Master implementation guide for ThreatHunterX

---

# Purpose

This document defines the complete development roadmap for ThreatHunterX.

Unlike the README, which provides a high-level overview, this document serves as the project's engineering blueprint. Every module, milestone, dependency, deliverable, and testing objective is documented here.

The roadmap is designed to ensure that development progresses incrementally while maintaining a clean, modular, and extensible architecture.

---

# Project Vision

ThreatHunterX aims to become a modular Threat Hunting and Threat Intelligence Investigation Platform capable of:

- Collecting security logs from multiple platforms
- Parsing heterogeneous log formats
- Normalizing events into a canonical schema
- Detecting suspicious behavior using Sigma rules
- Enriching Indicators of Compromise (IOCs)
- Mapping detections to the MITRE ATT&CK framework
- Assisting analysts with AI-generated incident summaries
- Providing an investigation dashboard through a REST API

The project follows a Blue Team philosophy and focuses on detection engineering, incident response, and threat hunting workflows.

---

# Guiding Principles

Every module developed for ThreatHunterX should follow these principles.

## Modularity

Every component should perform a single responsibility.

Examples:

- Collector
- Parser
- Normalizer
- Detection Engine
- IOC Enrichment
- AI Assistant

Each should remain independent.

---

## Extensibility

Adding support for a new log source should not require modifications to unrelated modules.

Examples:

Current

```
Sysmon
```

Future

```
Auditd

Suricata

Zeek

Windows Security Events
```

The architecture should support these additions without redesign.

---

## Vendor Neutrality

ThreatHunterX should rely on open standards wherever possible.

Examples:

- Sigma
- MITRE ATT&CK
- STIX
- TAXII (future)

---

## Open Source

The project intentionally avoids commercial dependencies.

Preferred integrations:

- AlienVault OTX
- AbuseIPDB
- URLhaus
- PhishTank
- Ollama

---

## Production-Inspired Design

Although ThreatHunterX is an academic project, its internal architecture should resemble real-world SOC platforms.

Examples include:

- Splunk
- Elastic Security
- Microsoft Sentinel
- Wazuh
- Security Onion

The objective is not to replicate these platforms but to adopt sound software engineering practices.

---

# Development Strategy

Development is divided into independent phases.

Each phase has:

- Objective
- Dependencies
- Deliverables
- Acceptance Criteria
- Testing Strategy

A phase should not begin until its dependencies are complete.

---

# Overall Development Pipeline

```
Project Setup
        │
        ▼
Infrastructure
        │
        ▼
Collectors
        │
        ▼
Parsers
        │
        ▼
Normalizers
        │
        ▼
Database
        │
        ▼
Detection Engine
        │
        ▼
Threat Intelligence
        │
        ▼
MITRE ATT&CK
        │
        ▼
AI Assistant
        │
        ▼
REST API
        │
        ▼
Dashboard
        │
        ▼
Deployment
```

---

# Phase Overview

| Phase | Description | Status |
|--------|-------------|--------|
| Phase 1 | Infrastructure | ✅ Completed |
| Phase 2 | Log Collection | ✅ Completed |
| Phase 3 | Parsing | ✅ Completed |
| Phase 4 | Normalization | ✅ Completed |
| Phase 5 | Database Persistence | 🚧 Current |
| Phase 6 | Sigma Detection Engine | ⏳ Planned |
| Phase 7 | IOC Extraction & Threat Intelligence Enrichment | ⏳ Planned |
| Phase 8 | MITRE ATT&CK Mapping | ⏳ Planned |
| Phase 9 | AI Incident Assistant | ⏳ Planned |
| Phase 10 | REST API (FastAPI Backend) | 🚧 In Progress |
| Phase 11 | Dashboard (Frontend) | ⏳ Planned |
| Phase 12 | Deployment & Containerization | ⏳ Planned |


---

# Dependency Graph

The following dependency graph defines the required implementation order.

```
Infrastructure
        │
        ▼
Collectors
        │
        ▼
Parsers
        │
        ▼
Normalizers
        │
        ▼
Database
        │
        ▼
Sigma Detection
        │
        ▼
IOC Extraction
        │
        ▼
Threat Intelligence
        │
        ▼
MITRE Mapping
        │
        ▼
AI Assistant
        │
        ▼
REST API
        │
        ▼
Dashboard
```

Each module should only depend on modules below it.

Avoid circular dependencies.

---

# Current Progress

Infrastructure

████████████████████████████████████████

100%

Collectors

████████████████████████████████████████

100%

Parsers

████████████████████████████████████████

100%

Normalizers

████████████████████████████████████████

100%

SQLite Persistence

██████░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

15%

Sigma Engine

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

Threat Intelligence

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

MITRE Mapping

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

AI Assistant

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

REST API

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

Dashboard

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

Deployment

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

---

# Phase 1 – Foundation & Infrastructure

## Objective

Establish a clean, maintainable, and scalable project structure that all future modules can rely upon.

This phase lays the groundwork for the entire platform. Every subsequent module depends on the infrastructure implemented here.

---

## Phase 1.1 – Repository Initialization

### Objective

Create the initial repository structure and establish version control.

### Tasks

- Create Git repository
- Configure `.gitignore`
- Create GitHub repository
- Create development branch
- Configure virtual environment
- Create initial README

### Deliverables

- Clean repository
- Git history initialized
- Standard project layout

### Acceptance Criteria

- Repository successfully cloned
- Virtual environment activated
- Initial commit pushed

---

## Phase 1.2 – Backend Structure

### Objective

Create a modular Python backend following Clean Architecture principles.

### Required Structure

```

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
│   └── utils/

```

### Deliverables

- Python package hierarchy
- Import structure
- Empty module initialization

### Acceptance Criteria

Every module imports successfully.

---

## Phase 1.3 – Configuration Management

### Objective

Centralize project configuration.

### Components

- Environment variables
- Application settings
- Logging configuration
- Filesystem paths

### Deliverables

- settings.py
- logging.py
- paths.py

### Acceptance Criteria

Configuration values are loaded from a single source.

---

## Phase 1.4 – Database Infrastructure

### Objective

Prepare the project for persistent storage.

### Components

- SQLAlchemy Engine
- Session Factory
- Base Model
- Database Initialization

### Deliverables

- SQLite database
- Database initialization script
- ORM registration

### Acceptance Criteria

Database created automatically.

---

## Phase 1 Testing

Verify:

- Imports
- Logging
- Configuration
- Database initialization

Scripts

```

python scripts/test_paths.py

python scripts/test_database.py

```

---

# Phase 2 – Log Collection

## Objective

Provide a common interface for collecting security events from different platforms.

Collectors are responsible only for obtaining raw events.

No parsing or normalization should occur here.

---

## Design

```

Raw Logs

↓

Collector

↓

Raw Event

```

---

## Phase 2.1 – Base Collector

### Objective

Define a common collector interface.

Responsibilities

- Read files
- Validate input
- Return raw records

---

## Phase 2.2 – Sysmon EVTX Collector

### Objective

Read Windows Event Log (.evtx) files.

Responsibilities

- Validate path
- Read EVTX
- Return XML events

Deliverables

- SysmonEVTXCollector

Acceptance Criteria

- Reads EVTX successfully
- Handles invalid paths gracefully

---

## Phase 2.3 – Future Collectors

Planned

Auditd Collector

Suricata Collector

Windows Event Collector

Cloud Logs

---

## Phase 2 Testing

Scripts

```

python scripts/test_collector.py

```

Acceptance Criteria

- Valid EVTX processed
- Invalid path raises exception
- Empty file handled gracefully

---

# Phase 3 – Parsing

## Objective

Convert raw platform-specific logs into structured Python objects.

The parser understands the log format.

It should not understand detection logic.

---

## Design

```

Raw Event

↓

Parser

↓

Structured Dictionary

```

---

## Phase 3.1 – Base Parser

Responsibilities

- Abstract interface
- Common parser behavior

---

## Phase 3.2 – EVTX Parser

Responsibilities

- Read XML
- Convert XML to dictionary
- Preserve metadata

Current Library

- python-evtx
- xmltodict

Deliverables

- EVTXParser

Acceptance Criteria

Every EVTX record becomes a Python dictionary.

---

## Phase 3 Testing

Scripts

```

python scripts/test_parser.py

```

Acceptance Criteria

- XML converted correctly
- Metadata preserved
- No malformed records

---

# Phase 4 – Event Normalization

## Objective

Convert every platform-specific event into the ThreatHunterX Canonical Event Schema.

This is the most important architectural layer.

Every downstream module depends on this schema.

---

## Canonical Schema

Every normalized event should contain common metadata.

Example

```

{
"source": "...",
"event_id": ...,
"timestamp": "...",
"computer": "...",
"provider": "...",
...
}

```

---

## Phase 4.1 – Base Normalizer

Responsibilities

- Common interface
- Abstract normalize()

---

## Phase 4.2 – Sysmon Normalizer

Current Support

- Event ID 1
- Event ID 3
- Event ID 7
- Event ID 13
- Event ID 22

Each event ID should have dedicated normalization logic.

Example

```

normalize()

↓

switch(event_id)

↓

normalize_process_creation()

normalize_network_connection()

normalize_image_load()

normalize_registry()

normalize_dns()

```

Avoid a single monolithic normalize() function.

---

## Current Technical Debt

### Issue 1

Handle empty EventData safely.

Current risk

```

AttributeError

```

Required fix

```

if not event_data:
return {}

```

---

### Issue 2

Normalize event-specific fields.

Examples

Event ID 3

- SourceIp
- DestinationIp
- Protocol

Event ID 7

- ImageLoaded
- Signed
- Signature

Event ID 13

- TargetObject
- Details

Event ID 22

- QueryName
- QueryResults

Without these fields Sigma detection will lose important context.

---

## Phase 4 Testing

Scripts

```

python scripts/test_normalizer.py

python scripts/test_pipeline.py

```

Acceptance Criteria

- Every supported Sysmon event normalizes correctly
- Canonical metadata present
- Event-specific fields preserved
- Pipeline returns normalized events without exceptions

---

# Phase 5 – Database Persistence

## Objective

Persist normalized events into a relational database to enable searching, correlation, reporting, and long-term investigation.

The database becomes the single source of truth for every normalized security event.

---

## Architecture

```
Collector
      │
      ▼
Parser
      │
      ▼
Normalizer
      │
      ▼
Canonical Event
      │
      ▼
Event Repository
      │
      ▼
SQLite Database
```

---

## Phase 5.1 – Database Models

### Objective

Design ORM models representing the ThreatHunterX event schema.

Current Models

- Event
- LogSource
- IngestionJob

Future Models

- Detection
- Alert
- IOC
- ThreatIntel
- MITRETechnique
- Investigation
- TimelineEvent

---

## Phase 5.2 – Repository Layer

### Objective

Separate database operations from business logic.

Responsibilities

- Insert events
- Update events
- Delete events
- Search events
- Pagination

Repository Pattern

```
Pipeline

↓

Repository

↓

SQLAlchemy

↓

SQLite
```

Avoid writing SQLAlchemy queries inside business logic.

---

## Phase 5.3 – Ingestion Service

Responsibilities

- Receive normalized events
- Validate schema
- Store events
- Track ingestion statistics

---

## Phase 5.4 – Search API Preparation

Database schema should support:

- Time range queries
- Event ID filtering
- Username filtering
- Process filtering
- Parent-child process correlation
- IP searching
- Hash searching

---

## Deliverables

- Event Repository
- Database Service
- Ingestion Statistics
- Stored Events

---

## Acceptance Criteria

- Events successfully stored
- Duplicate handling
- Query performance acceptable
- No data loss

---

## Testing

Scripts

```
python scripts/test_database.py

python scripts/test_repository.py
```

---

# Phase 6 – Sigma Detection Engine

## Objective

Detect suspicious activity using Sigma rules.

Sigma provides vendor-neutral detection logic.

---

## Architecture

```
Normalized Event

↓

Sigma Rule Loader

↓

Rule Matcher

↓

Detection

↓

Alert
```

---

## Phase 6.1 – Rule Loader

Responsibilities

- Read Sigma rules
- Validate syntax
- Cache rules

Folder

```
rules/

windows/

linux/

network/
```

---

## Phase 6.2 – Rule Matcher

Responsibilities

- Compare normalized events
- Evaluate Sigma conditions
- Produce detections

---

## Phase 6.3 – Severity Engine

Responsibilities

Assign

- Low
- Medium
- High
- Critical

Severity may depend on:

- Sigma level
- IOC reputation
- MITRE tactic
- Multiple detections

---

## Phase 6.4 – Alert Model

Every detection should produce an alert.

Example

```
Alert

↓

Timestamp

Rule Name

Severity

Event

MITRE

IOC
```

---

## Deliverables

- Sigma Loader
- Sigma Matcher
- Alert Generator

---

## Acceptance Criteria

Known malicious events trigger detections.

Benign events should not generate excessive false positives.

---

## Testing

```
python scripts/test_sigma_loader.py

python scripts/test_sigma_matcher.py
```

---

# Phase 7 – IOC Extraction & Threat Intelligence Enrichment

## Objective

Extract Indicators of Compromise from normalized events.

These indicators become inputs for threat intelligence enrichment.

---

## Supported IOC Types

IP Address

Domain

URL

Hash

Filename

Email

Registry Key

Mutex (future)

Named Pipe (future)

---

## IOC Pipeline

```
Normalized Event

↓

IOC Extractor

↓

Unique IOC List

↓

Threat Intelligence
```

---

## Event Examples

Event ID 1

Extract

- Hashes
- Image
- ParentImage

Event ID 3

Extract

- Source IP
- Destination IP

Event ID 13

Extract

- Registry Key

Event ID 22

Extract

- Domain

---

## Deliverables

- IOC Extractor
- IOC Model
- IOC Repository

---

## Acceptance Criteria

Every supported event produces all available indicators.

---

## Testing

```
python scripts/test_ioc.py
```

---

## Phase 7.1 – Threat Intelligence Enrichment

## Objective

Determine whether extracted indicators are known malicious artifacts.

---

## Supported Providers

AlienVault OTX

AbuseIPDB

URLhaus

PhishTank

Future

VirusTotal

MISP

OpenCTI

---

## Architecture

```
IOC

↓

Threat Intelligence Client

↓

Provider APIs

↓

Threat Intelligence Result
```

---

## Phase 8.1 – API Clients

One client per provider.

Example

```
OTXClient

AbuseIPDBClient

URLHausClient

PhishTankClient
```

---

## Phase 8.2 – Enrichment Service

Responsibilities

- Query providers
- Merge responses
- Remove duplicates
- Cache responses

---

## Phase 8.3 – Reputation Scoring

Every IOC receives:

Risk Score

Confidence

Malicious

Suspicious

Unknown

Benign

---

## Deliverables

- Threat Intelligence Clients
- IOC Cache
- Reputation Engine

---

## Acceptance Criteria

Known malicious indicators are correctly enriched.

Duplicate API requests should be minimized.

---

## Testing

```
python scripts/test_otx.py

python scripts/test_abuseipdb.py

python scripts/test_enrichment.py
```

---

# Phase 8 – MITRE ATT&CK Mapping

## Objective

Map detections and normalized events to the MITRE ATT&CK framework to provide analysts with tactical and strategic context.

Rather than simply showing that an event matched a Sigma rule, ThreatHunterX should explain **what adversary behavior the event represents**.

---

## Architecture

```
Normalized Event
        │
        ▼
Sigma Detection
        │
        ▼
MITRE Mapper
        │
        ▼
Technique
        │
        ▼
Tactic
```

---

## Responsibilities

The MITRE Mapper should:

- Associate Sigma rules with ATT&CK techniques.
- Store ATT&CK IDs.
- Display tactic and technique names.
- Support multiple techniques per detection.
- Provide ATT&CK references.

---

## Example

```
Process Creation

↓

Sigma Rule

↓

PowerShell Encoded Command

↓

T1059.001

↓

Command and Scripting Interpreter: PowerShell

↓

Execution
```

---

## Deliverables

- MITRE mapping service
- ATT&CK lookup utilities
- ATT&CK data models
- Technique reference support

---

## Acceptance Criteria

- Every supported Sigma rule maps to at least one ATT&CK technique.
- Multiple techniques are supported when applicable.

---

## Testing

```
python scripts/test_mitre.py
```

---

# Phase 9 – AI Incident Assistant

## Objective

Integrate a locally hosted Ollama Large Language Model (LLM) to generate executive summaries, explain detections, summarize incidents, and recommend investigation steps based on normalized events, Sigma detections, threat intelligence, and MITRE ATT&CK mappings.

The assistant is intended to **augment** analyst workflows rather than replace analyst judgment.

---

## AI Workflow

```
Normalized Events
        │
        ▼
Detections
        │
        ▼
Threat Intelligence
        │
        ▼
MITRE Mapping
        │
        ▼
Prompt Builder
        │
        ▼
Ollama
        │
        ▼
Incident Summary
```

---

## Responsibilities

Generate:

- Executive summaries
- Technical summaries
- Investigation recommendations
- IOC explanations
- MITRE explanations
- Timeline summaries

---

## Example Output

```
Incident Summary

A PowerShell process executed with an encoded command shortly after a suspicious DNS query. The destination domain is present in multiple threat intelligence sources and has a high malicious reputation.

Mapped ATT&CK Techniques

T1059.001
PowerShell

T1071.004
DNS

Recommended Actions

- Isolate host
- Acquire memory
- Review parent process
- Block malicious domain
```

---

## Deliverables

- Prompt builder
- Ollama integration
- AI service
- Summary model

---

## Acceptance Criteria

- Local inference only
- No cloud dependency
- Deterministic prompts
- Consistent output format

---

## Testing

```
python scripts/test_ai.py
```

---

# Phase 10 – REST API (FastAPI Backend)

## Objective

Develop the FastAPI backend by implementing RESTful endpoints for event retrieval, alerts, IOC enrichment results, investigation timelines, reports, AI-generated summaries, and other backend services required by the frontend dashboard. The API acts as the interface between the backend engine and the dashboard.

---

## Planned Endpoints

### Events

```
GET /events
GET /events/{id}
```

---

### Alerts

```
GET /alerts
GET /alerts/{id}
```

---

### Threat Intelligence

```
GET /ioc/{value}
```

---

### Investigations

```
GET /timeline
GET /report
```

---

### AI

```
POST /summarize
```

---

## Deliverables

- FastAPI routers
- Request validation
- Response models
- OpenAPI documentation

---

## Acceptance Criteria

- REST endpoints documented
- Proper validation
- Consistent response models

---

## Testing

```
pytest api/tests
```

---

# Phase 11 – Dashboard (Frontend)

## Objective

Provide a web-based interface for analysts to search events, review detections, visualize timelines, view MITRE ATT&CK mappings, examine IOC enrichment results, and interact with AI-generated investigation summaries. The dashboard focuses on analyst threat hunting and investigation workflows.

---

## Planned Views

### Dashboard

- Recent alerts
- Severity distribution
- Event statistics

---

### Event Explorer

- Search
- Filtering
- Pagination
- Event details

---

### Alert View

- Detection details
- Sigma rule
- MITRE mapping
- Threat Intelligence

---

### Timeline

Display chronological attack activity.

---

### AI Summary

Display generated investigation summaries.

---

## Deliverables

- Frontend application
- REST integration
- Interactive visualizations

---

## Acceptance Criteria

- Responsive interface
- Search functionality
- Investigation workflow supported

---

# Phase 12 – Deployment & Containerization

## Objective

Package ThreatHunterX for reproducible deployment using Docker and Docker Compose. This includes containerizing the backend application, configuring persistent storage, managing environment variables, integrating the local Ollama service, and documenting the deployment process.

---

## Planned Components

- Dockerfile
- Docker Compose
- Environment configuration
- Volume mapping
- Startup scripts

---

## Future Enhancements

Potential future improvements include:

- PostgreSQL support
- Elasticsearch/OpenSearch
- Redis caching
- Celery background workers
- Authentication and RBAC
- MISP integration
- OpenCTI integration
- STIX/TAXII support
- Zeek log ingestion
- Windows Security Event Logs
- Syslog ingestion
- Multi-host support
- Detection tuning interface
- Rule management UI
- Case management
- YARA integration

---

# Testing Strategy

Every major module must have an independent validation script before integration.

Recommended progression:

```
Collector
↓

Parser
↓

Normalizer
↓

Pipeline
↓

Repository
↓

Database
↓

Sigma

↓

IOC

↓

Threat Intelligence

↓

MITRE

↓

AI

↓

REST API

↓

Dashboard
```

Integration should occur only after unit-level validation succeeds.

---

# Coding Standards

Every module should:

- Follow PEP 8.
- Use type hints.
- Include docstrings.
- Follow the Single Responsibility Principle.
- Avoid circular dependencies.
- Avoid hardcoded paths.
- Log meaningful events.
- Raise descriptive exceptions.
- Keep business logic separate from infrastructure.

---

# Risks

| Risk | Mitigation |
|------|------------|
| Large EVTX files | Streaming and batching |
| API rate limits | Caching and request throttling |
| False positives | Sigma tuning |
| Schema evolution | Canonical event model |
| Scope creep | Strict MVP definition |
| Dependency changes | Version pinning |

---

# Definition of Done

ThreatHunterX is considered feature complete when it can:

- Ingest supported security logs.
- Normalize events into a canonical schema.
- Persist events.
- Detect suspicious behavior using Sigma.
- Extract IOCs.
- Enrich IOCs using open-source intelligence.
- Map detections to MITRE ATT&CK.
- Generate AI-assisted investigation summaries.
- Expose functionality through a REST API.
- Present results in a web dashboard.

---

# Success Criteria

The project should demonstrate:

- Modular software architecture.
- Practical SOC workflows.
- Detection engineering principles.
- Threat hunting capabilities.
- Threat intelligence integration.
- AI-assisted incident investigation.
- Maintainable and extensible code.
- Open-source implementation.
- Realistic engineering practices suitable for a final-year Security Engineering capstone project.

---

# Conclusion

ThreatHunterX is designed to evolve incrementally through well-defined engineering phases. Each phase builds upon the previous one while maintaining clear module boundaries, testability, and extensibility.

By following this roadmap, the project progresses from a simple log ingestion pipeline into a complete threat hunting and threat intelligence investigation platform capable of supporting modern Blue Team operations.