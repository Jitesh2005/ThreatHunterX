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
| Phase 1  | Project Planning & Architecture | ✅ Completed |
| Phase 2  | Core Application Infrastructure | ✅ Completed |
| Phase 3  | Data Collection, Parsing & Normalization | ✅ Completed |
| Phase 4  | Data Ingestion & Pipeline Processing | ✅ Completed |
| Phase 5  | Database Persistence & Event Storage | ✅ Completed |
| Phase 6  | Sigma Detection Engine | ✅ Completed |
| Phase 7  | Live Endpoint Log Collection | 🚧 Current |
| Phase 8  | IOC Extraction & Threat Intelligence Enrichment | ⏳ Planned |
| Phase 9  | MITRE ATT&CK Mapping | ⏳ Planned |
| Phase 10 | AI Incident Assistant | ⏳ Planned |
| Phase 11 | REST API | ⏳ Planned |
| Phase 12 | Dashboard | ⏳ Planned |
| Phase 13 | Deployment & Containerization | ⏳ Planned |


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

Phase 1 – Project Planning & Architecture

████████████████████████████████████████

100%

Phase 2 – Core Application Infrastructure

████████████████████████████████████████

100%

Phase 3 – Data Collection, Parsing & Normalization

████████████████████████████████████████

100%

Phase 4 – Data Ingestion & Pipeline Processing

████████████████████████████████████████

100%

Phase 5 – Database Persistence & Event Storage

████████████████████████████████████████

100%

Phase 6 – Sigma Detection Engine

████████████████████████████████████████

100%

Phase 7 – Live Endpoint Log Collection

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

Phase 8 – IOC Extraction & Threat Intelligence Enrichment

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

Phase 9 – MITRE ATT&CK Mapping

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

Phase 10 – AI Incident Assistant

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

Phase 11 – REST API

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

Phase 12 – Dashboard

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

Phase 13 – Deployment & Containerization

░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░░

0%

---

# Phase 1 – Project Planning & Architecture

## Objective

Define the overall architecture, scope, technology stack, project structure, development workflow, and module dependencies for ThreatHunterX.

Establish ThreatHunterX as an endpoint-focused Threat Hunting and Threat Intelligence Investigation Platform. Define the core data flow from endpoint telemetry collection through ingestion, normalization, detection, enrichment, investigation, and analyst reporting.

---

## Phase 1.1 – Scope & Objectives

### Objective

Define what ThreatHunterX does, its boundaries, and what success looks like.

### Tasks

- Define project scope and objectives
- Identify in-scope endpoint telemetry sources (Sysmon, Windows Event Logs, Auditd)
- Confirm exclusions (Suricata / network telemetry deferred to future scope)
- Establish Blue Team philosophy and design goals
- Create Git repository and GitHub remote
- Configure `.gitignore` and virtual environment
- Create initial README

### Deliverables

- Project scope document
- High-level system architecture diagram
- Technology stack selection
- Git repository initialized with development branch
- Initial README

### Acceptance Criteria

- Scope, objectives, and architecture documented
- Repository successfully cloned
- Virtual environment activated
- Initial commit pushed to GitHub

---

## Phase 1.2 – High-Level Architecture & Technology Stack

### Objective

Design the high-level system architecture and finalize the technology stack.

### Technology Stack

```
Backend    : Python, FastAPI, SQLAlchemy, SQLite
Detection  : Sigma (custom engine)
Intelligence: AlienVault OTX, AbuseIPDB, URLhaus, PhishTank
AI         : Ollama (local LLM)
Containers : Docker, Docker Compose
Frontend   : HTML, CSS, JavaScript
```

### Deliverables

- High-level architecture diagram
- Module dependency graph
- Technology stack decision record

### Acceptance Criteria

Architecture documented and approved before implementation begins.

---

## Phase 1.3 – Project Structure & Module Responsibilities

### Objective

Define the backend and frontend project structure and each module's responsibilities.

### Components

- Backend module map (api, collectors, core, db, detection, ingestion, investigation, models, normalizers, parsers, schemas, services, utils)
- Frontend directory structure
- Module responsibility definitions
- Inter-module dependency rules

### Deliverables

- Backend directory layout
- Frontend directory layout
- Module responsibility document

### Acceptance Criteria

All modules defined with clear single-responsibility boundaries.

---

## Phase 1.4 – Roadmap & Development Phases

### Objective

Prepare the full development roadmap and milestone plan.

### Components

- Phase definitions and objectives
- Per-phase deliverables and acceptance criteria
- Dependency ordering
- Risk register

### Deliverables

- ROADMAP.md
- Phase milestone table
- Git branching strategy

### Acceptance Criteria

Roadmap reviewed and committed to the repository.

---

## Phase 1 Testing

Verify:

- Repository clone and virtual environment setup
- Architecture document review
- Module map review
- Roadmap completeness check

---

# Phase 2 – Core Application Infrastructure

## Objective

Build the foundational backend infrastructure required by all future modules.

Create centralized configuration management, filesystem path handling, logging, database initialization, environment variable support, and application startup components.

The purpose of this phase is to provide a stable infrastructure layer that can be used consistently by ingestion, detection, enrichment, investigation, API, and reporting modules.

---

## Architecture

```
Configuration (settings.py, .env)
        │
        ▼
Logging (logging.py)
        │
        ▼
Path Utilities (paths.py)
        │
        ▼
Database Engine (engine, session, Base)
        │
        ▼
Application Startup (main.py)
```

---

## Phase 2.1 – Configuration Management

### Objective

Centralize project configuration.

Responsibilities

- Environment variable management
- Application settings (database URL, API keys, log level)
- Filesystem path definitions
- Single configuration source for all modules

---

## Phase 2.2 – Application Logging

### Objective

Configure structured application logging.

Responsibilities

- Consistent log format across all modules
- Log level control via configuration
- File and console handlers

Deliverables

- logging.py

Acceptance Criteria

- All modules log through the same handler
- Log level configurable from settings

---

## Phase 2.3 – Database Infrastructure

### Objective

Prepare the project for persistent storage.

Components

- SQLAlchemy Engine
- Session Factory
- Base Model
- Database Initialization Script

---

## Phase 2.4 – Application Startup

### Objective

Provide a clean application entry point.

Components

- main.py application initialization
- Database auto-creation on startup
- Logging initialization
- CORS middleware placeholder

---

## Phase 2 Testing

Scripts

```
python scripts/test_paths.py

python scripts/test_database.py
```

Acceptance Criteria

- Imports succeed across all infrastructure modules
- Logging output visible
- Configuration loads from environment
- Database created automatically on startup

---

# Phase 3 – Data Collection, Parsing & Normalization

## Objective

Build the initial telemetry ingestion foundation using sample Windows and Linux security logs.

Create collectors, parsers, and normalizers capable of converting raw security telemetry into a common ThreatHunterX event schema.

---

## Architecture

```
Raw Logs
    │
    ▼
Collector (reads raw files)
    │
    ▼
Parser (converts to structured dict)
    │
    ▼
Normalizer (maps to canonical schema)
    │
    ▼
Normalized Event
```

---

## Phase 3.1 – Base Collector

Responsibilities

- Common collector interface
- Read files or streams
- Validate input
- Return raw records

---

## Phase 3.2 – Sysmon EVTX Collector & Parser

Responsibilities

- Read Windows Event Log (.evtx) files
- Convert XML to structured Python dictionary
- Preserve all event metadata

Current Libraries

- python-evtx
- xmltodict

Deliverables

- SysmonEVTXCollector
- EVTXParser

Acceptance Criteria

- Valid EVTX processed successfully
- Invalid path raises descriptive exception
- Every EVTX record becomes a Python dictionary

---

## Phase 3.3 – Sysmon Normalizer

Current Supported Event IDs

- Event ID 1: Process Creation
- Event ID 3: Network Connection
- Event ID 7: Image Loaded
- Event ID 13: Registry Modification
- Event ID 22: DNS Query

Each event ID has dedicated normalization logic.

---

## Phase 3.4 – Auditd Normalizer

Current Supported Events

- Process execution events
- Authentication events
- Privilege escalation events
- Additional security-relevant Auditd telemetry

---

## Phase 3.5 – Canonical Event Schema

Every normalized event contains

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

## Phase 3 Testing

Scripts

```
python scripts/test_collector.py

python scripts/test_parser.py

python scripts/test_normalizer.py
```

Acceptance Criteria

- Valid EVTX processed correctly
- XML converted and metadata preserved
- Every supported Sysmon event normalizes correctly
- Canonical metadata present in all normalized events
- Event-specific fields preserved per event ID

---

# Phase 4 – Data Ingestion & Pipeline Processing

## Objective

Build the central ingestion pipeline responsible for processing collected security events.

The ingestion pipeline connects collectors, parsers, normalizers, and storage components into a single processing workflow.

---

## Pipeline Flow

```
Raw Log
    ↓
Collector
    ↓
Parser
    ↓
Normalizer
    ↓
Normalized Event
    ↓
Database Storage
```

---

## Phase 4.1 – Ingestion Loaders

Responsibilities

- Load sample log files from disk
- Route to appropriate collector and parser
- Return raw event batches for processing

---

## Phase 4.2 – Parser Orchestration

Responsibilities

- Receive raw events from loaders
- Dispatch to the correct parser based on source type
- Pass structured events to the normalizer

Design

```
Raw Event
    ↓
Parser Dispatcher
    ↓
EVTXParser or AuditdParser
    ↓
Structured Dictionary
```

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

# Phase 5 – Database Persistence & Event Storage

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

# Phase 7 – Live Endpoint Log Collection

## Objective

Implement live telemetry collection from Windows and Linux virtual machines.

Collect Sysmon and relevant Windows Event Log telemetry from Windows endpoints and Auditd telemetry from Linux endpoints. Forward collected events to the ThreatHunterX backend through a lightweight ingestion interface.

---

## Architecture

```
Windows VM
    │
    ├── Sysmon
    ├── Windows Event Logs
    │
    ▼
ThreatHunterX Endpoint Collector
    │
    ▼
ThreatHunterX Backend
    │
    ▼
Ingestion Pipeline


Linux VM
    │
    ├── Auditd
    │
    ▼
ThreatHunterX Endpoint Collector
    │
    ▼
ThreatHunterX Backend
    │
    ▼
Ingestion Pipeline
```

---

## Phase 7.1 – Windows Endpoint Collector

Responsibilities

- Read live Sysmon events from Windows Event Logs
- Collect relevant Windows Security Event Logs
- Convert events into transportable format
- Forward to ThreatHunterX backend
- Add endpoint identification metadata
- Handle duplicate events
- Handle connection failures

---

## Phase 7.2 – Linux Endpoint Collector

Responsibilities

- Monitor Auditd log output in real time
- Convert Auditd records to transportable format
- Forward to ThreatHunterX backend
- Handle connection failures and retries

---

## Phase 7.3 – Collection Status Tracking

Responsibilities

- Track active endpoints
- Record last event timestamp per endpoint
- Report collection health status

---

## Deliverables

- Windows endpoint collector script
- Linux endpoint collector script
- Endpoint registration and status model
- Ingestion forwarding interface

---

## Acceptance Criteria

- Live Sysmon events successfully forwarded to backend
- Live Auditd events successfully forwarded to backend
- Duplicate events handled gracefully
- Connection failures logged and retried
- Endpoint status trackable via backend

---

## Testing

```
python scripts/test_windows_collector.py

python scripts/test_linux_collector.py
```

---

# Phase 8 – IOC Extraction & Threat Intelligence Enrichment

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

# Phase 9 – MITRE ATT&CK Mapping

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

# Phase 10 – AI Incident Assistant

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

# Phase 11 – REST API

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

# Phase 12 – Dashboard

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

# Phase 13 – Deployment & Containerization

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