
# ResolveOps AI

An intelligent IT service desk and infrastructure
monitoring platform built with Python and FastAPI.

## Overview

ResolveOps AI combines live system monitoring,
incident management, infrastructure diagnostics,
retrieval-augmented troubleshooting and authenticated
device telemetry in a centralized platform.

## Features

- Real-time CPU, RAM and disk monitoring
- DNS, TCP and HTTP connectivity checks
- Automatic incident generation
- SLA tracking and escalation
- Windows service and event log diagnostics
- Process and storage investigation
- Role-based access control
- Argon2 password hashing
- Historical monitoring and CSV reports
- Semantic knowledge retrieval
- Optional OpenAI-assisted troubleshooting
- Authenticated remote monitoring agents
- Device offline detection
- Device incident lifecycle management
- Database backup and integrity checking
- Docker deployment configuration
- Automated backend smoke tests

## Technology Stack

Python, FastAPI, SQLite, HTML, CSS, JavaScript,
PSUtil, Sentence Transformers, NumPy, OpenAI API,
Argon2, Docker and Pytest.

## Architecture

Windows Monitoring Agent
    -> Authenticated Heartbeat API
    -> Monitoring and Incident Engine
    -> SQLite Database
    -> Administrator Dashboard

## Installation

Create a Python 3.12 virtual environment.

Install dependencies:

    pip install -r requirements.txt

Create the administrator account:

    python -m backend.auth

Configure the local .env file.

Start the application:

    python -m uvicorn backend.phase8:app --host 127.0.0.1 --port 8001

Open:

    http://127.0.0.1:8001

## Device Monitoring

Register a device from the administrator dashboard.

Run:

    python remote_agent.py

Enter the registered device ID and private token.

## Database Backup

    python backup_database.py

## Automated Tests

    python -m pytest tests -v

## Security

The application uses hashed passwords, session
authentication, role-based authorization and
hashed device authentication tokens.

Never publish credentials or database backups.

## Current Limitations

The project is a local portfolio implementation,
not a production-certified enterprise platform.

Windows diagnostics require native Windows execution.
Physical multi-host monitoring requires further
network and HTTPS configuration.

AI recommendations require human review.
Automated remediation is intentionally restricted.

Docker and complete integration testing must be
verified in the target deployment environment.
