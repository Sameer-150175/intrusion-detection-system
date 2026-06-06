# Intrusion Detection System

![Python](https://img.shields.io/badge/Python-3.12-3776AB)
![Flask](https://img.shields.io/badge/Flask-Dashboard-111827)
![Scapy](https://img.shields.io/badge/Scapy-Packet_Sniffing-0f766e)
![SQLite](https://img.shields.io/badge/SQLite-Logs-003B57)
![Docker](https://img.shields.io/badge/Docker-ready-2496ED)
![CI](https://img.shields.io/badge/GitHub_Actions-ready-2088FF)
![License](https://img.shields.io/badge/License-MIT-green)

A complete working defensive Intrusion Detection System portfolio project with packet sniffing, real-time event ingestion, signature and anomaly detection, alerting, dashboard views, REST APIs, report export, Docker support, and tests.

## Features

- Packet sniffing with Scapy
- Real-time traffic monitoring
- Signature-based detection
- Anomaly-based detection
- Alert generation and threat classification
- Admin login
- Attack visualization dashboard
- Logs database
- REST APIs
- Exportable JSON reports
- Docker and Docker Compose
- Unit and API tests
- Deployment and security guides

## Architecture

~~~mermaid
flowchart LR
    Packets[Network Packets] --> Sniffer[Scapy Sniffer]
    Sniffer --> Engine[Detection Engine]
    API[REST Event API] --> Engine
    Engine --> Alerts[Alert Classifier]
    Sniffer --> DB[(SQLite Logs DB)]
    Alerts --> DB
    DB --> Dashboard[Flask Dashboard]
    Dashboard --> Reports[JSON Reports]
~~~

## Folder Structure

~~~text
.
+-- app.py
+-- ids
|   +-- config.py
|   +-- database.py
|   +-- detector.py
|   +-- sample_data.py
|   +-- sniffer.py
+-- templates
+-- static
+-- tests
+-- docs
+-- Dockerfile
+-- docker-compose.yml
+-- .github
~~~

## Quick Start

~~~bash
python -m venv .venv
. .venv/Scripts/activate
pip install -r requirements.txt
python app.py
~~~

Open http://localhost:5000 and sign in:

- Email: admin@example.com
- Password: ChangeMe123!

## Run The Packet Sniffer

Run the Flask dashboard first, then start the sniffer in a second terminal with an interface you are authorized to monitor.

~~~bash
python -m ids.sniffer --interface Ethernet --filter "ip"
~~~

For a finite test:

~~~bash
python -m ids.sniffer --count 50 --filter "ip"
~~~

## Safe Demo Events

Seed simulated events without generating real attacks:

~~~bash
curl -X POST http://localhost:5000/api/simulate
~~~

## API Documentation

- GET /api/health
- GET /api/stats
- GET /api/alerts
- GET /api/packets
- POST /api/events
- POST /api/simulate
- GET /api/reports/export

## Testing Guide

~~~bash
pip install -r requirements.txt
pytest -q
~~~

## Docker Deployment

~~~bash
docker compose up --build
~~~

## Screenshots

Add screenshots after running:

- Login screen
- Dashboard metrics
- Attack visualization
- Alerts table
- Exported report

## Security Notes

- This tool is for authorized defensive monitoring only.
- Packet capture may require administrator privileges.
- Rotate IDS_SECRET_KEY and IDS_ADMIN_PASSWORD before deployment.
- Store production logs in PostgreSQL or managed SIEM storage.
- Add TLS, rate limiting, and centralized audit logs for internet-facing deployments.
