# Step-by-Step IDS Execution Guide

## 1. Prerequisites

- Python 3.12
- Git
- Administrator privileges for live packet capture
- Docker Desktop for container deployment

## 2. Python Installation

Download Python from python.org and verify:

~~~bash
python --version
~~~

## 3. Virtual Environment Setup

~~~bash
python -m venv .venv
. .venv/Scripts/activate
~~~

## 4. Dependency Installation

~~~bash
pip install --upgrade pip
pip install -r requirements.txt
~~~

## 5. Database Setup

The SQLite database is created automatically on first start.

Optional custom path:

~~~bash
set IDS_DATABASE_PATH=data/ids.sqlite
~~~

## 6. Running Flask Server

~~~bash
python app.py
~~~

## 7. Running Packet Sniffer

List interfaces with your OS network tools, then run:

~~~bash
python -m ids.sniffer --interface Ethernet --filter "ip"
~~~

## 8. Testing Attacks Safely

Use simulated events instead of attacking a system:

~~~bash
curl -X POST http://localhost:5000/api/simulate
~~~

Submit a single normalized event:

~~~bash
curl -X POST http://localhost:5000/api/events -H "Content-Type: application/json" -d "{"src_ip":"10.0.0.1","dst_ip":"10.0.0.2","protocol":"TCP","dst_port":23}"
~~~

## 9. Viewing Dashboard

Open http://localhost:5000.

Default credentials:

- admin@example.com
- ChangeMe123!

## 10. Generating Reports

~~~bash
curl http://localhost:5000/api/reports/export -o ids-report.json
~~~

## 11. Docker Deployment

~~~bash
docker compose up --build
~~~

## 12. Production Deployment

- Put the app behind HTTPS.
- Replace default secrets.
- Store logs in PostgreSQL or SIEM storage.
- Add authentication hardening and monitoring.
- Restrict packet capture to approved interfaces.
