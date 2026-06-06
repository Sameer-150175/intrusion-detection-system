# IDS Deployment Guide

## Local Development

Use a virtual environment and run app.py.

## Docker

Docker Compose builds the web dashboard and grants packet capture capabilities.

## Production

- Use a reverse proxy with TLS.
- Set IDS_SECRET_KEY and IDS_ADMIN_PASSWORD from a secret manager.
- Use PostgreSQL for durable multi-user deployments.
- Forward alerts to email, Slack, Teams, or a SIEM.
- Run packet capture on monitored sensors, not on the public dashboard host.
