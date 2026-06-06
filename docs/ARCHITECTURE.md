# IDS Architecture

~~~mermaid
flowchart LR
    Sensor[Network Sensor] --> Sniffer[Scapy Packet Sniffer]
    Sniffer --> Normalizer[Packet Normalizer]
    API[REST Event API] --> Normalizer
    Normalizer --> Engine[Detection Engine]
    Engine --> Signatures[Signature Rules]
    Engine --> Anomaly[Anomaly Detector]
    Signatures --> Alerts[Threat Classification]
    Anomaly --> Alerts
    Normalizer --> DB[(SQLite Logs Database)]
    Alerts --> DB
    DB --> Dashboard[Flask Dashboard]
    Dashboard --> Reports[Report Export]
~~~

## Components

- Packet sniffer captures authorized IP traffic with Scapy.
- Normalizer converts packets into consistent event dictionaries.
- Detection engine combines signature and anomaly logic.
- SQLite stores packet metadata and alert evidence.
- Flask dashboard displays traffic, alerts, attack visualization, and reports.
- REST APIs support event ingestion, simulation, export, and integrations.

## Production Extension Points

- Replace SQLite with PostgreSQL for multi-user persistence.
- Forward alerts to Slack, Teams, email, or a SIEM.
- Split packet sensors from the dashboard host.
- Add SSO, TLS, and network allow lists.
