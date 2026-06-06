from collections import defaultdict, deque
from datetime import datetime, timedelta

SIGNATURES = [
    {
        "name": "SSH brute force probe",
        "category": "credential_attack",
        "severity": "high",
        "match": lambda event: event.get("dst_port") == 22 and event.get("protocol") == "TCP",
        "description": "Repeated SSH connection attempts can indicate password spraying or brute force activity."
    },
    {
        "name": "Telnet exposure",
        "category": "insecure_service",
        "severity": "critical",
        "match": lambda event: event.get("dst_port") == 23,
        "description": "Telnet traffic is clear text and should not be exposed."
    },
    {
        "name": "Database service probe",
        "category": "reconnaissance",
        "severity": "high",
        "match": lambda event: event.get("dst_port") in {3306, 5432, 6379, 9200, 27017},
        "description": "Database service traffic was observed. Confirm it is restricted to trusted networks."
    },
    {
        "name": "Suspicious HTTP payload",
        "category": "web_attack",
        "severity": "high",
        "match": lambda event: any(token in (event.get("payload_preview") or "").lower() for token in ["union select", "<script", "../", "sleep("]),
        "description": "Payload contains common SQL injection, XSS, or traversal indicators."
    },
    {
        "name": "DNS tunnel candidate",
        "category": "exfiltration",
        "severity": "medium",
        "match": lambda event: event.get("protocol") == "DNS" and len(event.get("payload_preview") or "") > 80,
        "description": "Long DNS labels can indicate tunneling or data exfiltration."
    }
]

class AnomalyDetector:
    def __init__(self, window_seconds=60, packet_threshold=40, unique_port_threshold=12):
        self.window = timedelta(seconds=window_seconds)
        self.packet_threshold = packet_threshold
        self.unique_port_threshold = unique_port_threshold
        self.events_by_source = defaultdict(deque)

    def evaluate(self, event):
        now = datetime.fromisoformat(event.get("timestamp", datetime.utcnow().isoformat() + "Z").replace("Z", ""))
        source = event.get("src_ip") or "unknown"
        bucket = self.events_by_source[source]
        bucket.append((now, event))
        while bucket and now - bucket[0][0] > self.window:
            bucket.popleft()
        alerts = []
        if len(bucket) >= self.packet_threshold:
            alerts.append({
                "category": "anomaly",
                "severity": "medium",
                "title": "High packet rate from single source",
                "description": "Source exceeded the packet threshold inside the monitoring window.",
                "src_ip": event.get("src_ip"),
                "dst_ip": event.get("dst_ip"),
                "evidence": str(len(bucket)) + " packets in window"
            })
        unique_ports = {item.get("dst_port") for _, item in bucket if item.get("dst_port")}
        if len(unique_ports) >= self.unique_port_threshold:
            alerts.append({
                "category": "anomaly",
                "severity": "high",
                "title": "Port sweep behavior",
                "description": "Source touched many unique destination ports in a short time window.",
                "src_ip": event.get("src_ip"),
                "dst_ip": event.get("dst_ip"),
                "evidence": "unique_ports=" + str(sorted(unique_ports)[:25])
            })
        return alerts

class DetectionEngine:
    def __init__(self):
        self.anomaly = AnomalyDetector()

    def analyze(self, event):
        alerts = []
        for signature in SIGNATURES:
            try:
                if signature["match"](event):
                    alerts.append({
                        "category": signature["category"],
                        "severity": signature["severity"],
                        "title": signature["name"],
                        "description": signature["description"],
                        "src_ip": event.get("src_ip"),
                        "dst_ip": event.get("dst_ip"),
                        "evidence": event.get("payload_preview") or str({k: event.get(k) for k in ("protocol", "dst_port", "flags")})
                    })
            except Exception as exc:
                alerts.append({
                    "category": "detector_error",
                    "severity": "low",
                    "title": "Signature evaluation error",
                    "description": "A detector rule failed and should be reviewed.",
                    "src_ip": event.get("src_ip"),
                    "dst_ip": event.get("dst_ip"),
                    "evidence": str(exc)
                })
        alerts.extend(self.anomaly.evaluate(event))
        return alerts
