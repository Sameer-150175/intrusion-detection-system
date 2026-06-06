from datetime import datetime

from .database import init_database
from .sniffer import handle_event
from .detector import DetectionEngine

def demo_events():
    now = datetime.utcnow().isoformat() + "Z"
    return [
        {"timestamp": now, "src_ip": "10.0.0.10", "dst_ip": "10.0.0.5", "protocol": "TCP", "src_port": 51111, "dst_port": 22, "length": 64, "flags": "S", "payload_preview": ""},
        {"timestamp": now, "src_ip": "10.0.0.11", "dst_ip": "10.0.0.5", "protocol": "TCP", "src_port": 51112, "dst_port": 23, "length": 64, "flags": "S", "payload_preview": ""},
        {"timestamp": now, "src_ip": "10.0.0.12", "dst_ip": "10.0.0.8", "protocol": "TCP", "src_port": 51113, "dst_port": 80, "length": 180, "flags": "PA", "payload_preview": "GET /search?q=' union select password from users -- HTTP/1.1"},
        {"timestamp": now, "src_ip": "10.0.0.13", "dst_ip": "8.8.8.8", "protocol": "DNS", "src_port": 55000, "dst_port": 53, "length": 220, "flags": "", "payload_preview": "verylongsubdomainlabelthatlooksencodedandcouldrepresentdatatunnel.example.com"}
    ]

def seed(db_path=None):
    init_database(db_path)
    engine = DetectionEngine()
    inserted = []
    for event in demo_events():
        packet_id, alerts = handle_event(event, engine, db_path)
        inserted.append({"packet_id": packet_id, "alerts": len(alerts)})
    return inserted
