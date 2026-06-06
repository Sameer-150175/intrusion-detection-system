from ids.detector import DetectionEngine

def test_signature_detection_for_telnet():
    event = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "TCP", "dst_port": 23, "payload_preview": ""}
    alerts = DetectionEngine().analyze(event)
    assert any(alert["category"] == "insecure_service" for alert in alerts)

def test_http_payload_detection():
    event = {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "TCP", "dst_port": 80, "payload_preview": "' union select password from users --"}
    alerts = DetectionEngine().analyze(event)
    assert any(alert["category"] == "web_attack" for alert in alerts)
