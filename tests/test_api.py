from pathlib import Path

from app import create_app

def test_health_endpoint(tmp_path):
    app = create_app({"TESTING": True, "DATABASE_PATH": tmp_path / "ids.sqlite"})
    client = app.test_client()
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.json["status"] == "ok"

def test_event_api_generates_alert(tmp_path):
    app = create_app({"TESTING": True, "DATABASE_PATH": tmp_path / "ids.sqlite"})
    client = app.test_client()
    response = client.post("/api/events", json={"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "protocol": "TCP", "dst_port": 23})
    assert response.status_code == 201
    assert response.json["alerts"]
