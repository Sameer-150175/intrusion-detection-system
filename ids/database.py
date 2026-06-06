import json
import sqlite3
from datetime import datetime
from pathlib import Path

from werkzeug.security import generate_password_hash

from .config import ADMIN_EMAIL, ADMIN_PASSWORD, DATABASE_PATH

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'admin',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    protocol TEXT,
    src_port INTEGER,
    dst_port INTEGER,
    length INTEGER,
    flags TEXT,
    payload_preview TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp TEXT NOT NULL,
    src_ip TEXT,
    dst_ip TEXT,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL,
    evidence TEXT,
    packet_id INTEGER,
    status TEXT NOT NULL DEFAULT 'open',
    FOREIGN KEY(packet_id) REFERENCES packets(id)
);
"""

def db_path(path=None):
    target = Path(path or DATABASE_PATH)
    target.parent.mkdir(parents=True, exist_ok=True)
    return target

def connect(path=None):
    conn = sqlite3.connect(db_path(path))
    conn.row_factory = sqlite3.Row
    return conn

def init_database(path=None):
    conn = connect(path)
    conn.executescript(SCHEMA)
    existing = conn.execute("SELECT id FROM users WHERE email = ?", (ADMIN_EMAIL,)).fetchone()
    if not existing:
        conn.execute(
            "INSERT INTO users(email, password_hash, role, created_at) VALUES (?, ?, ?, ?)",
            (ADMIN_EMAIL, generate_password_hash(ADMIN_PASSWORD), "admin", utcnow())
        )
    conn.commit()
    return conn

def utcnow():
    return datetime.utcnow().isoformat() + "Z"

def insert_packet(event, path=None):
    conn = connect(path)
    cursor = conn.execute(
        """
        INSERT INTO packets(timestamp, src_ip, dst_ip, protocol, src_port, dst_port, length, flags, payload_preview)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event.get("timestamp", utcnow()),
            event.get("src_ip"),
            event.get("dst_ip"),
            event.get("protocol"),
            event.get("src_port"),
            event.get("dst_port"),
            event.get("length"),
            event.get("flags"),
            event.get("payload_preview"),
        )
    )
    conn.commit()
    return cursor.lastrowid

def insert_alert(alert, packet_id=None, path=None):
    conn = connect(path)
    cursor = conn.execute(
        """
        INSERT INTO alerts(timestamp, src_ip, dst_ip, category, severity, title, description, evidence, packet_id, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            alert.get("timestamp", utcnow()),
            alert.get("src_ip"),
            alert.get("dst_ip"),
            alert["category"],
            alert["severity"],
            alert["title"],
            alert["description"],
            alert.get("evidence"),
            packet_id,
            alert.get("status", "open")
        )
    )
    conn.commit()
    return cursor.lastrowid

def rows(query, params=None, path=None):
    conn = connect(path)
    return [dict(row) for row in conn.execute(query, params or ()).fetchall()]

def recent_alerts(limit=100, path=None):
    return rows("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,), path)

def recent_packets(limit=100, path=None):
    return rows("SELECT * FROM packets ORDER BY id DESC LIMIT ?", (limit,), path)

def stats(path=None):
    conn = connect(path)
    alert_total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
    packet_total = conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    by_severity = [dict(row) for row in conn.execute("SELECT severity, COUNT(*) count FROM alerts GROUP BY severity").fetchall()]
    by_category = [dict(row) for row in conn.execute("SELECT category, COUNT(*) count FROM alerts GROUP BY category").fetchall()]
    top_sources = [dict(row) for row in conn.execute("SELECT src_ip, COUNT(*) count FROM alerts GROUP BY src_ip ORDER BY count DESC LIMIT 8").fetchall()]
    return {
        "alerts": alert_total,
        "packets": packet_total,
        "by_severity": by_severity,
        "by_category": by_category,
        "top_sources": top_sources
    }

def export_report(path=None):
    return json.dumps({"stats": stats(path), "alerts": recent_alerts(500, path)}, indent=2)
