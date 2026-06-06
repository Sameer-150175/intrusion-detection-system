from functools import wraps

from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

from ids.config import SECRET_KEY
from ids.database import connect, export_report, init_database, insert_alert, insert_packet, recent_alerts, recent_packets, stats
from ids.detector import DetectionEngine
from ids.sample_data import seed

engine = DetectionEngine()

def create_app(test_config=None):
    app = Flask(__name__)
    app.secret_key = SECRET_KEY
    if test_config:
        app.config.update(test_config)
    db_path = app.config.get("DATABASE_PATH")
    init_database(db_path)

    def require_login(view):
        @wraps(view)
        def wrapper(*args, **kwargs):
            if not session.get("user"):
                return redirect(url_for("login"))
            return view(*args, **kwargs)
        return wrapper

    @app.get("/login")
    def login():
        return render_template("login.html")

    @app.post("/login")
    def login_submit():
        email = request.form.get("email", "")
        password = request.form.get("password", "")
        conn = connect(db_path)
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session["user"] = {"email": user["email"], "role": user["role"]}
            return redirect(url_for("dashboard"))
        return render_template("login.html", error="Invalid credentials"), 401

    @app.get("/logout")
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.get("/")
    @require_login
    def dashboard():
        return render_template("dashboard.html", stats=stats(db_path), alerts=recent_alerts(12, db_path), packets=recent_packets(12, db_path))

    @app.get("/alerts")
    @require_login
    def alerts_page():
        return render_template("alerts.html", alerts=recent_alerts(200, db_path))

    @app.get("/traffic")
    @require_login
    def traffic_page():
        return render_template("traffic.html", packets=recent_packets(200, db_path))

    @app.get("/reports")
    @require_login
    def reports_page():
        return render_template("reports.html", stats=stats(db_path))

    @app.get("/api/health")
    def health():
        return jsonify({"status": "ok", "service": "intrusion-detection-system"})

    @app.get("/api/stats")
    def api_stats():
        return jsonify(stats(db_path))

    @app.get("/api/alerts")
    def api_alerts():
        return jsonify(recent_alerts(int(request.args.get("limit", 100)), db_path))

    @app.get("/api/packets")
    def api_packets():
        return jsonify(recent_packets(int(request.args.get("limit", 100)), db_path))

    @app.post("/api/events")
    def api_events():
        event = request.get_json(silent=True) or {}
        packet_id = insert_packet(event, db_path)
        alerts = engine.analyze(event)
        for alert in alerts:
            insert_alert(alert, packet_id, db_path)
        return jsonify({"packet_id": packet_id, "alerts": alerts}), 201

    @app.post("/api/simulate")
    def api_simulate():
        return jsonify(seed(db_path)), 201

    @app.get("/api/reports/export")
    def api_export():
        return Response(export_report(db_path), mimetype="application/json", headers={"Content-Disposition": "attachment; filename=ids-report.json"})

    return app

if __name__ == "__main__":
    create_app().run(host="0.0.0.0", port=5000, debug=False)
