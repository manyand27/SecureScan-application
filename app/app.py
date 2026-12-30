
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, jsonify
)
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from urllib.parse import urlsplit
from contextlib import contextmanager
import sqlite3
import os
import json
import logging

app = Flask(__name__)

# Secret key for login sessions
app.secret_key = os.environ.get(
    "SECRET_KEY", "change-this-to-a-long-random-secret"
)

# Database location (override in Docker/Kubernetes with DATABASE_PATH)
_default_db = os.path.join(os.path.dirname(__file__), "securescan.db")
DATABASE = os.environ.get("DATABASE_PATH", _default_db)
_db_dir = os.path.dirname(DATABASE)
if _db_dir:
    os.makedirs(_db_dir, exist_ok=True)
app.config["DATABASE"] = DATABASE


# Database initialization
def init_db():
    with sqlite3.connect(app.config["DATABASE"]) as conn:

        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL
            )
        """)

        conn.execute("""
            CREATE TABLE IF NOT EXISTS scan_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                website_url TEXT NOT NULL,
                status TEXT DEFAULT 'Waiting for ZAP integration',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)


# Database connection
@contextmanager
def get_db():
    conn = sqlite3.connect(app.config["DATABASE"])
    conn.row_factory = sqlite3.Row

    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


# Login protection
def login_required(route_function):
    @wraps(route_function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in to access this page.", "warning")
            return redirect(url_for("login"))

        return route_function(*args, **kwargs)

    return wrapper


# Registration
@app.route("/register", methods=["GET", "POST"])
def register():

    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":

        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not name or not email or not password or not confirm_password:
            flash("Please fill in all fields.", "error")

        elif password != confirm_password:
            flash("Passwords do not match.", "error")

        elif len(password) < 8:
            flash("Password must contain at least 8 characters.", "error")

        else:
            hashed_password = generate_password_hash(password)

            try:
                with get_db() as conn:
                    conn.execute("""
                        INSERT INTO users (name, email, password)
                        VALUES (?, ?, ?)
                    """, (name, email, hashed_password))

                flash("Account created successfully. Please log in.", "success")
                return redirect(url_for("login"))

            except sqlite3.IntegrityError:
                flash("An account with this email already exists.", "error")

    return render_template("register.html")


# Login
@app.route("/login", methods=["GET", "POST"])
def login():

    if "user_id" in session:
        return redirect(url_for("home"))

    if request.method == "POST":

        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        with get_db() as conn:
            user = conn.execute("""
                SELECT * FROM users WHERE email = ?
            """, (email,)).fetchone()

        if user and check_password_hash(user["password"], password):

            session.clear()
            session["user_id"] = user["id"]
            session["user_name"] = user["name"]
            session["user_email"] = user["email"]

            return redirect(url_for("home"))

        flash("Invalid email or password.", "error")

    return render_template("login.html")


# Logout
@app.route("/logout", methods=["GET", "POST"])
@login_required
def logout():

    session.clear()
    flash("You have been logged out.", "success")

    return redirect(url_for("login"))


# Home Dashboard - Dynamic Statistics
@app.route("/")
@login_required
def home():

    user_id = session["user_id"]

    with get_db() as conn:

        # Total scan requests
        total_scans = conn.execute("""
            SELECT COUNT(*)
            FROM scan_requests
            WHERE user_id = ?
        """, (user_id,)).fetchone()[0]

        # Pending scan requests
        pending_scans = conn.execute("""
            SELECT COUNT(*)
            FROM scan_requests
            WHERE user_id = ?
            AND status = ?
        """, (
            user_id,
            "Waiting for ZAP integration"
        )).fetchone()[0]

        # Latest five scan requests
        recent_scans = conn.execute("""
            SELECT id, website_url, status, created_at
            FROM scan_requests
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 5
        """, (user_id,)).fetchall()

    return render_template(
        "index.html",
        total_scans=total_scans,
        pending_scans=pending_scans,
        recent_scans=recent_scans
    )


def load_zap_report():
    """Read the latest OWASP ZAP JSON report when the pipeline has saved one."""
    configured = os.environ.get("ZAP_REPORT_PATH")
    default_path = os.path.join(
        os.path.dirname(__file__), "..", "reports", "zap", "zap-report.json"
    )
    report_path = configured or default_path
    if not os.path.isfile(report_path):
        return None

    with open(report_path, encoding="utf-8") as report_file:
        data = json.load(report_file)

    counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    findings = []
    risk_names = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}

    for site in data.get("site", []):
        if not isinstance(site, dict):
            continue
        for alert in site.get("alerts", []):
            if not isinstance(alert, dict):
                continue
            severity = risk_names.get(str(alert.get("riskcode", "0")), "Informational")
            counts[severity] += 1
            instances = alert.get("instances") or []
            url = ""
            if instances and isinstance(instances[0], dict):
                url = instances[0].get("uri", "")
            findings.append({
                "name": alert.get("alert", "Unnamed finding"),
                "severity": severity,
                "url": url,
            })

    return {"counts": counts, "findings": findings[:20], "total": len(findings)}


# Scan Results Page
@app.route("/scan-results")
@login_required
def scan_results():
    report = None
    try:
        report = load_zap_report()
    except (OSError, json.JSONDecodeError):
        report = None
    return render_template("scan-results.html", report=report)


# Health API
@app.route("/health")
def health():

    return jsonify({
        "status": "healthy",
        "message": "SecureScan application is running"
    })


# Health Page
@app.route("/health-page")
@login_required
def health_page():
    return render_template("health.html")


# Sample Items
def get_item_data():

    return [
        {"id": 1, "name": "Web Application"},
        {"id": 2, "name": "Security Scanner"},
        {"id": 3, "name": "Docker Container"}
    ]


# Items API
@app.route("/api/items")
def get_items():
    return jsonify(get_item_data())


# Items Page
@app.route("/items")
@login_required
def items_page():
    return render_template("items.html", items=get_item_data())


# User Profile
@app.route("/profile")
@login_required
def profile():

    return render_template(
        "profile.html",
        name=session.get("user_name"),
        email=session.get("user_email")
    )


# Website URL Submission
@app.route("/new-scan", methods=["GET", "POST"])
@login_required
def new_scan():

    if request.method == "POST":

        website_url = request.form.get("website_url", "").strip()
        authorized = request.form.get("authorized")

        if not authorized:
            flash(
                "Please confirm that you have permission to scan this website.",
                "error"
            )

        else:
            try:
                parsed_url = urlsplit(website_url)

                # Validate HTTP/HTTPS URL
                if (
                    parsed_url.scheme not in ("http", "https")
                    or not parsed_url.hostname
                    or parsed_url.username
                    or parsed_url.password
                ):
                    raise ValueError("Invalid URL")

                # Validate port if supplied
                if parsed_url.port is not None:
                    if not 1 <= parsed_url.port <= 65535:
                        raise ValueError("Invalid port")

                # Save request for logged-in user
                with get_db() as conn:

                    conn.execute("""
                        INSERT INTO scan_requests
                        (user_id, website_url)
                        VALUES (?, ?)
                    """, (
                        session["user_id"],
                        website_url
                    ))

                flash(
                    "Website URL submitted successfully! "
                    "Actual scanning will be available after OWASP ZAP integration.",
                    "success"
                )

                return redirect(url_for("new_scan"))

            except ValueError:
                flash(
                    "Please enter a valid HTTP or HTTPS website URL.",
                    "error"
                )

    return render_template("new-scan.html")


# Scan History
@app.route("/scan-history")
@login_required
def scan_history():

    with get_db() as conn:

        scans = conn.execute("""
            SELECT id, website_url, status, created_at
            FROM scan_requests
            WHERE user_id = ?
            ORDER BY id DESC
        """, (session["user_id"],)).fetchall()

    return render_template("scan-history.html", scans=scans)


# Individual Scan Details
@app.route("/scan-details/<int:scan_id>")
@login_required
def scan_details(scan_id):

    with get_db() as conn:

        scan = conn.execute("""
            SELECT id, website_url, status, created_at
            FROM scan_requests
            WHERE id = ? AND user_id = ?
        """, (
            scan_id,
            session["user_id"]
        )).fetchone()

    if scan is None:
        flash("Scan not found.", "warning")
        return redirect(url_for("scan_history"))

    return render_template("scan-details.html", scan=scan)


# Start Application
if __name__ == "__main__":

    init_db()

    logging.getLogger("werkzeug").setLevel(logging.ERROR)

    print("===================================")
    print("       SECURESCAN STARTED")
    print("===================================")
    print("Register:      http://127.0.0.1:5000/register")
    print("Login:         http://127.0.0.1:5000/login")
    print("Dashboard:     http://127.0.0.1:5000/")
    print("New Scan:      http://127.0.0.1:5000/new-scan")
    print("Scan History:  http://127.0.0.1:5000/scan-history")
    print("Scan Results:  http://127.0.0.1:5000/scan-results")
    print("Profile:       http://127.0.0.1:5000/profile")
    print("===================================")

    app.run(host="0.0.0.0", port=5000, debug=False)
