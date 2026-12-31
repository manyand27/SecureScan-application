
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, jsonify, make_response
)
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from urllib.parse import urlsplit
from contextlib import contextmanager
import sqlite3
import os
import json
import logging
import re
import urllib.error
import urllib.request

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


# Database initialization and safe schema migration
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
                status TEXT DEFAULT 'Completed',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                high_count INTEGER DEFAULT 0,
                medium_count INTEGER DEFAULT 0,
                low_count INTEGER DEFAULT 0,
                info_count INTEGER DEFAULT 0,
                gate_status TEXT DEFAULT 'Pending',
                findings_json TEXT DEFAULT '[]',
                scanner_source TEXT DEFAULT 'Built-in Passive Scanner',
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        # Safely migrate older databases created before scan result columns existed
        existing_cols = {
            row[1] for row in conn.execute("PRAGMA table_info(scan_requests)").fetchall()
        }
        migrations = [
            ("high_count", "INTEGER DEFAULT 0"),
            ("medium_count", "INTEGER DEFAULT 0"),
            ("low_count", "INTEGER DEFAULT 0"),
            ("info_count", "INTEGER DEFAULT 0"),
            ("gate_status", "TEXT DEFAULT 'Pending'"),
            ("findings_json", "TEXT DEFAULT '[]'"),
            ("scanner_source", "TEXT DEFAULT 'Built-in Passive Scanner'"),
        ]
        for col_name, col_def in migrations:
            if col_name not in existing_cols:
                conn.execute(
                    f"ALTER TABLE scan_requests ADD COLUMN {col_name} {col_def}"
                )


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


def _analyze_http_response(target_url, scheme, headers, body, status_code):
    """Run passive OWASP ZAP-style security checks on an HTTP response."""
    h = {k.lower(): v for k, v in headers.items()}
    body_lower = body.lower()
    findings = []

    def add_finding(name, severity, evidence, remediation):
        findings.append({
            "name": name,
            "severity": severity,
            "url": target_url,
            "evidence": evidence,
            "remediation": remediation,
        })

    # --- High Risk Checks ---
    sql_error_patterns = (
        "sql syntax error near",
        "you have an error in your sql syntax",
        "sqlite3.operationalerror",
        "ora-00933",
        "pg::syntaxerror",
    )
    for pat in sql_error_patterns:
        if pat in body_lower:
            add_finding(
                "SQL Error Message Disclosure",
                "High",
                f"Response body contains SQL error signature: '{pat}'",
                "Use parameterized queries and return generic error pages instead of database errors.",
            )
            break

    if h.get("x-debug-stacktrace") or "traceback (most recent call last):" in body_lower:
        evidence = (
            f"Header X-Debug-Stacktrace: {h.get('x-debug-stacktrace')}"
            if h.get("x-debug-stacktrace")
            else "Response body exposes a Python stack trace."
        )
        add_finding(
            "Debug / Stack Trace Exposure",
            "High",
            evidence,
            "Disable debug mode in production and remove debug headers/stack traces.",
        )

    if scheme == "http" and re.search(r'<input[^>]*type=["\']password["\']', body_lower):
        add_finding(
            "Insecure Password Form Over HTTP",
            "High",
            "Password input field served over unencrypted HTTP.",
            "Serve all login and credential forms exclusively over HTTPS.",
        )

    # --- Medium Risk Checks ---
    csp = h.get("content-security-policy", "")
    if not csp:
        add_finding(
            "Content Security Policy (CSP) Header Not Set",
            "Medium",
            "Missing Content-Security-Policy response header.",
            "Add a strict Content-Security-Policy header restricting allowed script and frame sources.",
        )

    xfo = h.get("x-frame-options", "")
    if not xfo and "frame-ancestors" not in csp.lower():
        add_finding(
            "Missing Anti-clickjacking Header",
            "Medium",
            "Neither X-Frame-Options nor CSP frame-ancestors is set.",
            "Set X-Frame-Options: DENY (or SAMEORIGIN) and CSP frame-ancestors 'none'.",
        )

    has_post_form = re.search(r'<form[^>]*method=["\']post["\']', body_lower)
    if has_post_form and not re.search(r'name=["\'][^"\']*csrf[^"\']*["\']', body_lower):
        add_finding(
            "Absence of Anti-CSRF Tokens",
            "Medium",
            "HTML POST form detected without an anti-CSRF token field.",
            "Include a per-session CSRF token in every state-changing POST form.",
        )

    # --- Low Risk Checks ---
    if h.get("x-content-type-options", "").lower() != "nosniff":
        add_finding(
            "X-Content-Type-Options Header Missing",
            "Low",
            "Header is missing or not set to 'nosniff'.",
            "Set X-Content-Type-Options: nosniff on all responses.",
        )

    server_header = h.get("server", "")
    if server_header and re.search(r"\d+\.\d+", server_header):
        add_finding(
            "Server Leaks Version Information",
            "Low",
            f"Server header discloses version: '{server_header}'",
            "Configure the web server/proxy to omit version numbers from the Server header.",
        )

    set_cookie_values = []
    for k, v in headers.items():
        if k.lower() == "set-cookie":
            set_cookie_values.append(v)
    if set_cookie_values:
        joined = " ; ".join(set_cookie_values).lower()
        missing_flags = []
        if "httponly" not in joined:
            missing_flags.append("HttpOnly")
        if "samesite" not in joined:
            missing_flags.append("SameSite")
        if missing_flags:
            add_finding(
                "Cookie Missing Security Flags",
                "Low",
                f"Set-Cookie missing: {', '.join(missing_flags)}",
                "Set HttpOnly, SameSite=Lax/Strict, and Secure (on HTTPS) flags on session cookies.",
            )

    # --- Informational Checks ---
    if not h.get("permissions-policy"):
        add_finding(
            "Permissions Policy Header Not Set",
            "Informational",
            "Missing Permissions-Policy header.",
            "Define a Permissions-Policy header to restrict unused browser features.",
        )

    if not (
        h.get("cross-origin-opener-policy")
        and h.get("cross-origin-embedder-policy")
        and h.get("cross-origin-resource-policy")
    ):
        add_finding(
            "Cross-Origin Isolation Headers Missing",
            "Informational",
            f"HTTP {status_code} response omits one or more of COOP, COEP, or CORP.",
            "Configure COOP, COEP, and CORP headers where appropriate.",
        )

    counts = {"High": 0, "Medium": 0, "Low": 0, "Informational": 0}
    for f in findings:
        counts[f["severity"]] += 1

    if counts["High"] > 0:
        status = "Gate Failed (High Risk)"
        gate_status = "FAILED"
    elif counts["Medium"] > 0:
        status = "Completed (Medium Warnings)"
        gate_status = "WARNING"
    elif counts["Low"] > 0 or counts["Informational"] > 0:
        status = "Gate Passed (Low/Info)"
        gate_status = "PASSED"
    else:
        status = "Gate Passed (No Alerts)"
        gate_status = "PASSED"

    return {
        "counts": counts,
        "findings": findings,
        "status": status,
        "gate_status": gate_status,
        "scanner_source": "Built-in Passive Scanner",
    }


def _fetch_target_for_scan(target_url, current_host=None):
    """Fetch target headers/body. Uses Flask test_client for this app's own routes."""
    parsed = urlsplit(target_url)
    host_only = (parsed.hostname or "").lower()
    netloc = (parsed.netloc or "").lower()
    self_hosts = {"localhost", "127.0.0.1", "host.docker.internal"}
    if current_host:
        self_hosts.add(current_host.lower())

    path = parsed.path or "/"
    if parsed.query:
        path += f"?{parsed.query}"

    # Self-hosted demo and app routes work identically inside K8s, Docker, and local Python
    is_self_route = (
        netloc == (current_host or "").lower()
        or (host_only in self_hosts and (
            path.startswith("/demo/")
            or parsed.port in (5000, 5001, 30050, None)
        ))
    )
    if is_self_route:
        with app.test_client() as internal_client:
            resp = internal_client.get(path)
            headers_list = list(resp.headers.items())
            headers_dict = {}
            for k, v in headers_list:
                if k in headers_dict and k.lower() == "set-cookie":
                    headers_dict[k] += f", {v}"
                else:
                    headers_dict[k] = v
            body = resp.get_data(as_text=True)[:200_000]
            return headers_dict, body, resp.status_code

    req = urllib.request.Request(
        target_url,
        headers={"User-Agent": "SecureScan-PassiveChecker/1.0"},
        method="GET",
    )
    with urllib.request.urlopen(req, timeout=6) as resp:
        headers_dict = dict(resp.headers.items())
        body = resp.read(200_000).decode("utf-8", errors="replace")
        return headers_dict, body, resp.getcode()


def run_security_scan(target_url, current_host=None):
    """Execute a safe passive HTTP security scan against an authorized target URL."""
    parsed = urlsplit(target_url)
    try:
        headers, body, status_code = _fetch_target_for_scan(target_url, current_host)
        return _analyze_http_response(
            target_url, parsed.scheme.lower(), headers, body, status_code
        )
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        return {
            "counts": {"High": 0, "Medium": 0, "Low": 0, "Informational": 0},
            "findings": [{
                "name": "Target Unreachable",
                "severity": "Informational",
                "url": target_url,
                "evidence": str(exc),
                "remediation": "Verify the target URL is running and accessible from SecureScan.",
            }],
            "status": "Scan Target Unreachable",
            "gate_status": "UNREACHABLE",
            "scanner_source": "Built-in Passive Scanner",
        }


# Built-in safe demo targets for testing Clean / Medium / High alert levels
@app.route("/demo/clean")
def demo_clean():
    html = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>SecureScan Demo - Clean</title></head>
<body>
  <h1>Clean Hardened Demo Page</h1>
  <p>This local demo page configures all recommended security headers and anti-CSRF protection.</p>
  <form method="POST" action="/demo/clean">
    <input type="hidden" name="csrf_token" value="demo-csrf-token">
    <input type="text" name="note" placeholder="Sample note">
    <button type="submit">Send</button>
  </form>
</body>
</html>"""
    resp = make_response(html, 200)
    resp.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Server"] = "SecureScan"
    return resp


@app.route("/demo/medium")
def demo_medium():
    html = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>SecureScan Demo - Medium Alerts</title></head>
<body>
  <h1>Medium-Risk Demo Page</h1>
  <p>This local demo page intentionally omits CSP, X-Frame-Options, X-Content-Type-Options, and anti-CSRF tokens.</p>
  <form method="POST" action="/demo/medium">
    <input type="text" name="feedback" placeholder="Enter sample text">
    <button type="submit">Submit</button>
  </form>
</body>
</html>"""
    resp = make_response(html, 200)
    resp.headers["Server"] = "Werkzeug/3.0.0 Python/3.13"
    resp.headers["Permissions-Policy"] = "camera=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return resp


@app.route("/demo/high")
def demo_high():
    html = """<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8"><title>SecureScan Demo - High Alerts</title></head>
<body>
  <h1>High-Risk Demo Page (Simulated Vulnerable Target)</h1>
  <p>This harmless local demo page simulates high-severity findings for testing the security gate.</p>
  <form method="POST" action="/demo/high">
    <input type="password" name="demo_password" placeholder="Demo only - do not enter real password">
    <button type="submit">Demo Login</button>
  </form>
  <pre>Simulated error output: SQL syntax error near 'OR 1=1'</pre>
</body>
</html>"""
    resp = make_response(html, 200)
    resp.headers["Server"] = "Werkzeug/3.0.0 Python/3.13"
    resp.headers["X-Debug-Stacktrace"] = "exposed"
    resp.headers["Set-Cookie"] = "demo_session=insecure-sample; Path=/"
    resp.headers["Permissions-Policy"] = "camera=()"
    resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    resp.headers["Cross-Origin-Embedder-Policy"] = "require-corp"
    resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    return resp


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

        total_scans = conn.execute("""
            SELECT COUNT(*)
            FROM scan_requests
            WHERE user_id = ?
        """, (user_id,)).fetchone()[0]

        high_total, medium_total, low_total, info_total = conn.execute("""
            SELECT
                COALESCE(SUM(high_count), 0),
                COALESCE(SUM(medium_count), 0),
                COALESCE(SUM(low_count), 0),
                COALESCE(SUM(info_count), 0)
            FROM scan_requests
            WHERE user_id = ?
        """, (user_id,)).fetchone()

        passed_scans = conn.execute("""
            SELECT COUNT(*)
            FROM scan_requests
            WHERE user_id = ?
            AND gate_status IN ('PASSED', 'WARNING')
        """, (user_id,)).fetchone()[0]

        failed_scans = conn.execute("""
            SELECT COUNT(*)
            FROM scan_requests
            WHERE user_id = ?
            AND gate_status = 'FAILED'
        """, (user_id,)).fetchone()[0]

        recent_scans = conn.execute("""
            SELECT id, website_url, status, gate_status,
                   high_count, medium_count, low_count, created_at
            FROM scan_requests
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 5
        """, (user_id,)).fetchall()

    return render_template(
        "index.html",
        total_scans=total_scans,
        passed_scans=passed_scans,
        failed_scans=failed_scans,
        high_total=high_total,
        medium_total=medium_total,
        low_total=low_total,
        info_total=info_total,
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

    return {
        "counts": counts,
        "findings": findings[:20],
        "total": len(findings),
        "source": "OWASP ZAP Report",
    }


def load_latest_db_report(user_id):
    """Fallback to the user's latest completed scan from SQLite when no ZAP file exists."""
    with get_db() as conn:
        row = conn.execute("""
            SELECT id, website_url, status, gate_status,
                   high_count, medium_count, low_count, info_count,
                   findings_json, scanner_source
            FROM scan_requests
            WHERE user_id = ?
            ORDER BY id DESC
            LIMIT 1
        """, (user_id,)).fetchone()

    if row is None:
        return None

    try:
        findings = json.loads(row["findings_json"] or "[]")
    except json.JSONDecodeError:
        findings = []

    return {
        "counts": {
            "High": row["high_count"] or 0,
            "Medium": row["medium_count"] or 0,
            "Low": row["low_count"] or 0,
            "Informational": row["info_count"] or 0,
        },
        "findings": findings[:20],
        "total": len(findings),
        "source": f"{row['scanner_source']} (Scan #{row['id']}: {row['website_url']})",
        "gate_status": row["gate_status"],
    }


# Scan Results Page
@app.route("/scan-results")
@login_required
def scan_results():
    report = None
    try:
        report = load_zap_report()
    except (OSError, json.JSONDecodeError):
        report = None
    if report is None:
        report = load_latest_db_report(session["user_id"])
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


# Website URL Submission + Passive Security Scan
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

                result = run_security_scan(website_url, current_host=request.host)
                counts = result["counts"]

                # Save scan request and real findings for logged-in user
                with get_db() as conn:
                    cursor = conn.execute("""
                        INSERT INTO scan_requests (
                            user_id, website_url, status,
                            high_count, medium_count, low_count, info_count,
                            gate_status, findings_json, scanner_source
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """, (
                        session["user_id"],
                        website_url,
                        result["status"],
                        counts["High"],
                        counts["Medium"],
                        counts["Low"],
                        counts["Informational"],
                        result["gate_status"],
                        json.dumps(result["findings"]),
                        result["scanner_source"],
                    ))
                    scan_id = cursor.lastrowid

                flash(
                    f"Scan completed — {result['status']} "
                    f"(High: {counts['High']}, Medium: {counts['Medium']}, "
                    f"Low: {counts['Low']}, Info: {counts['Informational']}).",
                    "success" if result["gate_status"] != "FAILED" else "error"
                )

                return redirect(url_for("scan_details", scan_id=scan_id))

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
            SELECT id, website_url, status, gate_status,
                   high_count, medium_count, low_count, info_count, created_at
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
            SELECT id, website_url, status, gate_status,
                   high_count, medium_count, low_count, info_count,
                   findings_json, scanner_source, created_at
            FROM scan_requests
            WHERE id = ? AND user_id = ?
        """, (
            scan_id,
            session["user_id"]
        )).fetchone()

    if scan is None:
        flash("Scan not found.", "warning")
        return redirect(url_for("scan_history"))

    try:
        findings = json.loads(scan["findings_json"] or "[]")
    except json.JSONDecodeError:
        findings = []

    return render_template("scan-details.html", scan=scan, findings=findings)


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
    print("Demo (Clean):  http://127.0.0.1:5000/demo/clean")
    print("Demo (Medium): http://127.0.0.1:5000/demo/medium")
    print("Demo (High):   http://127.0.0.1:5000/demo/high")
    print("Profile:       http://127.0.0.1:5000/profile")
    print("===================================")

    app.run(host="0.0.0.0", port=5000, debug=False)
