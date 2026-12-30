
import pytest
from app.app import app, init_db


@pytest.fixture
def client(tmp_path, monkeypatch):
    app.config["TESTING"] = True
    app.config["DATABASE"] = str(tmp_path / "test.db")
    app.config["SECRET_KEY"] = "test-secret-key"
    # Ignore any ZAP report left in the Jenkins workspace from an earlier build.
    monkeypatch.setenv("ZAP_REPORT_PATH", str(tmp_path / "no-report.json"))

    init_db()

    with app.test_client() as test_client:
        yield test_client


def register_user(client):
    return client.post("/register", data={
        "name": "Test User",
        "email": "test@example.com",
        "password": "password123",
        "confirm_password": "password123"
    }, follow_redirects=True)


def login_user(client):
    register_user(client)

    return client.post("/login", data={
        "email": "test@example.com",
        "password": "password123"
    }, follow_redirects=True)


def test_registration(client):
    response = register_user(client)
    assert response.status_code == 200


def test_login(client):
    response = login_user(client)
    assert response.status_code == 200


def test_dashboard_requires_login(client):
    response = client.get("/")
    assert response.status_code == 302


def test_dashboard_after_login(client):
    login_user(client)
    response = client.get("/")
    assert response.status_code == 200


def test_health_api(client):
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json["status"] == "healthy"


def test_items_api(client):
    response = client.get("/api/items")
    assert response.status_code == 200
    assert len(response.json) == 3


def test_scan_results_after_login(client):
    login_user(client)
    response = client.get("/scan-results")
    assert response.status_code == 200
    assert b"No ZAP report found yet" in response.data


def test_scan_submission(client):
    login_user(client)

    response = client.post("/new-scan", data={
        "website_url": "https://example.com",
        "authorized": "yes"
    }, follow_redirects=True)

    assert response.status_code == 200

    with app.app_context():
        import sqlite3
        conn = sqlite3.connect(app.config["DATABASE"])
        count = conn.execute(
            "SELECT COUNT(*) FROM scan_requests"
        ).fetchone()[0]
        conn.close()

    assert count == 1
