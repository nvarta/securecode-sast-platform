"""Scan API tests: snippet scanning, file upload, history, stats and rules."""

from __future__ import annotations

SQLI_SNIPPET = """import sqlite3

def find_user(conn, username):
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE name = '%s'" % username)
    return cursor.fetchone()
"""

SAFE_SNIPPET = """def add(a, b):
    return a + b


def greet(name):
    return f"Hello {name}"
"""


def test_scan_code_detects_sql_injection(client, auth_headers):
    headers, _ = auth_headers
    response = client.post(
        "/api/v1/scans/code",
        headers=headers,
        json={"code": SQLI_SNIPPET, "language": "python", "filename": "users.py"},
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "completed"
    assert body["language"] == "python"
    assert body["lines_scanned"] >= 5
    assert body["summary"]["critical"] >= 1
    assert any(v["type"] == "SQL Injection" for v in body["vulnerabilities"])
    first = body["vulnerabilities"][0]
    assert first["severity"] == "critical"
    assert first["line_number"] >= 1
    assert first["recommendation"]


def test_scan_clean_code_has_no_findings(client, auth_headers):
    headers, _ = auth_headers
    response = client.post(
        "/api/v1/scans/code", headers=headers, json={"code": SAFE_SNIPPET, "language": "python"}
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["status"] == "completed"
    assert body["vulnerabilities"] == []
    assert sum(body["summary"].values()) == 0


def test_scan_rejects_unsupported_language(client, auth_headers):
    headers, _ = auth_headers
    response = client.post(
        "/api/v1/scans/code", headers=headers, json={"code": "x = 1", "language": "cobol"}
    )
    assert response.status_code == 422


def test_scan_rejects_empty_code(client, auth_headers):
    headers, _ = auth_headers
    response = client.post("/api/v1/scans/code", headers=headers, json={"code": "   ", "language": "python"})
    assert response.status_code == 422


def test_scan_autodetects_language(client, auth_headers):
    headers, _ = auth_headers
    response = client.post(
        "/api/v1/scans/code",
        headers=headers,
        json={"code": "const x = eval(userInput);", "language": "javascript"},
    )
    assert response.status_code == 201
    assert response.json()["language"] == "javascript"


def test_upload_file_pipeline(client, auth_headers):
    headers, _ = auth_headers
    files = {"file": ("secrets.py", b"password = 'hunter2hunter2'\n", "text/x-python")}
    response = client.post("/api/v1/scans/upload", headers=headers, files=files)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["scan_type"] == "file_upload"
    assert body["language"] == "python"
    assert body["summary"]["high"] >= 1


def test_upload_rejects_bad_extension(client, auth_headers):
    headers, _ = auth_headers
    files = {"file": ("malware.exe", b"MZ\x90\x00", "application/octet-stream")}
    response = client.post("/api/v1/scans/upload", headers=headers, files=files)
    assert response.status_code == 422


def test_scan_history_and_stats(client, auth_headers):
    headers, _ = auth_headers
    for _ in range(2):
        client.post("/api/v1/scans/code", headers=headers, json={"code": SQLI_SNIPPET, "language": "python"})

    listing = client.get("/api/v1/scans", headers=headers)
    assert listing.status_code == 200
    body = listing.json()
    assert body["total"] == 2
    assert len(body["scans"]) == 2
    assert body["scans"][0]["findings"] >= 1
    assert body["has_next"] is False

    stats = client.get("/api/v1/scans/stats", headers=headers)
    assert stats.status_code == 200
    data = stats.json()
    assert data["total_scans"] == 2
    assert data["completed_scans"] == 2
    assert data["total_vulnerabilities"] >= 2
    assert data["severity"]["critical"] >= 2
    assert "python" in data["languages_scanned"]


def test_get_scan_detail_and_vulnerability_filter(client, auth_headers):
    headers, _ = auth_headers
    created = client.post(
        "/api/v1/scans/code", headers=headers, json={"code": SQLI_SNIPPET, "language": "python"}
    ).json()
    scan_id = created["scan_id"]

    detail = client.get(f"/api/v1/scans/{scan_id}", headers=headers)
    assert detail.status_code == 200
    assert detail.json()["scan_id"] == scan_id

    critical = client.get(f"/api/v1/scans/{scan_id}/vulnerabilities?severity=critical", headers=headers)
    assert critical.status_code == 200
    assert all(v["severity"] == "critical" for v in critical.json())


def test_scans_are_isolated_per_user(client, user_factory):
    alice = user_factory()
    bob = user_factory()
    alice_headers = {"Authorization": f"Bearer {alice['access_token']}"}
    bob_headers = {"Authorization": f"Bearer {bob['access_token']}"}

    scan = client.post(
        "/api/v1/scans/code", headers=alice_headers, json={"code": SQLI_SNIPPET, "language": "python"}
    ).json()

    assert client.get(f"/api/v1/scans/{scan['scan_id']}", headers=bob_headers).status_code == 404
    assert client.get("/api/v1/scans", headers=bob_headers).json()["total"] == 0


def test_delete_scan(client, auth_headers):
    headers, _ = auth_headers
    scan = client.post(
        "/api/v1/scans/code", headers=headers, json={"code": SQLI_SNIPPET, "language": "python"}
    ).json()
    assert client.delete(f"/api/v1/scans/{scan['scan_id']}", headers=headers).status_code == 204
    assert client.get(f"/api/v1/scans/{scan['scan_id']}", headers=headers).status_code == 404


def test_rule_catalogue_endpoints(client):
    rules = client.get("/api/v1/scans/rules")
    assert rules.status_code == 200
    body = rules.json()
    assert body["count"] >= 40
    assert "python" in body["by_language"]

    languages = client.get("/api/v1/scans/supported-languages").json()
    assert languages["count"] >= 14
    assert "python" in languages["languages"]
