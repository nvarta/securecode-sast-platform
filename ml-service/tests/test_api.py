"""ML service smoke tests (model-optional)."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_root():
    assert client.get("/").status_code == 200


def test_predict_returns_findings_on_hostile_python():
    response = client.post(
        "/predict",
        json={"code": "import os\nos.system('rm -rf ' + path)\n", "language": "python"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["model"] in {"tfidf-logreg", "heuristic-fallback"}
    # Either the model or the fallback must flag a shell command.
    assert any("command" in f["type"].lower() or f["type"] == "Command Injection" for f in body["findings"])


def test_predict_benign_code_has_no_high_confidence_findings():
    response = client.post(
        "/predict",
        json={"code": "def add(a, b):\n    return a + b\n", "language": "python"},
    )
    assert response.status_code == 200
    findings = response.json()["findings"]
    assert not any(f["confidence"] > 0.9 for f in findings)
