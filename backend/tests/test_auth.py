"""Authentication and account-management API tests."""

from __future__ import annotations


def test_register_returns_token_and_user(client):
    response = client.post(
        "/api/v1/auth/register",
        json={
            "username": "alice",
            "email": "alice@example.com",
            "password": "Sup3rSecret!",
            "full_name": "Alice Liddell",
        },
    )
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["access_token"]
    assert body["user"]["username"] == "alice"
    # First account bootstraps as admin
    assert body["user"]["role"] == "admin"


def test_register_rejects_duplicate_email(client):
    payload = {"username": "bob", "email": "bob@example.com", "password": "Sup3rSecret!"}
    assert client.post("/api/v1/auth/register", json=payload).status_code == 201

    payload["username"] = "bob2"
    second = client.post("/api/v1/auth/register", json=payload)
    assert second.status_code == 409
    assert second.json()["error"] == "CONFLICT"


def test_register_validates_weak_password(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"username": "weak", "email": "weak@example.com", "password": "password123"},
    )
    # "password123" is on the common-password deny list and is all alphanumeric
    assert response.status_code == 422

    short = client.post(
        "/api/v1/auth/register",
        json={"username": "shorty", "email": "shorty@example.com", "password": "a1!"},
    )
    assert short.status_code == 422


def test_login_and_me(client, user_factory):
    user = user_factory()
    login = client.post(
        "/api/v1/auth/login",
        json={"username": user["user"]["username"], "password": "Str0ngPass!23"},
    )
    assert login.status_code == 200, login.text
    token = login.json()["access_token"]

    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == user["user"]["email"]


def test_oauth2_token_endpoint(client, user_factory):
    user = user_factory()
    response = client.post(
        "/api/v1/auth/token",
        data={"username": user["user"]["username"], "password": "Str0ngPass!23"},
    )
    assert response.status_code == 200
    assert response.json()["access_token"]


def test_wrong_password_is_401(client, user_factory):
    user = user_factory()
    response = client.post(
        "/api/v1/auth/login", json={"username": user["user"]["username"], "password": "wrong"}
    )
    assert response.status_code == 401
    assert response.json()["error"] == "AUTH_ERROR"


def test_protected_route_requires_token(client):
    assert client.get("/api/v1/scans").status_code == 401


def test_protected_route_rejects_garbage_token(client):
    response = client.get("/api/v1/scans", headers={"Authorization": "Bearer not-a-jwt"})
    assert response.status_code == 401


def test_password_change_flow(client, auth_headers):
    headers, data = auth_headers
    response = client.post(
        "/api/v1/auth/change-password",
        headers=headers,
        json={"current_password": "Str0ngPass!23", "new_password": "An0ther!Pass"},
    )
    assert response.status_code == 204

    login = client.post(
        "/api/v1/auth/login",
        json={"username": data["user"]["username"], "password": "An0ther!Pass"},
    )
    assert login.status_code == 200


def test_refresh_token(client, auth_headers):
    headers, data = auth_headers
    from app.core.security import create_refresh_token

    refresh = create_refresh_token({"sub": str(data["user"]["id"]), "user_id": data["user"]["id"]})
    response = client.post("/api/v1/auth/refresh", json={"refresh_token": refresh})
    assert response.status_code == 200
    assert response.json()["access_token"]
