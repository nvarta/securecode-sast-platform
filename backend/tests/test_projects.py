"""Project CRUD, ownership and rollup tests."""

from __future__ import annotations


def test_create_and_list_projects(client, auth_headers):
    headers, _ = auth_headers
    created = client.post(
        "/api/v1/projects",
        headers=headers,
        json={"name": "Payments API", "description": "PCI scope service", "language": "python"},
    )
    assert created.status_code == 201, created.text
    project = created.json()
    assert project["slug"] == "payments-api"
    assert project["scan_count"] == 0

    listing = client.get("/api/v1/projects", headers=headers)
    assert listing.status_code == 200
    assert len(listing.json()) == 1


def test_duplicate_project_name_conflicts(client, auth_headers):
    headers, _ = auth_headers
    payload = {"name": "Billing"}
    assert client.post("/api/v1/projects", headers=headers, json=payload).status_code == 201
    assert client.post("/api/v1/projects", headers=headers, json=payload).status_code == 409


def test_update_and_archive_project(client, auth_headers):
    headers, _ = auth_headers
    project = client.post("/api/v1/projects", headers=headers, json={"name": "Legacy"}).json()

    updated = client.patch(
        f"/api/v1/projects/{project['id']}",
        headers=headers,
        json={"name": "Legacy Rewrite", "is_archived": True},
    )
    assert updated.status_code == 200
    assert updated.json()["name"] == "Legacy Rewrite"
    assert updated.json()["is_archived"] is True

    active = client.get("/api/v1/projects", headers=headers)
    assert active.json() == []
    archived = client.get("/api/v1/projects?include_archived=true", headers=headers)
    assert len(archived.json()) == 1


def test_scan_rolls_up_into_project(client, auth_headers):
    headers, _ = auth_headers
    project = client.post("/api/v1/projects", headers=headers, json={"name": "Checkout"}).json()

    client.post(
        "/api/v1/scans/code",
        headers=headers,
        json={"code": "import os\nos.system('ls ' + x)\n", "language": "python", "project_id": project["id"]},
    )

    detail = client.get(f"/api/v1/projects/{project['id']}", headers=headers).json()
    assert detail["scan_count"] == 1
    assert detail["vulnerability_count"] >= 1


def test_projects_are_owner_scoped(client, user_factory):
    alice = user_factory()
    bob = user_factory()
    alice_headers = {"Authorization": f"Bearer {alice['access_token']}"}
    bob_headers = {"Authorization": f"Bearer {bob['access_token']}"}

    project = client.post("/api/v1/projects", headers=alice_headers, json={"name": "Private"}).json()
    assert client.get(f"/api/v1/projects/{project['id']}", headers=bob_headers).status_code == 404
    assert client.get("/api/v1/projects", headers=bob_headers).json() == []


def test_delete_project(client, auth_headers):
    headers, _ = auth_headers
    project = client.post("/api/v1/projects", headers=headers, json={"name": "Temp"}).json()
    assert client.delete(f"/api/v1/projects/{project['id']}", headers=headers).status_code == 204
    assert client.get(f"/api/v1/projects/{project['id']}", headers=headers).status_code == 404
