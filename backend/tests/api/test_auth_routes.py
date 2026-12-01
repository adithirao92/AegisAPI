from __future__ import annotations

from uuid import UUID

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_authentication_manager, get_credential_store
from app.main import app
from app.services.auth.credential_store import InMemoryCredentialStore
from app.services.auth.manager import AuthenticationManager


@pytest.fixture
def auth_client() -> tuple[TestClient, InMemoryCredentialStore]:
    store = InMemoryCredentialStore()
    manager = AuthenticationManager(store)
    app.dependency_overrides[get_credential_store] = lambda: store
    app.dependency_overrides[get_authentication_manager] = lambda: manager
    try:
        yield TestClient(app), store
    finally:
        app.dependency_overrides.clear()


def api_key_profile_payload(profile_id: str | None = None) -> dict[str, object]:
    payload: dict[str, object] = {
        "name": "Production API Key",
        "auth_type": "api_key",
        "credential_reference": "vault:production-api-key",
        "credential_metadata": {
            "key_name": "X-API-Key",
            "location": "header",
            "value": "secret-api-key",
            "prefix": None,
        },
        "is_required": True,
        "scopes": ["read"],
        "description": "Production credentials",
    }
    if profile_id is not None:
        payload["id"] = profile_id
    return payload


def test_create_profile_with_explicit_id_masks_secret(
    auth_client: tuple[TestClient, InMemoryCredentialStore],
) -> None:
    client, store = auth_client

    response = client.post(
        "/api/v1/auth/profiles",
        json=api_key_profile_payload("explicit-profile"),
    )

    assert response.status_code == 201
    body = response.json()
    assert body["id"] == "explicit-profile"
    assert body["validation_status"] == "valid"
    assert body["last_validated_at"] is not None
    assert body["credential_metadata"]["value"] == "***"

    stored = store.retrieve("explicit-profile")
    assert stored.credential_metadata is not None
    assert getattr(stored.credential_metadata, "value") == "secret-api-key"


def test_create_profile_generates_uuid(
    auth_client: tuple[TestClient, InMemoryCredentialStore],
) -> None:
    client, store = auth_client

    response = client.post(
        "/api/v1/auth/profiles",
        json=api_key_profile_payload(),
    )

    assert response.status_code == 201
    body = response.json()
    generated_id = body["id"]
    UUID(generated_id)
    assert store.exists(generated_id)


def test_list_profiles_masks_secrets(
    auth_client: tuple[TestClient, InMemoryCredentialStore],
) -> None:
    client, _ = auth_client
    create_response = client.post(
        "/api/v1/auth/profiles",
        json=api_key_profile_payload("list-profile"),
    )
    assert create_response.status_code == 201

    response = client.get("/api/v1/auth/profiles")

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["credential_metadata"]["value"] == "***"


def test_get_profile_masks_secret(
    auth_client: tuple[TestClient, InMemoryCredentialStore],
) -> None:
    client, _ = auth_client
    create_response = client.post(
        "/api/v1/auth/profiles",
        json=api_key_profile_payload("get-profile"),
    )
    assert create_response.status_code == 201

    response = client.get("/api/v1/auth/profiles/get-profile")

    assert response.status_code == 200
    assert response.json()["id"] == "get-profile"
    assert response.json()["credential_metadata"]["value"] == "***"


def test_update_profile_updates_metadata_and_masks_secret(
    auth_client: tuple[TestClient, InMemoryCredentialStore],
) -> None:
    client, store = auth_client
    create_response = client.post(
        "/api/v1/auth/profiles",
        json=api_key_profile_payload("update-profile"),
    )
    assert create_response.status_code == 201

    response = client.put(
        "/api/v1/auth/profiles/update-profile",
        json={
            "name": "Updated API Key",
            "credential_metadata": {
                "key_name": "X-API-Key",
                "location": "header",
                "value": "updated-secret",
            },
            "scopes": ["read", "write"],
        },
    )

    assert response.status_code == 200
    body = response.json()
    assert body["name"] == "Updated API Key"
    assert body["scopes"] == ["read", "write"]
    assert body["credential_metadata"]["value"] == "***"
    assert body["validation_status"] == "valid"

    stored = store.retrieve("update-profile")
    assert stored.name == "Updated API Key"
    assert stored.credential_metadata is not None
    assert getattr(stored.credential_metadata, "value") == "updated-secret"


def test_delete_profile_removes_it(
    auth_client: tuple[TestClient, InMemoryCredentialStore],
) -> None:
    client, store = auth_client
    create_response = client.post(
        "/api/v1/auth/profiles",
        json=api_key_profile_payload("delete-profile"),
    )
    assert create_response.status_code == 201

    response = client.delete("/api/v1/auth/profiles/delete-profile")

    assert response.status_code == 204
    assert not store.exists("delete-profile")


def test_duplicate_profile_id_returns_409(
    auth_client: tuple[TestClient, InMemoryCredentialStore],
) -> None:
    client, _ = auth_client
    payload = api_key_profile_payload("duplicate-profile")
    assert client.post("/api/v1/auth/profiles", json=payload).status_code == 201

    response = client.post("/api/v1/auth/profiles", json=payload)

    assert response.status_code == 409


@pytest.mark.parametrize(
    "method,path",
    [
        ("get", "/api/v1/auth/profiles/missing-profile"),
        ("put", "/api/v1/auth/profiles/missing-profile"),
        ("delete", "/api/v1/auth/profiles/missing-profile"),
    ],
)
def test_missing_profile_returns_404(
    auth_client: tuple[TestClient, InMemoryCredentialStore],
    method: str,
    path: str,
) -> None:
    client, _ = auth_client

    if method == "put":
        response = client.request(method, path, json={"name": "Missing"})
    else:
        response = client.request(method, path)

    assert response.status_code == 404
