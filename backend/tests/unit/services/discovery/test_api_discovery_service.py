import json
from pathlib import Path

import pytest

from app.services.discovery.engine import APIDiscoveryService


@pytest.fixture
def service() -> APIDiscoveryService:
    return APIDiscoveryService()


def test_discovery_service_parses_openapi_json(tmp_path: Path, service: APIDiscoveryService) -> None:
    spec_path = tmp_path / "petstore.json"
    spec_path.write_text(
        '{"openapi":"3.0.3","paths":{"/pets":{"get":{"operationId":"listPets","responses":{"200":{"description":"ok"}}}}}}',
        encoding="utf-8",
    )

    catalog = service.discover([spec_path])

    assert len(catalog.endpoints) == 1
    assert catalog.endpoints[0].path == "/pets"
    assert catalog.endpoints[0].method == "GET"


def test_discovery_service_parses_openapi_yaml(tmp_path: Path, service: APIDiscoveryService) -> None:
    spec_path = tmp_path / "petstore.yaml"
    spec_path.write_text(
        "openapi: 3.0.3\npaths:\n  /pets:\n    get:\n      operationId: listPets\n      responses:\n        '200':\n          description: ok\n",
        encoding="utf-8",
    )

    catalog = service.discover([spec_path])

    assert len(catalog.endpoints) == 1
    assert catalog.endpoints[0].path == "/pets"
    assert catalog.endpoints[0].method == "GET"


def test_discovery_service_parses_graphql_sdl(tmp_path: Path, service: APIDiscoveryService) -> None:
    spec_path = tmp_path / "schema.graphql"
    spec_path.write_text("type Query { user(id: ID): User }\ntype User { id: ID }\n", encoding="utf-8")

    catalog = service.discover([spec_path])

    assert len(catalog.operations) == 1
    assert catalog.operations[0].name == "user"
    assert catalog.operations[0].operation_type == "query"


def test_discovery_service_parses_graphql_introspection(tmp_path: Path, service: APIDiscoveryService) -> None:
    spec_path = tmp_path / "schema.json"
    spec_path.write_text(
        '{"data":{"__schema":{"queryType":{"name":"Query"},"types":[{"name":"Query","kind":"OBJECT","fields":[{"name":"user","args":[],"type":{"name":"User","kind":"OBJECT"}}]},{"name":"User","kind":"OBJECT","fields":[{"name":"id","type":{"name":"ID","kind":"SCALAR"}}]}]}}}',
        encoding="utf-8",
    )

    catalog = service.discover([spec_path])

    assert len(catalog.operations) == 1
    assert catalog.operations[0].name == "user"
    assert catalog.operations[0].operation_type == "query"


def test_discovery_service_enriches_openapi_endpoints(tmp_path: Path, service: APIDiscoveryService) -> None:
    spec_path = tmp_path / "petstore.json"
    spec_path.write_text(
        '{"openapi":"3.0.3","paths":{"/pets":{"get":{"operationId":"listPets","security":[{"BearerAuth":[]}],"responses":{"200":{"description":"ok"}}}}}}',
        encoding="utf-8",
    )

    catalog = service.discover([spec_path])

    assert len(catalog.endpoints) == 1
    assert catalog.endpoints[0].enrichment.auth_required is True
    assert catalog.endpoints[0].enrichment.auth_type == "bearer"
    assert catalog.endpoints[0].enrichment.sensitivity in {"medium", "high"}


def test_discovery_service_enriches_graphql_operations(tmp_path: Path, service: APIDiscoveryService) -> None:
    spec_path = tmp_path / "schema.graphql"
    spec_path.write_text("type Query { login(username: String, password: String): User }\ntype User { id: ID }\n", encoding="utf-8")

    catalog = service.discover([spec_path])

    assert len(catalog.operations) == 1
    assert catalog.operations[0].enrichment.auth_required is True
    assert "auth_flow" in catalog.operations[0].enrichment.auth_hints
    assert catalog.operations[0].enrichment.sensitivity == "high"


def test_discovery_service_enriches_mixed_specifications(tmp_path: Path, service: APIDiscoveryService) -> None:
    openapi_path = tmp_path / "petstore.json"
    openapi_path.write_text(
        '{"openapi":"3.0.3","paths":{"/orders/{orderId}":{"post":{"operationId":"createOrder","security":[{"BearerAuth":[]}],"responses":{"200":{"description":"created"}}}}}}',
        encoding="utf-8",
    )
    graphql_path = tmp_path / "schema.graphql"
    graphql_path.write_text("type Query { order(id: ID): Order }\ntype Order { id: ID }\n", encoding="utf-8")

    catalog = service.discover([openapi_path, graphql_path])

    assert len(catalog.items) == 2
    assert any(item.enrichment.resource_group == "orders" for item in catalog.items)
    assert any(item.enrichment.auth_required for item in catalog.items)


def test_discovery_service_propagates_auth_and_sensitivity_metadata(tmp_path: Path, service: APIDiscoveryService) -> None:
    spec_path = tmp_path / "petstore.yaml"
    spec_path.write_text(
        "openapi: 3.0.3\npaths:\n  /admin/users:\n    get:\n      operationId: listAdminUsers\n      security:\n        - BearerAuth: []\n      responses:\n        '200':\n          description: ok\n",
        encoding="utf-8",
    )

    catalog = service.discover([spec_path])

    assert len(catalog.endpoints) == 1
    assert catalog.endpoints[0].enrichment.resource_group == "admin"
    assert catalog.endpoints[0].enrichment.auth_required is True
    assert catalog.endpoints[0].enrichment.sensitivity == "high"


def test_discovery_service_rejects_invalid_or_unsupported_files(tmp_path: Path, service: APIDiscoveryService) -> None:
    spec_path = tmp_path / "unsupported.txt"
    spec_path.write_text("not a spec", encoding="utf-8")

    with pytest.raises(ValueError):
        service.discover([spec_path])


def test_discovery_service_exposes_only_allowlisted_openapi_targets(tmp_path: Path) -> None:
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "servers": [
                    {"url": "https://api.example.test/v1", "description": "Approved"},
                    {"url": "https://unapproved.example.test"},
                ],
                "paths": {"/users/{id}": {"get": {"responses": {"200": {"description": "ok"}}}}},
            }
        ),
        encoding="utf-8",
    )

    catalog = APIDiscoveryService(["https://api.example.test/v1"]).discover([spec_path])

    assert [(target.label, target.base_url) for target in catalog.targets] == [
        ("Approved", "https://api.example.test/v1")
    ]


def _write_spec_with_servers(tmp_path: Path, servers: list[object]) -> Path:
    spec_path = tmp_path / "openapi.json"
    spec_path.write_text(
        json.dumps(
            {
                "openapi": "3.0.0",
                "servers": servers,
                "paths": {"/users/{id}": {"get": {"responses": {"200": {"description": "ok"}}}}},
            }
        ),
        encoding="utf-8",
    )
    return spec_path


def test_discovery_service_excludes_all_targets_when_allowlist_is_empty(tmp_path: Path) -> None:
    spec_path = _write_spec_with_servers(
        tmp_path,
        [{"url": "https://api.example.test/v1", "description": "Approved"}],
    )

    catalog = APIDiscoveryService([]).discover([spec_path])

    assert catalog.targets == []


def test_discovery_service_excludes_file_scheme_url(tmp_path: Path) -> None:
    spec_path = _write_spec_with_servers(
        tmp_path,
        [{"url": "file:///etc/passwd", "description": "File scheme"}],
    )

    catalog = APIDiscoveryService(["https://api.example.test/v1"]).discover([spec_path])

    assert catalog.targets == []


def test_discovery_service_excludes_url_with_credentials(tmp_path: Path) -> None:
    spec_path = _write_spec_with_servers(
        tmp_path,
        [{"url": "https://user:pass@api.example.test/v1", "description": "Credentials"}],
    )

    catalog = APIDiscoveryService(["https://api.example.test/v1"]).discover([spec_path])

    assert catalog.targets == []


def test_discovery_service_excludes_url_with_query_string(tmp_path: Path) -> None:
    spec_path = _write_spec_with_servers(
        tmp_path,
        [{"url": "https://api.example.test/v1?token=abc", "description": "Query string"}],
    )

    catalog = APIDiscoveryService(["https://api.example.test/v1"]).discover([spec_path])

    assert catalog.targets == []


def test_discovery_service_excludes_url_with_fragment(tmp_path: Path) -> None:
    spec_path = _write_spec_with_servers(
        tmp_path,
        [{"url": "https://api.example.test/v1#section", "description": "Fragment"}],
    )

    catalog = APIDiscoveryService(["https://api.example.test/v1"]).discover([spec_path])

    assert catalog.targets == []


def test_discovery_service_excludes_malformed_port(tmp_path: Path) -> None:
    spec_path = _write_spec_with_servers(
        tmp_path,
        [{"url": "https://api.example.test:notaport/v1", "description": "Bad port"}],
    )

    catalog = APIDiscoveryService(["https://api.example.test/v1"]).discover([spec_path])

    assert catalog.targets == []


def test_discovery_service_excludes_lookalike_hostname(tmp_path: Path) -> None:
    spec_path = _write_spec_with_servers(
        tmp_path,
        [{"url": "https://api.example.test.evil.example/v1", "description": "Lookalike"}],
    )

    catalog = APIDiscoveryService(["https://api.example.test/v1"]).discover([spec_path])

    assert catalog.targets == []


def test_discovery_service_retains_approved_https_target_with_base_path(tmp_path: Path) -> None:
    spec_path = _write_spec_with_servers(
        tmp_path,
        [{"url": "https://api.example.test/v1", "description": "Approved"}],
    )

    catalog = APIDiscoveryService(["https://api.example.test/v1"]).discover([spec_path])

    assert [(target.label, target.base_url) for target in catalog.targets] == [
        ("Approved", "https://api.example.test/v1")
    ]


def test_discovery_service_retains_correct_description_with_non_mapping_server_entry(tmp_path: Path) -> None:
    spec_path = _write_spec_with_servers(
        tmp_path,
        ["not a mapping entry", {"url": "https://api.example.test/v1", "description": "Approved"}],
    )

    catalog = APIDiscoveryService(["https://api.example.test/v1"]).discover([spec_path])

    assert [(target.label, target.base_url) for target in catalog.targets] == [
        ("Approved", "https://api.example.test/v1")
    ]
