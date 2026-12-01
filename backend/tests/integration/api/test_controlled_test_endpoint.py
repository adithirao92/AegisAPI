"""Integration coverage for the bounded Phase 11.6 AI test routes."""

from __future__ import annotations

from dataclasses import dataclass, field

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_controlled_test_context_store, get_controlled_test_preparation_service
from app.api.v1.routes.ai import get_controlled_test_executor
from app.main import app
from app.schemas.ai_execution import AuthenticationReadiness, PrepareControlledTestResponse
from app.schemas.api_specification import (
    DiscoveryCatalog,
    DiscoveryTarget,
    EndpointEnrichmentMetadata,
    NormalizedEndpoint,
)
from app.schemas.auth import ApiKeyCredentialMetadata, AuthenticationProfile, AuthenticationType
from app.services.ai.preparation import ControlledTestPreparationError, ControlledTestPreparationService
from app.services.ai.execution import AttackExecutionEvidence, ControlledTestExecutionResult
from app.services.ai.models import AttackPlan, BolaPlanningConstraints, PlanningResult
from app.services.ai.test_context import ControlledTestContext, ControlledTestContextStore
from app.services.auth.auth_injector import AuthenticationInjector
from app.services.auth.credential_store import InMemoryCredentialStore
from app.services.auth.manager import AuthenticationManager
from app.services.discovery.session import DiscoverySessionStore
from app.services.execution.models import ExecutionRequest, ExecutionResponse, ExecutionStatus


def make_plan() -> AttackPlan:
    return AttackPlan(
        attack_type="bola", endpoint="/users/{id}", method="GET", parameter_name="id",
        parameter_location="path", original_value="123", test_value="124",
        rationale="Test the constrained identifier.", evidence_required=True,
    )


def make_context() -> ControlledTestContext:
    return ControlledTestContext(
        endpoint=NormalizedEndpoint(id="users-get", endpoint_type="rest", path="/users/{id}", method="GET"),
        original_request=ExecutionRequest(
            endpoint_id="users-get", method="GET", url="https://api.example.test/users/123"
        ),
    )


@dataclass
class FakePreparationService:
    response: PrepareControlledTestResponse
    calls: list[dict[str, object]] = field(default_factory=list)
    error: ControlledTestPreparationError | None = None

    def prepare(self, **kwargs: object) -> PrepareControlledTestResponse:
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.response


@dataclass
class FakeControlledTestExecutor:
    calls: list[dict[str, object]] = field(default_factory=list)

    def execute(self, **kwargs: object) -> ControlledTestExecutionResult:
        self.calls.append(kwargs)
        plan = kwargs["attack_plan"]
        request = kwargs["original_request"]
        assert isinstance(plan, AttackPlan)
        assert isinstance(request, ExecutionRequest)
        response = ExecutionResponse(status=ExecutionStatus.SUCCESS, status_code=200, response_body={"id": "124"})
        return ControlledTestExecutionResult(
            attack_plan=plan,
            execution_request=request,
            execution_response=response,
            execution_status=response.status,
            evidence=AttackExecutionEvidence(
                original_value="123", test_value="124", modified_response_status=200,
                modified_response_body={"id": "124"}, indicators=["http_response_captured"],
            ),
        )


@dataclass
class StaticPlanner:
    plan_result: PlanningResult

    def plan(
        self,
        endpoint: NormalizedEndpoint,
        constraints: BolaPlanningConstraints | None = None,
    ) -> PlanningResult:
        return self.plan_result


@pytest.fixture
def client_setup() -> tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor]:
    contexts = ControlledTestContextStore(60)
    preparation = FakePreparationService(
        PrepareControlledTestResponse(
            context_id="00000000-0000-0000-0000-000000000001",
            attack_plan=make_plan(),
            authentication=AuthenticationReadiness(required=False, status="valid"),
        )
    )
    executor = FakeControlledTestExecutor()
    app.dependency_overrides[get_controlled_test_context_store] = lambda: contexts
    app.dependency_overrides[get_controlled_test_preparation_service] = lambda: preparation
    app.dependency_overrides[get_controlled_test_executor] = lambda: executor
    try:
        yield TestClient(app), contexts, preparation, executor
    finally:
        app.dependency_overrides.clear()


def test_prepare_endpoint_returns_server_generated_review_data(
    client_setup: tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor],
) -> None:
    client, _, preparation, _ = client_setup
    response = client.post(
        "/api/v1/ai/prepare-test",
        json={
            "discovery_id": "00000000-0000-0000-0000-000000000010",
            "endpoint_id": "users-get",
            "target_id": "target-1",
            "bola_values": {
                "parameter_name": "id", "parameter_location": "path", "original_value": "123",
                "candidate_test_values": ["124"],
            },
        },
    )

    assert response.status_code == 200
    assert response.json()["attack_plan"]["test_value"] == "124"
    assert response.json()["authentication"] == {"required": False, "status": "valid", "profile_id": None}
    assert len(preparation.calls) == 1


def test_execution_accepts_only_context_id_and_consumes_stored_plan(
    client_setup: tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor],
) -> None:
    client, contexts, _, executor = client_setup
    context_id = contexts.register(make_context(), make_plan())

    response = client.post("/api/v1/ai/test", json={"context_id": context_id})

    assert response.status_code == 200
    assert response.json()["execution_status"] == "success"
    assert "execution_request" not in response.json()
    assert "finding" not in response.json()
    assert "confirmed" not in response.json()
    assert len(executor.calls) == 1
    assert executor.calls[0]["attack_plan"] == make_plan()
    assert client.post("/api/v1/ai/test", json={"context_id": context_id}).status_code == 404


def test_execution_rejects_browser_supplied_attack_plan(
    client_setup: tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor],
) -> None:
    client, contexts, _, _ = client_setup
    context_id = contexts.register(make_context(), make_plan())

    response = client.post(
        "/api/v1/ai/test",
        json={"context_id": context_id, "attack_plan": make_plan().model_dump()},
    )

    assert response.status_code == 422


def _prepare_payload() -> dict[str, object]:
    return {
        "discovery_id": "00000000-0000-0000-0000-000000000010",
        "endpoint_id": "users-get",
        "target_id": "target-1",
        "bola_values": {
            "parameter_name": "id",
            "parameter_location": "path",
            "original_value": "123",
            "candidate_test_values": ["124"],
        },
    }


def _explicit_auth_preparation(
    client_setup: tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor],
) -> tuple[TestClient, ControlledTestContextStore, dict[str, object]]:
    client, _, _, _ = client_setup
    sessions = DiscoverySessionStore(60)
    contexts = ControlledTestContextStore(60)
    endpoint = NormalizedEndpoint(
        id="users-get",
        endpoint_type="rest",
        path="/users/{id}",
        method="GET",
        enrichment=EndpointEnrichmentMetadata(auth_required=False),
    )
    discovery_id = sessions.register(
        DiscoveryCatalog(
            items=[endpoint],
            targets=[DiscoveryTarget(id="target-1", label="Test", base_url="https://api.example.test")],
        )
    )
    credentials = InMemoryCredentialStore()
    credentials.store(
        AuthenticationProfile(
            id="alice-101",
            name="Alice",
            auth_type=AuthenticationType.API_KEY,
            credential_metadata=ApiKeyCredentialMetadata(
                key_name="X-User-Id", value="101", location="header"
            ),
        )
    )
    credentials.store(
        AuthenticationProfile(
            id="bob-202",
            name="Bob",
            auth_type=AuthenticationType.API_KEY,
            credential_metadata=ApiKeyCredentialMetadata(
                key_name="X-User-Id", value="202", location="header"
            ),
        )
    )
    preparation = ControlledTestPreparationService(
        discovery_sessions=sessions,
        test_contexts=contexts,
        planner=StaticPlanner(PlanningResult(plans=[make_plan()])),
        authentication_manager=AuthenticationManager(credentials),
        authentication_injector=AuthenticationInjector(),
    )
    app.dependency_overrides[get_controlled_test_preparation_service] = lambda: preparation
    payload = _prepare_payload()
    payload["discovery_id"] = discovery_id
    return client, contexts, payload


def test_prepare_uses_explicit_profile_for_unauthenticated_endpoint(
    client_setup: tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor],
) -> None:
    client, contexts, payload = _explicit_auth_preparation(client_setup)
    payload["auth_profile_id"] = "bob-202"

    response = client.post("/api/v1/ai/prepare-test", json=payload)

    assert response.status_code == 200
    assert response.json()["authentication"] == {
        "required": True,
        "status": "valid",
        "profile_id": "bob-202",
    }
    prepared = contexts.consume(response.json()["context_id"])
    assert prepared.context.auth_data is not None
    assert prepared.context.auth_data.headers == {"X-User-Id": "202"}


def test_prepare_nonexistent_explicit_profile_returns_409(
    client_setup: tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor],
) -> None:
    client, _, payload = _explicit_auth_preparation(client_setup)
    payload["auth_profile_id"] = "not-found"

    response = client.post("/api/v1/ai/prepare-test", json=payload)

    assert response.status_code == 409


def test_prepare_unknown_discovery_id_returns_404(
    client_setup: tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor],
) -> None:
    client, _, preparation, _ = client_setup
    preparation.error = ControlledTestPreparationError(
        "Discovery session was not found or has expired.", 404
    )

    response = client.post("/api/v1/ai/prepare-test", json=_prepare_payload())

    assert response.status_code == 404


def test_prepare_auth_not_ready_returns_409(
    client_setup: tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor],
) -> None:
    client, _, preparation, _ = client_setup
    preparation.error = ControlledTestPreparationError(
        "Authentication is not ready for the selected endpoint.", 409
    )

    response = client.post("/api/v1/ai/prepare-test", json=_prepare_payload())

    assert response.status_code == 409


def test_discovery_response_includes_discovery_id(
    client_setup: tuple[TestClient, ControlledTestContextStore, FakePreparationService, FakeControlledTestExecutor],
) -> None:
    client, _, _, _ = client_setup

    response = client.post(
        "/api/v1/discovery",
        json={
            "content": '{"openapi":"3.0.3","paths":{"/users/{id}":{"get":{"responses":{"200":{"description":"ok"}}}}}}',
            "filename": "spec.json",
        },
    )

    assert response.status_code == 200
    assert response.json()["discovery_id"] is not None
