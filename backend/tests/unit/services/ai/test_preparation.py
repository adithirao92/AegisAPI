"""Unit tests for server-side controlled BOLA test preparation."""

from __future__ import annotations

from dataclasses import dataclass

import pytest

from app.schemas.api_specification import DiscoveryCatalog, DiscoveryTarget, NormalizedEndpoint, ParameterDefinition
from app.services.ai.models import AttackPlan, BolaPlanningConstraints, PlanningResult
from app.services.ai.preparation import ControlledTestPreparationError, ControlledTestPreparationService
from app.services.ai.test_context import ControlledTestContextStore
from app.services.auth.auth_injector import AuthenticationInjector
from app.services.auth.credential_store import InMemoryCredentialStore
from app.services.auth.manager import AuthenticationManager
from app.services.discovery.session import DiscoverySessionStore


@dataclass
class StaticPlanner:
    plan_result: PlanningResult
    received_constraints: BolaPlanningConstraints | None = None

    def plan(self, endpoint: NormalizedEndpoint, constraints: BolaPlanningConstraints | None = None) -> PlanningResult:
        self.received_constraints = constraints
        return self.plan_result


def make_plan(test_value: str = "124") -> AttackPlan:
    return AttackPlan(
        attack_type="bola", endpoint="/users/{id}", method="GET", parameter_name="id",
        parameter_location="path", original_value="123", test_value=test_value,
        rationale="Test a bounded identifier.", evidence_required=True,
    )


def make_service(planner: StaticPlanner) -> tuple[ControlledTestPreparationService, DiscoverySessionStore, ControlledTestContextStore]:
    sessions = DiscoverySessionStore(60)
    contexts = ControlledTestContextStore(60)
    service = ControlledTestPreparationService(
        discovery_sessions=sessions,
        test_contexts=contexts,
        planner=planner,
        authentication_manager=AuthenticationManager(InMemoryCredentialStore()),
        authentication_injector=AuthenticationInjector(),
    )
    return service, sessions, contexts


def make_constraints() -> BolaPlanningConstraints:
    return BolaPlanningConstraints(
        parameter_name="id", parameter_location="path", original_value="123", candidate_test_values=["124"]
    )


def test_prepare_builds_a_trusted_path_request_and_stores_validated_plan() -> None:
    planner = StaticPlanner(PlanningResult(plans=[make_plan()]))
    preparation, sessions, contexts = make_service(planner)
    session_id = sessions.register(
        DiscoveryCatalog(
            items=[NormalizedEndpoint(id="users-get", endpoint_type="rest", path="/users/{id}", method="GET")],
            targets=[DiscoveryTarget(id="target-1", label="Test", base_url="https://api.example.test/v1")],
        )
    )

    response = preparation.prepare(
        discovery_id=session_id, endpoint_id="users-get", target_id="target-1", constraints=make_constraints()
    )
    stored = contexts.consume(str(response.context_id))

    assert str(stored.context.original_request.url) == "https://api.example.test/v1/users/123"
    assert stored.context.original_request.query_params == {}
    assert stored.attack_plan == make_plan()
    assert planner.received_constraints == make_constraints()
    assert response.authentication.required is False


def test_prepare_rejects_unapproved_target_and_plan_values_outside_constraints() -> None:
    planner = StaticPlanner(PlanningResult(plans=[make_plan(test_value="999")]))
    preparation, sessions, _ = make_service(planner)
    session_id = sessions.register(
        DiscoveryCatalog(
            items=[NormalizedEndpoint(id="users-get", endpoint_type="rest", path="/users/{id}", method="GET")],
            targets=[DiscoveryTarget(id="target-1", label="Test", base_url="https://api.example.test")],
        )
    )

    with pytest.raises(ControlledTestPreparationError, match="target"):
        preparation.prepare(discovery_id=session_id, endpoint_id="users-get", target_id="unknown", constraints=make_constraints())
    with pytest.raises(ControlledTestPreparationError, match="Generated plan"):
        preparation.prepare(discovery_id=session_id, endpoint_id="users-get", target_id="target-1", constraints=make_constraints())


def test_prepare_rejects_additional_path_parameters() -> None:
    preparation, sessions, _ = make_service(StaticPlanner(PlanningResult(plans=[make_plan()])))
    session_id = sessions.register(
        DiscoveryCatalog(
            items=[NormalizedEndpoint(id="orders-get", endpoint_type="rest", path="/users/{user_id}/orders/{id}", method="GET")],
            targets=[DiscoveryTarget(id="target-1", label="Test", base_url="https://api.example.test")],
        )
    )

    with pytest.raises(ControlledTestPreparationError, match="exactly one"):
        preparation.prepare(discovery_id=session_id, endpoint_id="orders-get", target_id="target-1", constraints=make_constraints())


def test_prepare_encodes_path_value_as_single_segment() -> None:
    plan = AttackPlan(
        attack_type="bola",
        endpoint="/users/{id}",
        method="GET",
        parameter_name="id",
        parameter_location="path",
        original_value="a/b",
        test_value="c/d",
        rationale="Encoded single segment.",
        evidence_required=True,
    )
    planner = StaticPlanner(PlanningResult(plans=[plan]))
    preparation, sessions, contexts = make_service(planner)
    session_id = sessions.register(
        DiscoveryCatalog(
            items=[NormalizedEndpoint(id="users-get", endpoint_type="rest", path="/users/{id}", method="GET")],
            targets=[DiscoveryTarget(id="target-1", label="Test", base_url="https://api.example.test/v1")],
        )
    )
    constraints = BolaPlanningConstraints(
        parameter_name="id", parameter_location="path", original_value="a/b", candidate_test_values=["c/d"]
    )

    response = preparation.prepare(
        discovery_id=session_id, endpoint_id="users-get", target_id="target-1", constraints=constraints
    )
    stored = contexts.consume(str(response.context_id))

    assert str(stored.context.original_request.url) == "https://api.example.test/v1/users/a%2Fb"
    assert "/users/a/b" not in str(stored.context.original_request.url)


def test_prepare_rejects_query_identifier_on_unresolved_path_template() -> None:
    query_plan = AttackPlan(
        attack_type="bola",
        endpoint="/users/{id}",
        method="GET",
        parameter_name="filter",
        parameter_location="query",
        original_value="123",
        test_value="124",
        rationale="Query identifier on templated path.",
        evidence_required=True,
    )
    preparation, sessions, _ = make_service(StaticPlanner(PlanningResult(plans=[query_plan])))
    session_id = sessions.register(
        DiscoveryCatalog(
            items=[
                NormalizedEndpoint(
                    id="users-templated",
                    endpoint_type="rest",
                    path="/users/{id}",
                    method="GET",
                    parameters=[ParameterDefinition(name="filter", location="query")],
                )
            ],
            targets=[DiscoveryTarget(id="target-1", label="Test", base_url="https://api.example.test")],
        )
    )
    constraints = BolaPlanningConstraints(
        parameter_name="filter", parameter_location="query", original_value="123", candidate_test_values=["124"]
    )

    with pytest.raises(ControlledTestPreparationError, match="unresolved path templates"):
        preparation.prepare(
            discovery_id=session_id, endpoint_id="users-templated", target_id="target-1", constraints=constraints
        )


def test_prepare_builds_query_identifier_request() -> None:
    query_plan = AttackPlan(
        attack_type="bola", endpoint="/users", method="GET", parameter_name="id", parameter_location="query",
        original_value="123", test_value="124", rationale="Test a bounded query identifier.", evidence_required=True,
    )
    preparation, sessions, contexts = make_service(StaticPlanner(PlanningResult(plans=[query_plan])))
    session_id = sessions.register(
        DiscoveryCatalog(
            items=[NormalizedEndpoint(
                id="users-query", endpoint_type="rest", path="/users", method="GET",
                parameters=[ParameterDefinition(name="id", location="query")],
            )],
            targets=[DiscoveryTarget(id="target-1", label="Test", base_url="https://api.example.test")],
        )
    )
    constraints = BolaPlanningConstraints(
        parameter_name="id", parameter_location="query", original_value="123", candidate_test_values=["124"]
    )

    response = preparation.prepare(
        discovery_id=session_id, endpoint_id="users-query", target_id="target-1", constraints=constraints
    )
    stored = contexts.consume(str(response.context_id))

    assert str(stored.context.original_request.url) == "https://api.example.test/users"
    assert stored.context.original_request.query_params == {"id": "123"}
