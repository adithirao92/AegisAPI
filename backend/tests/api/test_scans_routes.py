from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import get_controlled_test_context_store, get_persistence_service
from app.api.v1.routes.ai import get_controlled_test_executor
from app.db.database import create_database_engine, create_session_factory, initialize_database
from app.main import app
from app.schemas.api_specification import NormalizedEndpoint
from app.services.ai.execution import AttackExecutionEvidence, ControlledTestExecutionResult
from app.services.ai.models import AttackPlan
from app.services.ai.test_context import ControlledTestContext, ControlledTestContextStore
from app.services.execution.models import ExecutionRequest, ExecutionResponse, ExecutionStatus
from app.services.persistence import PersistenceService


def _plan() -> AttackPlan:
    return AttackPlan(
        attack_type="bola",
        endpoint="/users/{id}",
        method="GET",
        parameter_name="id",
        parameter_location="path",
        original_value="123",
        test_value="124",
        rationale="Capture one controlled response for manual review.",
        evidence_required=True,
    )


@dataclass
class ControlledTestExecutorStub:
    def execute(self, **kwargs: object) -> ControlledTestExecutionResult:
        plan = kwargs["attack_plan"]
        request = kwargs["original_request"]
        assert isinstance(plan, AttackPlan)
        assert isinstance(request, ExecutionRequest)
        response = ExecutionResponse(
            status=ExecutionStatus.SUCCESS,
            status_code=200,
            response_body={"id": "124"},
        )
        return ControlledTestExecutionResult(
            attack_plan=plan,
            execution_request=request,
            execution_response=response,
            execution_status=response.status,
            evidence=AttackExecutionEvidence(
                original_value="123",
                test_value="124",
                modified_response_status=200,
                modified_response_body={"id": "124"},
                indicators=["http_response_captured"],
            ),
        )


@pytest.fixture
def api_setup() -> Iterator[tuple[TestClient, PersistenceService, ControlledTestContextStore]]:
    engine = create_database_engine("sqlite+pysqlite:///:memory:")
    initialize_database(engine)
    session_factory: sessionmaker[Session] = create_session_factory(engine)
    persistence = PersistenceService(session_factory)
    contexts = ControlledTestContextStore(60)
    app.dependency_overrides[get_persistence_service] = lambda: persistence
    app.dependency_overrides[get_controlled_test_context_store] = lambda: contexts
    app.dependency_overrides[get_controlled_test_executor] = lambda: ControlledTestExecutorStub()
    try:
        with TestClient(app) as client:
            yield client, persistence, contexts
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_controlled_test_persists_informational_evidence_and_scan_routes(
    api_setup: tuple[TestClient, PersistenceService, ControlledTestContextStore],
) -> None:
    client, persistence, contexts = api_setup
    endpoint = NormalizedEndpoint(
        id="users-get",
        endpoint_type="rest",
        path="/users/{id}",
        method="GET",
    )
    original_request = ExecutionRequest(
        endpoint_id="users-get",
        method="GET",
        url="https://api.example.test/users/123",
    )
    context_id = contexts.register(
        ControlledTestContext(endpoint=endpoint, original_request=original_request),
        _plan(),
    )

    execution_response = client.post("/api/v1/ai/test", json={"context_id": context_id})

    assert execution_response.status_code == 200
    records = persistence.list_scans()
    assert len(records) == 1
    saved = records[0]
    assert saved.target_api_name == "api.example.test"
    assert saved.target_api_type == "REST"
    assert saved.total_findings == 0
    assert len(saved.findings) == 1
    assert saved.findings[0].vulnerability_type == "Controlled BOLA Test Evidence"
    assert saved.findings[0].severity == "info"
    assert saved.findings[0].risk_assessment is not None
    assert saved.findings[0].risk_assessment.risk_score == 0
    assert saved.findings[0].risk_assessment.risk_level == "informational"

    summary_response = client.get("/api/v1/scans/summary")
    assert summary_response.status_code == 200
    summary = summary_response.json()
    assert summary["apis_scanned"] == 1
    assert summary["total_findings"] == 0
    assert summary["critical_findings"] == 0
    assert summary["average_risk_score"] == 0
    assert summary["severity_breakdown"] == {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    assert summary["recent_scans"][0]["id"] == saved.id

    list_response = client.get("/api/v1/scans")
    assert list_response.status_code == 200
    assert list_response.json()[0]["status"] == "Completed"
    assert list_response.json()[0]["max_risk_score"] == 0

    detail_response = client.get(f"/api/v1/scans/{saved.id}")
    assert detail_response.status_code == 200
    detail = detail_response.json()
    assert detail["findings"][0]["evidence"]["evidence"]["test_value"] == "124"
    assert detail["findings"][0]["risk_assessment"]["risk_level"] == "informational"

    findings_response = client.get("/api/v1/findings")
    assert findings_response.status_code == 200
    assert findings_response.json()[0]["severity"] == "info"
    assert client.get("/api/v1/findings", params={"severity": "INFO"}).json()[0]["id"] == (
        detail["findings"][0]["id"]
    )
    assert client.get("/api/v1/findings", params={"severity": "critical"}).json() == []

    assert client.delete(f"/api/v1/scans/{saved.id}").status_code == 204
    assert client.get(f"/api/v1/scans/{saved.id}").status_code == 404
    assert client.delete(f"/api/v1/scans/{saved.id}").status_code == 404


def test_scan_summary_is_empty_when_no_scans_exist(
    api_setup: tuple[TestClient, PersistenceService, ControlledTestContextStore],
) -> None:
    client, _, _ = api_setup

    response = client.get("/api/v1/scans/summary")

    assert response.status_code == 200
    assert response.json() == {
        "apis_scanned": 0,
        "total_findings": 0,
        "critical_findings": 0,
        "average_risk_score": 0,
        "severity_breakdown": {"Critical": 0, "High": 0, "Medium": 0, "Low": 0},
        "risk_trend": [],
        "recent_scans": [],
        "recent_findings": [],
    }
