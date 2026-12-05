from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session, sessionmaker

from app.api.deps import get_persistence_service
from app.db.database import create_database_engine, create_session_factory, initialize_database
from app.main import app
from app.models.records import (
    AdvisoryRecord,
    CloudRecommendationRecord,
    FindingRecord,
    RiskAssessmentRecord,
    ScanRecord,
)
from app.services.persistence import PersistenceService


@pytest.fixture
def report_api() -> Iterator[tuple[TestClient, str]]:
    engine = create_database_engine("sqlite+pysqlite:///:memory:")
    initialize_database(engine)
    session_factory: sessionmaker[Session] = create_session_factory(engine)
    persistence = PersistenceService(session_factory)

    scan = ScanRecord(target_api_name="api.example.test", target_api_type="REST", total_findings=1)
    controlled_finding = FindingRecord(
        vulnerability_type="Controlled BOLA Test Evidence",
        severity="info",
        endpoint="/users/{id}",
        evidence={"captured_status": 200, "response": {"id": "124"}},
        remediation="Review captured test evidence manually.",
        risk_assessment=RiskAssessmentRecord(risk_score=0, risk_level="informational"),
    )
    confirmed_finding = FindingRecord(
        vulnerability_type="Broken Access Control",
        severity="critical",
        endpoint="/admin/users",
        evidence={"status_code": 200},
        remediation="Enforce authorization checks.",
        risk_assessment=RiskAssessmentRecord(
            risk_score=90,
            risk_level="critical",
            cloud_recommendations=[
                CloudRecommendationRecord(
                    provider="aws",
                    service_name="WAF",
                    recommendation="Apply an authorization control.",
                )
            ],
            advisories=[
                AdvisoryRecord(
                    provider="aws",
                    recommendation="Restrict access to the endpoint.",
                    rationale="The endpoint exposes privileged data.",
                    implementation_guidance="Require an authorized role.",
                    expected_security_benefit="Reduce unauthorized access.",
                )
            ],
        ),
    )
    scan.findings.extend([controlled_finding, confirmed_finding])
    with session_factory() as session:
        session.add(scan)
        session.commit()
        scan_id = scan.id

    app.dependency_overrides[get_persistence_service] = lambda: persistence
    try:
        with TestClient(app) as client:
            yield client, scan_id
    finally:
        app.dependency_overrides.clear()
        engine.dispose()


def test_get_report_contains_persisted_findings_and_preserves_controlled_test_safeguard(
    report_api: tuple[TestClient, str],
) -> None:
    client, scan_id = report_api

    response = client.get(f"/api/v1/reports/{scan_id}")

    assert response.status_code == 200
    report = response.json()
    assert report["scan_id"] == scan_id
    assert report["target_api_name"] == "api.example.test"
    assert report["disclaimer"] == (
        "Controlled test evidence records captured HTTP responses for manual review and does not "
        "constitute an automated vulnerability verdict."
    )
    assert report["summary"] == {
        "total_findings": 1,
        "recorded_items": 2,
        "max_risk_score": 90,
        "critical_findings": 1,
        "advisory_count": 1,
    }
    assert report["findings"][0]["vulnerability_type"] == "Controlled BOLA Test Evidence"
    assert report["findings"][0]["risk_assessment"]["risk_level"] == "informational"
    assert (
        report["findings"][1]["risk_assessment"]["cloud_recommendations"][0]["service_name"]
        == "WAF"
    )
    assert report["findings"][1]["risk_assessment"]["advisories"][0]["provider"] == "aws"
    assert report["generated_at"].endswith("+00:00")


def test_download_report_json(
    report_api: tuple[TestClient, str],
) -> None:
    client, scan_id = report_api

    response = client.get(f"/api/v1/reports/{scan_id}/download?format=json")

    assert response.status_code == 200
    assert response.headers["content-type"] == "application/json"
    assert response.headers["content-disposition"] == (
        f'attachment; filename="aegisapi-report-{scan_id}.json"'
    )
    assert response.json()["findings"][0]["evidence"]["captured_status"] == 200


def test_download_report_markdown_includes_controlled_test_safeguard(
    report_api: tuple[TestClient, str],
) -> None:
    client, scan_id = report_api

    response = client.get(f"/api/v1/reports/{scan_id}/download?format=markdown")

    assert response.status_code == 200
    assert response.headers["content-type"] == "text/markdown; charset=utf-8"
    assert response.headers["content-disposition"] == (
        f'attachment; filename="aegisapi-report-{scan_id}.md"'
    )
    assert "TEST EVIDENCE — NOT A VULNERABILITY VERDICT" in response.text
    assert '"captured_status": 200' in response.text
    assert "WAF" in response.text


@pytest.mark.parametrize(
    "path",
    ["/api/v1/reports/unknown", "/api/v1/reports/unknown/download?format=json"],
)
def test_report_routes_return_404_for_unknown_scan(
    path: str,
    report_api: tuple[TestClient, str],
) -> None:
    client, _ = report_api

    response = client.get(path)

    assert response.status_code == 404
