"""Persisted scan history and dashboard metrics."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Response, status

from app.api.deps import get_persistence_service
from app.models.records import FindingRecord, RiskAssessmentRecord, ScanRecord
from app.services.persistence import PersistenceService


router = APIRouter(prefix="/scans", tags=["scans"])


def _risk_score(scan: ScanRecord) -> int:
    return max(
        (
            finding.risk_assessment.risk_score
            for finding in scan.findings
            if finding.risk_assessment is not None
        ),
        default=0,
    )


def _critical_count(scan: ScanRecord) -> int:
    return sum(finding.severity.lower() == "critical" for finding in scan.findings)


def _finding_payload(finding: FindingRecord) -> dict[str, Any]:
    assessment = finding.risk_assessment
    return {
        "id": finding.id,
        "vulnerability_type": finding.vulnerability_type,
        "severity": finding.severity,
        "endpoint": finding.endpoint,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "risk_assessment": _assessment_payload(assessment) if assessment is not None else None,
    }


def _assessment_payload(assessment: RiskAssessmentRecord) -> dict[str, Any]:
    return {
        "risk_score": assessment.risk_score,
        "risk_level": assessment.risk_level,
        "cloud_recommendations": [
            {
                "provider": recommendation.provider,
                "service_name": recommendation.service_name,
                "recommendation": recommendation.recommendation,
            }
            for recommendation in assessment.cloud_recommendations
        ],
        "advisories": [
            {
                "provider": advisory.provider,
                "recommendation": advisory.recommendation,
                "rationale": advisory.rationale,
                "implementation_guidance": advisory.implementation_guidance,
                "expected_security_benefit": advisory.expected_security_benefit,
            }
            for advisory in assessment.advisories
        ],
    }


def _scan_payload(scan: ScanRecord) -> dict[str, Any]:
    return {
        "id": scan.id,
        "target_api_name": scan.target_api_name,
        "target_api_type": scan.target_api_type,
        "scanned_at": scan.scanned_at.isoformat(),
        "total_findings": scan.total_findings,
        "critical_findings": _critical_count(scan),
        "max_risk_score": _risk_score(scan),
        "status": "Completed",
    }


@router.get("/summary")
def get_summary(
    persistence: Annotated[PersistenceService, Depends(get_persistence_service)],
) -> dict[str, Any]:
    """Return dashboard metrics derived solely from persisted scan records."""
    scans = persistence.list_scans()
    findings = [finding for scan in scans for finding in scan.findings]
    severity_breakdown = {
        label: sum(finding.severity.lower() == label.lower() for finding in findings)
        for label in ("Critical", "High", "Medium", "Low")
    }
    recent_findings = [
        {
            **_finding_payload(finding),
            "target_api_name": scan.target_api_name,
            "scan_id": scan.id,
            "scanned_at": scan.scanned_at.isoformat(),
        }
        for finding, scan in persistence.list_findings()
        if finding.severity.lower() in {"critical", "high"}
    ][:5]
    risk_trend = [
        {
            "day": scan.scanned_at.date().isoformat(),
            "score": _risk_score(scan),
        }
        for scan in reversed(scans)
    ]
    return {
        "apis_scanned": len(scans),
        "total_findings": sum(scan.total_findings for scan in scans),
        "critical_findings": severity_breakdown["Critical"],
        "average_risk_score": (
            round(sum(_risk_score(scan) for scan in scans) / len(scans))
            if scans
            else 0
        ),
        "severity_breakdown": severity_breakdown,
        "risk_trend": risk_trend,
        "recent_scans": [_scan_payload(scan) for scan in scans[:5]],
        "recent_findings": recent_findings,
    }


@router.get("")
def list_scans(
    persistence: Annotated[PersistenceService, Depends(get_persistence_service)],
) -> list[dict[str, Any]]:
    """List persisted scans newest first."""
    return [_scan_payload(scan) for scan in persistence.list_scans()]


@router.get("/{scan_id}")
def get_scan(
    scan_id: str,
    persistence: Annotated[PersistenceService, Depends(get_persistence_service)],
) -> dict[str, Any]:
    """Return a persisted scan with its full evidence and advisory hierarchy."""
    scan = persistence.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return {
        **_scan_payload(scan),
        "findings": [_finding_payload(finding) for finding in scan.findings],
    }


@router.delete("/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_scan(
    scan_id: str,
    persistence: Annotated[PersistenceService, Depends(get_persistence_service)],
) -> Response:
    """Delete one persisted scan and its related records."""
    if not persistence.delete_scan(scan_id):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
