"""Structured reports and downloadable deliverables for persisted scans."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Response, status

from app.api.deps import get_persistence_service
from app.models.records import FindingRecord, RiskAssessmentRecord, ScanRecord
from app.services.persistence import PersistenceService


router = APIRouter(prefix="/reports", tags=["reports"])

_DISCLAIMER = (
    "Controlled test evidence records captured HTTP responses for manual review and does not "
    "constitute an automated vulnerability verdict."
)
_CONTROLLED_TEST_NOTICE = "TEST EVIDENCE — NOT A VULNERABILITY VERDICT"


def _assessment_payload(assessment: RiskAssessmentRecord | None) -> dict[str, Any] | None:
    if assessment is None:
        return None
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


def _finding_payload(finding: FindingRecord) -> dict[str, Any]:
    return {
        "vulnerability_type": finding.vulnerability_type,
        "severity": finding.severity,
        "endpoint": finding.endpoint,
        "evidence": finding.evidence,
        "remediation": finding.remediation,
        "risk_assessment": _assessment_payload(finding.risk_assessment),
    }


def _build_report_payload(scan: ScanRecord) -> dict[str, Any]:
    """Format a persisted scan and its evidence as a structured security report."""
    assessments = [
        finding.risk_assessment
        for finding in scan.findings
        if finding.risk_assessment is not None
    ]
    return {
        "scan_id": scan.id,
        "target_api_name": scan.target_api_name,
        "target_api_type": scan.target_api_type,
        "scanned_at": scan.scanned_at.isoformat(),
        "generated_at": datetime.now(UTC).isoformat(),
        "disclaimer": _DISCLAIMER,
        "summary": {
            "total_findings": scan.total_findings,
            "recorded_items": len(scan.findings),
            "max_risk_score": max(
                (assessment.risk_score for assessment in assessments),
                default=0,
            ),
            "critical_findings": sum(
                finding.severity.lower() == "critical" for finding in scan.findings
            ),
            "advisory_count": sum(len(assessment.advisories) for assessment in assessments),
        },
        "findings": [_finding_payload(finding) for finding in scan.findings],
    }


def _markdown_report(report: dict[str, Any]) -> str:
    summary = report["summary"]
    lines = [
        f"# Security report: {report['target_api_name']}",
        "",
        f"- **Scan ID:** `{report['scan_id']}`",
        f"- **API type:** {report['target_api_type']}",
        f"- **Scanned at:** {report['scanned_at']}",
        f"- **Generated at:** {report['generated_at']}",
        "",
        f"> {report['disclaimer']}",
        "",
        "## Summary",
        "",
        f"- Findings: {summary['total_findings']}",
        f"- Recorded items: {summary['recorded_items']}",
        f"- Maximum risk score: {summary['max_risk_score']}",
        f"- Critical findings: {summary['critical_findings']}",
        f"- Advisories: {summary['advisory_count']}",
    ]
    for index, finding in enumerate(report["findings"], start=1):
        lines.extend(
            [
                "",
                f"## {index}. {finding['vulnerability_type']}",
                "",
                f"- **Severity:** {finding['severity']}",
                f"- **Endpoint:** `{finding['endpoint']}`",
                f"- **Remediation:** {finding['remediation']}",
            ]
        )
        if finding["vulnerability_type"] == "Controlled BOLA Test Evidence":
            lines.extend(["", f"> **{_CONTROLLED_TEST_NOTICE}**"])
        lines.extend(
            [
                "",
                "### Captured evidence",
                "",
                "```json",
                json.dumps(finding["evidence"], indent=2, ensure_ascii=False),
                "```",
            ]
        )
        assessment = finding["risk_assessment"]
        if assessment is not None:
            lines.extend(
                [
                    "",
                    "### Risk assessment",
                    "",
                    f"- **Risk:** {assessment['risk_level']} ({assessment['risk_score']}/100)",
                ]
            )
            if assessment["cloud_recommendations"]:
                lines.extend(["", "### Cloud recommendations", ""])
                lines.extend(
                    f"- **{item['provider']} / {item['service_name']}:** {item['recommendation']}"
                    for item in assessment["cloud_recommendations"]
                )
            if assessment["advisories"]:
                lines.extend(["", "### Advisories", ""])
                lines.extend(
                    f"- **{item['provider']}:** {item['recommendation']} "
                    f"Rationale: {item['rationale']} "
                    f"Implementation: {item['implementation_guidance']} "
                    f"Benefit: {item['expected_security_benefit']}"
                    for item in assessment["advisories"]
                )
    return "\n".join(lines) + "\n"


@router.get("/{scan_id}")
def get_report(
    scan_id: str,
    persistence: Annotated[PersistenceService, Depends(get_persistence_service)],
) -> dict[str, Any]:
    """Return a structured report for one persisted scan."""
    scan = persistence.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    return _build_report_payload(scan)


@router.get("/{scan_id}/download")
def download_report(
    scan_id: str,
    persistence: Annotated[PersistenceService, Depends(get_persistence_service)],
    format: Literal["json", "markdown"] = "json",
) -> Response:
    """Download a JSON or Markdown report for one persisted scan."""
    scan = persistence.get_scan(scan_id)
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")
    report = _build_report_payload(scan)
    extension = "md" if format == "markdown" else "json"
    content = (
        _markdown_report(report)
        if format == "markdown"
        else json.dumps(report, indent=2, ensure_ascii=False)
    )
    media_type = "text/markdown; charset=utf-8" if format == "markdown" else "application/json"
    return Response(
        content=content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'attachment; filename="aegisapi-report-{scan_id}.{extension}"'
        },
    )
