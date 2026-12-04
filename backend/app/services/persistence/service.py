"""Persist existing security-analysis outputs without changing analysis logic."""

from __future__ import annotations

from collections.abc import Sequence
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload, sessionmaker

from app.models.records import (
    AdvisoryRecord,
    CloudRecommendationRecord,
    FindingRecord,
    RiskAssessmentRecord,
    ScanRecord,
)
from app.schemas.advisory import CloudSecurityAdvisory
from app.services.ai.execution import ControlledTestExecutionResult


class PersistenceService:
    """Store and retrieve completed advisory-wrapped scan analysis."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._session_factory = session_factory

    def save_scan(
        self,
        target_api_name: str,
        target_api_type: str,
        advisories: Sequence[CloudSecurityAdvisory],
    ) -> ScanRecord:
        """Persist one scan and its complete finding-to-advisory hierarchy."""
        with self._session_factory() as session:
            scan = ScanRecord(
                target_api_name=target_api_name,
                target_api_type=target_api_type,
                total_findings=len(advisories),
            )
            for advisory in advisories:
                self._append_hierarchy(scan, advisory)
            session.add(scan)
            session.commit()
            return scan

    def record_controlled_test(
        self,
        target_url: str,
        result: ControlledTestExecutionResult,
    ) -> ScanRecord:
        """Persist controlled execution as informational evidence, never as a verdict."""
        target = urlsplit(target_url)
        scan = ScanRecord(
            target_api_name=target.hostname or target.netloc or target_url,
            target_api_type="REST",
            total_findings=0,
        )
        finding = FindingRecord(
            vulnerability_type="Controlled BOLA Test Evidence",
            severity="info",
            endpoint=result.attack_plan.endpoint,
            evidence={
                "attack_plan": result.attack_plan.model_dump(mode="json"),
                "execution_status": result.execution_status.value,
                "execution_response": result.execution_response.model_dump(mode="json"),
                "evidence": result.evidence.model_dump(mode="json"),
            },
            remediation=(
                "Review captured test evidence manually; controlled test execution "
                "does not issue an automated vulnerability verdict."
            ),
        )
        finding.risk_assessment = RiskAssessmentRecord(risk_score=0, risk_level="informational")
        scan.findings.append(finding)
        with self._session_factory() as session:
            session.add(scan)
            session.commit()
            return scan

    def get_scan(self, scan_id: str) -> ScanRecord | None:
        """Retrieve one scan with all persistence relationships loaded."""
        with self._session_factory() as session:
            return session.scalar(self._query().where(ScanRecord.id == scan_id))

    def list_scans(self) -> list[ScanRecord]:
        """List persisted scans newest first."""
        with self._session_factory() as session:
            return list(session.scalars(self._query().order_by(ScanRecord.scanned_at.desc())))

    def list_findings(
        self,
        severity: str | None = None,
    ) -> list[tuple[FindingRecord, ScanRecord]]:
        """List persisted findings newest first, optionally filtering by severity."""
        query = (
            select(FindingRecord, ScanRecord)
            .join(ScanRecord, FindingRecord.scan_id == ScanRecord.id)
            .options(
                selectinload(FindingRecord.risk_assessment)
                .selectinload(RiskAssessmentRecord.cloud_recommendations),
                selectinload(FindingRecord.risk_assessment)
                .selectinload(RiskAssessmentRecord.advisories),
            )
            .order_by(FindingRecord.created_at.desc())
        )
        if severity is not None:
            query = query.where(func.lower(FindingRecord.severity) == severity.lower())
        with self._session_factory() as session:
            return [(finding, scan) for finding, scan in session.execute(query)]

    def delete_scan(self, scan_id: str) -> bool:
        """Delete a scan and its child records, returning whether it existed."""
        with self._session_factory() as session:
            scan = session.get(ScanRecord, scan_id)
            if scan is None:
                return False
            session.delete(scan)
            session.commit()
            return True

    def _append_hierarchy(self, scan: ScanRecord, advisory: CloudSecurityAdvisory) -> None:
        cloud_risk = advisory.cloud_risk_assessment
        assessment = cloud_risk.risk_assessment
        finding = assessment.finding
        finding_record = FindingRecord(
            vulnerability_type=finding.vulnerability_type,
            severity=finding.severity.value,
            endpoint=(
                finding.affected_endpoint.path
                or finding.affected_endpoint.canonical_path
                or finding.affected_endpoint.name
                or finding.affected_endpoint.id
            ),
            evidence=finding.evidence,
            remediation=finding.remediation,
        )
        risk_record = RiskAssessmentRecord(
            risk_score=assessment.risk_score,
            risk_level=assessment.risk_level.value,
        )
        finding_record.risk_assessment = risk_record
        scan.findings.append(finding_record)
        risk_record.cloud_recommendations.extend(
            CloudRecommendationRecord(
                provider=item.provider.value,
                service_name=item.service_name,
                recommendation=item.recommendation,
            )
            for item in cloud_risk.recommendations
        )
        risk_record.advisories.extend(
            AdvisoryRecord(
                provider=item.provider.value,
                recommendation=item.recommendation,
                rationale=item.rationale,
                implementation_guidance=item.implementation_guidance,
                expected_security_benefit=item.expected_security_benefit,
            )
            for item in advisory.recommendations
        )

    def _query(self):
        return select(ScanRecord).options(
            selectinload(ScanRecord.findings)
            .selectinload(FindingRecord.risk_assessment)
            .selectinload(RiskAssessmentRecord.cloud_recommendations),
            selectinload(ScanRecord.findings)
            .selectinload(FindingRecord.risk_assessment)
            .selectinload(RiskAssessmentRecord.advisories),
        )
