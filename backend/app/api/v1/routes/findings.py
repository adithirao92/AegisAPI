"""Persisted finding and test-evidence routes."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, Query

from app.api.deps import get_persistence_service
from app.api.v1.routes.scans import _finding_payload
from app.services.persistence import PersistenceService


router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("")
def list_findings(
    persistence: Annotated[PersistenceService, Depends(get_persistence_service)],
    severity: Annotated[str | None, Query()] = None,
) -> list[dict[str, Any]]:
    """List persisted findings with their scan context."""
    return [
        {
            **_finding_payload(finding),
            "scan_id": scan.id,
            "target_api_name": scan.target_api_name,
            "target_api_type": scan.target_api_type,
            "scanned_at": scan.scanned_at.isoformat(),
        }
        for finding, scan in persistence.list_findings(severity)
    ]
