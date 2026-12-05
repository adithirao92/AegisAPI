"""Aggregates all v1 route modules into a single API router."""

from fastapi import APIRouter

from app.api.v1.routes.ai import router as ai_router
from app.api.v1.routes.auth import router as auth_router
from app.api.v1.routes.findings import router as findings_router
from app.api.v1.routes.reports import router as reports_router
from app.api.v1.routes.scans import router as scans_router
from app.api.v1.routes.specs import router as specs_router

router = APIRouter(prefix="/api/v1")
router.include_router(ai_router)
router.include_router(auth_router)
router.include_router(scans_router)
router.include_router(findings_router)
router.include_router(reports_router)
router.include_router(specs_router)
