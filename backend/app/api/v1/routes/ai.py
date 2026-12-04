"""Thin HTTP adapter for controlled Phase 11 BOLA test execution."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.deps import (
    get_controlled_test_context_store,
    get_controlled_test_preparation_service,
    get_persistence_service,
)
from app.schemas.ai_execution import (
    ControlledTestRequest,
    ControlledTestResponse,
    PrepareControlledTestRequest,
    PrepareControlledTestResponse,
)
from app.services.ai.execution import ControlledTestExecutionError, ControlledTestExecutor
from app.services.ai.preparation import ControlledTestPreparationError, ControlledTestPreparationService
from app.services.ai.test_context import ControlledTestContextStore
from app.services.ai.validator import AttackPlanValidator
from app.services.execution.requests_client import RequestsHttpClient
from app.services.execution.errors import RequestExecutionError
from app.services.execution.rest_executor import RestRequestExecutor
from app.services.persistence import PersistenceService


router = APIRouter(prefix="/ai", tags=["ai"])

def get_controlled_test_executor() -> ControlledTestExecutor:
    """Build the Phase 11 adapter on the project's existing REST executor."""
    return ControlledTestExecutor(RestRequestExecutor(RequestsHttpClient()))


@router.post("/prepare-test", response_model=PrepareControlledTestResponse)
def prepare_controlled_test(
    request: PrepareControlledTestRequest,
    preparation_service: Annotated[
        ControlledTestPreparationService,
        Depends(get_controlled_test_preparation_service),
    ],
) -> PrepareControlledTestResponse:
    """Create one validated, server-owned BOLA test context for user review."""
    try:
        return preparation_service.prepare(
            discovery_id=str(request.discovery_id),
            endpoint_id=request.endpoint_id,
            target_id=request.target_id,
            constraints=request.bola_values,
            auth_profile_id=request.auth_profile_id,
        )
    except ControlledTestPreparationError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc


@router.post("/test", response_model=ControlledTestResponse)
def run_controlled_test(
    request: ControlledTestRequest,
    executor: Annotated[ControlledTestExecutor, Depends(get_controlled_test_executor)],
    contexts: Annotated[ControlledTestContextStore, Depends(get_controlled_test_context_store)],
    persistence: Annotated[PersistenceService, Depends(get_persistence_service)],
) -> ControlledTestResponse:
    """Execute a pre-validated BOLA hypothesis against trusted server-side input."""
    try:
        prepared_test = contexts.consume(str(request.context_id))
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Controlled test context was not found.",
        ) from exc

    context = prepared_test.context
    validation = AttackPlanValidator().validate(prepared_test.attack_plan, [context.endpoint])
    if not validation.is_valid:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail={"errors": validation.errors},
        )

    try:
        result = executor.execute(
            attack_plan=validation.plan,
            endpoint=context.endpoint,
            original_request=context.original_request,
            auth_data=context.auth_data,
        )
    except ControlledTestExecutionError as exc:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, detail=str(exc)) from exc
    except RequestExecutionError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Controlled test execution could not be completed.",
        ) from exc

    persistence.record_controlled_test(str(context.original_request.url), result)
    return ControlledTestResponse.from_result(result)
