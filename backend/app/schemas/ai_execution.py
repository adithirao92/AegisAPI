"""HTTP contracts for controlled AI test execution."""

from __future__ import annotations

from uuid import UUID

from pydantic import BaseModel, ConfigDict

from app.services.ai.execution import AttackExecutionEvidence, ControlledTestExecutionResult
from app.services.ai.models import AttackPlan, BolaPlanningConstraints
from app.services.execution.models import ExecutionResponse, ExecutionStatus


class ControlledTestRequest(BaseModel):
    """Browser-safe request: a server-issued context reference only."""

    model_config = ConfigDict(extra="forbid")

    context_id: UUID


class PrepareControlledTestRequest(BaseModel):
    """Constrained browser input used to prepare a single BOLA test hypothesis."""

    model_config = ConfigDict(extra="forbid")

    discovery_id: UUID
    endpoint_id: str
    target_id: str
    bola_values: BolaPlanningConstraints
    auth_profile_id: str | None = None


class AuthenticationReadiness(BaseModel):
    """Non-secret authentication readiness information for the test review UI."""

    model_config = ConfigDict(extra="forbid")

    required: bool
    status: str
    profile_id: str | None = None


class PrepareControlledTestResponse(BaseModel):
    """A server-stored plan ready for explicit user confirmation."""

    model_config = ConfigDict(extra="forbid")

    context_id: UUID
    attack_plan: AttackPlan
    authentication: AuthenticationReadiness


class ControlledTestResponse(BaseModel):
    """Evidence-only result; it intentionally omits execution request secrets."""

    model_config = ConfigDict(extra="forbid")

    attack_plan: AttackPlan
    execution_status: ExecutionStatus
    execution_response: ExecutionResponse
    evidence: AttackExecutionEvidence

    @classmethod
    def from_result(cls, result: ControlledTestExecutionResult) -> "ControlledTestResponse":
        """Expose the safe subset of a Phase 11 execution result."""
        return cls(
            attack_plan=result.attack_plan,
            execution_status=result.execution_status,
            execution_response=result.execution_response,
            evidence=result.evidence,
        )
