"""Trusted, in-memory inputs for controlled AI test execution.

Contexts are registered by server-side orchestration only. They deliberately
have no API serialization or registration route: a browser receives only the
opaque context identifier and cannot provide a URL, headers, or credentials.
"""

from __future__ import annotations

from dataclasses import dataclass
from threading import RLock
from time import monotonic
from uuid import uuid4

from pydantic import BaseModel, ConfigDict

from app.schemas.api_specification import NormalizedEndpoint
from app.schemas.auth import RequestAuthenticationData
from app.services.execution.models import ExecutionRequest
from app.services.ai.models import AttackPlan


class ControlledTestContext(BaseModel):
    """Server-established inputs required by one controlled test execution."""

    model_config = ConfigDict(extra="forbid")

    endpoint: NormalizedEndpoint
    original_request: ExecutionRequest
    auth_data: RequestAuthenticationData | None = None


@dataclass(frozen=True)
class PreparedControlledTest:
    """One server-approved plan and its trusted execution inputs."""

    context: ControlledTestContext
    attack_plan: AttackPlan
    expires_at: float


class ControlledTestContextStore:
    """Thread-safe, one-time registry of trusted controlled-test contexts."""

    def __init__(self, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            raise ValueError("Controlled-test context TTL must be positive.")
        self._ttl_seconds = ttl_seconds
        self._contexts: dict[str, PreparedControlledTest] = {}
        self._lock = RLock()

    def register(self, context: ControlledTestContext, attack_plan: AttackPlan) -> str:
        """Store one approved plan and return a short-lived opaque identifier."""
        context_id = str(uuid4())
        with self._lock:
            self._purge_expired()
            self._contexts[context_id] = PreparedControlledTest(
                context=context,
                attack_plan=attack_plan,
                expires_at=monotonic() + self._ttl_seconds,
            )
        return context_id

    def consume(self, context_id: str) -> PreparedControlledTest:
        """Atomically return and remove one active context, preventing replay."""
        with self._lock:
            self._purge_expired()
            try:
                return self._contexts.pop(context_id)
            except KeyError as exc:
                raise KeyError("Controlled test context was not found or has expired.") from exc

    def _purge_expired(self) -> None:
        now = monotonic()
        expired = [context_id for context_id, context in self._contexts.items() if context.expires_at <= now]
        for context_id in expired:
            del self._contexts[context_id]
