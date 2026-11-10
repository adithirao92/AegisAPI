"""Shared FastAPI dependencies for ephemeral controlled-test flows."""

from app.config.settings import settings
from app.services.ai.ollama_planner import OllamaAttackPlanner
from app.services.ai.preparation import ControlledTestPreparationService
from app.services.ai.test_context import ControlledTestContextStore
from app.services.auth.auth_injector import AuthenticationInjector
from app.services.auth.credential_store import InMemoryCredentialStore
from app.services.auth.manager import AuthenticationManager
from app.services.discovery.session import DiscoverySessionStore


_discovery_sessions = DiscoverySessionStore(settings.discovery_session_ttl_seconds)
_test_contexts = ControlledTestContextStore(settings.controlled_test_context_ttl_seconds)
_credential_store = InMemoryCredentialStore()
_authentication_manager = AuthenticationManager(_credential_store)
_authentication_injector = AuthenticationInjector()


def get_discovery_session_store() -> DiscoverySessionStore:
    """Return the server-owned, ephemeral discovery-session store."""
    return _discovery_sessions


def get_controlled_test_context_store() -> ControlledTestContextStore:
    """Return the server-owned, single-use controlled-test context store."""
    return _test_contexts


def get_controlled_test_preparation_service() -> ControlledTestPreparationService:
    """Return the bounded Phase 10/11 orchestration service."""
    return ControlledTestPreparationService(
        discovery_sessions=_discovery_sessions,
        test_contexts=_test_contexts,
        planner=OllamaAttackPlanner(),
        authentication_manager=_authentication_manager,
        authentication_injector=_authentication_injector,
    )
