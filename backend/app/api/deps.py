"""Shared FastAPI dependencies for ephemeral controlled-test flows."""

from app.config.settings import settings
from app.db.database import create_database_engine, create_session_factory
from app.db.repositories.authentication_profile import SqlAlchemyCredentialStore
from app.services.ai.ollama_planner import OllamaAttackPlanner
from app.services.ai.preparation import ControlledTestPreparationService
from app.services.ai.test_context import ControlledTestContextStore
from app.services.auth.auth_injector import AuthenticationInjector
from app.services.auth.credential_store import CredentialStore
from app.services.auth.credential_vault import CredentialVault
from app.services.auth.manager import AuthenticationManager
from app.services.discovery.session import DiscoverySessionStore
from app.services.persistence import PersistenceService


database_engine = create_database_engine(settings.database_url)
database_session_factory = create_session_factory(database_engine)
_discovery_sessions = DiscoverySessionStore(settings.discovery_session_ttl_seconds)
_test_contexts = ControlledTestContextStore(settings.controlled_test_context_ttl_seconds)
_credential_store = SqlAlchemyCredentialStore(
    session_factory=database_session_factory,
    vault=CredentialVault(settings.credential_encryption_key),
)
_authentication_manager = AuthenticationManager(_credential_store)
_authentication_injector = AuthenticationInjector()


def get_credential_store() -> CredentialStore:
    """Return the application-owned credential profile store."""
    return _credential_store


def get_authentication_manager() -> AuthenticationManager:
    """Return the application-owned authentication manager."""
    return _authentication_manager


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


def get_persistence_service() -> PersistenceService:
    """Return a persistence service backed by the shared application database."""
    return PersistenceService(database_session_factory)
