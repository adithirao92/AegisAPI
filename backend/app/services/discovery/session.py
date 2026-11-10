"""Ephemeral, server-owned discovery sessions for controlled test preparation."""

from __future__ import annotations

from dataclasses import dataclass
from threading import RLock
from time import monotonic
from uuid import uuid4

from app.schemas.api_specification import DiscoveryCatalog, DiscoveryTarget


@dataclass(frozen=True)
class DiscoverySession:
    """A trusted discovery result with only server-approved execution targets."""

    catalog: DiscoveryCatalog
    targets: dict[str, DiscoveryTarget]
    expires_at: float


class DiscoverySessionStore:
    """Thread-safe, non-persistent discovery-session registry."""

    def __init__(self, ttl_seconds: int) -> None:
        if ttl_seconds <= 0:
            raise ValueError("Discovery session TTL must be positive.")
        self._ttl_seconds = ttl_seconds
        self._sessions: dict[str, DiscoverySession] = {}
        self._lock = RLock()

    def register(self, catalog: DiscoveryCatalog) -> str:
        """Store a catalog and return an opaque identifier for later preparation."""
        session_id = str(uuid4())
        session_catalog = catalog.model_copy(update={"discovery_id": session_id})
        session = DiscoverySession(
            catalog=session_catalog,
            targets={target.id: target for target in session_catalog.targets},
            expires_at=monotonic() + self._ttl_seconds,
        )
        with self._lock:
            self._purge_expired()
            self._sessions[session_id] = session
        return session_id

    def get(self, session_id: str) -> DiscoverySession:
        """Return an active session or raise ``KeyError`` without revealing internals."""
        with self._lock:
            self._purge_expired()
            try:
                return self._sessions[session_id]
            except KeyError as exc:
                raise KeyError("Discovery session was not found or has expired.") from exc

    def _purge_expired(self) -> None:
        now = monotonic()
        expired = [session_id for session_id, session in self._sessions.items() if session.expires_at <= now]
        for session_id in expired:
            del self._sessions[session_id]
