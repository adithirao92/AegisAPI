from __future__ import annotations

import pytest

from app.schemas.api_specification import DiscoveryCatalog, DiscoveryTarget
from app.services.discovery.session import DiscoverySessionStore


def test_discovery_session_store_returns_registered_catalog_and_target() -> None:
    store = DiscoverySessionStore(60)
    catalog = DiscoveryCatalog(targets=[DiscoveryTarget(id="target-1", label="Test", base_url="https://api.example.test")])

    session_id = store.register(catalog)
    session = store.get(session_id)

    assert session.catalog.discovery_id == session_id
    assert session.targets["target-1"].base_url == "https://api.example.test"


def test_discovery_session_store_rejects_unknown_and_invalid_ttl() -> None:
    with pytest.raises(ValueError, match="TTL"):
        DiscoverySessionStore(0)
    with pytest.raises(KeyError, match="not found"):
        DiscoverySessionStore(60).get("missing")
