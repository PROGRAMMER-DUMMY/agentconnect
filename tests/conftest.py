import pytest

from agentconnect.config import Settings
from agentconnect.core.service import AgentConnectService
from agentconnect.storage.sqlite_store import SQLiteStore


@pytest.fixture(autouse=True)
def isolate_review_connectors(monkeypatch):
    monkeypatch.setenv("AGENTCONNECT_REVIEW_CONNECTORS", "{}")


@pytest.fixture
def make_service(tmp_path, request):
    def create(**overrides) -> AgentConnectService:
        cfg = Settings(
            sqlite_path=tmp_path / "test.db",
            secret_key="test-secret-key-at-least-32-bytes-long",
            **overrides,
        )
        store = SQLiteStore(cfg.sqlite_path)
        request.addfinalizer(store.close)
        return AgentConnectService(store, cfg)

    return create
