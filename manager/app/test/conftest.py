import pytest
from unittest.mock import AsyncMock, MagicMock
from sqlalchemy.ext.asyncio import AsyncSession


@pytest.fixture(autouse=True)
def _analyst_local_in_tests(monkeypatch):
    """The analyst now defaults to Gemini (cloud). Unit tests stub the LOCAL model (risk_analyst.generate_json) to
    exercise the model-agnostic three-tier logic, so force the analyst on-host here to keep them offline and
    deterministic. The Gemini path itself is covered by the transport-mocked tests in test_analyst_model_rotation."""
    monkeypatch.setenv("AI_ANALYST_FORCE_LOCAL", "1")


@pytest.fixture(autouse=True)
def _reset_rule_extract_cache(monkeypatch):
    """The rule-generation reuse cache is process-local module state, and its persistent layer writes
    to the shared ai_analysis_cache table. Tests stub the model to return different output for the same
    request text, so clear the RAM layer around each test and disable the persistent layer, keeping
    cases isolated and DB-independent; production reuse (same input -> same model output) is unaffected."""
    from app.services.ai import rule_extract_cache
    monkeypatch.setenv("AI_RULE_CACHE_PERSIST", "false")
    rule_extract_cache.clear()
    yield
    rule_extract_cache.clear()


@pytest.fixture
def mock_db():
    session = AsyncMock(spec=AsyncSession)
    session.flush = AsyncMock()
    session.commit = AsyncMock()
    session.rollback = AsyncMock()
    return session

@pytest.fixture
def mock_repo():
    return MagicMock()

@pytest.fixture
def mock_command_dispatcher():
    dispatcher = MagicMock()
    dispatcher.push_command = AsyncMock()
    return dispatcher

@pytest.fixture
def mock_notification_service():
    service = MagicMock()
    service.send_alert = AsyncMock()
    return service
@pytest.fixture
def mock_notification_repo():
    repo = AsyncMock()
    repo.get_enabled_configs.return_value = []  # không có cấu hình telegram
    repo.add_log.return_value = AsyncMock()
    repo.list_logs.return_value = []
    return repo
