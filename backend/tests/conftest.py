from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from app.auth.rate_limit import limiter
from app.auth.security import create_access_token, generate_inbound_token, hash_password
from app.core.config import settings
from app.db.models import Account, User
from app.db.session import Base, get_db
from app.main import app
from app.parsing.eml_parser import ParsedEmail, parse_eml

FIXTURES_DIR = Path(__file__).parent / "fixtures" / "emails"
EVENTS_FIXTURES_DIR = Path(__file__).parent / "fixtures" / "events"


@pytest.fixture(autouse=True)
def _reset_auth_rate_limiter():
    """slowapi's in-memory limiter is a module-level singleton shared across the whole
    test session, keyed by remote address — and every TestClient request looks like it
    comes from the same address. Without resetting per test, an unrelated earlier test
    hitting a rate-limited endpoint (e.g. /api/auth/login) would bleed its counter into
    this one, causing order-dependent 429s that have nothing to do with the test itself."""
    limiter.reset()
    yield


@pytest.fixture(autouse=True)
def _clear_v1_result_cache():
    """app.analysis.result_cache is process-wide; keep one test's cached analysis out of the
    next, regardless of order."""
    from app.analysis import result_cache

    result_cache.clear()
    yield
    result_cache.clear()


@pytest.fixture(autouse=True)
def _deterministic_llm_settings(monkeypatch):
    """Pin the shared settings singleton to the offline default for every test.

    config.py auto-loads a local .env, so a developer's own backend/.env (e.g. with
    ENABLE_LLM_REASONING=true for manual testing) must never change default test
    behavior. Tests that want the LLM path opt in explicitly via monkeypatch.
    """
    monkeypatch.setattr(settings, "enable_llm_reasoning", False)
    monkeypatch.setattr(settings, "enable_copilot", False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)


@pytest.fixture(autouse=True)
def _deterministic_dev_autologin_settings(monkeypatch):
    """Pin dev auto-login off for every test — exact mirror of _deterministic_llm_settings
    above, and for the same reason: a developer's own backend/.env may well have
    ENABLE_DEV_AUTOLOGIN=true for local convenience (see .env.example), and the test suite
    must never depend on that. Tests that want the dev-login path opt in explicitly via
    monkeypatch (see tests/integration/test_dev_autologin.py)."""
    monkeypatch.setattr(settings, "enable_dev_autologin", False)


@pytest.fixture(autouse=True)
def _deterministic_auth_link_settings(monkeypatch):
    """Existing auth tests read reset_link out of the response, which is dev-only behavior
    (EXPOSE_AUTH_LINKS). Pin it on here for the suite; tests/security/test_reset_link_not_exposed.py
    covers the default-off and production-off behavior explicitly."""
    monkeypatch.setattr(settings, "expose_auth_links", True)


@pytest.fixture(autouse=True)
def _deterministic_ml_settings(monkeypatch):
    """Pin the shared settings singleton to the offline default (ML classifier off) for every
    test — exact mirror of _deterministic_llm_settings above. Also clears app.ml.classifier's
    @lru_cache(maxsize=1) loaded-model cache before and after each test, so a test that opts
    into ENABLE_ML_CLASSIFIER (or points ml_artifacts_dir elsewhere) never leaks its cached
    model into an unrelated test via that cache, regardless of test order.
    """
    from app.ml.classifier import _load_model

    monkeypatch.setattr(settings, "enable_ml_classifier", False)
    _load_model.cache_clear()
    yield
    _load_model.cache_clear()


@pytest.fixture()
def _test_engine():
    """A fresh in-memory SQLite database per test, regardless of a developer's local
    DATABASE_URL — the suite must stay offline and isolated."""
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    yield engine
    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture(autouse=True)
def _test_database(monkeypatch, tmp_path, _test_engine):
    """Point the app's get_db dependency at _test_engine, and redirect raw email storage
    to a per-test tmp_path so tests never touch the real data/ dir."""
    TestingSessionLocal = sessionmaker(bind=_test_engine, autoflush=False, autocommit=False)

    def _override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = _override_get_db
    monkeypatch.setattr(settings, "raw_email_storage_dir", str(tmp_path / "raw_emails"))
    monkeypatch.setattr(settings, "audit_report_storage_dir", str(tmp_path / "audit_reports"))

    # Detonation: off regardless of local .env, jobs inline on the test DB, no real sleeping.
    from app.detonation import budget as detonation_budget
    from app.detonation import service as detonation_service

    for flag in ("enable_urlscan", "enable_virustotal", "enable_static_attachment_sandbox", "detonation_dry_run",
                 "vt_submit_urls"):
        monkeypatch.setattr(settings, flag, False)
    monkeypatch.setattr(settings, "urlscan_api_key", "")
    monkeypatch.setattr(settings, "virustotal_api_key", "")
    monkeypatch.setattr(settings, "detonation_storage_dir", str(tmp_path / "detonation"))
    monkeypatch.setattr(detonation_service, "RUN_IN_BACKGROUND", False)
    monkeypatch.setattr(detonation_service, "SESSION_FACTORY", TestingSessionLocal)
    monkeypatch.setattr(detonation_service, "_sleep", lambda _s: None)
    detonation_budget.reset()

    # Deception: alert email always dry-run unless a test opts in; delivery inline on the test DB.
    from app.deception import service as deception_service

    monkeypatch.setattr(settings, "mailgun_api_key", "")
    monkeypatch.setattr(settings, "alert_sending_domain", "")
    monkeypatch.setattr(deception_service, "RUN_IN_BACKGROUND", False)
    monkeypatch.setattr(deception_service, "SESSION_FACTORY", TestingSessionLocal)

    # Takedown: no sweeper thread; dry run, no reporter configured, no hold; caches cleared.
    from app.takedown import rdap as takedown_rdap
    from app.takedown import sweeper as takedown_sweeper
    from app.takedown.reporters import webrisk as takedown_webrisk

    monkeypatch.setattr(takedown_sweeper, "RUN_SWEEPER", False)
    for flag, value in (("takedown_enabled", True), ("takedown_dry_run", True), ("takedown_kill_switch", False),
                        ("takedown_enable_phishtank", False), ("takedown_enable_google_webrisk", False),
                        ("takedown_enable_apwg", False), ("takedown_enable_registrar", False),
                        ("phishtank_report_address", ""), ("google_webrisk_project_id", ""),
                        ("google_webrisk_credentials_json", ""), ("takedown_from_address", ""),
                        ("takedown_reply_to", ""), ("takedown_hold_minutes", 0)):
        monkeypatch.setattr(settings, flag, value)
    takedown_rdap.reset()
    takedown_webrisk.reset()

    yield

    app.dependency_overrides.pop(get_db, None)


@pytest.fixture()
def db_session(_test_engine):
    """A plain SQLAlchemy session bound to the same test database the app is using, for
    tests that need to assert on rows directly (e.g. label history) rather than through
    an API response shape."""
    TestingSessionLocal = sessionmaker(bind=_test_engine, autoflush=False, autocommit=False)
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()


@pytest.fixture()
def client() -> TestClient:
    return TestClient(app)


@pytest.fixture()
def load_eml():
    def _load(filename: str) -> bytes:
        return (FIXTURES_DIR / filename).read_bytes()

    return _load


@pytest.fixture()
def parse_fixture():
    def _parse(filename: str) -> ParsedEmail:
        return parse_eml((FIXTURES_DIR / filename).read_bytes())

    return _parse


@pytest.fixture()
def labeled_samples() -> dict[str, str]:
    return json.loads((FIXTURES_DIR / "labels.json").read_text())


@dataclass
class AuthedActor:
    account: Account
    user: User
    token: str


def _create_account_and_user(
    db: Session,
    *,
    email: str,
    role: str = "admin",
    account_id: uuid.UUID | None = None,
    account_name: str = "Test Account",
) -> AuthedActor:
    if account_id is None:
        account = Account(id=uuid.uuid4(), name=account_name, inbound_token=generate_inbound_token())
        db.add(account)
        db.flush()
    else:
        account = db.get(Account, account_id)

    user = User(
        id=uuid.uuid4(),
        account_id=account.id,
        email=email,
        password_hash=hash_password("Str0ngTestPassw0rd!"),
        role=role,
        is_active=True,
    )
    db.add(user)
    db.commit()
    db.refresh(account)
    db.refresh(user)
    return AuthedActor(account=account, user=user, token=create_access_token(user.id))


def _client_for(actor: AuthedActor) -> TestClient:
    # A dedicated TestClient per actor — sharing one across actors would mean the later
    # header update clobbers the earlier one, since TestClient.headers is one shared dict.
    test_client = TestClient(app)
    test_client.headers.update({"Authorization": f"Bearer {actor.token}"})
    return test_client


@pytest.fixture()
def test_account(db_session) -> AuthedActor:
    """The default authenticated actor: an admin in their own account."""
    return _create_account_and_user(db_session, email="admin@example.com", role="admin")


@pytest.fixture()
def authed_client(test_account) -> TestClient:
    return _client_for(test_account)


@pytest.fixture()
def analyst_authed_client(db_session, test_account) -> TestClient:
    """An analyst-role user in the SAME account as `test_account` — for role-permission
    tests (an analyst hitting an admin-only endpoint should 403, not 401)."""
    analyst = _create_account_and_user(
        db_session,
        email="analyst@example.com",
        role="analyst",
        account_id=test_account.account.id,
    )
    return _client_for(analyst)


@pytest.fixture()
def other_account_authed_client(db_session) -> TestClient:
    """An admin in a wholly different account — for cross-account isolation tests."""
    other = _create_account_and_user(
        db_session,
        email="other-admin@example.com",
        role="admin",
        account_name="Other Account",
    )
    return _client_for(other)


@pytest.fixture()
def load_events_fixture():
    def _load(filename: str) -> list[dict]:
        return json.loads((EVENTS_FIXTURES_DIR / filename).read_text())

    return _load


@pytest.fixture()
def build_event_window():
    """Loads a JSON event fixture and returns an ActorEventWindow ready for a detection
    rule's evaluate(), mirroring parse_fixture's role for email indicators."""
    from app.detections.base import ActorEventWindow
    from app.events.schema import ActivityEvent

    def _build(filename: str) -> ActorEventWindow:
        raw_events = json.loads((EVENTS_FIXTURES_DIR / filename).read_text())
        events = [ActivityEvent.model_validate(e) for e in raw_events]
        actor = events[0].actor
        return ActorEventWindow(actor=actor, events=events)

    return _build
