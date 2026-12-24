from fastapi.testclient import TestClient

from schimudtaccess import __version__
from schimudtaccess.main import app, create_app


def test_version_is_exposed() -> None:
    assert __version__


def test_healthz_returns_status_only() -> None:
    response = TestClient(app).get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}


def test_healthz_works_with_lifespan_and_scanner_disabled(monkeypatch) -> None:
    monkeypatch.setenv("SCHIMUDTACCESS_SCANNER_ENABLED", "false")
    application = create_app()

    with TestClient(application) as client:
        response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert getattr(application.state, "scanner_thread", None) is None
    assert getattr(application.state, "scanner_lock", None) is None


def test_healthz_survives_misconfigured_embedded_scanner(monkeypatch) -> None:
    monkeypatch.setenv("SCHIMUDTACCESS_SCANNER_ENABLED", "true")
    monkeypatch.setenv("SCHIMUDTACCESS_RTSP_URL", "")
    application = create_app()

    with TestClient(application) as client:
        response = client.get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert getattr(application.state, "scanner_thread", None) is None


def test_non_dry_run_uses_mock_gate_controller_by_default(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("SCHIMUDTACCESS_DATABASE_PATH", str(tmp_path / "state.db"))
    monkeypatch.setenv("SCHIMUDTACCESS_SCANNER_ENABLED", "false")
    monkeypatch.setenv("SCHIMUDTACCESS_DRY_RUN", "false")
    monkeypatch.setenv("SCHIMUDTACCESS_GATE_CONTROLLER", "mock")
    application = create_app()

    with TestClient(application) as client:
        response = client.get("/healthz")
        supervisor = application.state.scanner_supervisor
        gate = application.state.gate_controller

    assert response.status_code == 200
    assert supervisor.running is False
    assert type(gate).__name__ == "MockGateController"


def test_lifespan_migrates_database_and_exposes_engine(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("SCHIMUDTACCESS_DATABASE_PATH", str(tmp_path / "state.db"))
    monkeypatch.setenv("SCHIMUDTACCESS_SCANNER_ENABLED", "false")
    application = create_app()

    with TestClient(application) as client:
        response = client.get("/healthz")
        ready = client.get("/readyz")
        engine = application.state.credential_engine

    assert response.status_code == 200
    assert ready.status_code == 200
    assert ready.json() == {"status": "ready"}
    assert engine.database.schema_versions() == (1, 2, 3, 4)
    assert (tmp_path / "state.db").exists()


def test_lifespan_keeps_health_up_when_database_unavailable(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("SCHIMUDTACCESS_DATABASE_PATH", str(tmp_path))
    monkeypatch.setenv("SCHIMUDTACCESS_SCANNER_ENABLED", "false")
    application = create_app()

    with TestClient(application) as client:
        response = client.get("/healthz")
        ready = client.get("/readyz")
        engine = application.state.credential_engine
        decision = engine.evaluate("a" * 64, "carport_gate")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert ready.status_code == 503
    assert ready.json() == {"status": "unavailable"}
    assert decision.authorised is False
    assert decision.reason.value == "engine_unavailable"


def test_lifespan_prunes_audit_events_past_retention(monkeypatch, tmp_path) -> None:
    from datetime import UTC, datetime

    from schimudtaccess.credentials import CredentialEngine
    from schimudtaccess.db import Database

    database_path = tmp_path / "state.db"
    engine = CredentialEngine(
        Database(database_path),
        timezone="Asia/Bangkok",
        clock=lambda: datetime(2020, 1, 1, tzinfo=UTC),
    )
    engine.migrate()
    issued = engine.create_credential(
        name="Old visitor",
        credential_type="single_use",
        permitted_access_points=["carport_gate"],
    )
    engine.redeem(issued.credential.token_hash, "carport_gate")
    assert len(engine.list_audit_events()) == 1

    monkeypatch.setenv("SCHIMUDTACCESS_DATABASE_PATH", str(database_path))
    monkeypatch.setenv("SCHIMUDTACCESS_SCANNER_ENABLED", "false")
    monkeypatch.setenv("SCHIMUDTACCESS_AUDIT_RETENTION_DAYS", "1")
    application = create_app()
    with TestClient(application) as client:
        assert client.get("/healthz").status_code == 200
        engine_after = application.state.credential_engine
        remaining = engine_after.list_audit_events()

    assert remaining == []
