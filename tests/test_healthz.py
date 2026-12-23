from fastapi.testclient import TestClient

from schimudtaccess import __version__
from schimudtaccess.main import app


def test_version_is_exposed() -> None:
    assert __version__


def test_healthz_returns_status_only() -> None:
    response = TestClient(app).get("/healthz")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
