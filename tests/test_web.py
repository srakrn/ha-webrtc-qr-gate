from __future__ import annotations

import re
import struct
from datetime import UTC, datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pyotp
from fastapi.testclient import TestClient
from httpx import Response

from oidc_fake import FakeOidcProvider
from schimudtaccess.action_dispatch import (
    ActionDispatcher,
    ActionResult,
    DispatchLedger,
    TriggerOutcome,
)
from schimudtaccess.auth import AuthService, OidcClient, SessionSigner, SessionUser
from schimudtaccess.config import Settings
from schimudtaccess.credentials import CredentialType, DenialReason, token_hash
from schimudtaccess.local_auth import hash_password
from schimudtaccess.main import create_app
from schimudtaccess.scanner.calibration import settings_with_saved_lens_correction

ADMIN_GROUP = "app_schimudtaccess_admin"


def web_settings(tmp_path: Path, **overrides: object) -> Settings:
    values: dict[str, object] = {
        "database_path": tmp_path / "state.db",
        "oidc_issuer": "https://idp.test",
        "oidc_client_id": "schimudtaccess-client",
        "oidc_client_secret": "test-client-secret",
        "oidc_redirect_uri": "https://access.test/auth/callback",
        "oidc_admin_group": ADMIN_GROUP,
        "session_secret": "s" * 48,
        "session_cookie_secure": False,
        "scanner_enabled": False,
        "dry_run": True,
        "timezone": "Asia/Bangkok",
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def create_entry_action(application) -> str:
    action_set = application.state.action_store.create_set(
        name="Carport entry",
        cooldown_seconds=30,
        automations=["automation.open_carport"],
    )
    return action_set.id


def session_cookie(settings: Settings) -> tuple[SessionUser, str]:
    signer = SessionSigner(settings)
    user, token = signer.create_session(
        subject="alice",
        email="alice@example.test",
        name="Alice Admin",
        groups=(ADMIN_GROUP,),
    )
    return user, token


def install_session(client: TestClient, settings: Settings, token: str) -> None:
    client.cookies.set(settings.session_cookie_name, token)


def download_asset(
    client: TestClient,
    credential_id: str,
    payload: str,
    asset: str,
    csrf_token: str,
) -> Response:
    return client.post(
        f"/admin/credentials/{credential_id}/download",
        data={"csrf_token": csrf_token, "payload": payload, "asset": asset},
    )


def submit_local_login(
    client: TestClient, password: str, *, otp: str = "", next_path: str = "/admin"
) -> Response:
    page = client.get("/auth/login", params={"next": next_path})
    csrf = re.search(r'name="csrf_token" value="([^"]+)"', page.text)
    assert csrf is not None
    return client.post(
        "/auth/login",
        data={
            "csrf_token": csrf[1],
            "username": "local-admin",
            "password": password,
            "otp": otp,
        },
        follow_redirects=False,
    )


def test_local_login_and_logout(tmp_path: Path) -> None:
    password = "test password for local admin"
    settings = web_settings(
        tmp_path,
        auth_mode="local",
        local_username="local-admin",
        local_password_hash=hash_password(password),
        session_cookie_secure=True,
    )
    _, oidc_token = session_cookie(settings)
    with TestClient(create_app(settings), base_url="https://access.test") as client:
        assert client.get("/auth/login").status_code == 200
        install_session(client, settings, oidc_token)
        assert client.get("/admin", follow_redirects=False).status_code == 303
        client.cookies.clear()
        assert client.post("/auth/login", data={"password": password}).status_code == 403
        assert submit_local_login(client, "incorrect").status_code == 401
        response = submit_local_login(client, password, next_path="/admin/scanner/lens")
        assert response.status_code == 303
        assert response.headers["location"] == "/admin/scanner/lens"
        assert "Secure" in response.headers["set-cookie"]
        assert client.get("/admin/scanner/lens").status_code == 200
        token = client.cookies.get(settings.session_cookie_name)
        user = client.app.state.auth.load_session(token)
        assert user is not None and user.name == "local-admin"
        assert SessionSigner(settings).load_session(token) is None
        assert client.post("/auth/logout", data={}).status_code == 403
        logout = client.post(
            "/auth/logout", data={"csrf_token": user.csrf_token}, follow_redirects=False
        )
        assert logout.status_code == 303
        assert client.get("/admin", follow_redirects=False).status_code == 303


def test_local_mfa_replay_is_rejected_after_restart(tmp_path: Path) -> None:
    password = "test password with authenticator"
    seed = pyotp.random_base32()
    clock = 1_800_000_000.0
    settings = web_settings(
        tmp_path,
        auth_mode="local",
        oidc_issuer="",
        local_username="local-admin",
        local_password_hash=hash_password(password),
        local_totp_secret=seed,
    )
    otp = pyotp.TOTP(seed).at(clock)
    with TestClient(create_app(settings)) as client:
        client.app.state.auth = AuthService(settings, clock=lambda: clock)
        assert "Authenticator code" in client.get("/auth/login").text
        assert submit_local_login(client, password).status_code == 401
        response = submit_local_login(client, password, otp=otp, next_path="//example.com")
        assert response.status_code == 303
        assert response.headers["location"] == "/"
    with TestClient(create_app(settings)) as client:
        client.app.state.auth = AuthService(settings, clock=lambda: clock)
        assert submit_local_login(client, password, otp=otp).status_code == 401
        assert settings.session_cookie_name not in client.cookies


def test_local_login_rate_limit_and_fail_closed_configuration(tmp_path: Path) -> None:
    password = "test password for rate limiting"
    clock = 1_800_000_000.0
    settings = web_settings(
        tmp_path,
        auth_mode="local",
        local_username="local-admin",
        local_password_hash=hash_password(password),
    )
    with TestClient(create_app(settings)) as client:
        client.app.state.auth = AuthService(settings, clock=lambda: clock)
        for _ in range(5):
            assert submit_local_login(client, "").status_code == 401
        limited = submit_local_login(client, password)
        assert limited.status_code == 429
        assert limited.headers["retry-after"] == "60"
        clock += 60
        assert submit_local_login(client, password).status_code == 303

    invalid = web_settings(
        tmp_path,
        auth_mode="local",
        local_username="local-admin",
        local_password_hash=hash_password(password),
        local_totp_secret="not-a-base32-secret",
    )
    with TestClient(create_app(invalid)) as client:
        assert client.get("/auth/login").status_code == 503
        assert client.get("/admin").status_code == 503


def test_admin_routes_require_authentication(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    with TestClient(application) as client:
        response = client.get("/admin", follow_redirects=False)
        assert response.status_code == 303
        assert response.headers["location"].startswith("/auth/login?next=%2Fadmin")
        post_response = client.post(
            "/admin/credentials/new",
            data={"csrf_token": "none"},
            follow_redirects=False,
        )
        assert post_response.status_code == 401
        assert client.get("/healthz").json() == {"status": "ok"}


def test_scanner_lens_settings_require_admin_and_persist_until_reset(tmp_path: Path) -> None:
    settings = web_settings(tmp_path, scan_lens_k1=-0.2)
    user, token = session_cookie(settings)
    path = "/admin/scanner/lens"
    values = {
        "action": "save",
        "scan_lens_correction": "on",
        "scan_lens_k1": "-0.25",
        "scan_lens_k2": "-0.10",
        "scan_lens_cx": "0.48",
        "scan_lens_cy": "0.51",
    }
    assert settings_with_saved_lens_correction(settings) is settings
    assert not settings.database_path.exists()
    with TestClient(create_app(settings)) as client:
        assert client.get(path, follow_redirects=False).status_code == 303
        assert client.post(path, data=values).status_code == 401
        install_session(client, settings, token)
        assert "Environment settings" in client.get(path).text
        assert client.post(path, data=values).status_code == 403

        values["csrf_token"] = user.csrf_token
        invalid = client.post(path, data={**values, "scan_lens_cx": "1.1"})
        assert invalid.status_code == 422
        assert settings_with_saved_lens_correction(settings) is settings
        assert client.post(path, data=values, follow_redirects=False).status_code == 303
        assert not client.app.state.scanner_supervisor.running

    with TestClient(create_app(settings)) as client:
        install_session(client, settings, token)
        page = client.get(path)
        assert "Saved override" in page.text
        assert 'value="-0.25"' in page.text
        applied = settings_with_saved_lens_correction(settings)
        assert applied.scan_lens_correction
        assert applied.scan_lens_k1 == -0.25
        assert applied.scan_lens_k2 == -0.10
        assert applied.scan_lens_cx == 0.48
        assert applied.scan_lens_cy == 0.51
        assert settings.scan_lens_k1 == -0.2
        reset = client.post(path, data={"action": "reset", "csrf_token": user.csrf_token})
        assert reset.status_code == 200
        assert settings_with_saved_lens_correction(settings) is settings


def test_unconfigured_auth_disables_admin_interface(tmp_path: Path) -> None:
    settings = Settings(
        _env_file=None,
        database_path=tmp_path / "state.db",
        scanner_enabled=False,
    )
    application = create_app(settings)
    with TestClient(application) as client:
        login = client.get("/auth/login")
        assert login.status_code == 503
        assert "OIDC authentication is not configured" in login.text
        admin = client.get("/admin")
        assert admin.status_code == 503
        assert "disabled" in admin.text


def test_oidc_web_login_callback_and_logout(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    provider = FakeOidcProvider()
    oidc_client = OidcClient(settings, client=provider.client())
    service = AuthService(
        settings,
        oidc=oidc_client,
        signer=SessionSigner(settings),
    )
    with TestClient(application) as client:
        application.state.auth = service
        login_response = client.get("/auth/login?next=/admin/credentials", follow_redirects=False)
        assert login_response.status_code == 302
        location = urlsplit(login_response.headers["location"])
        login_url = f"{location.scheme}://{location.netloc}{location.path}"
        assert login_url == provider.authorization_endpoint
        query = parse_qs(location.query)
        state = query["state"][0]
        nonce = service.signer.load_login_state(  # type: ignore[union-attr]
            client.cookies.get(service.state_cookie_name)
        )
        assert nonce is not None
        provider.nonce = nonce.nonce

        callback = client.get(
            f"/auth/callback?code=code-1&state={state}",
            follow_redirects=False,
        )
        assert callback.status_code == 303
        assert callback.headers["location"] == "/admin/credentials"
        assert settings.session_cookie_name in client.cookies
        page = client.get("/admin/credentials")
        assert page.status_code == 200
        assert "Credentials" in page.text
        assert "Alice Admin" in page.text

        user = service.load_session(client.cookies.get(settings.session_cookie_name))
        assert user is not None
        logout = client.post(
            "/auth/logout",
            data={"csrf_token": user.csrf_token},
            follow_redirects=False,
        )
        assert logout.status_code == 303
        assert client.get("/admin", follow_redirects=False).status_code == 303
    oidc_client.close()


def test_oidc_web_callback_denies_non_admin(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    provider = FakeOidcProvider(groups=("other_group",))
    oidc_client = OidcClient(settings, client=provider.client())
    service = AuthService(settings, oidc=oidc_client, signer=SessionSigner(settings))
    with TestClient(application) as client:
        application.state.auth = service
        login_response = client.get("/auth/login", follow_redirects=False)
        state = parse_qs(urlsplit(login_response.headers["location"]).query)["state"][0]
        login_state = service.signer
        assert login_state is not None
        loaded = login_state.load_login_state(client.cookies.get(service.state_cookie_name))
        assert loaded is not None
        provider.nonce = loaded.nonce
        callback = client.get(
            f"/auth/callback?code=code-1&state={state}",
            follow_redirects=False,
        )
        assert callback.status_code == 303
        assert callback.headers["location"] == "/auth/login?error=not_admin"
        page = client.get("/auth/login?error=not_admin")
        assert page.status_code == 403
        assert "administrator group" in page.text
        assert client.get("/admin", follow_redirects=False).status_code == 303
    oidc_client.close()


def test_dashboard_credentials_creation_pass_revoke_and_audit(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        action_set_id = create_entry_action(application)
        install_session(client, settings, token)
        dashboard = client.get("/admin")
        assert dashboard.status_code == 200
        assert "Dashboard" in dashboard.text
        assert "Scanner" in dashboard.text
        assert "Dry-run mode is enabled" in dashboard.text

        new_form = client.get("/admin/credentials/new")
        assert new_form.status_code == 200
        assert "Create credential" in new_form.text

        csrf = user.csrf_token
        without_csrf = client.post(
            "/admin/credentials/new",
            data={
                "name": "Visitor One",
                "credential_type": "temporary",
                "action_set_id": action_set_id,
            },
        )
        assert without_csrf.status_code == 403
        with_wrong_csrf = client.post(
            "/admin/credentials/new",
            data={
                "csrf_token": "wrong",
                "name": "Visitor One",
                "credential_type": "temporary",
                "action_set_id": action_set_id,
            },
        )
        assert with_wrong_csrf.status_code == 403

        created = client.post(
            "/admin/credentials/new",
            data={
                "csrf_token": csrf,
                "name": "Visitor One",
                "credential_type": "temporary",
                "action_set_id": action_set_id,
                "valid_from": "",
                "valid_until": "2027-01-01T12:00",
                "max_uses": "",
                "recurring_windows": "",
                "notes": "Test note",
            },
        )
        assert created.status_code == 200
        assert "Credential created" in created.text
        assert "data:image/png;base64," in created.text
        assert created.text.count('target="_blank" rel="noopener"') == 4
        for label in (
            "Download QR PNG",
            "Download QR SVG",
            "Download pass PNG",
            "Download pass HTML",
        ):
            assert label in created.text
        payload_match = re.search(r"sa:v2:[A-Za-z0-9_-]{22,128}", created.text)
        assert payload_match is not None
        payload = payload_match.group(0)
        raw_token = payload.split("sa:v2:", 1)[1]
        assert len(raw_token) == 24

        engine = application.state.credential_engine
        credentials = engine.list_credentials(include_revoked=True)
        assert len(credentials) == 1
        credential = credentials[0]
        assert credential.name == "Visitor One"
        assert credential.credential_type is CredentialType.TEMPORARY
        assert credential.valid_until == datetime(2027, 1, 1, 5, 0, tzinfo=UTC)
        assert credential.notes == "Test note"
        assert credential.token_hash == token_hash(raw_token)

        qr_png = download_asset(client, credential.id, payload, "qr-png", csrf)
        assert qr_png.status_code == 200
        assert qr_png.headers["content-type"].startswith("image/png")
        assert qr_png.headers["content-disposition"] == (
            f'attachment; filename="schimudtaccess-{credential.id}.png"'
        )
        assert qr_png.content.startswith(b"\x89PNG\r\n\x1a\n")

        qr_svg = download_asset(client, credential.id, payload, "qr-svg", csrf)
        assert qr_svg.status_code == 200
        assert qr_svg.headers["content-type"].startswith("image/svg+xml")
        assert qr_svg.headers["content-disposition"] == (
            f'attachment; filename="schimudtaccess-{credential.id}.svg"'
        )
        qr_svg_text = qr_svg.content.decode("utf-8")
        assert qr_svg_text.startswith("<svg ")
        assert "viewBox=" in qr_svg_text
        assert payload not in qr_svg_text

        pass_png = download_asset(client, credential.id, payload, "pass-png", csrf)
        assert pass_png.status_code == 200
        assert pass_png.headers["content-type"].startswith("image/png")
        assert pass_png.headers["content-disposition"] == (
            f'attachment; filename="schimudtaccess-pass-{credential.id}.png"'
        )
        assert pass_png.content.startswith(b"\x89PNG\r\n\x1a\n")
        assert struct.unpack(">II", pass_png.content[16:24]) == (1080, 1920)

        pass_html_response = download_asset(client, credential.id, payload, "pass-html", csrf)
        assert pass_html_response.status_code == 200
        assert pass_html_response.headers["content-type"].startswith("text/html")
        assert pass_html_response.headers["content-disposition"] == (
            f'attachment; filename="schimudtaccess-pass-{credential.id}.html"'
        )
        pass_html = pass_html_response.content.decode("utf-8")
        assert "Visitor One" in pass_html
        assert "How to use" in pass_html
        assert "SchimudtACCESS" in pass_html
        assert "logo--schimudtaccess-compact" in pass_html
        assert "<svg" in pass_html
        assert "viewBox=" in pass_html
        assert "/admin" not in pass_html
        assert "Sign out" not in pass_html
        assert "csrf_token" not in pass_html

        no_csrf_download = client.post(
            f"/admin/credentials/{credential.id}/download",
            data={"payload": payload, "asset": "pass-png"},
        )
        assert no_csrf_download.status_code == 403
        stale_download = download_asset(
            client, credential.id, "sa:v2:" + "a" * 24, "pass-png", csrf
        )
        assert stale_download.status_code == 400
        assert "no longer current" in stale_download.text

        listing = client.get("/admin/credentials")
        assert listing.status_code == 200
        assert "Visitor One" in listing.text
        assert raw_token not in listing.text
        assert payload not in listing.text

        detail = client.get(f"/admin/credentials/{credential.id}")
        assert detail.status_code == 200
        assert credential.fingerprint in detail.text
        assert raw_token not in detail.text

        invalid = client.post(
            "/admin/credentials/new",
            data={
                "csrf_token": csrf,
                "name": "Bad",
                "credential_type": "limited_use",
                "action_set_id": action_set_id,
                "valid_from": "",
                "valid_until": "",
                "max_uses": "",
                "recurring_windows": "",
                "notes": "",
            },
        )
        assert invalid.status_code == 400
        assert "limited_use credentials require max_uses" in invalid.text
        assert len(engine.list_credentials(include_revoked=True)) == 1

        engine.redeem(credential.token_hash)
        audit_page = client.get("/admin/audit")
        assert audit_page.status_code == 200
        assert "Authorised" in audit_page.text
        assert "Visitor One" in audit_page.text
        assert raw_token not in audit_page.text
        filtered = client.get(f"/admin/audit?credential_id={credential.id}&limit=50")
        assert filtered.status_code == 200
        assert "Authorised" in filtered.text
        detail_after = client.get(f"/admin/credentials/{credential.id}")
        assert "Authorised" in detail_after.text

        revoked = client.post(
            f"/admin/credentials/{credential.id}/revoke",
            data={"csrf_token": csrf},
            follow_redirects=False,
        )
        assert revoked.status_code == 303
        revoked_credential = engine.get_credential(credential.id)
        assert revoked_credential is not None and revoked_credential.revoked_at is not None
        hidden = client.get("/admin/credentials")
        assert "Visitor One" not in hidden.text
        shown = client.get("/admin/credentials?include_revoked=1")
        assert "Visitor One" in shown.text
        assert "Revoked" in shown.text

        toggle_disable = client.post(
            "/admin/scanner",
            data={"csrf_token": csrf, "action": "disable"},
            follow_redirects=False,
        )
        assert toggle_disable.status_code == 303
        assert toggle_disable.headers["location"] == "/admin?notice=scanner_disabled"
        toggle_enable = client.post(
            "/admin/scanner",
            data={"csrf_token": csrf, "action": "enable"},
            follow_redirects=False,
        )
        assert toggle_enable.status_code == 303
        assert toggle_enable.headers["location"] == "/admin?notice=scanner_enable_failed"


def test_credential_creation_form_parses_recurring_windows(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        action_set_id = create_entry_action(application)
        install_session(client, settings, token)
        response = client.post(
            "/admin/credentials/new",
            data={
                "csrf_token": user.csrf_token,
                "action_set_id": action_set_id,
                "name": "Cleaner",
                "credential_type": "recurring",
                "valid_from": "",
                "valid_until": "",
                "max_uses": "5",
                "recurring_windows": "Mon-Fri 09:00-17:00\nFri 22:00-06:00",
                "notes": "",
            },
        )
        assert response.status_code == 200
        credential = application.state.credential_engine.list_credentials()[0]
        assert credential.credential_type is CredentialType.RECURRING
        assert credential.max_uses == 5
        assert len(credential.recurring_windows) == 2


def test_web_sets_permanent_expiry_on_creation_and_updates_or_clears_it(
    tmp_path: Path,
) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        action_set_id = create_entry_action(application)
        install_session(client, settings, token)
        form = client.get("/admin/credentials/new")
        assert 'data-types="permanent temporary single_use limited_use recurring"' in form.text

        created = client.post(
            "/admin/credentials/new",
            data={
                "csrf_token": user.csrf_token,
                "name": "Permanent with expiry",
                "credential_type": "permanent",
                "action_set_id": action_set_id,
                "valid_from": "",
                "valid_until": "2027-03-01T10:00",
                "max_uses": "",
                "recurring_windows": "",
                "notes": "",
            },
        )
        assert created.status_code == 200
        engine = application.state.credential_engine
        credential = engine.list_credentials()[0]
        assert credential.valid_until == datetime(2027, 3, 1, 3, 0, tzinfo=UTC)

        detail = client.get(f"/admin/credentials/{credential.id}")
        assert f"/admin/credentials/{credential.id}/expiry" in detail.text
        assert 'value="2027-03-01T10:00"' in detail.text

        cleared = client.post(
            f"/admin/credentials/{credential.id}/expiry",
            data={"csrf_token": user.csrf_token, "valid_until": ""},
            follow_redirects=False,
        )
        assert cleared.status_code == 303
        loaded = engine.get_credential(credential.id)
        assert loaded is not None and loaded.valid_until is None

        updated = client.post(
            f"/admin/credentials/{credential.id}/expiry",
            data={"csrf_token": user.csrf_token, "valid_until": "2027-04-01T09:30"},
            follow_redirects=False,
        )
        assert updated.status_code == 303
        loaded = engine.get_credential(credential.id)
        assert loaded is not None
        assert loaded.valid_until == datetime(2027, 4, 1, 2, 30, tzinfo=UTC)


def test_web_regenerates_credential_qr_and_revokes_old_code(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        install_session(client, settings, token)
        engine = application.state.credential_engine
        issued = engine.create_credential(
            name="Visitor",
            credential_type=CredentialType.PERMANENT,
        )
        credential_id = issued.credential.id
        old_token_hash = issued.credential.token_hash

        detail = client.get(f"/admin/credentials/{credential_id}")
        assert detail.status_code == 200
        assert f"/admin/credentials/{credential_id}/regenerate" in detail.text
        assert "Regenerate QR code" in detail.text

        forbidden = client.post(f"/admin/credentials/{credential_id}/regenerate", data={})
        assert forbidden.status_code == 403

        regenerated = client.post(
            f"/admin/credentials/{credential_id}/regenerate",
            data={"csrf_token": user.csrf_token},
        )
        assert regenerated.status_code == 200
        assert "QR code regenerated" in regenerated.text
        assert "previous qr code" in regenerated.text.lower()
        assert "data:image/png;base64," in regenerated.text
        assert "Download pass PNG" in regenerated.text
        payload_match = re.search(r"sa:v2:[A-Za-z0-9_-]{22,128}", regenerated.text)
        assert payload_match is not None
        new_payload = payload_match.group(0)
        assert new_payload != issued.payload
        new_token = new_payload.split("sa:v2:", 1)[1]

        new_download = download_asset(
            client, credential_id, new_payload, "pass-png", user.csrf_token
        )
        assert new_download.status_code == 200
        assert new_download.content.startswith(b"\x89PNG\r\n\x1a\n")
        old_download = download_asset(
            client, credential_id, issued.payload, "pass-png", user.csrf_token
        )
        assert old_download.status_code == 400
        assert "no longer current" in old_download.text

        loaded = engine.get_credential(credential_id)
        assert loaded is not None
        assert loaded.token_hash == token_hash(new_token)
        assert loaded.token_hash != old_token_hash
        assert engine.evaluate(old_token_hash).reason is DenialReason.UNKNOWN_CREDENTIAL
        assert engine.evaluate(loaded.token_hash).authorised is True

        detail_after = client.get(f"/admin/credentials/{credential_id}")
        assert new_payload not in detail_after.text
        assert new_token not in detail_after.text
        listing = client.get("/admin/credentials")
        assert new_payload not in listing.text
        assert new_token not in listing.text

        engine.revoke_credential(credential_id)
        revoked = client.post(
            f"/admin/credentials/{credential_id}/regenerate",
            data={"csrf_token": user.csrf_token},
        )
        assert revoked.status_code == 400
        assert "revoked credentials cannot be regenerated" in revoked.text

        missing = client.post(
            "/admin/credentials/missing/regenerate",
            data={"csrf_token": user.csrf_token},
        )
        assert missing.status_code == 404


def test_web_updates_credential_expiry(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    user, token = session_cookie(settings)
    expires = datetime(2027, 1, 1, 5, 0, tzinfo=UTC)
    with TestClient(application) as client:
        install_session(client, settings, token)
        credential = application.state.credential_engine.create_credential(
            name="Visitor",
            credential_type=CredentialType.TEMPORARY,
            valid_until=expires,
        ).credential
        detail = client.get(f"/admin/credentials/{credential.id}")
        assert detail.status_code == 200
        assert f"/admin/credentials/{credential.id}/expiry" in detail.text
        assert 'value="2027-01-01T12:00"' in detail.text

        forbidden = client.post(
            f"/admin/credentials/{credential.id}/expiry",
            data={"valid_until": "2027-02-01T15:30"},
        )
        assert forbidden.status_code == 403

        updated = client.post(
            f"/admin/credentials/{credential.id}/expiry",
            data={"csrf_token": user.csrf_token, "valid_until": "2027-02-01T15:30"},
            follow_redirects=False,
        )
        assert updated.status_code == 303
        assert updated.headers["location"].endswith("?notice=expiry_updated")
        loaded = application.state.credential_engine.get_credential(credential.id)
        assert loaded is not None
        assert loaded.valid_until == datetime(2027, 2, 1, 8, 30, tzinfo=UTC)

        detail_after = client.get(f"/admin/credentials/{credential.id}")
        assert "01 Feb 2027, 15:30" in detail_after.text
        assert 'value="2027-02-01T15:30"' in detail_after.text

        past = client.post(
            f"/admin/credentials/{credential.id}/expiry",
            data={"csrf_token": user.csrf_token, "valid_until": "2020-01-01T00:00"},
        )
        assert past.status_code == 400
        assert "valid_until must be" in past.text

        blank = client.post(
            f"/admin/credentials/{credential.id}/expiry",
            data={"csrf_token": user.csrf_token, "valid_until": ""},
        )
        assert blank.status_code == 400
        assert "temporary credentials require valid_until" in blank.text

        invalid = client.post(
            f"/admin/credentials/{credential.id}/expiry",
            data={"csrf_token": user.csrf_token, "valid_until": "not-a-date"},
        )
        assert invalid.status_code == 400
        assert "invalid date/time value" in invalid.text

        missing = client.post(
            "/admin/credentials/missing/expiry",
            data={"csrf_token": user.csrf_token, "valid_until": "2027-02-01T15:30"},
        )
        assert missing.status_code == 404


def test_unknown_credential_detail_returns_404(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    _user, token = session_cookie(settings)
    with TestClient(application) as client:
        install_session(client, settings, token)
        response = client.get("/admin/credentials/missing")
        assert response.status_code == 404
        assert "Credential not found" in response.text


def test_web_stylesheet_is_served(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        response = client.get("/static/app.css")
        assert response.status_code == 200
        assert response.headers["content-type"].startswith("text/css")
        assert "--accent" in response.text
        assert "--accent: #b20000" in response.text
        assert ".logo--schimudt" in response.text
        assert "--logo-red: currentColor" in response.text


def test_web_brand_logo_assets_are_served(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    passes = (
        "/static/logos/schimudt",
        "/static/logos/schimudtaccess-horizontal",
        "/static/logos/schimudtaccess-stacked",
        "/static/logos/schimudtaccess-compact",
        "/static/logos/schimudtaccess-mark",
    )
    with TestClient(create_app(settings)) as client:
        for name in passes:
            response = client.get(f"{name}.svg")
            assert response.status_code == 200
            assert response.headers["content-type"].startswith("image/svg+xml")
            assert "viewBox=" in response.text
        font = client.get("/static/fonts/GoogleSans-Variable.ttf")
        assert font.status_code == 200
        assert font.content.startswith(b"\x00\x01\x00\x00")


def test_web_configures_action_sets_failures_and_credential_assignment(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        install_session(client, settings, token)
        store = application.state.action_store

        forbidden = client.post(
            "/admin/actions/new",
            data={"name": "Entry", "cooldown_seconds": "30", "automations": "automation.a"},
        )
        assert forbidden.status_code == 403

        created = client.post(
            "/admin/actions/new",
            data={
                "csrf_token": user.csrf_token,
                "name": "Carport entry",
                "cooldown_seconds": "30",
                "automations": "automation.announce_visitor\nautomation.open_carport",
                "enabled": "on",
            },
            follow_redirects=False,
        )
        assert created.status_code == 303
        action_sets = store.list_sets()
        assert len(action_sets) == 1
        entry = action_sets[0]
        assert created.headers["location"].startswith(f"/admin/actions/{entry.id}")
        assert entry.automations == ("automation.announce_visitor", "automation.open_carport")

        listing = client.get("/admin/actions")
        assert listing.status_code == 200
        assert "Carport entry" in listing.text
        assert "automation.open_carport" in listing.text
        assert "Generic QR notification" in listing.text
        assert "Failure actions" in listing.text

        credential = application.state.credential_engine.create_credential(
            name="Visitor",
            credential_type=CredentialType.PERMANENT,
            action_set_id=entry.id,
        ).credential
        delete_in_use = client.post(
            f"/admin/actions/{entry.id}",
            data={"csrf_token": user.csrf_token, "action": "delete"},
        )
        assert delete_in_use.status_code == 400
        assert "still referenced" in delete_in_use.text

        second = store.create_set(
            name="Standby", cooldown_seconds=10, automations=["automation.standby"]
        )
        assigned = client.post(
            f"/admin/credentials/{credential.id}/action-set",
            data={"csrf_token": user.csrf_token, "action_set_id": second.id},
            follow_redirects=False,
        )
        assert assigned.status_code == 303
        loaded = application.state.credential_engine.get_credential(credential.id)
        assert loaded is not None and loaded.action_set_id == second.id

        bound = client.post(
            "/admin/actions/failures/unknown_credential",
            data={"csrf_token": user.csrf_token, "action_set_id": entry.id},
            follow_redirects=False,
        )
        assert bound.status_code == 303
        assert store.failure_plan(DenialReason.UNKNOWN_CREDENTIAL) is not None

        cleared = client.post(
            "/admin/actions/failures/unknown_credential",
            data={"csrf_token": user.csrf_token, "action_set_id": ""},
            follow_redirects=False,
        )
        assert cleared.status_code == 303
        assert store.failure_plan(DenialReason.UNKNOWN_CREDENTIAL) is None

        generic_bound = client.post(
            "/admin/actions/generic-qr",
            data={"csrf_token": user.csrf_token, "action_set_id": second.id},
            follow_redirects=False,
        )
        assert generic_bound.status_code == 303
        assert generic_bound.headers["location"] == "/admin/actions?notice=generic_qr_saved"
        assert store.generic_qr_binding_id() == second.id
        assert store.generic_qr_plan() is not None

        generic_cleared = client.post(
            "/admin/actions/generic-qr",
            data={"csrf_token": user.csrf_token, "action_set_id": ""},
            follow_redirects=False,
        )
        assert generic_cleared.status_code == 303
        assert generic_cleared.headers["location"] == "/admin/actions?notice=generic_qr_cleared"
        assert store.generic_qr_binding_id() is None
        assert store.generic_qr_plan() is None

        disabled = client.post(
            f"/admin/actions/{entry.id}",
            data={
                "csrf_token": user.csrf_token,
                "action": "save",
                "name": "Carport entry",
                "cooldown_seconds": "45",
                "automations": "automation.announce_visitor",
            },
            follow_redirects=False,
        )
        assert disabled.status_code == 303
        updated = store.get_set(entry.id)
        assert updated is not None
        assert updated.enabled is False
        assert updated.cooldown_seconds == 45
        assert updated.automations == ("automation.announce_visitor",)


def test_web_configures_failure_action_budget(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        install_session(client, settings, token)
        page = client.get("/admin/actions")
        assert page.status_code == 200
        assert "Failure-action budget" in page.text

        forbidden = client.post(
            "/admin/actions/dispatch-policy",
            data={"max_invocations": "3", "window_seconds": "45"},
        )
        assert forbidden.status_code == 403

        saved = client.post(
            "/admin/actions/dispatch-policy",
            data={
                "csrf_token": user.csrf_token,
                "max_invocations": "3",
                "window_seconds": "45.5",
            },
            follow_redirects=False,
        )
        assert saved.status_code == 303
        assert saved.headers["location"] == "/admin/actions?notice=dispatch_policy_saved"
        policy = application.state.action_store.dispatch_policy()
        assert policy.failure_action_max_invocations == 3
        assert policy.failure_action_window_seconds == 45.5

        invalid = client.post(
            "/admin/actions/dispatch-policy",
            data={
                "csrf_token": user.csrf_token,
                "max_invocations": "0",
                "window_seconds": "45",
            },
        )
        assert invalid.status_code == 400
        assert "from 1 to 10000" in invalid.text
        assert application.state.action_store.dispatch_policy().failure_action_max_invocations == 3


class FakeHomeAssistantClient:
    def __init__(
        self,
        *,
        connection: TriggerOutcome | None = None,
        triggers: list[TriggerOutcome] | None = None,
    ) -> None:
        self.connection = connection or TriggerOutcome(
            ActionResult.ACCEPTED, "Home Assistant connection succeeded", True
        )
        self.triggers = list(triggers or [])
        self.connection_calls = 0
        self.calls: list[str] = []

    def check_connection(self) -> TriggerOutcome:
        self.connection_calls += 1
        return self.connection

    def trigger(self, automation: str) -> TriggerOutcome:
        self.calls.append(automation)
        if self.triggers:
            return self.triggers.pop(0)
        return TriggerOutcome(ActionResult.ACCEPTED, "trigger accepted", True)


def test_web_tests_home_assistant_connection(tmp_path: Path) -> None:
    settings = web_settings(tmp_path, ha_url="https://ha.test", ha_token="token")
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        install_session(client, settings, token)
        page = client.get("/admin/actions")
        assert page.status_code == 200
        assert "Home Assistant connection" in page.text
        assert "Configured" in page.text
        assert "Test connection" in page.text

        forbidden = client.post("/admin/actions/test-connection", data={})
        assert forbidden.status_code == 403

        fake = FakeHomeAssistantClient()
        application.state.action_dispatcher = ActionDispatcher(
            client=fake,
            ledger=DispatchLedger(application.state.credential_engine.database),
        )
        result = client.post(
            "/admin/actions/test-connection",
            data={"csrf_token": user.csrf_token},
        )
        assert result.status_code == 200
        assert "Home Assistant connection succeeded" in result.text
        assert fake.connection_calls == 1
        assert application.state.runtime.snapshot().ha_connected is True


def test_web_action_test_reports_attempts_without_audit_or_cooldown(tmp_path: Path) -> None:
    settings = web_settings(tmp_path, ha_url="https://ha.test", ha_token="token")
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        install_session(client, settings, token)
        entry = application.state.action_store.create_set(
            name="Three steps",
            cooldown_seconds=30,
            automations=["automation.one", "automation.two", "automation.three"],
        )
        fake = FakeHomeAssistantClient(
            triggers=[
                TriggerOutcome(ActionResult.ACCEPTED, "trigger accepted", True),
                TriggerOutcome(ActionResult.REJECTED, "HTTP 400 from HA", True),
                TriggerOutcome(ActionResult.ACCEPTED, "must not run", True),
            ]
        )
        application.state.action_dispatcher = ActionDispatcher(
            client=fake,
            ledger=DispatchLedger(application.state.credential_engine.database),
        )
        detail = client.get(f"/admin/actions/{entry.id}")
        assert detail.status_code == 200
        assert "Test saved action" in detail.text

        forbidden = client.post(f"/admin/actions/{entry.id}/test", data={})
        assert forbidden.status_code == 403
        missing = client.post(
            "/admin/actions/missing/test",
            data={"csrf_token": user.csrf_token},
        )
        assert missing.status_code == 404

        tested = client.post(
            f"/admin/actions/{entry.id}/test",
            data={"csrf_token": user.csrf_token},
        )
        assert tested.status_code == 200
        assert "Test result" in tested.text
        assert "HTTP 400 from HA" in tested.text
        assert "Not attempted" in tested.text
        assert fake.calls == ["automation.one", "automation.two"]
        assert application.state.runtime.snapshot().ha_connected is True
        with application.state.credential_engine.database.connection() as conn:
            assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM action_dispatches").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM action_attempts").fetchone()[0] == 0


def test_web_unrevoke_rename_notes_and_update_max_uses(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        engine = application.state.credential_engine
        issued = engine.create_credential(
            name="Limited visitor",
            credential_type=CredentialType.LIMITED_USE,
            max_uses=2,
            notes="Initial remark",
        )
        credential_id = issued.credential.id
        install_session(client, settings, token)
        detail = client.get(f"/admin/credentials/{credential_id}")
        assert detail.status_code == 200
        assert f"/admin/credentials/{credential_id}/name" in detail.text
        assert f"/admin/credentials/{credential_id}/notes" in detail.text
        assert f"/admin/credentials/{credential_id}/max-uses" in detail.text

        renamed = client.post(
            f"/admin/credentials/{credential_id}/name",
            data={"csrf_token": user.csrf_token, "name": "Renamed visitor"},
            follow_redirects=False,
        )
        assert renamed.status_code == 303
        assert engine.get_credential(credential_id).name == "Renamed visitor"  # type: ignore[union-attr]

        noted = client.post(
            f"/admin/credentials/{credential_id}/notes",
            data={"csrf_token": user.csrf_token, "notes": "Updated remark"},
            follow_redirects=False,
        )
        assert noted.status_code == 303
        assert engine.get_credential(credential_id).notes == "Updated remark"  # type: ignore[union-attr]

        raised = client.post(
            f"/admin/credentials/{credential_id}/max-uses",
            data={"csrf_token": user.csrf_token, "max_uses": "4"},
            follow_redirects=False,
        )
        assert raised.status_code == 303
        assert engine.get_credential(credential_id).max_uses == 4  # type: ignore[union-attr]

        lowered = client.post(
            f"/admin/credentials/{credential_id}/max-uses",
            data={"csrf_token": user.csrf_token, "max_uses": "3"},
        )
        assert lowered.status_code == 400
        assert "not be lower" in lowered.text
        assert engine.get_credential(credential_id).max_uses == 4  # type: ignore[union-attr]

        revoked = client.post(
            f"/admin/credentials/{credential_id}/revoke",
            data={"csrf_token": user.csrf_token},
            follow_redirects=False,
        )
        assert revoked.status_code == 303
        revoked_detail = client.get(f"/admin/credentials/{credential_id}")
        assert f"/admin/credentials/{credential_id}/unrevoke" in revoked_detail.text

        restored = client.post(
            f"/admin/credentials/{credential_id}/unrevoke",
            data={"csrf_token": user.csrf_token},
            follow_redirects=False,
        )
        assert restored.status_code == 303
        loaded = engine.get_credential(credential_id)
        assert loaded is not None and loaded.revoked_at is None
        assert engine.evaluate(issued.credential.token_hash).authorised is True


def test_web_configures_default_good_qr_action(tmp_path: Path) -> None:
    settings = web_settings(tmp_path)
    application = create_app(settings)
    user, token = session_cookie(settings)
    with TestClient(application) as client:
        install_session(client, settings, token)
        store = application.state.action_store
        first = store.create_set(
            name="First", cooldown_seconds=30, automations=["automation.first"]
        )
        second = store.create_set(
            name="Second", cooldown_seconds=30, automations=["automation.second"]
        )
        page = client.get("/admin/actions")
        assert page.status_code == 200
        assert "Default action for good QR" in page.text

        forbidden = client.post(
            "/admin/actions/good-qr",
            data={"action_set_id": first.id},
        )
        assert forbidden.status_code == 403

        saved = client.post(
            "/admin/actions/good-qr",
            data={"csrf_token": user.csrf_token, "action_set_id": first.id},
            follow_redirects=False,
        )
        assert saved.status_code == 303
        assert saved.headers["location"] == "/admin/actions?notice=good_qr_saved"
        assert store.good_qr_binding_id() == first.id
        assert store.good_qr_plan() is not None

        replaced = client.post(
            "/admin/actions/good-qr",
            data={"csrf_token": user.csrf_token, "action_set_id": second.id},
            follow_redirects=False,
        )
        assert replaced.status_code == 303
        assert store.good_qr_binding_id() == second.id

        cleared = client.post(
            "/admin/actions/good-qr",
            data={"csrf_token": user.csrf_token, "action_set_id": ""},
            follow_redirects=False,
        )
        assert cleared.status_code == 303
        assert cleared.headers["location"] == "/admin/actions?notice=good_qr_cleared"
        assert store.good_qr_binding_id() is None
        assert store.good_qr_plan() is None
