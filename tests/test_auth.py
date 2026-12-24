from __future__ import annotations

from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from oidc_fake import FakeOidcProvider
from schimudtaccess.auth import (
    AuthenticationError,
    AuthNotConfiguredError,
    AuthService,
    NotAuthorisedError,
    OidcClient,
    SessionSigner,
    safe_next_path,
)
from schimudtaccess.config import Settings

T0 = 1_800_000_000.0


def auth_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "database_path": Path("./data/test.db"),
        "oidc_issuer": "https://idp.test",
        "oidc_client_id": "schimudtaccess-client",
        "oidc_client_secret": "test-client-secret",
        "oidc_redirect_uri": "https://access.test/auth/callback",
        "oidc_admin_group": "app_schimudtaccess_admin",
        "session_secret": "s" * 48,
        "session_cookie_secure": False,
    }
    values.update(overrides)
    return Settings(_env_file=None, **values)


def test_safe_next_path_blocks_external_redirects() -> None:
    assert safe_next_path("/admin/audit?limit=50") == "/admin/audit?limit=50"
    for value in [
        None,
        "",
        "https://evil.test/",
        "//evil.test/x",
        "/\\evil.test",
        "javascript:alert(1)",
        "/admin\r\nLocation: https://evil.test",
    ]:
        assert safe_next_path(value) == "/"


def test_session_signer_round_trip_tamper_and_expiry() -> None:
    clock = [T0]
    settings = auth_settings(session_max_age_seconds=60)
    signer = SessionSigner(settings, clock=lambda: clock[0])

    user, token = signer.create_session(
        subject="alice",
        email="alice@example.test",
        name="Alice",
        groups=("app_schimudtaccess_admin",),
    )
    assert user.csrf_token
    loaded = signer.load_session(token)
    assert loaded == user
    assert token not in repr(user)

    tampered = token[:-1] + ("A" if token[-1] != "A" else "B")
    assert signer.load_session(tampered) is None
    assert signer.load_session("garbage") is None
    assert signer.load_session(None) is None

    clock[0] += 61
    assert signer.load_session(token) is None


def test_login_state_round_trip_and_expiry() -> None:
    clock = [T0]
    signer = SessionSigner(auth_settings(), clock=lambda: clock[0])

    state, token = signer.create_login_state("https://evil.test")
    assert state.next_path == "/"
    loaded = signer.load_login_state(token)
    assert loaded == state
    assert signer.load_login_state(token + "x") is None
    clock[0] += 301
    assert signer.load_login_state(token) is None


def test_auth_service_unconfigured() -> None:
    settings = Settings(_env_file=None, database_path=Path("./data/test.db"))
    service = AuthService(settings)
    assert service.configured is False
    assert service.load_session("anything") is None
    with pytest.raises(AuthNotConfiguredError):
        service.start_login("/admin")


@pytest.mark.parametrize("groups_location", ["id_token", "userinfo", "both"])
def test_oidc_login_flow_success(groups_location: str) -> None:
    provider = FakeOidcProvider(groups_location=groups_location)
    settings = auth_settings()
    oidc = OidcClient(settings, client=provider.client())
    signer = SessionSigner(settings, clock=lambda: T0)
    service = AuthService(settings, oidc=oidc, signer=signer)

    authorization_url, state_token = service.start_login("/admin/credentials")
    parsed = urlsplit(authorization_url)
    query = parse_qs(parsed.query)
    assert authorization_url.startswith(provider.authorization_endpoint)
    assert query["response_type"] == ["code"]
    assert query["client_id"] == [settings.oidc_client_id]
    assert query["redirect_uri"] == [settings.oidc_redirect_uri]
    assert query["scope"] == ["openid profile email groups"]
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["state"][0]) > 20
    assert len(query["code_challenge"][0]) == 43

    login_state = signer.load_login_state(state_token)
    assert login_state is not None
    provider.nonce = login_state.nonce
    user, session_token, next_path = service.complete_login(
        "test-code", login_state.state, state_token
    )
    assert next_path == "/admin/credentials"
    assert user.subject == "alice-subject"
    assert user.email == "alice@example.test"
    assert user.name == "Alice Admin"
    assert "app_schimudtaccess_admin" in user.groups
    assert provider.token_requests[0]["grant_type"] == "authorization_code"
    assert provider.token_requests[0]["code"] == "test-code"
    assert provider.token_requests[0]["code_verifier"] == login_state.code_verifier
    assert provider.token_requests[0]["redirect_uri"] == settings.oidc_redirect_uri
    assert service.load_session(session_token) == user
    assert service.verify_csrf(user, user.csrf_token) is True
    assert service.verify_csrf(user, "wrong") is False


def test_oidc_state_mismatch_is_rejected() -> None:
    provider = FakeOidcProvider()
    settings = auth_settings()
    service = AuthService(
        settings,
        oidc=OidcClient(settings, client=provider.client()),
        signer=SessionSigner(settings, clock=lambda: T0),
    )
    _url, state_token = service.start_login("/admin")
    with pytest.raises(AuthenticationError, match="state mismatch"):
        service.complete_login("code", "wrong-state", state_token)
    with pytest.raises(AuthenticationError, match="missing or expired"):
        service.complete_login("code", "whatever", None)


def test_oidc_non_admin_group_is_denied() -> None:
    provider = FakeOidcProvider(groups=("some_other_group",))
    settings = auth_settings()
    signer = SessionSigner(settings, clock=lambda: T0)
    service = AuthService(
        settings,
        oidc=OidcClient(settings, client=provider.client()),
        signer=signer,
    )
    _url, state_token = service.start_login("/admin")
    login_state = signer.load_login_state(state_token)
    assert login_state is not None
    provider.nonce = login_state.nonce
    with pytest.raises(NotAuthorisedError):
        service.complete_login("code", login_state.state, state_token)


@pytest.mark.parametrize(
    "failure",
    ["bad_noncel", "bad_signature", "userinfo_subject", "token_status", "userinfo_status"],
)
def test_oidc_provider_failures_are_rejected(failure: str) -> None:
    provider = FakeOidcProvider()
    settings = auth_settings()
    signer = SessionSigner(settings, clock=lambda: T0)
    service = AuthService(
        settings,
        oidc=OidcClient(settings, client=provider.client()),
        signer=signer,
    )
    _url, state_token = service.start_login("/admin")
    login_state = signer.load_login_state(state_token)
    assert login_state is not None
    provider.nonce = login_state.nonce
    if failure == "bad_noncel":
        provider.omit_nonce = True
        provider.nonce = None
    elif failure == "bad_signature":
        provider.bad_signature = True
    elif failure == "userinfo_subject":
        provider.userinfo_subject_override = "mallory"
    elif failure == "token_status":
        provider.token_status = 500
    elif failure == "userinfo_status":
        provider.userinfo_status = 500

    with pytest.raises(AuthenticationError):
        service.complete_login("code", login_state.state, state_token)
