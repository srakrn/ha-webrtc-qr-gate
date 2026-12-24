"""Admin authentication, signed sessions and CSRF tokens."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

import httpx
import jwt
from pydantic import SecretStr

from schimudtaccess.config import Settings
from schimudtaccess.local_auth import LocalAuthenticator

_ALLOWED_ALGORITHMS = frozenset(
    {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"}
)
_STATE_COOKIE_MAX_AGE_SECONDS = 300


class AuthenticationError(RuntimeError):
    """Raised when login or session validation fails."""


class NotAuthorisedError(AuthenticationError):
    """Raised when an authenticated user is not in the configured admin group."""


class AuthNotConfiguredError(AuthenticationError):
    """Raised when the selected authentication mode is not fully configured."""


@dataclass(frozen=True, slots=True)
class SessionUser:
    subject: str
    email: str
    name: str
    groups: tuple[str, ...]
    csrf_token: str
    issued_at: int
    expires_at: int


@dataclass(frozen=True, slots=True)
class LoginState:
    state: str
    nonce: str
    code_verifier: str
    next_path: str
    expires_at: int


@dataclass(frozen=True, slots=True)
class Discovery:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    jwks_uri: str
    userinfo_endpoint: str | None
    end_session_endpoint: str | None


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def safe_next_path(value: str | None) -> str:
    """Only allow local relative paths after login to prevent open redirects."""
    if not value or not isinstance(value, str):
        return "/"
    if any(ord(char) < 32 for char in value):
        return "/"
    if not value.startswith("/") or value.startswith("//") or "\\" in value:
        return "/"
    parts = urlsplit(value)
    if parts.scheme or parts.netloc:
        return "/"
    return value


class SessionSigner:
    """Signs session/state payloads with HMAC-SHA256 using the configured secret."""

    def __init__(
        self,
        settings: Settings,
        *,
        clock: Callable[[], float] = time.time,
    ) -> None:
        if settings.session_secret is None:
            raise AuthNotConfiguredError("session_secret is not configured")
        self._secret = settings.session_secret.get_secret_value().encode("utf-8")
        self._session_ttl = settings.session_max_age_seconds
        self._clock = clock
        self.session_cookie_name = settings.session_cookie_name
        self.cookie_secure = settings.session_cookie_secure

    def _sign(self, payload: dict[str, Any]) -> str:
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        encoded = _b64url_encode(raw)
        signature = hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest()
        return f"{encoded}.{_b64url_encode(signature)}"

    def _verify(self, value: str) -> dict[str, Any] | None:
        if not value.isascii():
            return None
        try:
            encoded, signature = value.split(".", 1)
        except ValueError:
            return None
        expected = _b64url_encode(
            hmac.new(self._secret, encoded.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(signature, expected):
            return None
        try:
            payload = json.loads(_b64url_decode(encoded).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        if not isinstance(payload, dict):
            return None
        return payload

    def create_session(
        self,
        *,
        subject: str,
        email: str,
        name: str,
        groups: tuple[str, ...],
    ) -> tuple[SessionUser, str]:
        now = int(self._clock())
        user = SessionUser(
            subject=subject,
            email=email,
            name=name,
            groups=groups,
            csrf_token=secrets.token_urlsafe(32),
            issued_at=now,
            expires_at=now + self._session_ttl,
        )
        payload = {
            "sub": user.subject,
            "email": user.email,
            "name": user.name,
            "groups": list(user.groups),
            "csrf": user.csrf_token,
            "iat": user.issued_at,
            "exp": user.expires_at,
        }
        return user, self._sign(payload)

    def load_session(self, cookie_value: str | None) -> SessionUser | None:
        if not cookie_value:
            return None
        payload = self._verify(cookie_value)
        if payload is None:
            return None
        try:
            subject = str(payload["sub"])
            email = str(payload["email"])
            name = str(payload["name"])
            groups_raw = payload["groups"]
            csrf = str(payload["csrf"])
            issued_at = int(payload["iat"])
            expires_at = int(payload["exp"])
        except (KeyError, TypeError, ValueError):
            return None
        if not isinstance(groups_raw, list) or not all(isinstance(g, str) for g in groups_raw):
            return None
        if expires_at <= int(self._clock()):
            return None
        if not subject or not csrf:
            return None
        return SessionUser(
            subject=subject,
            email=email,
            name=name,
            groups=tuple(groups_raw),
            csrf_token=csrf,
            issued_at=issued_at,
            expires_at=expires_at,
        )

    def create_login_state(self, next_path: str) -> tuple[LoginState, str]:
        now = int(self._clock())
        login_state = LoginState(
            state=secrets.token_urlsafe(32),
            nonce=secrets.token_urlsafe(32),
            code_verifier=secrets.token_urlsafe(64),
            next_path=safe_next_path(next_path),
            expires_at=now + _STATE_COOKIE_MAX_AGE_SECONDS,
        )
        payload = {
            "state": login_state.state,
            "nonce": login_state.nonce,
            "code_verifier": login_state.code_verifier,
            "next": login_state.next_path,
            "exp": login_state.expires_at,
        }
        return login_state, self._sign(payload)

    def load_login_state(self, cookie_value: str | None) -> LoginState | None:
        if not cookie_value:
            return None
        payload = self._verify(cookie_value)
        if payload is None:
            return None
        try:
            login_state = LoginState(
                state=str(payload["state"]),
                nonce=str(payload["nonce"]),
                code_verifier=str(payload["code_verifier"]),
                next_path=safe_next_path(str(payload["next"])),
                expires_at=int(payload["exp"]),
            )
        except (KeyError, TypeError, ValueError):
            return None
        if login_state.expires_at <= int(self._clock()):
            return None
        if not (login_state.state and login_state.nonce and login_state.code_verifier):
            return None
        return login_state


class OidcClient:
    """Minimal confidential-client OIDC Authorization Code + PKCE S256 client."""

    def __init__(
        self,
        settings: Settings,
        *,
        client: httpx.Client | None = None,
        monotonic: Callable[[], float] = time.monotonic,
    ) -> None:
        if not settings.oidc_configured:
            raise AuthNotConfiguredError("OIDC authentication is not fully configured")
        assert settings.oidc_client_secret is not None
        self._issuer = settings.oidc_issuer.rstrip("/")
        self._client_id = settings.oidc_client_id
        self._client_secret = settings.oidc_client_secret.get_secret_value()
        self._redirect_uri = settings.oidc_redirect_uri
        self._scopes = settings.oidc_scopes
        self._client = client or httpx.Client(
            timeout=settings.oidc_timeout_seconds,
            follow_redirects=False,
        )
        self._owns_client = client is None
        self._monotonic = monotonic
        self._lock = threading.Lock()
        self._discovery: Discovery | None = None
        self._discovery_expires_at = 0.0
        self._jwks: dict[str | None, jwt.PyJWK] = {}
        self._jwks_expires_at = 0.0

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _get_discovery(self) -> Discovery:
        with self._lock:
            now = self._monotonic()
            if self._discovery is not None and now < self._discovery_expires_at:
                return self._discovery
        url = f"{self._issuer}/.well-known/openid-configuration"
        try:
            response = self._client.get(url, headers={"Accept": "application/json"})
        except httpx.HTTPError as exc:
            raise AuthenticationError(
                f"OIDC discovery request failed ({type(exc).__name__})"
            ) from exc
        if response.status_code != 200:
            raise AuthenticationError(f"OIDC discovery failed with HTTP {response.status_code}")
        try:
            data = response.json()
            discovery = Discovery(
                issuer=_require_url(data, "issuer"),
                authorization_endpoint=_require_url(data, "authorization_endpoint"),
                token_endpoint=_require_url(data, "token_endpoint"),
                jwks_uri=_require_url(data, "jwks_uri"),
                userinfo_endpoint=_optional_url(data, "userinfo_endpoint"),
                end_session_endpoint=_optional_url(data, "end_session_endpoint"),
            )
        except (ValueError, KeyError, TypeError) as exc:
            raise AuthenticationError("OIDC discovery response is invalid") from exc
        if discovery.issuer.rstrip("/") != self._issuer:
            raise AuthenticationError("OIDC discovery issuer mismatch")
        with self._lock:
            self._discovery = discovery
            self._discovery_expires_at = self._monotonic() + 3600.0
        return discovery

    def _get_jwks(
        self, discovery: Discovery, *, force_refresh: bool = False
    ) -> dict[str | None, jwt.PyJWK]:
        with self._lock:
            now = self._monotonic()
            if not force_refresh and self._jwks and now < self._jwks_expires_at:
                return dict(self._jwks)
        try:
            response = self._client.get(discovery.jwks_uri, headers={"Accept": "application/json"})
        except httpx.HTTPError as exc:
            raise AuthenticationError(f"OIDC JWKS request failed ({type(exc).__name__})") from exc
        if response.status_code != 200:
            raise AuthenticationError(f"OIDC JWKS request failed with HTTP {response.status_code}")
        try:
            data = response.json()
            keys = data["keys"]
            if not isinstance(keys, list):
                raise TypeError("keys must be a list")
            parsed: dict[str | None, jwt.PyJWK] = {}
            for raw_key in keys:
                if not isinstance(raw_key, dict):
                    raise TypeError("key must be an object")
                jwk = jwt.PyJWK(raw_key)
                parsed[str(raw_key.get("kid")) if raw_key.get("kid") is not None else None] = jwk
        except (ValueError, KeyError, TypeError, jwt.PyJWTError) as exc:
            raise AuthenticationError("OIDC JWKS response is invalid") from exc
        with self._lock:
            self._jwks = parsed
            self._jwks_expires_at = self._monotonic() + 3600.0
        return dict(parsed)

    def build_authorization_request(self, login_state: LoginState) -> str:
        discovery = self._get_discovery()
        challenge = _b64url_encode(
            hashlib.sha256(login_state.code_verifier.encode("ascii")).digest()
        )
        params = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": self._redirect_uri,
            "scope": self._scopes,
            "state": login_state.state,
            "nonce": login_state.nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        separator = "&" if "?" in discovery.authorization_endpoint else "?"
        return f"{discovery.authorization_endpoint}{separator}{urlencode(params, quote_via=quote)}"

    def exchange_code(self, code: str, login_state: LoginState) -> dict[str, Any]:
        discovery = self._get_discovery()
        try:
            response = self._client.post(
                discovery.token_endpoint,
                data={
                    "grant_type": "authorization_code",
                    "code": code,
                    "redirect_uri": self._redirect_uri,
                    "code_verifier": login_state.code_verifier,
                },
                auth=httpx.BasicAuth(self._client_id, self._client_secret),
                headers={"Accept": "application/json"},
            )
        except httpx.HTTPError as exc:
            raise AuthenticationError(f"OIDC token request failed ({type(exc).__name__})") from exc
        if response.status_code != 200:
            raise AuthenticationError(
                f"OIDC token exchange failed with HTTP {response.status_code}"
            )
        try:
            token_data = response.json()
            id_token = token_data["id_token"]
            if not isinstance(id_token, str) or not id_token:
                raise TypeError("id_token must be a string")
            access_token = token_data.get("access_token")
            if access_token is not None and not isinstance(access_token, str):
                raise TypeError("access_token must be a string")
            token_type = str(token_data.get("token_type", "Bearer"))
        except (ValueError, KeyError, TypeError) as exc:
            raise AuthenticationError("OIDC token response is invalid") from exc
        claims = self._validate_id_token(id_token, discovery, login_state.nonce)
        if access_token and discovery.userinfo_endpoint and token_type.lower() == "bearer":
            userinfo = self._fetch_userinfo(discovery.userinfo_endpoint, access_token)
            claims = _merge_claims(claims, userinfo)
        return _normalise_identity(claims)

    def _validate_id_token(self, id_token: str, discovery: Discovery, nonce: str) -> dict[str, Any]:
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as exc:
            raise AuthenticationError("OIDC id_token header is invalid") from exc
        algorithm = header.get("alg")
        if not isinstance(algorithm, str) or algorithm not in _ALLOWED_ALGORITHMS:
            raise AuthenticationError("OIDC id_token uses an unsupported algorithm")
        kid_raw = header.get("kid")
        kid = str(kid_raw) if kid_raw is not None else None
        keys = self._get_jwks(discovery)
        key = keys.get(kid)
        if key is None and kid is not None:
            keys = self._get_jwks(discovery, force_refresh=True)
            key = keys.get(kid)
        if key is None and kid is None and len(keys) == 1:
            key = next(iter(keys.values()))
        if key is None:
            raise AuthenticationError("OIDC id_token signing key not found")
        try:
            claims = jwt.decode(
                id_token,
                key.key,
                algorithms=[algorithm],
                audience=self._client_id,
                issuer=discovery.issuer,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError("OIDC id_token validation failed") from exc
        token_nonce = claims.get("nonce")
        if not isinstance(token_nonce, str) or not hmac.compare_digest(token_nonce, nonce):
            raise AuthenticationError("OIDC id_token nonce mismatch")
        return {str(k): v for k, v in claims.items()}

    def _fetch_userinfo(self, endpoint: str, access_token: str) -> dict[str, Any]:
        try:
            response = self._client.get(
                endpoint,
                headers={
                    "Authorization": f"Bearer {access_token}",
                    "Accept": "application/json",
                },
            )
        except httpx.HTTPError as exc:
            raise AuthenticationError(
                f"OIDC userinfo request failed ({type(exc).__name__})"
            ) from exc
        if response.status_code != 200:
            raise AuthenticationError(f"OIDC userinfo failed with HTTP {response.status_code}")
        try:
            data = response.json()
        except ValueError as exc:
            raise AuthenticationError("OIDC userinfo response is invalid") from exc
        if not isinstance(data, dict):
            raise AuthenticationError("OIDC userinfo response is invalid")
        return {str(k): v for k, v in data.items()}


def _require_url(data: Any, key: str) -> str:
    value = data[key]
    if not isinstance(value, str) or not value.lower().startswith(("http://", "https://")):
        raise ValueError(f"{key} must be an http(s) URL")
    return value


def _optional_url(data: Any, key: str) -> str | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, str) or not value.lower().startswith(("http://", "https://")):
        raise ValueError(f"{key} must be an http(s) URL")
    return value


def _merge_claims(id_claims: dict[str, Any], userinfo: dict[str, Any]) -> dict[str, Any]:
    id_sub = id_claims.get("sub")
    user_sub = userinfo.get("sub")
    if user_sub is not None and id_sub is not None and str(user_sub) != str(id_sub):
        raise AuthenticationError("OIDC userinfo subject mismatch")
    merged = dict(id_claims)
    for key, value in userinfo.items():
        if value is not None:
            merged[key] = value
    return merged


def _normalise_identity(claims: dict[str, Any]) -> dict[str, Any]:
    subject = claims.get("sub")
    if not isinstance(subject, str) or not subject:
        raise AuthenticationError("OIDC identity has no subject")
    groups_raw = claims.get("groups", [])
    if groups_raw is None:
        groups_raw = []
    if not isinstance(groups_raw, list) or not all(isinstance(group, str) for group in groups_raw):
        raise AuthenticationError("OIDC groups claim is invalid")
    email = claims.get("email") if isinstance(claims.get("email"), str) else ""
    name = claims.get("name") if isinstance(claims.get("name"), str) else ""
    if not name:
        preferred = claims.get("preferred_username")
        name = preferred if isinstance(preferred, str) else email or subject
    return {
        "subject": subject,
        "email": email,
        "name": name,
        "groups": tuple(groups_raw),
    }


class AuthService:
    """Coordinates the selected login mode and signed admin sessions."""

    def __init__(
        self,
        settings: Settings,
        *,
        oidc: OidcClient | None = None,
        signer: SessionSigner | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self.settings = settings
        self.signer: SessionSigner | None = None
        self.local: LocalAuthenticator | None = None
        self._oidc: OidcClient | None = None
        if settings.auth_mode == "local":
            # The login page reports incomplete or invalid local configuration.
            with suppress(ValueError):
                self.local = LocalAuthenticator(settings, clock=clock)
            if self.local is not None:
                local_signer_settings = settings.model_copy(
                    update={"session_secret": SecretStr(self.local.session_key)}
                )
                self.signer = SessionSigner(local_signer_settings, clock=clock)
        elif settings.oidc_configured:
            self.signer = signer if signer is not None else SessionSigner(settings, clock=clock)
            self._oidc = oidc if oidc is not None else OidcClient(settings)
        self._admin_group = settings.oidc_admin_group
        self.state_cookie_name = f"{settings.session_cookie_name}_oidc"
        self.local_state_cookie_name = f"{settings.session_cookie_name}_local_login"

    @property
    def configured(self) -> bool:
        return self.signer is not None and (self._oidc is not None or self.local is not None)

    def _require_oidc(self) -> OidcClient:
        if not self.configured or self._oidc is None:
            raise AuthNotConfiguredError("OIDC authentication is not configured")
        return self._oidc

    def _require_signer(self) -> SessionSigner:
        if self.signer is None:
            raise AuthNotConfiguredError("authentication is not configured")
        return self.signer

    def start_login(self, next_path: str) -> tuple[str, str]:
        oidc = self._require_oidc()
        login_state, state_token = self._require_signer().create_login_state(next_path)
        return oidc.build_authorization_request(login_state), state_token

    def complete_login(
        self, code: str, state_param: str, state_cookie: str | None
    ) -> tuple[SessionUser, str, str]:
        oidc = self._require_oidc()
        signer = self._require_signer()
        login_state = signer.load_login_state(state_cookie)
        if login_state is None:
            raise AuthenticationError("login state is missing or expired")
        if not hmac.compare_digest(login_state.state, state_param):
            raise AuthenticationError("login state mismatch")
        identity = oidc.exchange_code(code, login_state)
        groups = identity["groups"]
        if self._admin_group not in groups:
            raise NotAuthorisedError("account is not a member of the admin group")
        user, session_token = signer.create_session(
            subject=str(identity["subject"]),
            email=str(identity["email"]),
            name=str(identity["name"]),
            groups=groups,
        )
        return user, session_token, login_state.next_path

    def complete_local_login(self, username: str, password: str, otp: str) -> str | None:
        local = self.local
        if local is None:
            raise AuthNotConfiguredError("local authentication is not configured")
        if not local.verify(username, password, otp):
            return None
        _, token = self._require_signer().create_session(
            subject=local.username,
            email="",
            name=local.username,
            groups=(),
        )
        return token

    def load_session(self, cookie_value: str | None) -> SessionUser | None:
        if not self.configured or self.signer is None:
            return None
        user = self.signer.load_session(cookie_value)
        if user is None:
            return None
        if self.local is not None:
            return user if user.subject == self.local.username else None
        if self._admin_group not in user.groups:
            return None
        return user

    def verify_csrf(self, user: SessionUser, submitted_token: str | None) -> bool:
        return bool(submitted_token and submitted_token.isascii()) and hmac.compare_digest(
            user.csrf_token, submitted_token or ""
        )

    def close(self) -> None:
        if self._oidc is not None:
            self._oidc.close()
