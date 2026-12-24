from __future__ import annotations

import json
import time
from typing import Any
from urllib.parse import parse_qs

import httpx
import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm


class FakeOidcProvider:
    """In-process OIDC provider served through httpx.MockTransport."""

    def __init__(
        self,
        *,
        issuer: str = "https://idp.test",
        client_id: str = "schimudtaccess-client",
        client_secret: str = "test-client-secret",
        subject: str = "alice-subject",
        email: str = "alice@example.test",
        name: str = "Alice Admin",
        groups: tuple[str, ...] = ("app_schimudtaccess_admin",),
        groups_location: str = "userinfo",
    ) -> None:
        self.issuer = issuer
        self.client_id = client_id
        self.client_secret = client_secret
        self.subject = subject
        self.email = email
        self.name = name
        self.groups = list(groups)
        self.groups_location = groups_location
        self.nonce: str | None = None
        self.token_status = 200
        self.userinfo_status = 200
        self.omit_nonce = False
        self.bad_signature = False
        self.userinfo_subject_override: str | None = None
        self.token_requests: list[dict[str, str]] = []
        self.userinfo_requests: list[str] = []
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        jwk = json.loads(RSAAlgorithm.to_jwk(self._private_key.public_key()))
        jwk.update({"kid": "test-key", "use": "sig", "alg": "RS256"})
        self.jwk = jwk

    @property
    def authorization_endpoint(self) -> str:
        return f"{self.issuer}/authorize"

    @property
    def token_endpoint(self) -> str:
        return f"{self.issuer}/token"

    @property
    def jwks_uri(self) -> str:
        return f"{self.issuer}/jwks"

    @property
    def userinfo_endpoint(self) -> str:
        return f"{self.issuer}/userinfo"

    def discovery_document(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": self.authorization_endpoint,
            "token_endpoint": self.token_endpoint,
            "jwks_uri": self.jwks_uri,
            "userinfo_endpoint": self.userinfo_endpoint,
        }

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self.handle))

    def make_id_token(self, nonce: str | None) -> str:
        now = int(time.time())
        claims: dict[str, Any] = {
            "iss": self.issuer,
            "sub": self.subject,
            "aud": self.client_id,
            "exp": now + 300,
            "iat": now,
            "email": self.email,
            "name": self.name,
        }
        if not self.omit_nonce:
            claims["nonce"] = nonce
        if self.groups_location == "id_token":
            claims["groups"] = list(self.groups)
        signing_key: Any = self._private_key
        if self.bad_signature:
            signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        return jwt.encode(
            claims,
            signing_key,
            algorithm="RS256",
            headers={"kid": "test-key"},
        )

    def handle(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(200, json=self.discovery_document())
        if path == "/jwks":
            return httpx.Response(200, json={"keys": [self.jwk]})
        if path == "/token":
            body = request.content.decode("utf-8")
            form = {key: values[0] for key, values in parse_qs(body).items()}
            self.token_requests.append(form)
            if request.headers.get("authorization", "") == "":
                return httpx.Response(401, json={"error": "invalid_client"})
            if self.token_status != 200:
                return httpx.Response(self.token_status, json={"error": "server_error"})
            return httpx.Response(
                200,
                json={
                    "access_token": "test-access-token",
                    "token_type": "Bearer",
                    "id_token": self.make_id_token(self.nonce),
                },
            )
        if path == "/userinfo":
            auth = request.headers.get("authorization", "")
            self.userinfo_requests.append(auth)
            if self.userinfo_status != 200:
                return httpx.Response(self.userinfo_status, json={"error": "server_error"})
            data: dict[str, Any] = {
                "sub": self.userinfo_subject_override or self.subject,
                "email": self.email,
                "name": self.name,
            }
            if self.groups_location in {"userinfo", "both"}:
                data["groups"] = list(self.groups)
            return httpx.Response(200, json=data)
        if path == "/authorize":
            return httpx.Response(200, text="authorize")
        return httpx.Response(404, json={"error": "not_found"})
