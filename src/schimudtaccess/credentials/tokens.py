"""Opaque credential token generation, hashing and payload envelope helpers.

Raw bearer tokens exist only transiently in memory. Storage, logs, metrics and
the scanner all use the SHA-256 hex hash of the token.

New credentials use the compact v2 envelope ``sa:v2:<token>`` with a 24
character token (18 random bytes = 144 bits) so the QR code stays at a low
version with larger, easier-to-read modules. Legacy
``schimudtaccess:v1:<token>`` payloads (32-128 char tokens) remain accepted
for already-issued credentials (ADR 0010).
"""

from __future__ import annotations

import hashlib
import re
import secrets

PAYLOAD_PREFIX = "schimudtaccess:v1:"
COMPACT_PAYLOAD_PREFIX = "sa:v2:"
MIN_TOKEN_LENGTH = 32
COMPACT_MIN_TOKEN_LENGTH = 22
MAX_TOKEN_LENGTH = 128
TOKEN_BYTES = 18
_LEGACY_TOKEN_RE = re.compile(rf"^[A-Za-z0-9_-]{{{MIN_TOKEN_LENGTH},{MAX_TOKEN_LENGTH}}}$")
_TOKEN_RE = re.compile(rf"^[A-Za-z0-9_-]{{{COMPACT_MIN_TOKEN_LENGTH},{MAX_TOKEN_LENGTH}}}$")
TOKEN_HASH_RE = re.compile(r"^[0-9a-f]{64}$")


def token_hash(token: str) -> str:
    """Return the lowercase SHA-256 hex digest used as the stored token key."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_valid_token(token: str) -> bool:
    """Return whether ``token`` fits the compact v2 token envelope."""
    return _TOKEN_RE.fullmatch(token) is not None


def is_valid_legacy_token(token: str) -> bool:
    """Return whether ``token`` fits the legacy v1 token envelope."""
    return _LEGACY_TOKEN_RE.fullmatch(token) is not None


def generate_token() -> str:
    """Generate a fresh cryptographically random token (144 bits of entropy)."""
    token = secrets.token_urlsafe(TOKEN_BYTES)
    if not is_valid_token(token):  # pragma: no cover - defensive invariant
        raise RuntimeError("generated token does not match the token envelope")
    return token


def build_payload(token: str) -> str:
    """Wrap a raw token in the compact v2 QR payload envelope."""
    if not is_valid_token(token):
        raise ValueError("token does not match the token envelope")
    return f"{COMPACT_PAYLOAD_PREFIX}{token}"


def token_fingerprint(token_hash_value: str) -> str:
    """Return the 12-character non-reversible fingerprint used in logs/audit."""
    if TOKEN_HASH_RE.fullmatch(token_hash_value):
        return token_hash_value[:12]
    return hashlib.sha256(token_hash_value.encode("utf-8")).hexdigest()[:12]
