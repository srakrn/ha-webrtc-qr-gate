"""Single-account local authentication and offline credential setup."""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import re
import secrets
import sqlite3
from collections.abc import Callable
from getpass import getpass

import pyotp

from schimudtaccess.config import Settings
from schimudtaccess.db import Database, DatabaseError

_MAX_PASSWORD_BYTES = 1024
_HASH_FORMAT = re.compile(r"scrypt-v1:([0-9a-f]{32}):([0-9a-f]{64})")
_USERNAME_FORMAT = re.compile(r"[a-zA-Z0-9_.@-]{1,64}")
_TOTP_SECRET_FORMAT = re.compile(r"[A-Z2-7]{32,128}")
LOGIN_WINDOW_SECONDS = 60
_MAX_ATTEMPTS = 5


class LoginRateLimited(RuntimeError):
    """The local admin login attempt budget has been exhausted."""


def _derive_password(password: bytes, salt: bytes) -> bytes:
    return hashlib.scrypt(password, salt=salt, n=2**15, r=8, p=3, dklen=32, maxmem=64 * 1024**2)


def hash_password(password: str) -> str:
    password_bytes = password.encode("utf-8")
    if len(password) < 12 or len(password_bytes) > _MAX_PASSWORD_BYTES:
        raise ValueError("Use at least 12 characters and at most 1024 UTF-8 bytes.")
    salt = secrets.token_bytes(16)
    return f"scrypt-v1:{salt.hex()}:{_derive_password(password_bytes, salt).hex()}"


class LocalAuthenticator:
    def __init__(self, settings: Settings, *, clock: Callable[[], float]) -> None:
        self.username = settings.local_username
        self._database = Database(settings.database_path)
        self._clock = clock
        configured_hash = settings.local_password_hash
        password_hash = configured_hash.get_secret_value() if configured_hash is not None else ""
        match = _HASH_FORMAT.fullmatch(password_hash)
        if not _USERNAME_FORMAT.fullmatch(self.username) or match is None:
            raise ValueError("invalid local username or password hash")
        self._salt = bytes.fromhex(match[1])
        self._expected = bytes.fromhex(match[2])
        configured_seed = settings.local_totp_secret
        seed = ""
        self._totp: pyotp.TOTP | None = None
        if configured_seed is not None:
            seed = configured_seed.get_secret_value().strip().upper()
            if not _TOTP_SECRET_FORMAT.fullmatch(seed):
                raise ValueError("invalid local TOTP secret")
            # Check that the unpadded base32 value has a valid length.
            base64.b32decode(seed + "=" * (-len(seed) % 8))
            self._totp = pyotp.TOTP(seed)
        if settings.session_secret is None:
            raise ValueError("missing session secret")
        # Local sessions cannot be used in OIDC mode and expire on credential rotation.
        self.session_key = hmac.digest(
            settings.session_secret.get_secret_value().encode(),
            f"schimudtaccess:local\0{self.username}\0{password_hash}\0{seed}".encode(),
            "sha256",
        ).hex()

    @property
    def mfa_enabled(self) -> bool:
        return self._totp is not None

    def _reserve_attempt(self, now: int) -> None:
        try:
            with self._database.transaction() as conn:
                row = conn.execute(
                    "SELECT window_start, attempts FROM local_auth_state WHERE id = 1"
                ).fetchone()
                if row is None:
                    raise DatabaseError("local login state is missing")
                start, attempts = int(row["window_start"]), int(row["attempts"])
                if not start <= now < start + LOGIN_WINDOW_SECONDS:
                    start, attempts = now, 0
                if attempts >= _MAX_ATTEMPTS:
                    raise LoginRateLimited
                conn.execute(
                    "UPDATE local_auth_state SET window_start = ?, attempts = ? WHERE id = 1",
                    (start, attempts + 1),
                )
        except sqlite3.Error as exc:
            raise DatabaseError("could not reserve local login attempt") from exc

    def verify(self, username: str, password: str, otp: str) -> bool:
        now = int(self._clock())
        self._reserve_attempt(now)
        password_bytes = password.encode("utf-8")
        if not password_bytes or len(password_bytes) > _MAX_PASSWORD_BYTES:
            return False
        username_matches = hmac.compare_digest(username.encode("utf-8"), self.username.encode())
        password_matches = hmac.compare_digest(
            _derive_password(password_bytes, self._salt), self._expected
        )
        if not (username_matches and password_matches):
            return False
        if self._totp is None:
            return True
        if not re.fullmatch(r"[0-9]{6}", otp):
            return False
        step = int(self._clock()) // self._totp.interval
        for candidate in (step + 1, step, step - 1):
            if candidate >= 0 and hmac.compare_digest(self._totp.generate_otp(candidate), otp):
                return self._consume_totp_step(candidate)
        return False

    def _consume_totp_step(self, step: int) -> bool:
        try:
            with self._database.transaction() as conn:
                result = conn.execute(
                    "UPDATE local_auth_state SET last_totp_step = ? "
                    "WHERE id = 1 AND last_totp_step < ?",
                    (step, step),
                )
                return result.rowcount == 1
        except sqlite3.Error as exc:
            raise DatabaseError("could not consume local TOTP code") from exc


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=["hash-password", "new-totp-secret"])
    args = parser.parse_args()
    if args.command == "new-totp-secret":
        print(pyotp.random_base32())
        return
    password = getpass("Password: ")
    if password != getpass("Confirm password: "):
        parser.error("Passwords do not match.")
    try:
        print(hash_password(password))
    except ValueError as exc:
        parser.error(str(exc))


if __name__ == "__main__":
    main()
