"""SQLite-backed credential engine with atomic redemption and audit logging."""

from __future__ import annotations

import json
import logging
import sqlite3
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import datetime, timedelta
from uuid import uuid4
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from schimudtaccess.config import Settings
from schimudtaccess.credentials.models import (
    AccessDecision,
    AuditEvent,
    AuditSummary,
    Credential,
    CredentialNotFoundError,
    CredentialType,
    CredentialValidationError,
    DenialReason,
    IssuedCredential,
    RecurringWindow,
    Redemption,
)
from schimudtaccess.credentials.tokens import (
    generate_token,
    is_valid_token,
    token_fingerprint,
    token_hash,
)
from schimudtaccess.db import Database, DatabaseError
from schimudtaccess.timeutils import (
    ensure_utc,
    format_timestamp,
    parse_timestamp,
    utc_now,
)

logger = logging.getLogger(__name__)

_MAX_NAME_LENGTH = 200
_MAX_NOTES_LENGTH = 2000
_AUDIT_LIMIT_MAX = 1000


class CredentialStoreError(RuntimeError):
    """Raised when credential storage is unavailable for a write/read operation."""


class CredentialEngine:
    """Credential creation, evaluation, revocation, redemption and audit trail."""

    def __init__(
        self,
        database: Database,
        *,
        timezone: str | ZoneInfo = "Asia/Bangkok",
        clock: Callable[[], datetime] = utc_now,
        token_factory: Callable[[], str] = generate_token,
    ) -> None:
        self._database = database
        if isinstance(timezone, str):
            try:
                self._timezone = ZoneInfo(timezone)
            except (ZoneInfoNotFoundError, ValueError) as exc:
                raise ValueError(f"unknown timezone: {timezone!r}") from exc
        else:
            self._timezone = timezone
        self._clock = clock
        self._token_factory = token_factory

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        clock: Callable[[], datetime] = utc_now,
        token_factory: Callable[[], str] = generate_token,
    ) -> CredentialEngine:
        return cls(
            Database(settings.database_path),
            timezone=settings.timezone,
            clock=clock,
            token_factory=token_factory,
        )

    @property
    def database(self) -> Database:
        return self._database

    def migrate(self) -> tuple[int, ...]:
        return self._database.migrate()

    def create_credential(
        self,
        *,
        name: str,
        credential_type: CredentialType | str,
        valid_from: datetime | None = None,
        valid_until: datetime | None = None,
        max_uses: int | None = None,
        recurring_windows: Iterable[RecurringWindow] = (),
        notes: str = "",
        action_set_id: str | None = None,
    ) -> IssuedCredential:
        now = self._now()
        try:
            credential_type_value = CredentialType(str(credential_type))
        except ValueError as exc:
            raise CredentialValidationError(
                f"unknown credential type: {credential_type!r}"
            ) from exc
        name_value = _normalize_name(name)
        notes_value = _normalize_notes(notes)
        action_set_value = None if action_set_id is None else action_set_id.strip() or None
        windows = _normalize_recurring_windows(recurring_windows)
        valid_from_value = now if valid_from is None else _coerce_datetime(valid_from, "valid_from")
        valid_until_value = (
            None if valid_until is None else _coerce_datetime(valid_until, "valid_until")
        )

        max_uses_value = _validate_policy(
            credential_type=credential_type_value,
            valid_until=valid_until_value,
            valid_from=valid_from_value,
            now=now,
            max_uses=max_uses,
            recurring_windows=windows,
        )

        token = self._token_factory()
        if not is_valid_token(token):
            raise CredentialValidationError("token generator produced an invalid token")
        credential = Credential(
            id=str(uuid4()),
            name=name_value,
            token_hash=token_hash(token),
            credential_type=credential_type_value,
            valid_from=valid_from_value,
            valid_until=valid_until_value,
            max_uses=max_uses_value,
            use_count=0,
            action_set_id=action_set_value,
            recurring_windows=windows,
            notes=notes_value,
            created_at=now,
            revoked_at=None,
            last_accessed_at=None,
        )
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO credentials (
                        id, name, token_hash, credential_type, valid_from, valid_until,
                        max_uses, use_count, action_set_id,
                        recurring_windows, notes, created_at, revoked_at, last_accessed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        credential.id,
                        credential.name,
                        credential.token_hash,
                        credential.credential_type.value,
                        format_timestamp(credential.valid_from),
                        _format_optional_timestamp(credential.valid_until),
                        credential.max_uses,
                        credential.use_count,
                        credential.action_set_id,
                        _encode_json([window.to_dict() for window in credential.recurring_windows]),
                        credential.notes,
                        format_timestamp(credential.created_at),
                        None,
                        None,
                    ),
                )
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to create credential") from exc
        return IssuedCredential(credential=credential, token=token)

    def get_credential(self, credential_id: str) -> Credential | None:
        try:
            with self._database.connection() as conn:
                row = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to read credential") from exc
        if row is None:
            return None
        return _row_to_credential(row)

    def list_credentials(self, *, include_revoked: bool = False) -> list[Credential]:
        query = "SELECT * FROM credentials"
        if not include_revoked:
            query += " WHERE revoked_at IS NULL"
        query += " ORDER BY created_at DESC, id DESC"
        try:
            with self._database.connection() as conn:
                rows = conn.execute(query).fetchall()
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to list credentials") from exc
        return [_row_to_credential(row) for row in rows]

    def revoke_credential(self, credential_id: str, *, at: datetime | None = None) -> Credential:
        revoked_at = self._resolve_time(at)
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                if row is None:
                    raise CredentialNotFoundError(credential_id)
                if row["revoked_at"] is None:
                    conn.execute(
                        "UPDATE credentials SET revoked_at = ? WHERE id = ?",
                        (format_timestamp(revoked_at), credential_id),
                    )
                    row = conn.execute(
                        "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                    ).fetchone()
                    assert row is not None
                return _row_to_credential(row)
        except CredentialNotFoundError:
            raise
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to revoke credential") from exc

    def unrevoke_credential(self, credential_id: str) -> Credential:
        """Restore access for a revoked credential without changing its token."""
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                if row is None:
                    raise CredentialNotFoundError(credential_id)
                if row["revoked_at"] is not None:
                    conn.execute(
                        "UPDATE credentials SET revoked_at = NULL WHERE id = ?",
                        (credential_id,),
                    )
                    row = conn.execute(
                        "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                    ).fetchone()
                    assert row is not None
                return _row_to_credential(row)
        except CredentialNotFoundError:
            raise
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to unrevoke credential") from exc

    def rename_credential(self, credential_id: str, name: str) -> Credential:
        """Change a credential's display name without replacing its token."""
        name_value = _normalize_name(name)
        return self._update_active_credential(
            credential_id,
            "name = ?",
            (name_value,),
            error_message="failed to rename credential",
        )

    def update_notes(self, credential_id: str, notes: str) -> Credential:
        """Replace a credential's free-form remarks without replacing its token."""
        notes_value = _normalize_notes(notes)
        return self._update_active_credential(
            credential_id,
            "notes = ?",
            (notes_value,),
            error_message="failed to update credential notes",
        )

    def update_max_uses(self, credential_id: str, max_uses: int) -> Credential:
        """Increase a credential's usage limit; it can never be lowered."""
        if isinstance(max_uses, bool) or not isinstance(max_uses, int) or max_uses < 1:
            raise CredentialValidationError("max_uses must be a positive integer")
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                if row is None:
                    raise CredentialNotFoundError(credential_id)
                current = _row_to_credential(row)
                if current.revoked_at is not None:
                    raise CredentialValidationError("revoked credentials cannot be modified")
                if current.credential_type is CredentialType.SINGLE_USE:
                    raise CredentialValidationError(
                        "single_use credentials cannot change their usage limit"
                    )
                if current.max_uses is None:
                    raise CredentialValidationError(
                        "credential does not have a usage limit to update"
                    )
                if max_uses < current.max_uses:
                    raise CredentialValidationError(
                        "max_uses must not be lower than the current limit"
                    )
                conn.execute(
                    "UPDATE credentials SET max_uses = ? WHERE id = ?",
                    (max_uses, credential_id),
                )
                updated = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                assert updated is not None
                return _row_to_credential(updated)
        except CredentialNotFoundError:
            raise
        except (CredentialValidationError, DatabaseError, sqlite3.Error) as exc:
            if isinstance(exc, CredentialValidationError):
                raise
            raise CredentialStoreError("failed to update usage limit") from exc

    def _update_active_credential(
        self,
        credential_id: str,
        assignment: str,
        params: tuple[object, ...],
        *,
        error_message: str,
    ) -> Credential:
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                if row is None:
                    raise CredentialNotFoundError(credential_id)
                current = _row_to_credential(row)
                if current.revoked_at is not None:
                    raise CredentialValidationError("revoked credentials cannot be modified")
                conn.execute(
                    f"UPDATE credentials SET {assignment} WHERE id = ?",
                    (*params, credential_id),
                )
                updated = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                assert updated is not None
                return _row_to_credential(updated)
        except CredentialNotFoundError:
            raise
        except (CredentialValidationError, DatabaseError, sqlite3.Error) as exc:
            if isinstance(exc, CredentialValidationError):
                raise
            raise CredentialStoreError(error_message) from exc

    def regenerate_credential(self, credential_id: str) -> IssuedCredential:
        """Replace a credential's token so the previous QR code stops working."""
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                if row is None:
                    raise CredentialNotFoundError(credential_id)
                current = _row_to_credential(row)
                if current.revoked_at is not None:
                    raise CredentialValidationError("revoked credentials cannot be regenerated")
                token = self._token_factory()
                if not is_valid_token(token):
                    raise CredentialValidationError("token generator produced an invalid token")
                conn.execute(
                    "UPDATE credentials SET token_hash = ? WHERE id = ?",
                    (token_hash(token), credential_id),
                )
                updated = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                assert updated is not None
                return IssuedCredential(credential=_row_to_credential(updated), token=token)
        except CredentialNotFoundError:
            raise
        except (CredentialValidationError, DatabaseError, sqlite3.Error) as exc:
            if isinstance(exc, CredentialValidationError):
                raise
            raise CredentialStoreError("failed to regenerate credential") from exc

    def update_valid_until(self, credential_id: str, valid_until: datetime | None) -> Credential:
        """Change when an existing credential expires without replacing its token."""
        now = self._now()
        normalized = None if valid_until is None else _coerce_datetime(valid_until, "valid_until")
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                if row is None:
                    raise CredentialNotFoundError(credential_id)
                current = _row_to_credential(row)
                if current.revoked_at is not None:
                    raise CredentialValidationError("revoked credentials cannot be modified")
                if normalized is None and current.credential_type is CredentialType.TEMPORARY:
                    raise CredentialValidationError("temporary credentials require valid_until")
                if normalized is not None:
                    if normalized <= current.valid_from:
                        raise CredentialValidationError("valid_until must be after valid_from")
                    if normalized <= now:
                        raise CredentialValidationError("valid_until must be in the future")
                conn.execute(
                    "UPDATE credentials SET valid_until = ? WHERE id = ?",
                    (_format_optional_timestamp(normalized), credential_id),
                )
                updated = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                assert updated is not None
                return _row_to_credential(updated)
        except CredentialNotFoundError:
            raise
        except (CredentialValidationError, DatabaseError, sqlite3.Error) as exc:
            if isinstance(exc, CredentialValidationError):
                raise
            raise CredentialStoreError("failed to update expiry") from exc

    def assign_action_set(self, credential_id: str, action_set_id: str) -> Credential:
        """Assign an existing enabled action set without changing the QR token."""
        cleaned = action_set_id.strip()
        if not cleaned:
            raise CredentialValidationError("action set is required")
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT enabled FROM action_sets WHERE id = ?", (cleaned,)
                ).fetchone()
                if row is None or not bool(row["enabled"]):
                    raise CredentialValidationError("action set is unavailable")
                cursor = conn.execute(
                    "UPDATE credentials SET action_set_id = ? WHERE id = ?",
                    (cleaned, credential_id),
                )
                if cursor.rowcount != 1:
                    raise CredentialNotFoundError(credential_id)
                updated = conn.execute(
                    "SELECT * FROM credentials WHERE id = ?", (credential_id,)
                ).fetchone()
                assert updated is not None
                return _row_to_credential(updated)
        except CredentialNotFoundError:
            raise
        except (CredentialValidationError, DatabaseError, sqlite3.Error) as exc:
            if isinstance(exc, CredentialValidationError):
                raise
            raise CredentialStoreError("failed to assign action set") from exc

    def evaluate(
        self,
        token_hash_value: str,
        *,
        at: datetime | None = None,
    ) -> AccessDecision:
        """Evaluate a credential without consuming usage or writing audit rows."""
        now = self._resolve_time(at)
        fingerprint = token_fingerprint(token_hash_value)
        try:
            with self._database.connection() as conn:
                row = conn.execute(
                    "SELECT * FROM credentials WHERE token_hash = ?", (token_hash_value,)
                ).fetchone()
            if row is None:
                return AccessDecision(
                    authorised=False,
                    reason=DenialReason.UNKNOWN_CREDENTIAL,
                    credential=None,
                    fingerprint=fingerprint,
                )
            credential = _row_to_credential(row)
            return self._decision_for(credential, now)
        except (DatabaseError, sqlite3.Error, ValueError, KeyError, TypeError) as exc:
            logger.error(
                "credential evaluation unavailable; failing closed fingerprint=%s error=%s",
                fingerprint,
                type(exc).__name__,
            )
            return AccessDecision(
                authorised=False,
                reason=DenialReason.ENGINE_UNAVAILABLE,
                credential=None,
                fingerprint=fingerprint,
            )

    def redeem(
        self,
        token_hash_value: str,
        *,
        at: datetime | None = None,
        cancelled: Callable[[], bool] | None = None,
    ) -> Redemption:
        """Atomically validate and consume one use of a credential.

        Validation, the usage counter increment and the audit event happen in
        one ``BEGIN IMMEDIATE`` transaction, so concurrent redemptions of a
        single-use credential cannot both succeed. Any storage failure rolls
        back and returns a fail-closed denial. Cancellation before validation
        returns without reserving usage or writing an audit row.
        """
        explicit_time = None if at is None else _coerce_datetime(at, "at")
        fingerprint = token_fingerprint(token_hash_value)
        try:
            with self._database.transaction(immediate=True) as conn:
                if cancelled is not None and cancelled():
                    return Redemption(AccessDecision(False, None, None, fingerprint), None, None)
                now = explicit_time if explicit_time is not None else self._now()
                row = conn.execute(
                    "SELECT * FROM credentials WHERE token_hash = ?", (token_hash_value,)
                ).fetchone()
                if row is None:
                    decision = AccessDecision(
                        authorised=False,
                        reason=DenialReason.UNKNOWN_CREDENTIAL,
                        credential=None,
                        fingerprint=fingerprint,
                    )
                    audit_id = _insert_audit(
                        conn,
                        timestamp=now,
                        decision=decision,
                    )
                    return Redemption(
                        decision=decision,
                        audit_event_id=audit_id,
                        remaining_uses=None,
                    )

                credential = _row_to_credential(row)
                decision = self._decision_for(credential, now)
                if decision.authorised:
                    cursor = conn.execute(
                        """
                        UPDATE credentials
                        SET use_count = use_count + 1, last_accessed_at = ?
                        WHERE id = ?
                          AND revoked_at IS NULL
                          AND use_count = ?
                          AND (max_uses IS NULL OR use_count < max_uses)
                        """,
                        (format_timestamp(now), credential.id, credential.use_count),
                    )
                    if cursor.rowcount != 1:
                        raise CredentialStoreError(
                            "atomic usage reservation did not match exactly one row"
                        )
                    updated = replace(
                        credential,
                        use_count=credential.use_count + 1,
                        last_accessed_at=now,
                    )
                    decision = AccessDecision(
                        authorised=True,
                        reason=None,
                        credential=updated,
                        fingerprint=credential.fingerprint,
                    )
                    audit_id = _insert_audit(
                        conn,
                        timestamp=now,
                        decision=decision,
                    )
                    return Redemption(
                        decision=decision,
                        audit_event_id=audit_id,
                        remaining_uses=updated.remaining_uses,
                    )

                audit_id = _insert_audit(
                    conn,
                    timestamp=now,
                    decision=decision,
                )
                return Redemption(
                    decision=decision,
                    audit_event_id=audit_id,
                    remaining_uses=credential.remaining_uses,
                )
        except (
            DatabaseError,
            sqlite3.Error,
            CredentialStoreError,
            ValueError,
            KeyError,
            TypeError,
        ) as exc:
            logger.error(
                "credential redemption unavailable; failing closed fingerprint=%s error=%s",
                fingerprint,
                type(exc).__name__,
            )
            return Redemption(
                decision=AccessDecision(
                    authorised=False,
                    reason=DenialReason.ENGINE_UNAVAILABLE,
                    credential=None,
                    fingerprint=fingerprint,
                ),
                audit_event_id=None,
                remaining_uses=None,
            )

    def get_audit_event(self, audit_event_id: int) -> AuditEvent | None:
        try:
            with self._database.connection() as conn:
                row = conn.execute(
                    "SELECT * FROM audit_events WHERE id = ?", (audit_event_id,)
                ).fetchone()
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to read audit event") from exc
        return None if row is None else _row_to_audit_event(row)

    def record_denial(
        self,
        token_hash_value: str,
        reason: DenialReason,
        *,
        at: datetime | None = None,
        credential: Credential | None = None,
    ) -> AuditEvent:
        """Record a denied access attempt without consuming credential usage."""
        if not isinstance(reason, DenialReason):
            raise CredentialValidationError("reason must be a DenialReason")
        now = self._resolve_time(at)
        fingerprint = (
            credential.fingerprint
            if credential is not None
            else token_fingerprint(token_hash_value)
        )
        try:
            with self._database.transaction(immediate=True) as conn:
                credential_id = credential.id if credential is not None else None
                if credential_id is None:
                    row = conn.execute(
                        "SELECT id FROM credentials WHERE token_hash = ?", (token_hash_value,)
                    ).fetchone()
                    if row is not None:
                        credential_id = str(row["id"])
                cursor = conn.execute(
                    """
                    INSERT INTO audit_events (
                        timestamp, credential_id, credential_fingerprint,
                        authorization_result, denial_reason
                    ) VALUES (?, ?, ?, 'denied', ?)
                    """,
                    (
                        format_timestamp(now),
                        credential_id,
                        fingerprint,
                        reason.value,
                    ),
                )
                audit_id = cursor.lastrowid
                if audit_id is None:  # pragma: no cover - defensive invariant
                    raise CredentialStoreError("audit event insert returned no id")
                row = conn.execute(
                    "SELECT * FROM audit_events WHERE id = ?", (audit_id,)
                ).fetchone()
                if row is None:  # pragma: no cover - defensive invariant
                    raise CredentialStoreError("audit event could not be reloaded")
                return _row_to_audit_event(row)
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to record denied access") from exc

    def audit_summary(self) -> AuditSummary:
        try:
            with self._database.connection() as conn:
                row = conn.execute(
                    """
                    SELECT
                        COALESCE(SUM(
                            CASE WHEN authorization_result = 'authorised' THEN 1 ELSE 0 END
                        ), 0) AS total_authorised,
                        COALESCE(SUM(
                            CASE WHEN authorization_result = 'denied' THEN 1 ELSE 0 END
                        ), 0) AS total_denied,
                        MAX(
                            CASE WHEN authorization_result = 'authorised' THEN timestamp END
                        ) AS last_authorised_at,
                        MAX(
                            CASE WHEN authorization_result = 'denied' THEN timestamp END
                        ) AS last_denied_at
                    FROM audit_events
                    """
                ).fetchone()
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to read audit summary") from exc
        if row is None:  # pragma: no cover - aggregate always returns one row
            return AuditSummary(0, 0, None, None)
        return AuditSummary(
            total_authorised=int(row["total_authorised"]),
            total_denied=int(row["total_denied"]),
            last_authorised_at=(
                None
                if row["last_authorised_at"] is None
                else parse_timestamp(str(row["last_authorised_at"]))
            ),
            last_denied_at=(
                None
                if row["last_denied_at"] is None
                else parse_timestamp(str(row["last_denied_at"]))
            ),
        )

    def list_audit_events(
        self,
        *,
        credential_id: str | None = None,
        limit: int = 100,
    ) -> list[AuditEvent]:
        if not 1 <= limit <= _AUDIT_LIMIT_MAX:
            raise CredentialValidationError(f"limit must be between 1 and {_AUDIT_LIMIT_MAX}")
        query = "SELECT * FROM audit_events"
        params: list[object] = []
        if credential_id is not None:
            query += " WHERE credential_id = ?"
            params.append(credential_id)
        query += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        try:
            with self._database.connection() as conn:
                rows = conn.execute(query, params).fetchall()
                events = [_row_to_audit_event(row) for row in rows]
                summaries = _action_summaries(conn, [event.id for event in events])
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to read audit events") from exc
        return [
            replace(
                event,
                action_set=summaries[event.id][0] if event.id in summaries else None,
                action_result=summaries[event.id][1] if event.id in summaries else None,
            )
            for event in events
        ]

    def prune_audit_events(
        self,
        retention_days: int,
        *,
        at: datetime | None = None,
    ) -> int:
        if isinstance(retention_days, bool) or not isinstance(retention_days, int):
            raise CredentialValidationError("retention_days must be an integer")
        if retention_days < 1:
            raise CredentialValidationError("retention_days must be at least 1")
        cutoff = self._resolve_time(at) - timedelta(days=retention_days)
        try:
            with self._database.transaction(immediate=True) as conn:
                cursor = conn.execute(
                    "DELETE FROM audit_events WHERE timestamp < ?",
                    (format_timestamp(cutoff),),
                )
                return max(0, cursor.rowcount)
        except (DatabaseError, sqlite3.Error) as exc:
            raise CredentialStoreError("failed to prune audit events") from exc

    def _decision_for(self, credential: Credential, at: datetime) -> AccessDecision:
        reason: DenialReason | None = None
        if credential.revoked_at is not None:
            reason = DenialReason.REVOKED
        elif at < credential.valid_from:
            reason = DenialReason.NOT_YET_VALID
        elif credential.valid_until is not None and at >= credential.valid_until:
            reason = DenialReason.EXPIRED
        elif credential.max_uses is not None and credential.use_count >= credential.max_uses:
            reason = DenialReason.USAGE_LIMIT_REACHED
        elif credential.recurring_windows:
            local_time = at.astimezone(self._timezone)
            if not any(window.matches(local_time) for window in credential.recurring_windows):
                reason = DenialReason.OUTSIDE_SCHEDULE
        return AccessDecision(
            authorised=reason is None,
            reason=reason,
            credential=credential,
            fingerprint=credential.fingerprint,
        )

    def _now(self) -> datetime:
        return ensure_utc(self._clock())

    def _resolve_time(self, at: datetime | None) -> datetime:
        if at is None:
            return self._now()
        return _coerce_datetime(at, "at")


def _encode_json(value: object) -> str:
    return json.dumps(value, separators=(",", ":"), sort_keys=True)


def _coerce_datetime(value: datetime, field_name: str) -> datetime:
    if not isinstance(value, datetime):
        raise CredentialValidationError(f"{field_name} must be a timezone-aware datetime")
    try:
        return ensure_utc(value)
    except ValueError as exc:
        raise CredentialValidationError(f"{field_name} must be timezone-aware") from exc


def _format_optional_timestamp(value: datetime | None) -> str | None:
    return None if value is None else format_timestamp(value)


def _normalize_name(name: str) -> str:
    if not isinstance(name, str):
        raise CredentialValidationError("name must be a string")
    cleaned = name.strip()
    if not cleaned:
        raise CredentialValidationError("name must not be empty")
    if len(cleaned) > _MAX_NAME_LENGTH:
        raise CredentialValidationError(f"name must be at most {_MAX_NAME_LENGTH} characters")
    if any(ord(char) < 32 for char in cleaned):
        raise CredentialValidationError("name must not contain control characters")
    return cleaned


def _normalize_notes(notes: str) -> str:
    if not isinstance(notes, str):
        raise CredentialValidationError("notes must be a string")
    if len(notes) > _MAX_NOTES_LENGTH:
        raise CredentialValidationError(f"notes must be at most {_MAX_NOTES_LENGTH} characters")
    if "\x00" in notes:
        raise CredentialValidationError("notes must not contain NUL characters")
    return notes.strip()


def _normalize_recurring_windows(
    windows: Iterable[RecurringWindow],
) -> tuple[RecurringWindow, ...]:
    if isinstance(windows, (str, bytes)):
        raise CredentialValidationError("recurring_windows must be a collection")
    normalized: list[RecurringWindow] = []
    for window in windows:
        if not isinstance(window, RecurringWindow):
            raise CredentialValidationError("recurring_windows must contain RecurringWindow items")
        normalized.append(window)
    return tuple(normalized)


def _validate_policy(
    *,
    credential_type: CredentialType,
    valid_from: datetime,
    valid_until: datetime | None,
    now: datetime,
    max_uses: int | None,
    recurring_windows: tuple[RecurringWindow, ...],
) -> int | None:
    if valid_until is not None:
        if valid_until <= valid_from:
            raise CredentialValidationError("valid_until must be after valid_from")
        if valid_until <= now:
            raise CredentialValidationError("valid_until must be in the future")
    if max_uses is not None and (
        isinstance(max_uses, bool) or not isinstance(max_uses, int) or max_uses < 1
    ):
        raise CredentialValidationError("max_uses must be a positive integer")
    if recurring_windows and credential_type is not CredentialType.RECURRING:
        raise CredentialValidationError(
            "recurring_windows are only allowed for recurring credentials"
        )

    if credential_type is CredentialType.PERMANENT:
        if max_uses is not None:
            raise CredentialValidationError("permanent credentials cannot have max_uses")
        return None
    if credential_type is CredentialType.TEMPORARY:
        if valid_until is None:
            raise CredentialValidationError("temporary credentials require valid_until")
        if max_uses is not None:
            raise CredentialValidationError("temporary credentials cannot have max_uses")
        return None
    if credential_type is CredentialType.SINGLE_USE:
        if max_uses not in (None, 1):
            raise CredentialValidationError("single_use credentials always have max_uses=1")
        return 1
    if credential_type is CredentialType.LIMITED_USE:
        if max_uses is None:
            raise CredentialValidationError("limited_use credentials require max_uses")
        return max_uses
    if credential_type is CredentialType.RECURRING:
        if not recurring_windows:
            raise CredentialValidationError(
                "recurring credentials require at least one recurring window"
            )
        return max_uses
    raise CredentialValidationError(
        f"unsupported credential type: {credential_type}"
    )  # pragma: no cover


def _parse_recurring_windows(raw: str) -> tuple[RecurringWindow, ...]:
    parsed = json.loads(raw)
    if not isinstance(parsed, list):
        raise ValueError("recurring_windows must be a JSON array")
    return tuple(RecurringWindow.from_dict(item) for item in parsed)


def _row_to_credential(row: sqlite3.Row) -> Credential:
    return Credential(
        id=str(row["id"]),
        name=str(row["name"]),
        token_hash=str(row["token_hash"]),
        credential_type=CredentialType(str(row["credential_type"])),
        valid_from=parse_timestamp(str(row["valid_from"])),
        valid_until=(
            None if row["valid_until"] is None else parse_timestamp(str(row["valid_until"]))
        ),
        max_uses=None if row["max_uses"] is None else int(row["max_uses"]),
        use_count=int(row["use_count"]),
        action_set_id=(None if row["action_set_id"] is None else str(row["action_set_id"])),
        recurring_windows=_parse_recurring_windows(str(row["recurring_windows"])),
        notes=str(row["notes"]),
        created_at=parse_timestamp(str(row["created_at"])),
        revoked_at=None if row["revoked_at"] is None else parse_timestamp(str(row["revoked_at"])),
        last_accessed_at=(
            None
            if row["last_accessed_at"] is None
            else parse_timestamp(str(row["last_accessed_at"]))
        ),
    )


def _row_to_audit_event(row: sqlite3.Row) -> AuditEvent:
    denial_raw = row["denial_reason"]
    return AuditEvent(
        id=int(row["id"]),
        timestamp=parse_timestamp(str(row["timestamp"])),
        credential_id=None if row["credential_id"] is None else str(row["credential_id"]),
        credential_fingerprint=str(row["credential_fingerprint"]),
        authorised=str(row["authorization_result"]) == "authorised",
        denial_reason=None if denial_raw is None else DenialReason(str(denial_raw)),
    )


def _action_summaries(
    conn: sqlite3.Connection, audit_event_ids: list[int]
) -> dict[int, tuple[str, str]]:
    if not audit_event_ids:
        return {}
    placeholders = ",".join("?" for _ in audit_event_ids)
    rows = conn.execute(
        f"""
        SELECT d.audit_event_id, d.action_set, a.result
        FROM action_dispatches d
        JOIN action_attempts a ON a.dispatch_id = d.id
        WHERE d.audit_event_id IN ({placeholders})
        ORDER BY d.started_at DESC, a.position ASC
        """,
        audit_event_ids,
    ).fetchall()
    grouped: dict[int, tuple[str, list[str]]] = {}
    for row in rows:
        audit_id = int(row["audit_event_id"])
        if audit_id not in grouped:
            grouped[audit_id] = (str(row["action_set"]), [])
        grouped[audit_id][1].append(str(row["result"]))
    summaries: dict[int, tuple[str, str]] = {}
    for audit_id, (action_set, results) in grouped.items():
        outcome = next((result for result in results if result != "accepted"), "accepted")
        summaries[audit_id] = (action_set, outcome)
    return summaries


def _insert_audit(
    conn: sqlite3.Connection,
    *,
    timestamp: datetime,
    decision: AccessDecision,
) -> int:
    credential_id = decision.credential.id if decision.credential is not None else None
    result = "authorised" if decision.authorised else "denied"
    denial_reason = decision.reason.value if decision.reason is not None else None
    cursor = conn.execute(
        """
        INSERT INTO audit_events (
            timestamp, credential_id, credential_fingerprint,
            authorization_result, denial_reason
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (
            format_timestamp(timestamp),
            credential_id,
            decision.fingerprint,
            result,
            denial_reason,
        ),
    )
    audit_id = cursor.lastrowid
    if audit_id is None:  # pragma: no cover - defensive invariant
        raise CredentialStoreError("audit event insert returned no id")
    return int(audit_id)
