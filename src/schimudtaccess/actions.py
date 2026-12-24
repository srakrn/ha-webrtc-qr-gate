"""Database-backed action sets managed through the admin interface."""

from __future__ import annotations

import re
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from uuid import uuid4

from schimudtaccess.credentials import DenialReason
from schimudtaccess.db import Database, DatabaseError
from schimudtaccess.timeutils import format_timestamp, parse_timestamp, utc_now

_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._-]{0,99}$")
_AUTOMATION_RE = re.compile(r"^automation\.[a-z0-9_]{1,128}$")

# System failures are never routed to user automations. A failed lookup or an
# unavailable database must fail closed without letting configuration turn it
# into an arbitrary side effect.
FAILURE_REASONS = (
    DenialReason.UNKNOWN_CREDENTIAL,
    DenialReason.REVOKED,
    DenialReason.NOT_YET_VALID,
    DenialReason.EXPIRED,
    DenialReason.USAGE_LIMIT_REACHED,
    DenialReason.OUTSIDE_SCHEDULE,
    DenialReason.ACTION_SET_UNAVAILABLE,
)
_FAILURE_REASON_VALUES = frozenset(reason.value for reason in FAILURE_REASONS)
GENERIC_QR_TRIGGER = "generic_qr"
DEFAULT_FAILURE_ACTION_MAX_INVOCATIONS = 10
DEFAULT_FAILURE_ACTION_WINDOW_SECONDS = 60.0


class ActionValidationError(ValueError):
    """Raised when an action set or automation value is invalid."""


class ActionStoreError(RuntimeError):
    """Raised when action configuration cannot be persisted or read."""


class ActionSetInUseError(ActionValidationError):
    """Raised when a set is still referenced by a credential or failure rule."""


class ActionSetNotFoundError(LookupError):
    """Raised when an action set identifier does not exist."""


@dataclass(frozen=True, slots=True)
class AutomationAction:
    """One ordered Home Assistant automation trigger."""

    id: str
    automation: str
    kind: str = "ha_automation"


Action = AutomationAction


@dataclass(frozen=True, slots=True)
class ActionPlan:
    """An immutable action snapshot pinned when a scan claims dispatch."""

    id: str
    name: str
    cooldown_seconds: float
    actions: tuple[Action, ...]


@dataclass(frozen=True, slots=True)
class ActionDispatchPolicy:
    failure_action_max_invocations: int
    failure_action_window_seconds: float


@dataclass(frozen=True, slots=True)
class ActionSetRecord:
    id: str
    name: str
    cooldown_seconds: float
    enabled: bool
    automations: tuple[str, ...]
    created_at: datetime
    updated_at: datetime

    def plan(self) -> ActionPlan:
        return ActionPlan(
            id=self.id,
            name=self.name,
            cooldown_seconds=self.cooldown_seconds,
            actions=tuple(
                AutomationAction(id=automation, automation=automation)
                for automation in self.automations
            ),
        )


@dataclass(frozen=True, slots=True)
class ActionSetReferences:
    credentials: int
    failure_rule: bool
    default_action: bool = False

    @property
    def total(self) -> int:
        return (
            self.credentials + (1 if self.failure_rule else 0) + (1 if self.default_action else 0)
        )


def validate_action_set(
    *,
    name: str,
    cooldown_seconds: float,
    automations: list[str] | tuple[str, ...],
) -> tuple[str, float, tuple[str, ...]]:
    cleaned_name = name.strip()
    if _NAME_RE.fullmatch(cleaned_name) is None:
        raise ActionValidationError(
            "name must be 1-100 characters of letters, digits, spaces, '.', '_' or '-'"
        )
    if (
        isinstance(cooldown_seconds, bool)
        or not isinstance(cooldown_seconds, int | float)
        or cooldown_seconds <= 0
        or cooldown_seconds > 86400
    ):
        raise ActionValidationError("cooldown must be greater than 0 and at most 86400 seconds")
    if not automations:
        raise ActionValidationError("at least one Home Assistant automation is required")
    normalized: list[str] = []
    seen: set[str] = set()
    for raw in automations:
        automation = raw.strip()
        if _AUTOMATION_RE.fullmatch(automation) is None:
            raise ActionValidationError(
                f"{automation!r} is not an automation entity ID "
                "(expected automation.<lowercase_name>)"
            )
        if automation in seen:
            raise ActionValidationError(f"duplicate automation: {automation}")
        seen.add(automation)
        normalized.append(automation)
    return cleaned_name, float(cooldown_seconds), tuple(normalized)


def validate_dispatch_policy(
    *, max_invocations: int, window_seconds: float
) -> ActionDispatchPolicy:
    if (
        isinstance(max_invocations, bool)
        or not isinstance(max_invocations, int)
        or not 1 <= max_invocations <= 10000
    ):
        raise ActionValidationError("maximum invocations must be an integer from 1 to 10000")
    if (
        isinstance(window_seconds, bool)
        or not isinstance(window_seconds, int | float)
        or window_seconds <= 0
        or window_seconds > 86400
    ):
        raise ActionValidationError("window must be greater than 0 and at most 86400 seconds")
    return ActionDispatchPolicy(
        failure_action_max_invocations=max_invocations,
        failure_action_window_seconds=float(window_seconds),
    )


class ActionSetStore:
    """CRUD, resolution and failure bindings for action sets."""

    def __init__(self, database: Database, *, clock: Callable[[], datetime] = utc_now) -> None:
        self._database = database
        self._clock = clock

    def list_sets(self, *, include_disabled: bool = True) -> list[ActionSetRecord]:
        query = "SELECT * FROM action_sets"
        if not include_disabled:
            query += " WHERE enabled = 1"
        query += " ORDER BY name COLLATE NOCASE, id"
        try:
            with self._database.connection() as conn:
                rows = conn.execute(query).fetchall()
                return [self._record(conn, row) for row in rows]
        except (DatabaseError, sqlite3.Error, ValueError) as exc:
            raise ActionStoreError("failed to list action sets") from exc

    def get_set(self, action_set_id: str) -> ActionSetRecord | None:
        try:
            with self._database.connection() as conn:
                row = conn.execute(
                    "SELECT * FROM action_sets WHERE id = ?", (action_set_id,)
                ).fetchone()
                return None if row is None else self._record(conn, row)
        except (DatabaseError, sqlite3.Error, ValueError) as exc:
            raise ActionStoreError("failed to read action set") from exc

    def create_set(
        self,
        *,
        name: str,
        cooldown_seconds: float,
        automations: list[str] | tuple[str, ...],
        enabled: bool = True,
    ) -> ActionSetRecord:
        name_value, cooldown, steps = validate_action_set(
            name=name, cooldown_seconds=cooldown_seconds, automations=automations
        )
        now = self._clock()
        action_set_id = str(uuid4())
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO action_sets (
                        id, name, cooldown_seconds, enabled, created_at, updated_at
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        action_set_id,
                        name_value,
                        cooldown,
                        1 if enabled else 0,
                        format_timestamp(now),
                        format_timestamp(now),
                    ),
                )
                self._replace_steps(conn, action_set_id, steps)
                row = conn.execute(
                    "SELECT * FROM action_sets WHERE id = ?", (action_set_id,)
                ).fetchone()
                assert row is not None
                return self._record(conn, row)
        except sqlite3.IntegrityError as exc:
            raise ActionValidationError("an action set with that name already exists") from exc
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to create action set") from exc

    def update_set(
        self,
        action_set_id: str,
        *,
        name: str,
        cooldown_seconds: float,
        automations: list[str] | tuple[str, ...],
        enabled: bool,
    ) -> ActionSetRecord:
        name_value, cooldown, steps = validate_action_set(
            name=name, cooldown_seconds=cooldown_seconds, automations=automations
        )
        now = self._clock()
        try:
            with self._database.transaction(immediate=True) as conn:
                cursor = conn.execute(
                    """
                    UPDATE action_sets
                    SET name = ?, cooldown_seconds = ?, enabled = ?, updated_at = ?
                    WHERE id = ?
                    """,
                    (
                        name_value,
                        cooldown,
                        1 if enabled else 0,
                        format_timestamp(now),
                        action_set_id,
                    ),
                )
                if cursor.rowcount != 1:
                    raise ActionSetNotFoundError(action_set_id)
                self._replace_steps(conn, action_set_id, steps)
                row = conn.execute(
                    "SELECT * FROM action_sets WHERE id = ?", (action_set_id,)
                ).fetchone()
                assert row is not None
                return self._record(conn, row)
        except ActionSetNotFoundError:
            raise
        except sqlite3.IntegrityError as exc:
            raise ActionValidationError("an action set with that name already exists") from exc
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to update action set") from exc

    def references(self, action_set_id: str) -> ActionSetReferences:
        try:
            with self._database.connection() as conn:
                credentials = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM credentials WHERE action_set_id = ?",
                        (action_set_id,),
                    ).fetchone()[0]
                )
                failure = (
                    conn.execute(
                        "SELECT 1 FROM failure_bindings WHERE action_set_id = ? LIMIT 1",
                        (action_set_id,),
                    ).fetchone()
                    is not None
                )
                default_action = (
                    conn.execute(
                        "SELECT 1 FROM good_qr_default WHERE action_set_id = ? LIMIT 1",
                        (action_set_id,),
                    ).fetchone()
                    is not None
                )
                return ActionSetReferences(
                    credentials=credentials,
                    failure_rule=failure,
                    default_action=default_action,
                )
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to read action set references") from exc

    def delete_set(self, action_set_id: str) -> None:
        try:
            with self._database.transaction(immediate=True) as conn:
                row = conn.execute(
                    "SELECT 1 FROM action_sets WHERE id = ?", (action_set_id,)
                ).fetchone()
                if row is None:
                    raise ActionSetNotFoundError(action_set_id)
                credentials = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM credentials WHERE action_set_id = ?",
                        (action_set_id,),
                    ).fetchone()[0]
                )
                failure = (
                    conn.execute(
                        "SELECT 1 FROM failure_bindings WHERE action_set_id = ? LIMIT 1",
                        (action_set_id,),
                    ).fetchone()
                    is not None
                )
                default_action = (
                    conn.execute(
                        "SELECT 1 FROM good_qr_default WHERE action_set_id = ? LIMIT 1",
                        (action_set_id,),
                    ).fetchone()
                    is not None
                )
                if credentials or failure or default_action:
                    raise ActionSetInUseError(
                        "action set is still referenced; disable it or change "
                        "those references first"
                    )
                conn.execute("DELETE FROM action_sets WHERE id = ?", (action_set_id,))
        except (ActionSetNotFoundError, ActionSetInUseError):
            raise
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to delete action set") from exc

    def resolve_plan(self, action_set_id: str | None) -> ActionPlan | None:
        if not action_set_id:
            return None
        record = self.get_set(action_set_id)
        if record is None or not record.enabled:
            return None
        return record.plan()

    def failure_plan(self, reason: DenialReason | None) -> ActionPlan | None:
        if reason is None or reason.value not in _FAILURE_REASON_VALUES:
            return None
        try:
            with self._database.connection() as conn:
                row = conn.execute(
                    "SELECT action_set_id FROM failure_bindings WHERE reason = ?",
                    (reason.value,),
                ).fetchone()
            if row is None:
                return None
            return self.resolve_plan(str(row["action_set_id"]))
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to resolve failure action") from exc

    def failure_bindings(self) -> dict[DenialReason, ActionSetRecord]:
        try:
            with self._database.connection() as conn:
                rows = conn.execute(
                    """
                    SELECT f.reason, s.*
                    FROM failure_bindings f
                    JOIN action_sets s ON s.id = f.action_set_id
                    ORDER BY f.reason
                    """
                ).fetchall()
                bindings: dict[DenialReason, ActionSetRecord] = {}
                for row in rows:
                    try:
                        reason = DenialReason(str(row["reason"]))
                    except ValueError:
                        continue
                    bindings[reason] = self._record(conn, row)
                return bindings
        except (DatabaseError, sqlite3.Error, ValueError) as exc:
            raise ActionStoreError("failed to read failure bindings") from exc

    def set_failure_binding(self, reason: DenialReason, action_set_id: str) -> None:
        if reason not in FAILURE_REASONS:
            raise ActionValidationError("that denial reason cannot dispatch failure actions")
        record = self.get_set(action_set_id)
        if record is None or not record.enabled:
            raise ActionValidationError("failure actions require an enabled action set")
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO failure_bindings (reason, action_set_id)
                    VALUES (?, ?)
                    ON CONFLICT(reason) DO UPDATE SET action_set_id = excluded.action_set_id
                    """,
                    (reason.value, action_set_id),
                )
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to save failure binding") from exc

    def clear_failure_binding(self, reason: DenialReason) -> None:
        if reason not in FAILURE_REASONS:
            raise ActionValidationError("that denial reason cannot dispatch failure actions")
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute("DELETE FROM failure_bindings WHERE reason = ?", (reason.value,))
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to clear failure binding") from exc

    def generic_qr_binding_id(self) -> str | None:
        try:
            with self._database.connection() as conn:
                row = conn.execute(
                    "SELECT action_set_id FROM failure_bindings WHERE reason = ?",
                    (GENERIC_QR_TRIGGER,),
                ).fetchone()
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to read generic QR binding") from exc
        return None if row is None else str(row["action_set_id"])

    def generic_qr_plan(self) -> ActionPlan | None:
        return self.resolve_plan(self.generic_qr_binding_id())

    def set_generic_qr_binding(self, action_set_id: str) -> None:
        record = self.get_set(action_set_id)
        if record is None or not record.enabled:
            raise ActionValidationError("generic QR notifications require an enabled action set")
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO failure_bindings (reason, action_set_id)
                    VALUES (?, ?)
                    ON CONFLICT(reason) DO UPDATE SET action_set_id = excluded.action_set_id
                    """,
                    (GENERIC_QR_TRIGGER, action_set_id),
                )
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to save generic QR binding") from exc

    def clear_generic_qr_binding(self) -> None:
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute("DELETE FROM failure_bindings WHERE reason = ?", (GENERIC_QR_TRIGGER,))
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to clear generic QR binding") from exc

    def good_qr_binding_id(self) -> str | None:
        """Return the default action set used when a valid credential has none."""
        try:
            with self._database.connection() as conn:
                row = conn.execute(
                    "SELECT action_set_id FROM good_qr_default WHERE id = 1"
                ).fetchone()
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to read default good QR binding") from exc
        return None if row is None else str(row["action_set_id"])

    def good_qr_plan(self) -> ActionPlan | None:
        return self.resolve_plan(self.good_qr_binding_id())

    def set_good_qr_binding(self, action_set_id: str) -> None:
        record = self.get_set(action_set_id)
        if record is None or not record.enabled:
            raise ActionValidationError("default action requires an enabled action set")
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO good_qr_default (id, action_set_id)
                    VALUES (1, ?)
                    ON CONFLICT(id) DO UPDATE SET action_set_id = excluded.action_set_id
                    """,
                    (action_set_id,),
                )
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to save default good QR binding") from exc

    def clear_good_qr_binding(self) -> None:
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute("DELETE FROM good_qr_default WHERE id = 1")
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to clear default good QR binding") from exc

    def dispatch_policy(self) -> ActionDispatchPolicy:
        try:
            with self._database.connection() as conn:
                row = conn.execute(
                    """
                    SELECT failure_action_max_invocations, failure_action_window_seconds
                    FROM action_dispatch_policy
                    WHERE id = 1
                    """
                ).fetchone()
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to read dispatch policy") from exc
        if row is None:
            return ActionDispatchPolicy(
                failure_action_max_invocations=DEFAULT_FAILURE_ACTION_MAX_INVOCATIONS,
                failure_action_window_seconds=DEFAULT_FAILURE_ACTION_WINDOW_SECONDS,
            )
        return ActionDispatchPolicy(
            failure_action_max_invocations=int(row["failure_action_max_invocations"]),
            failure_action_window_seconds=float(row["failure_action_window_seconds"]),
        )

    def update_dispatch_policy(
        self, *, max_invocations: int, window_seconds: float
    ) -> ActionDispatchPolicy:
        policy = validate_dispatch_policy(
            max_invocations=max_invocations, window_seconds=window_seconds
        )
        try:
            with self._database.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO action_dispatch_policy (
                        id, failure_action_max_invocations, failure_action_window_seconds
                    ) VALUES (1, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET
                        failure_action_max_invocations = excluded.failure_action_max_invocations,
                        failure_action_window_seconds = excluded.failure_action_window_seconds
                    """,
                    (
                        policy.failure_action_max_invocations,
                        policy.failure_action_window_seconds,
                    ),
                )
        except (DatabaseError, sqlite3.Error) as exc:
            raise ActionStoreError("failed to save dispatch policy") from exc
        return policy

    def _record(self, conn: sqlite3.Connection, row: sqlite3.Row) -> ActionSetRecord:
        steps = tuple(
            str(step["automation_entity_id"])
            for step in conn.execute(
                """
                SELECT automation_entity_id
                FROM action_set_steps
                WHERE action_set_id = ?
                ORDER BY position
                """,
                (row["id"],),
            ).fetchall()
        )
        return ActionSetRecord(
            id=str(row["id"]),
            name=str(row["name"]),
            cooldown_seconds=float(row["cooldown_seconds"]),
            enabled=bool(row["enabled"]),
            automations=steps,
            created_at=parse_timestamp(str(row["created_at"])),
            updated_at=parse_timestamp(str(row["updated_at"])),
        )

    @staticmethod
    def _replace_steps(
        conn: sqlite3.Connection, action_set_id: str, steps: tuple[str, ...]
    ) -> None:
        conn.execute("DELETE FROM action_set_steps WHERE action_set_id = ?", (action_set_id,))
        conn.executemany(
            """
            INSERT INTO action_set_steps (action_set_id, position, automation_entity_id)
            VALUES (?, ?, ?)
            """,
            [(action_set_id, position, automation) for position, automation in enumerate(steps, 1)],
        )
