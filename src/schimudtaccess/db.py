"""SQLite schema, connection settings and forward-only migrations."""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path

from schimudtaccess.timeutils import format_timestamp, utc_now

MIGRATIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
)
"""


class DatabaseError(RuntimeError):
    """Base error for storage failures."""


class DatabaseUnavailableError(DatabaseError):
    """Raised when SQLite cannot be opened or accessed."""


class DatabaseMigrationError(DatabaseError):
    """Raised when migrations cannot be applied safely."""


@dataclass(frozen=True, slots=True)
class Migration:
    version: int
    name: str
    statements: tuple[str, ...]


MIGRATION_0001_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE credentials (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL CHECK (length(name) > 0),
        token_hash TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
        credential_type TEXT NOT NULL CHECK (
            credential_type IN (
                'permanent',
                'temporary',
                'single_use',
                'limited_use',
                'recurring'
            )
        ),
        valid_from TEXT NOT NULL,
        valid_until TEXT,
        max_uses INTEGER CHECK (max_uses IS NULL OR max_uses >= 1),
        use_count INTEGER NOT NULL DEFAULT 0 CHECK (use_count >= 0),
        permitted_access_points TEXT NOT NULL,
        recurring_windows TEXT NOT NULL DEFAULT '[]',
        notes TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        revoked_at TEXT,
        last_accessed_at TEXT,
        CHECK (max_uses IS NULL OR use_count <= max_uses)
    )
    """,
    """
    CREATE INDEX idx_credentials_revoked_at ON credentials(revoked_at)
    """,
    """
    CREATE TABLE audit_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        credential_id TEXT REFERENCES credentials(id) ON DELETE RESTRICT,
        credential_fingerprint TEXT NOT NULL CHECK (length(credential_fingerprint) = 12),
        access_point TEXT NOT NULL,
        authorization_result TEXT NOT NULL CHECK (
            authorization_result IN ('authorised', 'denied')
        ),
        denial_reason TEXT CHECK (
            denial_reason IS NULL OR denial_reason IN (
                'unknown_credential',
                'revoked',
                'not_yet_valid',
                'expired',
                'usage_limit_reached',
                'access_point_not_permitted',
                'outside_schedule',
                'engine_unavailable'
            )
        ),
        gate_command_result TEXT,
        gate_confirmed_at TEXT,
        CHECK (
            (authorization_result = 'authorised' AND denial_reason IS NULL)
            OR (authorization_result = 'denied' AND denial_reason IS NOT NULL)
        )
    )
    """,
    """
    CREATE INDEX idx_audit_events_timestamp ON audit_events(timestamp DESC)
    """,
    """
    CREATE INDEX idx_audit_events_credential_id ON audit_events(credential_id)
    """,
)

MIGRATION_0002_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE audit_events_v2 (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        credential_id TEXT REFERENCES credentials(id) ON DELETE RESTRICT,
        credential_fingerprint TEXT NOT NULL CHECK (length(credential_fingerprint) = 12),
        access_point TEXT NOT NULL,
        authorization_result TEXT NOT NULL CHECK (
            authorization_result IN ('authorised', 'denied')
        ),
        denial_reason TEXT CHECK (
            denial_reason IS NULL OR denial_reason IN (
                'unknown_credential',
                'revoked',
                'not_yet_valid',
                'expired',
                'usage_limit_reached',
                'access_point_not_permitted',
                'outside_schedule',
                'engine_unavailable',
                'gate_not_closed',
                'gate_state_unknown',
                'gate_state_unavailable'
            )
        ),
        gate_command_result TEXT,
        gate_confirmed_at TEXT,
        CHECK (
            (authorization_result = 'authorised' AND denial_reason IS NULL)
            OR (authorization_result = 'denied' AND denial_reason IS NOT NULL)
        )
    )
    """,
    """
    INSERT INTO audit_events_v2 (
        id, timestamp, credential_id, credential_fingerprint, access_point,
        authorization_result, denial_reason, gate_command_result, gate_confirmed_at
    )
    SELECT
        id, timestamp, credential_id, credential_fingerprint, access_point,
        authorization_result, denial_reason, gate_command_result, gate_confirmed_at
    FROM audit_events
    """,
    "DROP TABLE audit_events",
    "ALTER TABLE audit_events_v2 RENAME TO audit_events",
    """
    CREATE INDEX idx_audit_events_timestamp ON audit_events(timestamp DESC)
    """,
    """
    CREATE INDEX idx_audit_events_credential_id ON audit_events(credential_id)
    """,
)

MIGRATIONS: tuple[Migration, ...] = (
    Migration(1, "credentials_and_audit_events", MIGRATION_0001_STATEMENTS),
    Migration(2, "gate_denial_reasons", MIGRATION_0002_STATEMENTS),
    Migration(
        3,
        "scanner_lens_correction",
        (
            """
            CREATE TABLE scanner_lens_correction (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                settings_json TEXT NOT NULL
            )
            """,
        ),
    ),
    Migration(
        4,
        "local_auth_state",
        (
            """
            CREATE TABLE local_auth_state (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                window_start INTEGER NOT NULL DEFAULT 0,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_totp_step INTEGER NOT NULL DEFAULT -1
            )
            """,
            "INSERT INTO local_auth_state (id) VALUES (1)",
        ),
    ),
    Migration(
        5,
        "configurable_actions",
        (
            """
            CREATE TABLE audit_events_v3 (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                credential_id TEXT REFERENCES credentials(id) ON DELETE RESTRICT,
                credential_fingerprint TEXT NOT NULL CHECK (length(credential_fingerprint) = 12),
                access_point TEXT NOT NULL,
                authorization_result TEXT NOT NULL CHECK (
                    authorization_result IN ('authorised', 'denied')
                ),
                denial_reason TEXT CHECK (
                    denial_reason IS NULL OR denial_reason IN (
                        'unknown_credential',
                        'revoked',
                        'not_yet_valid',
                        'expired',
                        'usage_limit_reached',
                        'access_point_not_permitted',
                        'outside_schedule',
                        'engine_unavailable',
                        'action_set_unavailable',
                        'gate_not_closed',
                        'gate_state_unknown',
                        'gate_state_unavailable'
                    )
                ),
                gate_command_result TEXT,
                gate_confirmed_at TEXT,
                CHECK (
                    (authorization_result = 'authorised' AND denial_reason IS NULL)
                    OR (authorization_result = 'denied' AND denial_reason IS NOT NULL)
                )
            )
            """,
            """
            INSERT INTO audit_events_v3 (
                id, timestamp, credential_id, credential_fingerprint, access_point,
                authorization_result, denial_reason, gate_command_result, gate_confirmed_at
            )
            SELECT
                id, timestamp, credential_id, credential_fingerprint, access_point,
                authorization_result, denial_reason, gate_command_result, gate_confirmed_at
            FROM audit_events
            """,
            "DROP TABLE audit_events",
            "ALTER TABLE audit_events_v3 RENAME TO audit_events",
            """
            CREATE INDEX idx_audit_events_timestamp ON audit_events(timestamp DESC)
            """,
            """
            CREATE INDEX idx_audit_events_credential_id ON audit_events(credential_id)
            """,
            "ALTER TABLE credentials ADD COLUMN action_set TEXT",
            """
            CREATE TABLE scan_claims (
                token_hash TEXT PRIMARY KEY CHECK (length(token_hash) = 64),
                claim_id TEXT NOT NULL,
                claimed_at REAL NOT NULL,
                cooldown_until REAL NOT NULL,
                in_flight_until REAL NOT NULL
            )
            """,
            """
            CREATE INDEX idx_scan_claims_expiry
            ON scan_claims(cooldown_until, in_flight_until)
            """,
            """
            CREATE TABLE action_dispatches (
                id TEXT PRIMARY KEY,
                audit_event_id INTEGER REFERENCES audit_events(id) ON DELETE SET NULL,
                credential_fingerprint TEXT NOT NULL CHECK (length(credential_fingerprint) = 12),
                action_set TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT
            )
            """,
            """
            CREATE INDEX idx_action_dispatches_audit
            ON action_dispatches(audit_event_id)
            """,
            """
            CREATE TABLE action_attempts (
                dispatch_id TEXT NOT NULL REFERENCES action_dispatches(id) ON DELETE CASCADE,
                position INTEGER NOT NULL CHECK (position >= 1),
                action_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                result TEXT NOT NULL CHECK (
                    result IN ('pending', 'accepted', 'rejected', 'ambiguous', 'skipped')
                ),
                detail TEXT NOT NULL DEFAULT '',
                completed_at TEXT,
                PRIMARY KEY (dispatch_id, position)
            )
            """,
        ),
    ),
    Migration(
        6,
        "database_actions_without_access_points",
        (
            """
            CREATE TABLE action_sets (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE CHECK (length(name) > 0),
                cooldown_seconds REAL NOT NULL CHECK (
                    cooldown_seconds > 0 AND cooldown_seconds <= 86400
                ),
                enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """,
            """
            CREATE TABLE action_set_steps (
                action_set_id TEXT NOT NULL REFERENCES action_sets(id) ON DELETE CASCADE,
                position INTEGER NOT NULL CHECK (position >= 1),
                automation_entity_id TEXT NOT NULL CHECK (length(automation_entity_id) > 0),
                PRIMARY KEY (action_set_id, position)
            )
            """,
            """
            CREATE TABLE failure_bindings (
                reason TEXT PRIMARY KEY CHECK (
                    reason IN (
                        'unknown_credential',
                        'revoked',
                        'not_yet_valid',
                        'expired',
                        'usage_limit_reached',
                        'outside_schedule',
                        'action_set_unavailable'
                    )
                ),
                action_set_id TEXT NOT NULL REFERENCES action_sets(id) ON DELETE RESTRICT
            )
            """,
            """
            CREATE TABLE action_dispatches_backup AS
            SELECT * FROM action_dispatches
            """,
            """
            CREATE TABLE action_attempts_backup AS
            SELECT * FROM action_attempts
            """,
            "DROP TABLE action_attempts",
            "DROP TABLE action_dispatches",
            """
            CREATE TABLE audit_events_v4 (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                credential_id TEXT REFERENCES credentials(id) ON DELETE RESTRICT,
                credential_fingerprint TEXT NOT NULL CHECK (length(credential_fingerprint) = 12),
                authorization_result TEXT NOT NULL CHECK (
                    authorization_result IN ('authorised', 'denied')
                ),
                denial_reason TEXT CHECK (
                    denial_reason IS NULL OR denial_reason IN (
                        'unknown_credential',
                        'revoked',
                        'not_yet_valid',
                        'expired',
                        'usage_limit_reached',
                        'outside_schedule',
                        'engine_unavailable',
                        'action_set_unavailable',
                        'legacy_policy'
                    )
                ),
                CHECK (
                    (authorization_result = 'authorised' AND denial_reason IS NULL)
                    OR (authorization_result = 'denied' AND denial_reason IS NOT NULL)
                )
            )
            """,
            """
            INSERT INTO audit_events_v4 (
                id, timestamp, credential_id, credential_fingerprint,
                authorization_result, denial_reason
            )
            SELECT
                id, timestamp, credential_id, credential_fingerprint,
                authorization_result,
                CASE denial_reason
                    WHEN 'access_point_not_permitted' THEN 'legacy_policy'
                    WHEN 'gate_not_closed' THEN 'legacy_policy'
                    WHEN 'gate_state_unknown' THEN 'legacy_policy'
                    WHEN 'gate_state_unavailable' THEN 'legacy_policy'
                    ELSE denial_reason
                END
            FROM audit_events
            """,
            "DROP TABLE audit_events",
            "ALTER TABLE audit_events_v4 RENAME TO audit_events",
            """
            CREATE INDEX idx_audit_events_timestamp ON audit_events(timestamp DESC)
            """,
            """
            CREATE INDEX idx_audit_events_credential_id ON audit_events(credential_id)
            """,
            "ALTER TABLE credentials DROP COLUMN permitted_access_points",
            "ALTER TABLE credentials DROP COLUMN action_set",
            """
            ALTER TABLE credentials
            ADD COLUMN action_set_id TEXT REFERENCES action_sets(id) ON DELETE RESTRICT
            """,
            """
            CREATE TABLE action_dispatches (
                id TEXT PRIMARY KEY,
                audit_event_id INTEGER REFERENCES audit_events(id) ON DELETE SET NULL,
                credential_fingerprint TEXT NOT NULL CHECK (length(credential_fingerprint) = 12),
                action_set TEXT NOT NULL,
                started_at TEXT NOT NULL,
                completed_at TEXT
            )
            """,
            """
            CREATE INDEX idx_action_dispatches_audit
            ON action_dispatches(audit_event_id)
            """,
            """
            CREATE TABLE action_attempts (
                dispatch_id TEXT NOT NULL REFERENCES action_dispatches(id) ON DELETE CASCADE,
                position INTEGER NOT NULL CHECK (position >= 1),
                action_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                result TEXT NOT NULL CHECK (
                    result IN ('pending', 'accepted', 'rejected', 'ambiguous', 'skipped')
                ),
                detail TEXT NOT NULL DEFAULT '',
                completed_at TEXT,
                PRIMARY KEY (dispatch_id, position)
            )
            """,
            "INSERT INTO action_dispatches SELECT * FROM action_dispatches_backup",
            "INSERT INTO action_attempts SELECT * FROM action_attempts_backup",
            "DROP TABLE action_attempts_backup",
            "DROP TABLE action_dispatches_backup",
        ),
    ),
    Migration(
        7,
        "failure_action_budget",
        (
            """
            CREATE TABLE action_attempts_v2 (
                dispatch_id TEXT NOT NULL REFERENCES action_dispatches(id) ON DELETE CASCADE,
                position INTEGER NOT NULL CHECK (position >= 1),
                action_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                target TEXT NOT NULL,
                result TEXT NOT NULL CHECK (
                    result IN (
                        'pending', 'accepted', 'rejected', 'ambiguous', 'skipped', 'throttled'
                    )
                ),
                detail TEXT NOT NULL DEFAULT '',
                completed_at TEXT,
                PRIMARY KEY (dispatch_id, position)
            )
            """,
            "INSERT INTO action_attempts_v2 SELECT * FROM action_attempts",
            "DROP TABLE action_attempts",
            "ALTER TABLE action_attempts_v2 RENAME TO action_attempts",
            """
            CREATE TABLE failure_action_budget (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                window_started_at REAL NOT NULL,
                used INTEGER NOT NULL CHECK (used >= 0)
            )
            """,
        ),
    ),
    Migration(
        8,
        "web_configured_dispatch_policy",
        (
            """
            CREATE TABLE action_dispatch_policy (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                failure_action_max_invocations INTEGER NOT NULL CHECK (
                    failure_action_max_invocations BETWEEN 1 AND 10000
                ),
                failure_action_window_seconds REAL NOT NULL CHECK (
                    failure_action_window_seconds > 0
                    AND failure_action_window_seconds <= 86400
                )
            )
            """,
            """
            INSERT INTO action_dispatch_policy (
                id, failure_action_max_invocations, failure_action_window_seconds
            ) VALUES (1, 10, 60.0)
            """,
        ),
    ),
    Migration(
        9,
        "generic_qr_notification_binding",
        (
            """
            CREATE TABLE failure_bindings_v2 (
                reason TEXT PRIMARY KEY CHECK (
                    reason IN (
                        'unknown_credential',
                        'revoked',
                        'not_yet_valid',
                        'expired',
                        'usage_limit_reached',
                        'outside_schedule',
                        'action_set_unavailable',
                        'generic_qr'
                    )
                ),
                action_set_id TEXT NOT NULL REFERENCES action_sets(id) ON DELETE RESTRICT
            )
            """,
            "INSERT INTO failure_bindings_v2 (reason, action_set_id) "
            "SELECT reason, action_set_id FROM failure_bindings",
            "DROP TABLE failure_bindings",
            "ALTER TABLE failure_bindings_v2 RENAME TO failure_bindings",
        ),
    ),
    Migration(
        10,
        "default_good_qr_action",
        (
            """
            CREATE TABLE good_qr_default (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                action_set_id TEXT NOT NULL REFERENCES action_sets(id) ON DELETE RESTRICT
            )
            """,
        ),
    ),
)


class Database:
    """Small SQLite helper that opens a fresh connection per operation.

    Each connection enables foreign keys, a busy timeout and WAL journaling so
    that the admin service and scanner worker can safely share the database.
    Credential redemption uses ``BEGIN IMMEDIATE`` transactions to serialise
    writers across connections and processes.
    """

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)

    def connect(self) -> sqlite3.Connection:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            conn = sqlite3.connect(self.path, timeout=10.0, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 10000")
            conn.execute("PRAGMA journal_mode = WAL")
        except (sqlite3.Error, OSError) as exc:
            raise DatabaseUnavailableError(f"cannot open database {self.path}") from exc
        with suppress(OSError):
            os.chmod(self.path, 0o600)
        return conn

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            yield conn
        finally:
            conn.close()

    @contextmanager
    def transaction(self, *, immediate: bool = True) -> Iterator[sqlite3.Connection]:
        conn = self.connect()
        try:
            conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
            try:
                yield conn
            except BaseException:
                with suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise
            else:
                try:
                    conn.execute("COMMIT")
                except BaseException:
                    with suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise
        finally:
            conn.close()

    def migrate(self) -> tuple[int, ...]:
        """Apply all pending migrations inside one immediate transaction."""
        known = {migration.version: migration.name for migration in MIGRATIONS}
        applied: list[int] = []
        try:
            with self.transaction(immediate=True) as conn:
                conn.execute(MIGRATIONS_TABLE_SQL)
                rows = conn.execute(
                    "SELECT version, name FROM schema_migrations ORDER BY version"
                ).fetchall()
                existing = {int(row["version"]): str(row["name"]) for row in rows}
                unknown = sorted(set(existing) - set(known))
                if unknown:
                    raise DatabaseMigrationError(
                        f"database has unapplied newer migrations: {unknown}"
                    )
                for version, name in existing.items():
                    if known[version] != name:
                        raise DatabaseMigrationError(
                            f"migration {version} name mismatch: {name!r} != {known[version]!r}"
                        )
                for migration in sorted(MIGRATIONS, key=lambda item: item.version):
                    if migration.version in existing:
                        continue
                    for statement in migration.statements:
                        conn.execute(statement)
                    conn.execute(
                        "INSERT INTO schema_migrations (version, name, applied_at) "
                        "VALUES (?, ?, ?)",
                        (migration.version, migration.name, format_timestamp(utc_now())),
                    )
                    applied.append(migration.version)
        except DatabaseMigrationError:
            raise
        except (DatabaseError, sqlite3.Error) as exc:
            raise DatabaseMigrationError("database migration failed") from exc
        return tuple(applied)

    def schema_versions(self) -> tuple[int, ...]:
        try:
            with self.connection() as conn:
                rows = conn.execute(
                    "SELECT version FROM schema_migrations ORDER BY version"
                ).fetchall()
        except sqlite3.Error as exc:
            raise DatabaseUnavailableError("cannot read schema versions") from exc
        return tuple(int(row["version"]) for row in rows)

    def check_writable(self) -> None:
        """Check the credential and audit tables without changing any rows."""
        try:
            with self.transaction(immediate=True) as conn:
                conn.execute("UPDATE credentials SET use_count = use_count WHERE 0")
                conn.execute("UPDATE audit_events SET timestamp = timestamp WHERE 0")
        except sqlite3.Error as exc:
            raise DatabaseUnavailableError("credential storage is not writable") from exc
