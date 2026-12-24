from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from schimudtaccess.db import Database, DatabaseMigrationError


def table_names(path: Path) -> set[str]:
    conn = sqlite3.connect(path)
    try:
        rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    finally:
        conn.close()
    return {row[0] for row in rows}


def test_migrate_creates_schema_and_is_idempotent(tmp_path: Path) -> None:
    database = Database(tmp_path / "state.db")

    assert database.migrate() == (1, 2, 3, 4, 5)
    assert database.migrate() == ()
    assert database.schema_versions() == (1, 2, 3, 4, 5)

    reopened = Database(tmp_path / "state.db")
    assert reopened.migrate() == ()
    names = table_names(tmp_path / "state.db")
    assert {"schema_migrations", "credentials", "audit_events", "scanner_lens_correction"} <= names


def test_migrate_rejects_unknown_newer_migration(tmp_path: Path) -> None:
    database = Database(tmp_path / "state.db")
    database.migrate()
    with database.transaction() as conn:
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) "
            "VALUES (99, 'future', '2026-01-01T00:00:00.000000+00:00')"
        )

    with pytest.raises(DatabaseMigrationError):
        database.migrate()


def test_unavailable_database_raises(tmp_path: Path) -> None:
    database = Database(tmp_path)

    with pytest.raises(Exception, match="cannot open database"):
        database.connect()


def test_v1_database_upgrades_preserving_audit_rows(tmp_path: Path) -> None:
    from schimudtaccess.db import MIGRATIONS

    path = tmp_path / "state.db"
    database = Database(path)
    with database.transaction() as conn:
        conn.execute(
            "CREATE TABLE schema_migrations (version INTEGER PRIMARY KEY, "
            "name TEXT NOT NULL, applied_at TEXT NOT NULL)"
        )
        for statement in MIGRATIONS[0].statements:
            conn.execute(statement)
        conn.execute(
            "INSERT INTO schema_migrations (version, name, applied_at) "
            "VALUES (1, ?, '2026-01-01T00:00:00.000000+00:00')",
            (MIGRATIONS[0].name,),
        )
        conn.execute(
            "INSERT INTO credentials ("
            "id, name, token_hash, credential_type, valid_from, "
            "permitted_access_points, recurring_windows, notes, created_at"
            ") VALUES ('cred-1', 'Old', ?, 'permanent', "
            "'2026-01-01T00:00:00.000000+00:00', '[\"carport_gate\"]', '[]', '', "
            "'2026-01-01T00:00:00.000000+00:00')",
            ("a" * 64,),
        )
        conn.execute(
            "INSERT INTO audit_events ("
            "timestamp, credential_id, credential_fingerprint, access_point, "
            "authorization_result, denial_reason, gate_command_result, gate_confirmed_at"
            ") VALUES ('2026-01-01T00:00:00.000000+00:00', 'cred-1', ?, "
            "'carport_gate', 'denied', 'revoked', NULL, NULL)",
            ("a" * 12,),
        )

    assert database.migrate() == (2, 3, 4, 5)
    assert database.schema_versions() == (1, 2, 3, 4, 5)
    with database.transaction() as conn:
        existing = conn.execute("SELECT * FROM audit_events").fetchall()
        assert len(existing) == 1
        assert existing[0]["denial_reason"] == "revoked"
        conn.execute(
            "INSERT INTO audit_events ("
            "timestamp, credential_id, credential_fingerprint, access_point, "
            "authorization_result, denial_reason, gate_command_result, gate_confirmed_at"
            ") VALUES ('2026-01-01T00:00:01.000000+00:00', 'cred-1', ?, "
            "'carport_gate', 'denied', 'gate_not_closed', NULL, NULL)",
            ("a" * 12,),
        )
