"""Read and write the administrator's optional lens correction override."""

import sqlite3

from pydantic import ValidationError

from schimudtaccess.config import LensCorrection, Settings
from schimudtaccess.db import Database, DatabaseError


def load_lens_correction(database: Database) -> LensCorrection | None:
    """Return no override when the standalone scanner has no migrated database yet."""
    try:
        if not database.path.exists():
            return None
        with database.transaction(immediate=False) as conn:
            table = conn.execute(
                "SELECT 1 FROM sqlite_schema WHERE type = 'table' "
                "AND name = 'scanner_lens_correction'"
            ).fetchone()
            if table is None:
                return None
            row = conn.execute("SELECT settings_json FROM scanner_lens_correction").fetchone()
        return None if row is None else LensCorrection.model_validate_json(row["settings_json"])
    except (OSError, sqlite3.Error, ValidationError) as exc:
        raise DatabaseError("could not read saved lens correction") from exc


def save_lens_correction(database: Database, correction: LensCorrection | None) -> None:
    try:
        with database.transaction() as conn:
            if correction is None:
                conn.execute("DELETE FROM scanner_lens_correction WHERE id = 1")
            else:
                conn.execute(
                    "INSERT INTO scanner_lens_correction (id, settings_json) VALUES (1, ?) "
                    "ON CONFLICT(id) DO UPDATE SET settings_json = excluded.settings_json",
                    (correction.model_dump_json(),),
                )
    except sqlite3.Error as exc:
        raise DatabaseError("could not save lens correction") from exc


def settings_with_saved_lens_correction(settings: Settings) -> Settings:
    correction = load_lens_correction(Database(settings.database_path))
    if correction is None:
        return settings
    return settings.model_copy(update=correction.model_dump())
