from __future__ import annotations

import sqlite3
from importlib import resources

from .exceptions import PersistenceError

_MIGRATIONS = (
    (1, "001_initial.sql"),
    (2, "002_memory.sql"),
    (3, "003_security_hardening.sql"),
    (4, "004_memory_integrity.sql"),
    (5, "005_authorization_grants.sql"),
    (6, "006_classification_trust.sql"),
    (7, "007_classification_history.sql"),
    (8, "008_evidence_status.sql"),
    (9, "009_execution_audit_metadata.sql"),
)


def migrate(connection: sqlite3.Connection) -> int:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            applied_at TEXT NOT NULL
        )
        """
    )
    versions = {
        row[0] for row in connection.execute("SELECT version FROM schema_migrations")
    }

    latest_known = _MIGRATIONS[-1][0]
    unknown = sorted(version for version in versions if version > latest_known)
    if unknown:
        raise PersistenceError(
            "Database uses unsupported schema migration(s): "
            + ", ".join(str(version) for version in unknown)
        )

    for version, filename in _MIGRATIONS:
        if version in versions:
            continue
        migration = resources.files("persistence.migrations").joinpath(filename)
        sql = migration.read_text(encoding="utf-8")
        name = filename.removesuffix(".sql")
        try:
            connection.executescript(
                "BEGIN IMMEDIATE;\n" + sql + "\nINSERT INTO schema_migrations"
                "(version, name, applied_at) VALUES("
                f"{version}, '{name}', "
                "strftime('%Y-%m-%dT%H:%M:%fZ', 'now'));\n"
                "COMMIT;"
            )
        except sqlite3.Error as error:
            if connection.in_transaction:
                connection.execute("ROLLBACK")
            raise PersistenceError(
                f"Database migration {name} failed: {error}"
            ) from None
    return latest_known
