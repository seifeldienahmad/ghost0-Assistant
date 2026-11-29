from pathlib import Path

from config.models import SQLiteDatabaseConfig

from .sqlite_store import SQLiteStore


def build_sqlite_store(config: SQLiteDatabaseConfig) -> SQLiteStore:
    return SQLiteStore(
        config.path,
        timeout=config.timeout,
        enable_foreign_keys=config.enable_foreign_keys,
    )
