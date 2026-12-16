"""Database backends: file/in-memory SQLite by default, Postgres via a DSN.

A DSN (`postgresql://...`) selects psycopg; anything else is an SQLite path. Both backends speak
DB-API, so the stores only need the right placeholder style (`?` vs `%s`) and exception classes.
"""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

POSTGRES_SCHEMES = ("postgresql://", "postgres://")


class Database:
    """Thin DB-API wrapper carrying the dialect (placeholder style, exception classes)."""

    def __init__(self, path_or_dsn: str = ":memory:") -> None:
        self.is_postgres = path_or_dsn.startswith(POSTGRES_SCHEMES)
        if self.is_postgres:
            self._conn = self._connect_postgres(path_or_dsn)
            self.integrity_error: type[Exception] = self._pg_module().IntegrityError
            self.error: type[Exception] = self._pg_module().Error
        else:
            self._conn = sqlite3.connect(path_or_dsn, check_same_thread=False)
            self.integrity_error = sqlite3.IntegrityError
            self.error = sqlite3.Error
        # One lock per Database: sqlite3 and psycopg connections are not safe for concurrent use.
        self._lock = threading.RLock()

    @staticmethod
    def _pg_module() -> Any:
        try:
            import psycopg

            return psycopg
        except ImportError as exc:  # pragma: no cover - exercised only without the extra
            raise RuntimeError(
                "a postgresql:// database needs the postgres extra: pip install -e '.[postgres]'"
            ) from exc

    @staticmethod
    def _connect_postgres(dsn: str) -> Any:
        psycopg = Database._pg_module()
        conn = psycopg.connect(dsn)
        conn.autocommit = False
        return conn

    def sql(self, query: str) -> str:
        """Translate qmark placeholders for Postgres (constants in this project contain no '?')."""
        return query.replace("?", "%s") if self.is_postgres else query

    def execute(self, query: str, params: tuple[Any, ...] = ()) -> Any:
        translated = self.sql(query)
        with self._lock:
            cursor = self._conn.cursor()
            if params:
                cursor.execute(translated, params)
            else:
                # No params: never pass an empty sequence, so literal '%' in SQL stays inert.
                cursor.execute(translated)
            return cursor

    def executemany(self, query: str, rows: list[tuple[Any, ...]]) -> Any:
        translated = self.sql(query)
        with self._lock:
            cursor = self._conn.cursor()
            cursor.executemany(translated, rows)
            return cursor

    @contextmanager
    def transaction(self) -> Iterator[None]:
        """Explicit commit/rollback (a psycopg 3.3 `with conn:` block closes the connection)."""
        with self._lock:
            try:
                yield
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()
