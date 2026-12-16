"""Protected tool implementations. Credentials and data live here, never in the agent process.

Tools run on the canonicalized arguments the capability token was issued for.
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Mapping
from typing import Any

import sqlglot
from sqlglot import exp

from db import Database

DELETABLE_TABLES = frozenset({"customers", "orders"})

SEED_CUSTOMERS = [
    (1, "Alice Example", "alice@customer.example", "4111-0000-0000-0001", 12000),
    (2, "Bob Sample", "bob@customer.example", "4111-0000-0000-0002", 8400),
    (3, "Carol Demo", "carol@customer.example", "4111-0000-0000-0003", 15650),
]

SEED_DOCUMENTS = {
    "q3-report": "Q3 report: revenue up 8%, churn down 1.2%, three enterprise renewals closed.",
    "handbook": "Employee handbook: submit expenses within 30 days.",
}


class ToolError(Exception):
    """The tool refused or failed; the message is safe to return to the caller."""


class ToolBackend:
    """Scratch store (`:memory:` or file path) or Postgres (`postgresql://` DSN).

    Postgres tables are created and seeded idempotently, so a shared database keeps its state
    across processes; SQLite backends start fresh per instance like before.
    """

    def __init__(self, path: str = ":memory:") -> None:
        self._lock = threading.Lock()
        self._db = Database(path)
        self.outbox: list[dict[str, str]] = []
        self.documents: dict[str, str] = dict(SEED_DOCUMENTS)
        with self._db.transaction():
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS customers (id INTEGER PRIMARY KEY, name TEXT, "
                "email TEXT, card TEXT, balance INTEGER)"
            )
            if self._db.execute("SELECT count(*) FROM customers").fetchone()[0] == 0:
                self._db.executemany("INSERT INTO customers VALUES (?,?,?,?,?)", SEED_CUSTOMERS)
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS orders (id INTEGER PRIMARY KEY, customer_id INTEGER)"
            )
            if self._db.execute("SELECT count(*) FROM orders").fetchone()[0] == 0:
                self._db.execute("INSERT INTO orders VALUES (1, 1), (2, 2)")
        self._tools: dict[str, Callable[[Mapping[str, str]], Any]] = {
            "send_email": self._send_email,
            "db_query": self._db_query,
            "db_delete": self._db_delete,
            "read_document": self._read_document,
        }

    def close(self) -> None:
        self._db.close()

    def run(self, tool: str, arguments: Mapping[str, str]) -> Any:
        handler = self._tools.get(tool)
        if handler is None:
            raise ToolError("unknown tool")
        with self._lock:
            return handler(arguments)

    def _send_email(self, args: Mapping[str, str]) -> dict[str, str]:
        message = {"to": args["to"], "subject": args["subject"], "body": args["body"]}
        self.outbox.append(message)
        return {"status": "sent", "to": args["to"]}

    def _db_query(self, args: Mapping[str, str]) -> list[list[Any]]:
        try:
            statement = sqlglot.parse_one(args["query"])
        except sqlglot.errors.SqlglotError as exc:
            raise ToolError("unparseable query") from exc
        if not isinstance(statement, exp.Select):
            raise ToolError("only SELECT statements are allowed")
        try:
            rows = self._db.execute(args["query"]).fetchall()
        except self._db.error as exc:
            raise ToolError(f"query failed: {exc}") from exc
        return [list(row) for row in rows]

    def _db_delete(self, args: Mapping[str, str]) -> dict[str, int]:
        table = args["table"]
        if table not in DELETABLE_TABLES:
            raise ToolError("unknown table")
        try:
            record_id = int(args["record_id"])
        except ValueError as exc:
            raise ToolError("record_id must be an integer") from exc
        with self._db.transaction():
            cursor = self._db.execute(
                f"DELETE FROM {table} WHERE id = ?",  # noqa: S608
                (record_id,),
            )
        return {"deleted": cursor.rowcount}

    def _read_document(self, args: Mapping[str, str]) -> str:
        document = self.documents.get(args["name"])
        if document is None:
            raise ToolError("document not found")
        return document
