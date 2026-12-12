"""Pure-TCP PostgreSQL helper for tamper-injection E2E tests and password-hash checks."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import psycopg
from psycopg import sql
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from helpers.config import normalize_pg_dsn

REQUEST_LOG_TAMPER_CANDIDATES: tuple[str, ...] = (
    "policy_reason",
    "reason",
    "ai_explanation",
    "decision",
    "request_payload",
    "payload",
)

PERMISSION_CHANGE_TAMPER_CANDIDATES: tuple[str, ...] = (
    "new_decision",
    "decision",
    "reason",
    "scope",
)

USER_HASH_COLUMN_CANDIDATES: tuple[str, ...] = (
    "password_hash",
    "hashed_password",
    "password",
)


@dataclass(frozen=True)
class TamperBackup:
    """Original column value recorded before E2E tamper injection."""

    table: str
    row_id: str
    column: str
    original_value: Any


class AuditTamperDBClient:
    """Pure psycopg TCP client with dynamic `information_schema` introspection and rollback."""

    def __init__(self, dsn: str, *, connect_timeout: float = 5.0) -> None:
        self.dsn = normalize_pg_dsn(dsn)
        self.connect_timeout = connect_timeout
        self._backups: list[TamperBackup] = []
        self._column_cache: dict[str, list[str]] = {}

    def _connect(self) -> psycopg.Connection[dict[str, Any]]:
        return psycopg.connect(
            self.dsn,
            connect_timeout=int(max(1, self.connect_timeout)),
            row_factory=dict_row,
        )

    @staticmethod
    def _adapt(value: Any) -> Any:
        """Wrap JSON-shaped values so psycopg can bind them to JSON/JSONB columns."""
        if isinstance(value, (dict, list)):
            return Jsonb(value)
        return value

    def __enter__(self) -> AuditTamperDBClient:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.restore_all()

    def ping(self) -> bool:
        """Return True if PostgreSQL responds to `SELECT 1` over TCP."""
        try:
            with self._connect() as conn, conn.cursor() as cur:
                cur.execute("SELECT 1 AS ok")
                row = cur.fetchone()
                return bool(row and row.get("ok") == 1)
        except Exception:
            return False

    def get_table_columns(self, table_name: str, *, schema: str = "public") -> list[str]:
        """Introspect column names dynamically from `information_schema.columns`."""
        cache_key = f"{schema}.{table_name}"
        if cache_key in self._column_cache:
            return list(self._column_cache[cache_key])

        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT column_name
                FROM information_schema.columns
                WHERE table_schema = %s AND table_name = %s
                ORDER BY ordinal_position
                """,
                (schema, table_name),
            )
            cols = [str(row["column_name"]) for row in cur.fetchall()]
        self._column_cache[cache_key] = cols
        return list(cols)

    @staticmethod
    def select_tamper_column(
        available_columns: list[str],
        requested_field: str | None,
        candidates: tuple[str, ...],
    ) -> str:
        """Choose a safe, existing column name for tamper tests."""
        if requested_field is not None:
            if requested_field not in available_columns:
                raise KeyError(
                    f"Column {requested_field!r} not found in table columns {available_columns}"
                )
            return requested_field
        for candidate in candidates:
            if candidate in available_columns:
                return candidate
        raise KeyError(
            f"None of candidate columns {candidates} exist in table columns {available_columns}"
        )

    def _fetch_row_by_id(self, table_name: str, row_id: str) -> dict[str, Any] | None:
        cols = self.get_table_columns(table_name)
        if not cols:
            raise KeyError(f"Table {table_name!r} has no visible columns in public schema")
        id_col = "id" if "id" in cols else cols[0]
        query = sql.SQL("SELECT * FROM {} WHERE {} = %s").format(
            sql.Identifier(table_name),
            sql.Identifier(id_col),
        )
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(query, (str(row_id),))
            return cur.fetchone()

    def _tamper_row(
        self,
        table_name: str,
        row_id: str,
        *,
        field: str | None,
        value: Any,
        candidates: tuple[str, ...],
    ) -> TamperBackup:
        cols = self.get_table_columns(table_name)
        target_col = self.select_tamper_column(cols, field, candidates)
        id_col = "id" if "id" in cols else cols[0]

        with self._connect() as conn:
            with conn.cursor() as cur:
                select_q = sql.SQL("SELECT {} AS current_val FROM {} WHERE {} = %s").format(
                    sql.Identifier(target_col),
                    sql.Identifier(table_name),
                    sql.Identifier(id_col),
                )
                cur.execute(select_q, (str(row_id),))
                row = cur.fetchone()
                if row is None:
                    raise LookupError(f"Row {row_id!r} not found in {table_name!r}")
                original_val = row["current_val"]

                if value is None:
                    if target_col in {"decision", "new_decision"}:
                        new_val: Any = "ALLOW" if str(original_val).upper() != "ALLOW" else "BLOCK"
                    elif isinstance(original_val, dict):
                        new_val = {**original_val, "_e2e_tampered": True}
                    else:
                        new_val = f"{original_val or ''}_TAMPERED_E2E"
                else:
                    new_val = value

                # Preserve the very first original value if tampered multiple times.
                if not any(
                    b.table == table_name and b.row_id == str(row_id) and b.column == target_col
                    for b in self._backups
                ):
                    self._backups.append(
                        TamperBackup(
                            table=table_name,
                            row_id=str(row_id),
                            column=target_col,
                            original_value=original_val,
                        )
                    )

                update_q = sql.SQL("UPDATE {} SET {} = %s WHERE {} = %s").format(
                    sql.Identifier(table_name),
                    sql.Identifier(target_col),
                    sql.Identifier(id_col),
                )
                cur.execute(update_q, (self._adapt(new_val), str(row_id)))
            conn.commit()

        return TamperBackup(
            table=table_name,
            row_id=str(row_id),
            column=target_col,
            original_value=original_val,
        )

    def fetch_request_log(self, log_id: str) -> dict[str, Any] | None:
        return self._fetch_row_by_id("request_logs", log_id)

    def tamper_request_log(
        self,
        log_id: str,
        field: str | None = None,
        value: Any = None,
    ) -> TamperBackup:
        """Update a `request_logs` column directly in PostgreSQL and record original value."""
        return self._tamper_row(
            "request_logs",
            log_id,
            field=field,
            value=value,
            candidates=REQUEST_LOG_TAMPER_CANDIDATES,
        )

    def fetch_permission_change(self, change_id: str) -> dict[str, Any] | None:
        return self._fetch_row_by_id("permission_changes", change_id)

    def tamper_permission_change(
        self,
        change_id: str,
        field: str | None = None,
        value: Any = None,
    ) -> TamperBackup:
        """Update a `permission_changes` column directly in PostgreSQL and record original value."""
        return self._tamper_row(
            "permission_changes",
            change_id,
            field=field,
            value=value,
            candidates=PERMISSION_CHANGE_TAMPER_CANDIDATES,
        )

    def fetch_chain_record(self, target_id: str) -> dict[str, Any] | None:
        cols = self.get_table_columns("chain_records")
        if not cols:
            return None
        lookup_col = "target_id" if "target_id" in cols else ("id" if "id" in cols else cols[0])
        query = sql.SQL("SELECT * FROM {} WHERE {} = %s").format(
            sql.Identifier("chain_records"),
            sql.Identifier(lookup_col),
        )
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(query, (str(target_id),))
            return cur.fetchone()

    def fetch_user_password_hash(self, username: str) -> str | None:
        """Fetch stored password hash for `username` to assert Argon2/non-plaintext hashing."""
        cols = self.get_table_columns("users")
        if not cols:
            raise KeyError("Table 'users' has no visible columns in public schema")
        hash_col = self.select_tamper_column(cols, None, USER_HASH_COLUMN_CANDIDATES)
        user_col = "username" if "username" in cols else "email"
        query = sql.SQL("SELECT {} AS pw_hash FROM {} WHERE {} = %s").format(
            sql.Identifier(hash_col),
            sql.Identifier("users"),
            sql.Identifier(user_col),
        )
        with self._connect() as conn, conn.cursor() as cur:
            cur.execute(query, (username,))
            row = cur.fetchone()
            if row is None or row.get("pw_hash") is None:
                return None
            return str(row["pw_hash"])

    def restore_all(self) -> int:
        """Restore all tampered rows in reverse order; safe to call multiple times."""
        restored = 0
        if not self._backups:
            return 0
        pending = list(reversed(self._backups))
        self._backups.clear()
        with self._connect() as conn:
            with conn.cursor() as cur:
                for backup in pending:
                    cols = self.get_table_columns(backup.table)
                    id_col = "id" if "id" in cols else cols[0]
                    restore_q = sql.SQL("UPDATE {} SET {} = %s WHERE {} = %s").format(
                        sql.Identifier(backup.table),
                        sql.Identifier(backup.column),
                        sql.Identifier(id_col),
                    )
                    cur.execute(restore_q, (self._adapt(backup.original_value), backup.row_id))
                    restored += cur.rowcount
            conn.commit()
        return restored
