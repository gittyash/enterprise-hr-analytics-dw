"""Database connection manager using the Singleton pattern + connection pooling.

Design notes:
- `_instances` stores one instance per class (DatabaseConnection and its Manager subclasses)
  while sharing a single MySQLConnectionPool (`_pool`) across all of them.
- Using a pool instead of one raw connection avoids socket/SSL collisions across Streamlit threads.
"""

from __future__ import annotations

from contextlib import contextmanager
from decimal import Decimal
import os
import re
import threading
import time
from pathlib import Path
from typing import Any, Iterator

from mysql.connector import Error as MySQLError
from mysql.connector.pooling import MySQLConnectionPool, PooledMySQLConnection
import pandas as pd
from dotenv import load_dotenv

load_dotenv()

_TRANSIENT_ERRNOS = {2002, 2003, 2006, 2013, 2055}


class DatabaseConnection:
    """Singleton database connection manager backed by a thread-safe MySQL pool."""

    _instances: dict[type, "DatabaseConnection"] = {}
    _lock = threading.RLock()
    _pool: MySQLConnectionPool | None = None
    _config: dict[str, Any] | None = None

    def __new__(cls, *args: Any, **kwargs: Any) -> "DatabaseConnection":
        # Per-class Singleton: each Manager subclass gets its own instance, all sharing _pool
        with cls._lock:
            if cls not in cls._instances:
                cls._instances[cls] = super().__new__(cls)
            return cls._instances[cls]

    def __init__(self, database: str | None = None) -> None:
        if getattr(self, "_initialized", False):
            return
        self._default_db = database
        self._initialized = True

    @classmethod
    def _load_config(cls) -> dict[str, Any]:
        """Load MySQL configuration from Streamlit secrets (if present) or env vars."""
        if DatabaseConnection._config is not None:
            return DatabaseConnection._config

        cfg: dict[str, Any] = {}
        try:
            import streamlit as st

            if "mysql" in st.secrets:
                sec = st.secrets["mysql"]
                cfg = {
                    "host": sec.get("host", "localhost"),
                    "port": int(sec.get("port", 3306)),
                    "user": sec.get("user", "root"),
                    "password": sec.get("password", ""),
                    "oltp_database": sec.get("oltp_database", "hr_oltp"),
                    "dw_database": sec.get("dw_database", "hr_dw"),
                    "staging_database": sec.get("staging_database", "hr_staging"),
                }
        except Exception:
            cfg = {}

        if not cfg:
            cfg = {
                "host": os.getenv("MYSQL_HOST", "localhost"),
                "port": int(os.getenv("MYSQL_PORT", "3306")),
                "user": os.getenv("MYSQL_USER", "root"),
                "password": os.getenv("MYSQL_PASSWORD", ""),
                "oltp_database": os.getenv("MYSQL_OLTP_DB", "hr_oltp"),
                "dw_database": os.getenv("MYSQL_DW_DB", "hr_dw"),
                "staging_database": os.getenv("MYSQL_STAGING_DB", "hr_staging"),
            }

        DatabaseConnection._config = cfg
        return DatabaseConnection._config

    @classmethod
    def configure(
        cls,
        host: str = "localhost",
        port: int = 3306,
        user: str = "root",
        password: str = "",
        oltp_database: str = "hr_oltp",
        dw_database: str = "hr_dw",
        staging_database: str = "hr_staging",
    ) -> None:
        """Override connection settings programmatically and reset the pool."""
        with DatabaseConnection._lock:
            DatabaseConnection.close_connection()
            DatabaseConnection._config = {
                "host": host,
                "port": int(port),
                "user": user,
                "password": password,
                "oltp_database": oltp_database,
                "dw_database": dw_database,
                "staging_database": staging_database,
            }

    @classmethod
    def _get_pool(cls) -> MySQLConnectionPool:
        """Create or return the Singleton MySQLConnectionPool."""
        with DatabaseConnection._lock:
            if DatabaseConnection._pool is not None:
                return DatabaseConnection._pool

            cfg = DatabaseConnection._load_config()
            host = str(cfg["host"])
            # Disable SSL on local loopback to prevent localhost TLS handshake errors in Streamlit
            is_local = host.lower() in {"localhost", "127.0.0.1", "::1"}
            ssl_env = os.getenv("MYSQL_SSL_DISABLED", "").strip().lower()
            ssl_disabled = (
                ssl_env in {"1", "true", "yes"}
                if ssl_env
                else is_local
            )

            pool_size = int(os.getenv("MYSQL_POOL_SIZE", "6" if is_local else "5"))
            pool_kwargs: dict[str, Any] = {
                "pool_name": "hr_dw_pool",
                "pool_size": pool_size,
                "pool_reset_session": False,
                "host": host,
                "port": int(cfg["port"]),
                "user": cfg["user"],
                "password": cfg["password"],
                "autocommit": True,
                "ssl_disabled": ssl_disabled,
                "connection_timeout": 15 if is_local else 30,
            }
            last_exc: MySQLError | None = None
            for attempt in range(2):
                try:
                    DatabaseConnection._pool = MySQLConnectionPool(**pool_kwargs)
                    return DatabaseConnection._pool
                except MySQLError as exc:
                    last_exc = exc
                    if attempt == 0 and getattr(exc, "errno", None) in _TRANSIENT_ERRNOS:
                        time.sleep(1.0)
                        continue
                    raise ConnectionError(f"Unable to connect to MySQL server: {exc}") from exc
            raise ConnectionError(f"Unable to connect to MySQL server: {last_exc}")

    def get_connection(
        self, use_database: bool = True, verify_alive: bool = True
    ) -> PooledMySQLConnection:
        """Borrow a live connection from the Singleton pool (caller should close it)."""
        for attempt in range(2):
            try:
                conn = self._get_pool().get_connection()
                if verify_alive and not conn.is_connected():
                    conn.reconnect(attempts=2, delay=1)
                if use_database and self._default_db:
                    conn.database = self._default_db
                return conn
            except MySQLError as exc:
                if attempt == 0 and getattr(exc, "errno", None) in _TRANSIENT_ERRNOS:
                    self.close_connection()
                    time.sleep(0.5)
                    continue
                raise ConnectionError(f"Unable to get MySQL connection: {exc}") from exc
        raise ConnectionError("Unable to get MySQL connection after retry.")

    @contextmanager
    def _connection_ctx(
        self, use_database: bool = False, verify_alive: bool = True
    ) -> Iterator[PooledMySQLConnection]:
        """Context manager that borrows a pooled connection and always returns it."""
        conn = self.get_connection(use_database=use_database, verify_alive=verify_alive)
        try:
            yield conn
        finally:
            try:
                conn.close()
            except MySQLError:
                pass

    @classmethod
    def close_connection(cls) -> None:
        """Reset the Singleton pool."""
        with DatabaseConnection._lock:
            DatabaseConnection._pool = None

    def test_connection(self) -> bool:
        """Verify MySQL connectivity."""
        try:
            with self._connection_ctx(use_database=False) as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT 1")
                    cur.fetchone()
            return True
        except Exception:
            return False

    def execute_query(
        self, query: str, params: tuple[Any, ...] | list[Any] | None = None, commit: bool = True
    ) -> int:
        """Execute INSERT/UPDATE/DELETE and return affected row count."""
        for attempt in range(2):
            try:
                with self._connection_ctx(
                    use_database=False, verify_alive=(attempt > 0)
                ) as conn:
                    try:
                        if not commit:
                            conn.start_transaction()
                        with conn.cursor() as cursor:
                            cursor.execute(query, params or ())
                            return cursor.rowcount
                    except MySQLError as exc:
                        if conn.in_transaction:
                            conn.rollback()
                        if attempt == 0 and getattr(exc, "errno", None) in _TRANSIENT_ERRNOS:
                            self.close_connection()
                            time.sleep(0.5)
                            continue
                        raise RuntimeError(f"Database write error: {exc}") from exc
            except ConnectionError as exc:
                if attempt == 0:
                    self.close_connection()
                    time.sleep(0.5)
                    continue
                raise RuntimeError(f"Database write error: {exc}") from exc
        raise RuntimeError("Database write error after retry.")

    def insert_and_get_id(
        self, query: str, params: tuple[Any, ...] | list[Any] | None = None
    ) -> int:
        """Execute an INSERT statement and return the generated auto-increment ID."""
        for attempt in range(2):
            try:
                with self._connection_ctx(
                    use_database=False, verify_alive=(attempt > 0)
                ) as conn:
                    try:
                        with conn.cursor() as cursor:
                            cursor.execute(query, params or ())
                            return int(cursor.lastrowid)
                    except MySQLError as exc:
                        if conn.in_transaction:
                            conn.rollback()
                        if attempt == 0 and getattr(exc, "errno", None) in _TRANSIENT_ERRNOS:
                            self.close_connection()
                            time.sleep(0.5)
                            continue
                        raise RuntimeError(f"Database insert error: {exc}") from exc
            except ConnectionError as exc:
                if attempt == 0:
                    self.close_connection()
                    time.sleep(0.5)
                    continue
                raise RuntimeError(f"Database insert error: {exc}") from exc
        raise RuntimeError("Database insert error after retry.")

    def execute_many(
        self, query: str, rows: list[tuple[Any, ...]], batch_size: int = 5000
    ) -> int:
        """Bulk insert rows in batches inside a transaction."""
        total = 0
        with self._connection_ctx(use_database=False) as conn:
            try:
                conn.start_transaction()
                with conn.cursor() as cursor:
                    for idx in range(0, len(rows), batch_size):
                        batch = rows[idx : idx + batch_size]
                        cursor.executemany(query, batch)
                        total += cursor.rowcount
                    conn.commit()
                return total
            except MySQLError as exc:
                if conn.in_transaction:
                    conn.rollback()
                raise RuntimeError(f"Bulk insert error: {exc}") from exc

    def fetch_all(
        self, query: str, params: tuple[Any, ...] | list[Any] | None = None
    ) -> list[dict[str, Any]]:
        """Execute a SELECT query with automatic retries on transient disconnects."""
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                with self._connection_ctx(
                    use_database=False, verify_alive=(attempt > 0)
                ) as conn:
                    with conn.cursor(dictionary=True) as cursor:
                        cursor.execute(query, params or ())
                        return cursor.fetchall()
            except (MySQLError, ConnectionError) as exc:
                last_exc = exc
                errno = getattr(exc, "errno", None)
                is_transient = isinstance(exc, ConnectionError) or errno in _TRANSIENT_ERRNOS
                if attempt < 2 and is_transient:
                    self.close_connection()
                    time.sleep(0.5 * (attempt + 1))
                    continue
                raise RuntimeError(f"Database read error: {exc}") from exc
        raise RuntimeError(f"Database read error: {last_exc}")

    def fetch_one(
        self, query: str, params: tuple[Any, ...] | list[Any] | None = None
    ) -> dict[str, Any] | None:
        """Execute a SELECT query and return a single row dictionary."""
        rows = self.fetch_all(query, params)
        return rows[0] if rows else None

    def fetch_dataframe(
        self, query: str, params: tuple[Any, ...] | list[Any] | None = None
    ) -> pd.DataFrame:
        """Execute a SELECT query and return results as a pandas DataFrame."""
        rows = self.fetch_all(query, params)
        df = pd.DataFrame(rows)
        # Convert MySQL DECIMAL columns to float so Altair treats them as numeric
        for col in df.columns:
            if df[col].dtype == object and df[col].apply(lambda v: isinstance(v, Decimal)).any():
                df[col] = df[col].astype(float)
        return df

    def call_procedure(
        self, proc_name: str, args: tuple[Any, ...] | list[Any] = ()
    ) -> list[Any]:
        """Call a MySQL stored procedure safely and return modified args."""
        with self._connection_ctx(use_database=False) as conn:
            try:
                with conn.cursor() as cursor:
                    result_args = cursor.callproc(proc_name, list(args))
                    for _ in cursor.stored_results():
                        pass
                    if conn.in_transaction:
                        conn.commit()
                    return list(result_args)
            except MySQLError as exc:
                if conn.in_transaction:
                    conn.rollback()
                raise RuntimeError(f"Stored procedure '{proc_name}' failed: {exc}") from exc

    def execute_sql_file(self, filepath: str | Path) -> None:
        """Execute a .sql file supporting DELIMITER directives (e.g. stored procedures)."""
        sql_text = Path(filepath).read_text(encoding="utf-8")
        statements = self._split_sql_statements(sql_text)
        with self._connection_ctx(use_database=False) as conn:
            try:
                with conn.cursor() as cursor:
                    for stmt in statements:
                        cursor.execute(stmt)
                if conn.in_transaction:
                    conn.commit()
            except MySQLError as exc:
                if conn.in_transaction:
                    conn.rollback()
                raise RuntimeError(f"Error executing SQL file '{filepath}': {exc}") from exc

    @staticmethod
    def _split_sql_statements(sql_text: str) -> list[str]:
        """Split a SQL script into executable statements respecting DELIMITER changes."""
        delimiter = ";"
        statements: list[str] = []
        buffer: list[str] = []

        for raw_line in sql_text.splitlines():
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("--"):
                continue

            delim_match = re.match(r"^DELIMITER\s+(\S+)$", stripped, flags=re.IGNORECASE)
            if delim_match:
                delimiter = delim_match.group(1)
                continue

            buffer.append(raw_line)
            joined = "\n".join(buffer).strip()
            if joined.endswith(delimiter):
                stmt = joined[: -len(delimiter)].strip()
                if stmt:
                    statements.append(stmt)
                buffer.clear()

        leftover = "\n".join(buffer).strip()
        if leftover:
            statements.append(leftover)

        return statements
