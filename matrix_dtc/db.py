"""Read-only access to Dendrite's databases.

PostgreSQL is the primary target (Dendrite monolith / component PostgreSQL
connection strings). SQLite is kept as a fallback for Dendrite's default
single-process configuration.
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import unquote


def is_postgres_dsn(dsn: str) -> bool:
    return dsn.strip().startswith(("postgres://", "postgresql://"))


def is_sqlite_dsn(dsn: str) -> bool:
    dsn = dsn.strip()
    return (
        dsn.startswith("file:")
        or dsn.endswith(".db")
        or dsn.endswith(".sqlite")
        or dsn.endswith(".sqlite3")
    )


def sqlite_path_from_dsn(dsn: str, workdir: Path) -> Path:
    raw = dsn.strip()
    if raw.startswith("file:"):
        raw = raw[len("file:") :]
    raw = unquote(raw)
    query_index = raw.find("?")
    if query_index >= 0:
        raw = raw[:query_index]
    path = Path(raw)
    if not path.is_absolute():
        path = workdir / path
    return path


class DendriteDatabase:
    def __init__(self, dsn: str, workdir: Path, label: str = "database") -> None:
        self.dsn = dsn.strip()
        self.workdir = workdir
        self.label = label
        self._impl = self._open()
        self._tables: set[str] | None = None

    def _open(self) -> Any:
        if is_sqlite_dsn(self.dsn) and (
            self.dsn.startswith("file:") or sqlite_path_from_dsn(self.dsn, self.workdir).exists()
        ):
            path = sqlite_path_from_dsn(self.dsn, self.workdir)
            if not path.exists():
                raise FileNotFoundError(f"{self.label}: SQLite database not found: {path}")
            return _SqliteImpl(path)
        if self.dsn:
            # Dendrite treats every non-'file:' connection string as lib/pq
            # (both postgresql:// URIs and keyword/value DSNs are valid).
            return _PostgresImpl(self.dsn)
        raise ValueError(
            f"{self.label}: unsupported database connection string {self.dsn!r}; "
            "expected postgresql://... or a SQLite file: path"
        )

    @property
    def path(self) -> Path | None:
        return getattr(self._impl, "path", None)

    def tables(self) -> set[str]:
        if self._tables is None:
            self._tables = self._impl.tables()
        return self._tables

    def has_table(self, name: str) -> bool:
        return name in self.tables()

    def iter_rows(self, table: str, order_by: str | None = None) -> Iterator[dict[str, Any]]:
        if not self.has_table(table):
            return iter(())
        return self._impl.iter_rows(table, order_by)

    def iter_sql(self, sql: str) -> Iterator[dict[str, Any]]:
        """Run a read-only query and yield rows as dictionaries."""
        return self._impl.iter_sql(sql)

    def close(self) -> None:
        self._impl.close()


class _SqliteImpl:
    def __init__(self, path: Path) -> None:
        self.path = path
        self._tempdir: tempfile.TemporaryDirectory[str] | None = None
        try:
            self._conn = self._connect(path)
        except sqlite3.OperationalError:
            # Read-only WAL databases fail if the directory is not writable.
            # Copy the database and its sidecars to a private temp dir instead.
            self._tempdir = tempfile.TemporaryDirectory(prefix="d2cw-sqlite-")
            copy = Path(self._tempdir.name) / path.name
            shutil.copy2(path, copy)
            for suffix in ("-wal", "-shm"):
                sidecar = Path(str(path) + suffix)
                if sidecar.exists():
                    shutil.copy2(sidecar, Path(str(copy) + suffix))
            self._conn = self._connect(copy, readonly=False)

    @staticmethod
    def _connect(path: Path, readonly: bool = True) -> sqlite3.Connection:
        if readonly:
            uri = path.resolve().as_uri() + "?mode=ro"
            return sqlite3.connect(uri, uri=True)
        return sqlite3.connect(str(path))

    def tables(self) -> set[str]:
        cur = self._conn.execute("SELECT name FROM sqlite_master WHERE type='table'")
        return {row[0] for row in cur.fetchall()}

    def iter_rows(self, table: str, order_by: str | None = None) -> Iterator[dict[str, Any]]:
        sql = f'SELECT * FROM "{table}"'
        if order_by:
            sql += f" ORDER BY {order_by}"
        yield from self.iter_sql(sql)

    def iter_sql(self, sql: str) -> Iterator[dict[str, Any]]:
        cur = self._conn.execute(sql)
        columns = [description[0] for description in cur.description]
        while True:
            rows = cur.fetchmany(1000)
            if not rows:
                break
            for row in rows:
                yield dict(zip(columns, row))

    def close(self) -> None:
        try:
            self._conn.close()
        finally:
            if self._tempdir is not None:
                self._tempdir.cleanup()


class _PostgresImpl:
    def __init__(self, dsn: str) -> None:
        self.dsn = dsn
        self._driver = "psql"
        self._conn: Any = None
        try:
            import psycopg  # type: ignore

            self._driver = "psycopg"
            self._conn = psycopg.connect(dsn)
        except ImportError:
            try:
                import psycopg2  # type: ignore

                self._driver = "psycopg2"
                self._conn = psycopg2.connect(dsn)
            except ImportError:
                self._driver = "psql"
        if self._driver == "psql" and shutil.which("psql") is None:
            raise RuntimeError(
                "no PostgreSQL driver available: install psycopg/psycopg2 "
                "or the psql client"
            )

    def tables(self) -> set[str]:
        query = (
            "SELECT table_name FROM information_schema.tables "
            "WHERE table_schema = ANY (current_schemas(false))"
        )
        if self._driver in ("psycopg", "psycopg2"):
            cur = self._conn.cursor()
            cur.execute(query)
            return {row[0] for row in cur.fetchall()}
        out = subprocess.run(
            ["psql", self.dsn, "-X", "-q", "-A", "-t", "-c", query],
            check=True,
            capture_output=True,
            text=True,
        ).stdout
        return {line.strip() for line in out.splitlines() if line.strip()}

    def iter_rows(self, table: str, order_by: str | None = None) -> Iterator[dict[str, Any]]:
        inner = f'SELECT * FROM "{table}"'
        if order_by:
            inner += f" ORDER BY {order_by}"
        yield from self.iter_sql(inner)

    def iter_sql(self, sql: str) -> Iterator[dict[str, Any]]:
        sql = sql.strip().rstrip(";")
        if self._driver in ("psycopg", "psycopg2"):
            cur = self._conn.cursor()
            cur.execute(f"SELECT row_to_json(t) FROM ({sql}) t")
            for (row,) in cur:
                if isinstance(row, str):
                    row = json.loads(row)
                yield row
            return

        query = f"SELECT row_to_json(t) FROM ({sql}) t"
        with tempfile.TemporaryFile(mode="w+t", encoding="utf-8") as errfile:
            proc = subprocess.Popen(
                ["psql", self.dsn, "-X", "-q", "-A", "-t", "-c", query],
                stdout=subprocess.PIPE,
                stderr=errfile,
                text=True,
            )
            assert proc.stdout is not None
            exhausted = False
            try:
                for line in proc.stdout:
                    line = line.strip()
                    if line:
                        yield json.loads(line)
                exhausted = True
            finally:
                if not exhausted:
                    proc.terminate()
                returncode = proc.wait()
                proc.stdout.close()
                errfile.seek(0)
                stderr = errfile.read()
        if exhausted and returncode != 0:
            raise RuntimeError(f"psql query failed: {stderr.strip()}")

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()


class DendriteSource:
    """Resolves and opens the component databases of a Dendrite deployment."""

    COMPONENTS = ("roomserver", "userapi", "keyserver", "mediaapi", "syncapi", "federationapi")

    def __init__(self, component_dsns: dict[str, str], workdir: Path) -> None:
        self.component_dsns = component_dsns
        self.workdir = workdir
        self._dbs: dict[str, DendriteDatabase] = {}

    def db(self, component: str) -> DendriteDatabase:
        if component not in self.component_dsns:
            raise KeyError(f"unknown Dendrite component {component!r}")
        if component not in self._dbs:
            self._dbs[component] = DendriteDatabase(
                self.component_dsns[component], self.workdir, label=component
            )
        return self._dbs[component]

    def keyserver_db(self) -> DendriteDatabase:
        """Return the keyserver database, falling back to userapi when needed."""
        ks: DendriteDatabase | None = None
        user: DendriteDatabase | None = None
        ks_error: Exception | None = None
        user_error: Exception | None = None
        try:
            ks = self.db("keyserver")
        except Exception as exc:
            ks_error = exc
        try:
            user = self.db("userapi")
        except Exception as exc:
            user_error = exc
        for db in (ks, user):
            if db is not None and (
                db.has_table("keyserver_device_keys")
                or db.has_table("keyserver_one_time_keys")
                or db.has_table("keyserver_cross_signing_keys")
            ):
                return db
        if ks is not None:
            return ks
        if user is not None:
            return user
        raise ks_error or user_error or RuntimeError("keyserver database unavailable")

    def try_db(self, component: str) -> DendriteDatabase | None:
        """Open an optional component database, returning None if unavailable."""
        if component not in self.component_dsns:
            return None
        try:
            return self.db(component)
        except Exception:
            return None

    def close(self) -> None:
        for db in self._dbs.values():
            db.close()


def resolve_path(value: str, workdir: Path) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = workdir / path
    return path
