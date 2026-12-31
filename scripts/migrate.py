"""Idempotent Postgres migration runner using advisory locks on a direct connection."""

from __future__ import annotations

import argparse
import contextlib
import os
import re
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any, Protocol, cast
from urllib.parse import parse_qs, urlsplit

import psycopg

# ASCII "MANDALA\x01" packed into a positive signed 64-bit integer.
ADVISORY_LOCK_KEY = 0x4D414E44414C4101

CREATE_SCHEMA_MIGRATIONS_SQL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ DEFAULT now()
);
""".strip()

_ALLOWED_SCHEMES = frozenset({"postgres", "postgresql"})
_LIBPQ_HOST_RE = re.compile(r"(?:^|\s)host\s*=\s*(?:'([^']*)'|\"([^\"]*)\"|(\S+))", re.IGNORECASE)
_DEFAULT_MIGRATIONS_DIR = Path(__file__).resolve().parent.parent / "migrations"


class MigrationError(RuntimeError):
    """Raised when connecting to Postgres or executing a migration fails."""


class CursorLike(Protocol):
    def fetchone(self) -> tuple[Any, ...] | None: ...

    def fetchall(self) -> list[tuple[Any, ...]]: ...


class ConnectionLike(Protocol):
    def execute(self, query: str, params: tuple[Any, ...] | None = None) -> CursorLike: ...

    def commit(self) -> None: ...

    def rollback(self) -> None: ...

    def close(self) -> None: ...

    def __enter__(self) -> ConnectionLike: ...

    def __exit__(self, *args: object) -> Any: ...


def validate_direct_database_url(database_url: str) -> str:
    """Validate that a Postgres DSN is non-empty and does not target a pooled endpoint."""
    cleaned = database_url.strip()
    if not cleaned:
        raise ValueError("DATABASE_URL_DIRECT is required and must not be empty.")

    if "://" in cleaned:
        parsed = urlsplit(cleaned)
        if parsed.scheme.lower() not in _ALLOWED_SCHEMES:
            raise ValueError("DATABASE_URL_DIRECT must use postgres:// or postgresql:// scheme.")
        hosts: list[str] = []
        if parsed.hostname:
            hosts.append(parsed.hostname)
        hosts.extend(parse_qs(parsed.query).get("host", []))
        if not hosts:
            raise ValueError("DATABASE_URL_DIRECT must include a valid hostname.")
        for host in hosts:
            if "-pooler" in host.lower():
                raise ValueError(
                    "Refusing to run migrations against a pooled (-pooler) hostname; "
                    "use DATABASE_URL_DIRECT."
                )
        return cleaned

    if "=" in cleaned:
        for match in _LIBPQ_HOST_RE.finditer(cleaned):
            host = next((group for group in match.groups() if group is not None), "")
            if "-pooler" in host.lower():
                raise ValueError(
                    "Refusing to run migrations against a pooled (-pooler) hostname; "
                    "use DATABASE_URL_DIRECT."
                )
        return cleaned

    raise ValueError("DATABASE_URL_DIRECT must use postgres:// or postgresql:// scheme.")


def discover_migrations(migrations_dir: Path) -> list[Path]:
    """Return SQL migration files sorted lexicographically by filename."""
    if not migrations_dir.is_dir():
        raise MigrationError(f"Migrations directory does not exist: {migrations_dir}")
    return sorted(
        (path for path in migrations_dir.iterdir() if path.is_file() and path.suffix == ".sql"),
        key=lambda path: path.name,
    )


def _safe_rollback(conn: ConnectionLike) -> None:
    with contextlib.suppress(Exception):
        conn.rollback()


def _format_db_error(prefix: str, exc: Exception) -> str:
    sqlstate = getattr(exc, "sqlstate", None)
    if isinstance(sqlstate, str) and sqlstate:
        return f"{prefix} ({type(exc).__name__}, sqlstate={sqlstate})."
    return f"{prefix} ({type(exc).__name__})."


def apply_migrations(
    conn: ConnectionLike,
    migrations_dir: Path,
    *,
    dry_run: bool = False,
) -> list[str]:
    """Apply pending SQL migrations under a session-level Postgres advisory lock."""
    migration_files = discover_migrations(migrations_dir)

    try:
        conn.execute("SELECT pg_advisory_lock(%s)", (ADVISORY_LOCK_KEY,))
        conn.commit()
    except Exception as exc:
        _safe_rollback(conn)
        raise MigrationError(
            _format_db_error("Failed to acquire migration advisory lock", exc)
        ) from None

    applied: list[str] = []
    try:
        try:
            if dry_run:
                row = conn.execute("SELECT to_regclass('schema_migrations')").fetchone()
                schema_exists = row is not None and row[0] is not None
                conn.commit()
                if schema_exists:
                    existing_rows = conn.execute(
                        "SELECT version FROM schema_migrations ORDER BY version"
                    ).fetchall()
                    conn.commit()
                    already_applied = {str(item[0]) for item in existing_rows}
                else:
                    already_applied = set()
            else:
                conn.execute(CREATE_SCHEMA_MIGRATIONS_SQL)
                conn.commit()
                existing_rows = conn.execute(
                    "SELECT version FROM schema_migrations ORDER BY version"
                ).fetchall()
                conn.commit()
                already_applied = {str(item[0]) for item in existing_rows}
        except Exception as exc:
            _safe_rollback(conn)
            raise MigrationError(
                _format_db_error("Failed to inspect or initialize schema_migrations", exc)
            ) from None

        for sql_path in migration_files:
            version = sql_path.name
            if version in already_applied:
                continue
            if dry_run:
                applied.append(version)
                continue

            sql = sql_path.read_text(encoding="utf-8")
            try:
                conn.execute(sql)
                conn.execute(
                    "INSERT INTO schema_migrations (version) VALUES (%s)",
                    (version,),
                )
                conn.commit()
            except Exception as exc:
                _safe_rollback(conn)
                raise MigrationError(
                    _format_db_error(
                        f"Migration {version} failed and was rolled back",
                        exc,
                    )
                ) from None
            applied.append(version)
    finally:
        try:
            conn.execute("SELECT pg_advisory_unlock(%s)", (ADVISORY_LOCK_KEY,))
            conn.commit()
        except Exception:
            _safe_rollback(conn)

    return applied


def _default_connect(database_url: str) -> ConnectionLike:
    return cast(ConnectionLike, psycopg.connect(database_url))


def run_migrations(
    database_url: str,
    migrations_dir: Path,
    *,
    dry_run: bool = False,
    connect: Callable[[str], ConnectionLike] | None = None,
) -> list[str]:
    """Validate DSN, open a direct connection, and apply pending migrations."""
    validated_url = validate_direct_database_url(database_url)
    connector = _default_connect if connect is None else connect

    try:
        conn = connector(validated_url)
    except Exception as exc:
        raise MigrationError(
            _format_db_error(
                "Database connection failed; check DATABASE_URL_DIRECT and connectivity",
                exc,
            )
        ) from None

    with conn:
        return apply_migrations(conn, migrations_dir, dry_run=dry_run)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Apply M.A.N.D.A.L.A. SQL migrations using a direct Postgres connection.",
    )
    parser.add_argument(
        "--database-url",
        default=os.environ.get("DATABASE_URL_DIRECT", ""),
        help="Direct Postgres URL (defaults to DATABASE_URL_DIRECT env var).",
    )
    parser.add_argument(
        "--migrations-dir",
        type=Path,
        default=_DEFAULT_MIGRATIONS_DIR,
        help="Directory containing ordered *.sql migration files.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="List pending migrations without executing DDL or recording versions.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        versions = run_migrations(
            args.database_url,
            args.migrations_dir,
            dry_run=args.dry_run,
        )
    except (ValueError, MigrationError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    action = "Pending" if args.dry_run else "Applied"
    if not versions:
        print("No pending migrations.")
    else:
        for version in versions:
            print(f"{action}: {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
