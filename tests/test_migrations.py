from __future__ import annotations

import importlib.util
import os
import re
import sys
import uuid
from pathlib import Path
from types import ModuleType
from typing import Any

import psycopg
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
MIGRATION_FILE = REPO_ROOT / "migrations" / "0001_initial.sql"
MIGRATE_SCRIPT = REPO_ROOT / "scripts" / "migrate.py"

REQUIRED_TABLES = (
    "schema_migrations",
    "agent_registry",
    "tasks",
    "approval_requests",
    "used_nonces",
    "audit_logs",
    "quota_usage",
    "llm_cache",
    "replay_runs",
    "agent_evals",
    "memories",
)

RESTRICTED_TABLES = (
    "memories",
    "approval_requests",
    "replay_runs",
    "audit_logs",
    "quota_usage",
    "llm_cache",
    "agent_evals",
    "used_nonces",
    "schema_migrations",
)


def _load_sql() -> str:
    assert MIGRATION_FILE.is_file(), f"Missing migration file: {MIGRATION_FILE}"
    return MIGRATION_FILE.read_text(encoding="utf-8")


def _strip_sql_comments(sql: str) -> str:
    no_block = re.sub(r"/\*.*?\*/", "", sql, flags=re.DOTALL)
    return re.sub(r"--[^\n]*", "", no_block)


def _extract_table_block(sql: str, table: str) -> str:
    pattern = rf"CREATE\s+TABLE\s+IF\s+NOT\s+EXISTS\s+{re.escape(table)}\s*\((.*?)\)\s*;"
    match = re.search(pattern, sql, flags=re.IGNORECASE | re.DOTALL)
    assert match is not None, f"Table {table!r} missing CREATE TABLE IF NOT EXISTS block"
    return match.group(1)


def _load_migrate_module() -> ModuleType:
    assert MIGRATE_SCRIPT.is_file(), f"Missing migrate script: {MIGRATE_SCRIPT}"
    spec = importlib.util.spec_from_file_location("mandala_migrate", MIGRATE_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_all_required_tables_defined() -> None:
    sql = _strip_sql_comments(_load_sql())
    for table in REQUIRED_TABLES:
        _extract_table_block(sql, table)


def test_key_columns_and_constraints() -> None:
    sql = _strip_sql_comments(_load_sql())

    schema_migrations = _extract_table_block(sql, "schema_migrations")
    assert re.search(r"\bversion\s+TEXT\s+PRIMARY\s+KEY\b", schema_migrations, re.IGNORECASE)
    assert re.search(
        r"\bapplied_at\s+TIMESTAMPTZ\s+DEFAULT\s+now\(\)",
        schema_migrations,
        re.IGNORECASE,
    )

    agents = _extract_table_block(sql, "agent_registry")
    for pattern in (
        r"\bid\s+TEXT\s+PRIMARY\s+KEY\b",
        r"\bversion\s+INT\b",
        r"\bdomain\s+TEXT\b",
        r"\btier_hint\s+INT\s+DEFAULT\s+2\b",
        r"\bmanifest\s+JSONB\b",
        r"\bbody_md\s+TEXT\b",
        r"\ballowed_tools\s+TEXT\[\]",
        r"\bembedding\s+vector\(768\)",
        r"\bwin_rate\s+FLOAT\b",
        r"\beval_runs\s+INT\s+DEFAULT\s+0\b",
        r"\bparent_agent_id\s+TEXT\b",
        r"\bupdated_at\s+TIMESTAMPTZ\s+DEFAULT\s+now\(\)",
    ):
        assert re.search(pattern, agents, re.IGNORECASE), f"agent_registry missing {pattern}"

    tasks = _extract_table_block(sql, "tasks")
    for pattern in (
        r"\btask_id\s+UUID\s+PRIMARY\s+KEY\b",
        r"\btrace_id\s+UUID\s+NOT\s+NULL\b",
        r"\bparent_task_id\s+UUID\b",
        r"\bidempotency_key\s+TEXT\s+UNIQUE\s+NOT\s+NULL\b",
        r"\bagent_id\s+TEXT\b",
        r"\bdbos_workflow_id\s+TEXT\b",
        r"\bobjective\s+TEXT\s+NOT\s+NULL\b",
        r"\bexpected_output\s+TEXT\b",
        r"\bmax_depth\s+INT\s+DEFAULT\s+3\b",
        r"\bmax_steps\s+INT\s+DEFAULT\s+10\b",
        r"\bcouncil_mode\s+BOOL\s+DEFAULT\s+FALSE\b",
        r"\bartifact_uris\s+TEXT\[\]\s+DEFAULT\s+'\{\}'",
        r"\bsummary\s+TEXT\b",
        r"\blease_owner\s+TEXT\b",
        r"\blease_expires_at\s+TIMESTAMPTZ\b",
        r"\battempt\s+INT\s+DEFAULT\s+0\b",
        r"\bcreated_at\s+TIMESTAMPTZ\s+DEFAULT\s+now\(\)",
        r"\bupdated_at\s+TIMESTAMPTZ\s+DEFAULT\s+now\(\)",
    ):
        assert re.search(pattern, tasks, re.IGNORECASE), f"tasks missing {pattern}"

    approvals = _extract_table_block(sql, "approval_requests")
    assert re.search(r"\bapproval_id\s+UUID\s+PRIMARY\s+KEY\b", approvals, re.IGNORECASE)
    assert re.search(r"\btask_id\s+UUID\s+REFERENCES\s+tasks\s*\(\s*task_id\s*\)", approvals, re.I)

    nonces = _extract_table_block(sql, "used_nonces")
    assert re.search(r"\bnonce\s+TEXT\s+PRIMARY\s+KEY\b", nonces, re.IGNORECASE)
    assert re.search(r"\bexpires_at\s+TIMESTAMPTZ\s+NOT\s+NULL\b", nonces, re.IGNORECASE)

    audit = _extract_table_block(sql, "audit_logs")
    assert re.search(r"\bid\s+BIGSERIAL\s+PRIMARY\s+KEY\b", audit, re.IGNORECASE)
    assert re.search(r"\bredacted_meta\s+JSONB\b", audit, re.IGNORECASE)

    quotas = _extract_table_block(sql, "quota_usage")
    assert re.search(
        r"PRIMARY\s+KEY\s*\(\s*bucket_date\s*,\s*provider\s*,\s*scope\s*\)",
        quotas,
        re.IGNORECASE,
    )

    cache = _extract_table_block(sql, "llm_cache")
    assert re.search(r"\bcache_key\s+TEXT\s+PRIMARY\s+KEY\b", cache, re.IGNORECASE)
    assert re.search(r"\bexpires_at\s+TIMESTAMPTZ\s+NOT\s+NULL\b", cache, re.IGNORECASE)

    replays = _extract_table_block(sql, "replay_runs")
    assert re.search(r"\brun_id\s+UUID\s+PRIMARY\s+KEY\b", replays, re.IGNORECASE)
    assert re.search(r"\bis_public\s+BOOL\s+DEFAULT\s+FALSE\b", replays, re.IGNORECASE)

    evals = _extract_table_block(sql, "agent_evals")
    assert re.search(r"\beval_id\s+UUID\s+PRIMARY\s+KEY\b", evals, re.IGNORECASE)
    assert re.search(r"\bsecurity_pass\s+BOOL\b", evals, re.IGNORECASE)

    memories = _extract_table_block(sql, "memories")
    assert re.search(r"\bid\s+UUID\s+PRIMARY\s+KEY\b", memories, re.IGNORECASE)
    assert re.search(r"\bembedding\s+vector\(768\)", memories, re.IGNORECASE)


def test_immutable_two_arg_to_tsvector_only() -> None:
    sql = _strip_sql_comments(_load_sql())
    calls = re.findall(r"to_tsvector\s*\(([^)]*)", sql, flags=re.IGNORECASE)
    assert len(calls) >= 2, "Expected generated tsvector columns on agent_registry and memories"
    for arg_prefix in calls:
        assert arg_prefix.lstrip().lower().startswith("'english',"), (
            f"to_tsvector must use immutable 2-arg 'english' form, got: {arg_prefix!r}"
        )

    agents = _extract_table_block(sql, "agent_registry")
    assert re.search(
        r"search_tsv\s+tsvector\s+GENERATED\s+ALWAYS\s+AS\s*\(\s*"
        r"to_tsvector\(\s*'english'\s*,\s*coalesce\(id,\s*''\)\s*\|\|\s*' '\s*\|\|\s*"
        r"coalesce\(domain,\s*''\)\s*\|\|\s*' '\s*\|\|\s*"
        r"coalesce\(manifest->>'description',\s*''\)\s*\)\s*\)\s*STORED",
        agents,
        flags=re.IGNORECASE,
    )

    memories = _extract_table_block(sql, "memories")
    assert re.search(
        r"search_tsv\s+tsvector\s+GENERATED\s+ALWAYS\s+AS\s*\(\s*"
        r"to_tsvector\(\s*'english'\s*,\s*coalesce\(content,\s*''\)\s*\)\s*\)\s*STORED",
        memories,
        flags=re.IGNORECASE,
    )


def test_enum_check_constraints() -> None:
    sql = _strip_sql_comments(_load_sql())
    assert re.search(r"'private'", sql, flags=re.IGNORECASE) is None

    agents = _extract_table_block(sql, "agent_registry")
    assert re.search(
        r"CHECK\s*\(\s*source\s+IN\s*\(\s*'public'\s*,\s*'vault'\s*,\s*'factory'\s*\)\s*\)",
        agents,
        re.I,
    )
    assert re.search(
        r"CHECK\s*\(\s*status\s+IN\s*\(\s*'DRAFT'\s*,\s*'ACTIVE'\s*,\s*'ARCHIVED'\s*\)\s*\)",
        agents,
        re.I,
    )

    tasks = _extract_table_block(sql, "tasks")
    assert re.search(
        r"CHECK\s*\(\s*sensitivity\s+IN\s*\(\s*'public'\s*,\s*'internal'\s*,\s*'sensitive'\s*\)\s*\)",
        tasks,
        re.I,
    )
    assert re.search(
        r"CHECK\s*\(\s*execution_lane\s+IN\s*\(\s*'inline'\s*,\s*'cloudrun'\s*,\s*"
        r"'gha_public'\s*,\s*'gha_private'\s*,\s*'ollama'\s*\)\s*\)",
        tasks,
        re.I,
    )
    assert re.search(
        r"CHECK\s*\(\s*status\s+IN\s*\(\s*'PENDING'\s*,\s*'RUNNING'\s*,\s*"
        r"'AWAITING_APPROVAL'\s*,\s*'COMPLETED'\s*,\s*'FAILED'\s*,\s*'CANCELLED'\s*\)\s*\)",
        tasks,
        re.I,
    )

    approvals = _extract_table_block(sql, "approval_requests")
    assert re.search(
        r"CHECK\s*\(\s*kind\s+IN\s*\(\s*'sensitive_egress'\s*,\s*'destructive_tool'\s*,\s*"
        r"'factory_promote'\s*,\s*'gods_eye_injection'\s*\)\s*\)",
        approvals,
        re.I,
    )
    assert re.search(
        r"decision\s+TEXT\s+(?:NOT\s+NULL\s+)?DEFAULT\s+'pending'\s+"
        r"CHECK\s*\(\s*decision\s+IN\s*\(\s*'pending'\s*,\s*'approved'\s*,\s*'rejected'\s*\)\s*\)",
        approvals,
        re.I,
    )

    quotas = _extract_table_block(sql, "quota_usage")
    assert re.search(
        r"CHECK\s*\(\s*scope\s+IN\s*\(\s*'owner'\s*,\s*'public_demo'\s*\)\s*\)",
        quotas,
        re.I,
    )

    cache = _extract_table_block(sql, "llm_cache")
    assert re.search(
        r"CHECK\s*\(\s*scope\s+IN\s*\(\s*'owner'\s*,\s*'public_demo'\s*\)\s*\)",
        cache,
        re.I,
    )
    cache_sens = re.search(r"CHECK\s*\(\s*sensitivity\s+IN\s*\(([^)]*)\)\s*\)", cache, re.I)
    assert cache_sens is not None
    assert "'public'" in cache_sens.group(1)
    assert "'internal'" in cache_sens.group(1)
    assert "'sensitive'" not in cache_sens.group(1)

    memories = _extract_table_block(sql, "memories")
    assert re.search(
        r"CHECK\s*\(\s*sensitivity\s+IN\s*\(\s*'public'\s*,\s*'internal'\s*,\s*'sensitive'\s*\)\s*\)",
        memories,
        re.I,
    )


def test_vector_gin_hnsw_and_operational_indexes() -> None:
    sql = _strip_sql_comments(_load_sql())
    for table in ("agent_registry", "memories"):
        assert re.search(
            rf"CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+\w+\s+ON\s+{table}\s+"
            r"USING\s+GIN\s*\(\s*search_tsv\s*\)",
            sql,
            flags=re.IGNORECASE,
        ), f"Missing GIN index on {table}.search_tsv"
        assert re.search(
            rf"CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+\w+\s+ON\s+{table}\s+"
            r"USING\s+hnsw\s*\(\s*embedding\s+vector_cosine_ops\s*\)",
            sql,
            flags=re.IGNORECASE,
        ), f"Missing HNSW cosine index on {table}.embedding"

    for table, cols in (
        ("tasks", r"status\s*,\s*lease_expires_at"),
        ("tasks", r"trace_id"),
        ("used_nonces", r"expires_at"),
        ("audit_logs", r"created_at"),
        ("llm_cache", r"scope\s*,\s*expires_at"),
    ):
        assert re.search(
            rf"CREATE\s+INDEX\s+IF\s+NOT\s+EXISTS\s+\w+\s+ON\s+{table}\s*\(\s*{cols}\s*\)",
            sql,
            flags=re.IGNORECASE,
        ), f"Missing operational index on {table} ({cols})"


def test_idempotency_markers() -> None:
    sql = _strip_sql_comments(_load_sql())
    assert re.search(r"CREATE\s+EXTENSION\s+IF\s+NOT\s+EXISTS\s+vector\s*;", sql, re.I)

    create_tables = re.findall(r"CREATE\s+TABLE\s+(?!IF\s+NOT\s+EXISTS)\S+", sql, re.I)
    assert create_tables == [], f"Non-idempotent CREATE TABLE statements: {create_tables}"

    create_indexes = re.findall(
        r"CREATE\s+(?:UNIQUE\s+)?INDEX\s+(?!IF\s+NOT\s+EXISTS)\S+",
        sql,
        re.I,
    )
    assert create_indexes == [], f"Non-idempotent CREATE INDEX statements: {create_indexes}"

    policies = re.findall(
        r"CREATE\s+POLICY\s+(\w+)\s+ON\s+(\w+)",
        sql,
        flags=re.IGNORECASE,
    )
    assert policies, "Expected CREATE POLICY statements"
    for policy_name, table in policies:
        pattern = (
            rf"DROP\s+POLICY\s+IF\s+EXISTS\s+{re.escape(policy_name)}\s+ON\s+{re.escape(table)}\s*;"
            rf"\s*CREATE\s+POLICY\s+{re.escape(policy_name)}\s+ON\s+{re.escape(table)}\b"
        )
        assert re.search(pattern, sql, flags=re.IGNORECASE | re.DOTALL), (
            f"Policy {policy_name} on {table} must be preceded by DROP POLICY IF EXISTS"
        )

    for role in ("mandala_owner", "public_worker"):
        assert re.search(
            rf"IF\s+NOT\s+EXISTS\s*\(\s*SELECT\s+1\s+FROM\s+pg_roles\s+WHERE\s+rolname\s*=\s*"
            rf"'{role}'\s*\)\s*THEN\s*CREATE\s+ROLE\s+{role}\s+NOLOGIN\s*;",
            sql,
            flags=re.IGNORECASE | re.DOTALL,
        ), f"Role {role} must be created idempotently with NOLOGIN"


def test_rls_and_least_privilege_for_public_worker() -> None:
    sql = _strip_sql_comments(_load_sql())
    assert re.search(r"FORCE\s+ROW\s+LEVEL\s+SECURITY", sql, flags=re.IGNORECASE) is None

    for table in REQUIRED_TABLES:
        assert re.search(
            rf"ALTER\s+TABLE\s+{table}\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\s*;",
            sql,
            flags=re.IGNORECASE,
        ), f"RLS must be enabled on {table}"
        assert re.search(
            rf"CREATE\s+POLICY\s+\w+\s+ON\s+{table}\s+FOR\s+ALL\s+TO\s+mandala_owner\b",
            sql,
            flags=re.IGNORECASE,
        ), f"Expected mandala_owner FOR ALL policy on {table}"

    assert re.search(
        r"CREATE\s+POLICY\s+\w+\s+ON\s+tasks\s+FOR\s+SELECT\s+TO\s+public_worker\s+"
        r"USING\s*\(\s*execution_lane\s*=\s*'gha_public'\s+AND\s+sensitivity\s*=\s*'public'\s*\)",
        sql,
        flags=re.IGNORECASE | re.DOTALL,
    )
    assert re.search(
        r"CREATE\s+POLICY\s+\w+\s+ON\s+tasks\s+FOR\s+UPDATE\s+TO\s+public_worker\s+"
        r"USING\s*\(\s*execution_lane\s*=\s*'gha_public'\s+AND\s+sensitivity\s*=\s*'public'\s*\)\s+"
        r"WITH\s+CHECK\s*\(\s*execution_lane\s*=\s*'gha_public'\s+AND\s+sensitivity\s*=\s*'public'\s*\)",
        sql,
        flags=re.IGNORECASE | re.DOTALL,
    )
    assert re.search(
        r"CREATE\s+POLICY\s+\w+\s+ON\s+agent_registry\s+FOR\s+SELECT\s+TO\s+public_worker\s+"
        r"USING\s*\(\s*source\s*=\s*'public'\s+AND\s+status\s*=\s*'ACTIVE'\s*\)",
        sql,
        flags=re.IGNORECASE | re.DOTALL,
    )

    public_grants = re.findall(
        r"GRANT\s+([^;]+?)\s+TO\s+public_worker\s*;",
        sql,
        flags=re.IGNORECASE | re.DOTALL,
    )
    normalized_grants = {" ".join(g.split()).upper() for g in public_grants}
    assert normalized_grants == {
        "USAGE ON SCHEMA PUBLIC",
        "SELECT, UPDATE ON TABLE TASKS",
        "SELECT ON TABLE AGENT_REGISTRY",
    }, f"Unexpected grants to public_worker: {normalized_grants}"

    for table in RESTRICTED_TABLES:
        assert re.search(
            rf"CREATE\s+POLICY\s+\w+\s+ON\s+{table}[^;]*TO\s+public_worker\b",
            sql,
            flags=re.IGNORECASE | re.DOTALL,
        ) is None, f"public_worker must have zero policies on {table}"
        assert re.search(
            rf"REVOKE\s+ALL\s+ON\s+TABLE\s+[^;]*\b{table}\b[^;]*FROM\s+public_worker\s*;",
            sql,
            flags=re.IGNORECASE | re.DOTALL,
        ), f"Expected explicit REVOKE ALL on {table} FROM public_worker"


class _FakeCursor:
    def __init__(self, rows: list[tuple[Any, ...]] | None = None) -> None:
        self._rows = rows or []

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._rows[0] if self._rows else None

    def fetchall(self) -> list[tuple[Any, ...]]:
        return list(self._rows)


class _FakeConnection:
    def __init__(
        self,
        *,
        applied_versions: list[str] | None = None,
        schema_exists: bool = True,
        fail_on_substring: str | None = None,
        fail_on_substrings: tuple[str, ...] = (),
        fail_on_rollback: bool = False,
        fail_message: str = "boom",
    ) -> None:
        self.applied_versions = list(applied_versions or [])
        self.schema_exists = schema_exists
        self.fail_on_substring = fail_on_substring
        self.fail_on_substrings = fail_on_substrings
        self.fail_on_rollback = fail_on_rollback
        self.fail_message = fail_message
        self.executed: list[tuple[str, tuple[Any, ...] | None]] = []
        self.commits = 0
        self.rollbacks = 0
        self.closed = False

    def execute(self, query: str, params: tuple[Any, ...] | None = None) -> _FakeCursor:
        self.executed.append((query, params))
        if self.fail_on_substring and self.fail_on_substring in query:
            raise RuntimeError(self.fail_message)
        if any(token in query for token in self.fail_on_substrings):
            raise RuntimeError(self.fail_message)
        if "to_regclass" in query:
            return _FakeCursor([("schema_migrations" if self.schema_exists else None,)])
        if "SELECT version FROM schema_migrations" in query:
            return _FakeCursor([(version,) for version in self.applied_versions])
        if "INSERT INTO schema_migrations" in query and params is not None:
            self.applied_versions.append(str(params[0]))
        return _FakeCursor()

    def commit(self) -> None:
        self.commits += 1

    def rollback(self) -> None:
        self.rollbacks += 1
        if self.fail_on_rollback:
            raise RuntimeError(f"rollback failed: {self.fail_message}")

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> _FakeConnection:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def test_validate_direct_database_url_rejects_empty_and_pooler() -> None:
    migrate = _load_migrate_module()

    with pytest.raises(ValueError, match="empty"):
        migrate.validate_direct_database_url("")

    with pytest.raises(ValueError, match="empty"):
        migrate.validate_direct_database_url("   ")

    canary = "canary-value-not-leaked"
    pooled_url = (
        f"postgresql://user:{canary}@ep-cool-bird-123-pooler.us-east-1.aws.neon.tech/neondb"
    )
    with pytest.raises(ValueError, match="pooler") as exc_info:
        migrate.validate_direct_database_url(pooled_url)
    assert canary not in str(exc_info.value)
    assert pooled_url not in str(exc_info.value)

    query_host_url = (
        f"postgresql://user:{canary}@/neondb?host=ep-cool-bird-123-pooler.us-east-1.aws.neon.tech"
    )
    with pytest.raises(ValueError, match="pooler") as qh_exc:
        migrate.validate_direct_database_url(query_host_url)
    assert canary not in str(qh_exc.value)

    pooled_dsn = f"host=ep-cool-bird-pooler.neon.tech dbname=neondb user=app password={canary}"
    with pytest.raises(ValueError, match="pooler") as dsn_exc:
        migrate.validate_direct_database_url(pooled_dsn)
    assert canary not in str(dsn_exc.value)

    bad_scheme_url = f"mysql://user:{canary}@db.example.com/mandala"
    with pytest.raises(ValueError, match="postgres") as scheme_exc:
        migrate.validate_direct_database_url(bad_scheme_url)
    assert canary not in str(scheme_exc.value)

    direct_url = "postgresql://user:pass@ep-cool-bird-123.us-east-1.aws.neon.tech/neondb"
    assert migrate.validate_direct_database_url(direct_url) == direct_url
    postgres_url = "postgres://user:pass@localhost:5432/mandala"
    assert migrate.validate_direct_database_url(postgres_url) == postgres_url


def test_run_migrations_acquires_lock_and_skips_applied(tmp_path: Path) -> None:
    migrate = _load_migrate_module()
    (tmp_path / "0001_initial.sql").write_text("SELECT 1;", encoding="utf-8")
    (tmp_path / "0002_second.sql").write_text("SELECT 2;", encoding="utf-8")
    (tmp_path / "0003_third.sql").write_text("SELECT 3;", encoding="utf-8")
    (tmp_path / "README.txt").write_text("ignore me", encoding="utf-8")

    fake_conn = _FakeConnection(applied_versions=["0001_initial.sql"])
    applied = migrate.run_migrations(
        "postgresql://user:pass@db.example.com/mandala",
        tmp_path,
        connect=lambda _url: fake_conn,
    )

    assert applied == ["0002_second.sql", "0003_third.sql"]
    assert fake_conn.closed is True
    queries = [q for q, _ in fake_conn.executed]
    assert "pg_advisory_lock" in queries[0]
    assert "pg_advisory_unlock" in queries[-1]
    assert fake_conn.executed[0][1] == (migrate.ADVISORY_LOCK_KEY,)
    assert fake_conn.executed[-1][1] == (migrate.ADVISORY_LOCK_KEY,)
    assert "SELECT 1;" not in queries
    assert queries.index("SELECT 2;") < queries.index("SELECT 3;")
    assert fake_conn.applied_versions == [
        "0001_initial.sql",
        "0002_second.sql",
        "0003_third.sql",
    ]


def test_run_migrations_releases_lock_and_sanitizes_dsn_on_error(tmp_path: Path) -> None:
    migrate = _load_migrate_module()
    (tmp_path / "0001_bad.sql").write_text("CREATE TABLE broken;", encoding="utf-8")
    canary = "ultra-canary-dsn-token"
    dsn = f"postgresql://owner:{canary}@db.example.com/mandala"

    def _boom_connect(_url: str) -> _FakeConnection:
        raise RuntimeError(f"failed connecting to {dsn}")

    with pytest.raises(migrate.MigrationError) as conn_exc:
        migrate.run_migrations(dsn, tmp_path, connect=_boom_connect)
    assert canary not in str(conn_exc.value)
    assert dsn not in str(conn_exc.value)
    assert conn_exc.value.__cause__ is None

    fake_conn = _FakeConnection(
        fail_on_substring="CREATE TABLE broken;",
        fail_message=f"error on {dsn}",
    )
    with pytest.raises(migrate.MigrationError) as exec_exc:
        migrate.run_migrations(dsn, tmp_path, connect=lambda _url: fake_conn)
    assert canary not in str(exec_exc.value)
    assert dsn not in str(exec_exc.value)
    assert exec_exc.value.__cause__ is None
    assert fake_conn.rollbacks == 1
    assert "pg_advisory_unlock" in fake_conn.executed[-1][0]
    assert fake_conn.closed is True

    meta_fail_conn = _FakeConnection(
        fail_on_substring="SELECT version FROM schema_migrations",
        fail_message=f"meta error on {dsn}",
    )
    with pytest.raises(migrate.MigrationError) as meta_exc:
        migrate.run_migrations(dsn, tmp_path, connect=lambda _url: meta_fail_conn)
    assert canary not in str(meta_exc.value)
    assert meta_exc.value.__cause__ is None
    assert meta_fail_conn.rollbacks == 1
    assert "pg_advisory_unlock" in meta_fail_conn.executed[-1][0]
    assert meta_fail_conn.closed is True


def test_run_migrations_dropped_connection_does_not_mask_migration_error(tmp_path: Path) -> None:
    migrate = _load_migrate_module()
    (tmp_path / "0001_bad.sql").write_text("CREATE TABLE broken;", encoding="utf-8")
    canary = "dropped-conn-canary-token"
    dsn = f"postgresql://owner:{canary}@db.example.com/mandala"

    for trigger, expected_msg in (
        ("CREATE TABLE broken;", "0001_bad.sql"),
        ("SELECT version FROM schema_migrations", "schema_migrations"),
        ("pg_advisory_lock", "advisory lock"),
    ):
        broken_conn = _FakeConnection(
            fail_on_substrings=(trigger, "pg_advisory_unlock"),
            fail_on_rollback=True,
            fail_message=f"connection lost on {dsn}",
        )
        with pytest.raises(migrate.MigrationError, match=expected_msg) as exc_info:
            migrate.run_migrations(dsn, tmp_path, connect=lambda _url, c=broken_conn: c)
        assert canary not in str(exc_info.value)
        assert dsn not in str(exc_info.value)
        assert exc_info.value.__cause__ is None
        assert broken_conn.rollbacks >= 1
        assert broken_conn.closed is True
        if trigger != "pg_advisory_lock":
            assert any("pg_advisory_unlock" in q for q, _ in broken_conn.executed)


def test_run_migrations_dry_run_is_read_only(tmp_path: Path) -> None:
    migrate = _load_migrate_module()
    (tmp_path / "0001_initial.sql").write_text(
        "CREATE TABLE should_not_run (id INT);",
        encoding="utf-8",
    )
    fake_conn = _FakeConnection(schema_exists=False)

    pending = migrate.run_migrations(
        "postgresql://user:pass@db.example.com/mandala",
        tmp_path,
        dry_run=True,
        connect=lambda _url: fake_conn,
    )

    assert pending == ["0001_initial.sql"]
    queries = [q for q, _ in fake_conn.executed]
    assert all("CREATE TABLE" not in q for q in queries)
    assert all("INSERT INTO schema_migrations" not in q for q in queries)
    assert "pg_advisory_unlock" in queries[-1]


def test_main_cli_missing_url_returns_nonzero(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    migrate = _load_migrate_module()
    monkeypatch.delenv("DATABASE_URL_DIRECT", raising=False)
    code = migrate.main(["--dry-run"])
    assert code == 1
    assert "DATABASE_URL_DIRECT" in capsys.readouterr().err


@pytest.mark.skipif(
    not os.environ.get("TEST_DATABASE_URL_DIRECT"),
    reason="TEST_DATABASE_URL_DIRECT is unset; skipping live Postgres integration test.",
)
def test_live_postgres_idempotent_rls_and_indexes() -> None:
    migrate = _load_migrate_module()
    dsn = migrate.validate_direct_database_url(os.environ["TEST_DATABASE_URL_DIRECT"])

    # Apply through migration runner twice to verify idempotent tracking.
    migrate.run_migrations(dsn, REPO_ROOT / "migrations")
    assert migrate.run_migrations(dsn, REPO_ROOT / "migrations") == []

    sql = MIGRATION_FILE.read_text(encoding="utf-8")
    suffix = uuid.uuid4().hex[:12]
    public_task_id = uuid.uuid4()
    private_task_id = uuid.uuid4()
    dup_key = f"idem-{suffix}"
    pub_agent_id = f"agent-pub-{suffix}"
    draft_agent_id = f"agent-draft-{suffix}"
    vault_agent_id = f"agent-vault-{suffix}"
    memory_id = uuid.uuid4()
    approval_id = uuid.uuid4()

    with psycopg.connect(dsn) as conn:
        # Re-execute raw DDL directly twice to verify full SQL idempotency.
        conn.execute(sql)
        conn.execute(sql)
        conn.commit()

        # Verify GIN and HNSW indexes exist in pg_indexes.
        idx_rows = conn.execute(
            """
            SELECT tablename, indexdef
            FROM pg_indexes
            WHERE schemaname = 'public'
              AND tablename IN ('agent_registry', 'memories')
            """
        ).fetchall()
        defs_by_table: dict[str, list[str]] = {"agent_registry": [], "memories": []}
        for tablename, indexdef in idx_rows:
            defs_by_table[str(tablename)].append(str(indexdef).lower())
        for table in ("agent_registry", "memories"):
            assert any("using gin (search_tsv)" in d for d in defs_by_table[table])
            assert any(
                "using hnsw (embedding vector_cosine_ops)" in d for d in defs_by_table[table]
            )

        # Verify idempotency_key uniqueness inside a rollback-scoped transaction.
        try:
            conn.execute(
                """
                INSERT INTO tasks (
                    task_id, trace_id, idempotency_key, sensitivity, execution_lane,
                    status, objective
                ) VALUES (%s, %s, %s, 'public', 'gha_public', 'PENDING', 'public task')
                """,
                (public_task_id, uuid.uuid4(), dup_key),
            )
            with pytest.raises(psycopg.errors.UniqueViolation):
                with conn.transaction():
                    conn.execute(
                        """
                        INSERT INTO tasks (
                            task_id, trace_id, idempotency_key, sensitivity, execution_lane,
                            status, objective
                        ) VALUES (%s, %s, %s, 'public', 'gha_public', 'PENDING', 'duplicate')
                        """,
                        (uuid.uuid4(), uuid.uuid4(), dup_key),
                    )

            conn.execute(
                """
                INSERT INTO tasks (
                    task_id, trace_id, idempotency_key, sensitivity, execution_lane,
                    status, objective
                ) VALUES (%s, %s, %s, 'sensitive', 'gha_private', 'PENDING', 'secret task')
                """,
                (private_task_id, uuid.uuid4(), f"idem-priv-{suffix}"),
            )
            conn.execute(
                """
                INSERT INTO agent_registry (id, version, source, status, domain, manifest)
                VALUES
                    (
                        %s, 1, 'public', 'ACTIVE', 'research',
                        '{"description": "public active"}'::jsonb
                    ),
                    (
                        %s, 1, 'public', 'DRAFT', 'research',
                        '{"description": "public draft"}'::jsonb
                    ),
                    (
                        %s, 1, 'vault', 'ACTIVE', 'ops',
                        '{"description": "vault active"}'::jsonb
                    )
                """,
                (pub_agent_id, draft_agent_id, vault_agent_id),
            )
            conn.execute(
                """
                INSERT INTO memories (id, scope, content, sensitivity)
                VALUES (%s, 'global', 'secret memory', 'sensitive')
                """,
                (memory_id,),
            )
            conn.execute(
                """
                INSERT INTO approval_requests (approval_id, task_id, kind, redacted_preview)
                VALUES (%s, %s, 'sensitive_egress', 'redacted')
                """,
                (approval_id, private_task_id),
            )

            # Verify public_worker RLS and least-privilege grants.
            with conn.transaction():
                conn.execute("SET LOCAL ROLE public_worker")
                visible_tasks = {
                    row[0]
                    for row in conn.execute("SELECT task_id FROM tasks").fetchall()
                }
                assert public_task_id in visible_tasks
                assert private_task_id not in visible_tasks

                updated_priv = conn.execute(
                    "UPDATE tasks SET status = 'RUNNING' WHERE task_id = %s",
                    (private_task_id,),
                )
                assert updated_priv.rowcount == 0

                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    with conn.transaction():
                        conn.execute(
                            "UPDATE tasks SET sensitivity = 'sensitive' WHERE task_id = %s",
                            (public_task_id,),
                        )

                visible_agents = {
                    row[0]
                    for row in conn.execute("SELECT id FROM agent_registry").fetchall()
                }
                assert pub_agent_id in visible_agents
                assert draft_agent_id not in visible_agents
                assert vault_agent_id not in visible_agents

                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    with conn.transaction():
                        conn.execute("SELECT id FROM memories").fetchall()

                with pytest.raises(psycopg.errors.InsufficientPrivilege):
                    with conn.transaction():
                        conn.execute("SELECT approval_id FROM approval_requests").fetchall()
        finally:
            conn.rollback()
