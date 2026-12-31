-- M.A.N.D.A.L.A. v1 initial Postgres 17 + pgvector + tsvector + governance schema.
-- Idempotent: safe to execute multiple times against the same database.

CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS schema_migrations (
    version TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agent_registry (
    id TEXT PRIMARY KEY,
    version INT,
    source TEXT NOT NULL CHECK (source IN ('public', 'vault', 'factory')),
    status TEXT NOT NULL CHECK (status IN ('DRAFT', 'ACTIVE', 'ARCHIVED')),
    domain TEXT,
    tier_hint INT DEFAULT 2,
    manifest JSONB,
    body_md TEXT,
    allowed_tools TEXT[],
    embedding vector(768),
    search_tsv tsvector GENERATED ALWAYS AS (
        to_tsvector(
            'english',
            coalesce(id, '') || ' ' ||
            coalesce(domain, '') || ' ' ||
            coalesce(manifest->>'description', '')
        )
    ) STORED,
    win_rate FLOAT,
    eval_runs INT DEFAULT 0,
    parent_agent_id TEXT,
    updated_at TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_agent_registry_search_tsv
    ON agent_registry USING GIN (search_tsv);

CREATE INDEX IF NOT EXISTS idx_agent_registry_embedding_hnsw
    ON agent_registry USING hnsw (embedding vector_cosine_ops);

CREATE TABLE IF NOT EXISTS tasks (
    task_id UUID PRIMARY KEY,
    trace_id UUID NOT NULL,
    parent_task_id UUID,
    idempotency_key TEXT UNIQUE NOT NULL,
    agent_id TEXT,
    dbos_workflow_id TEXT,
    sensitivity TEXT NOT NULL CHECK (sensitivity IN ('public', 'internal', 'sensitive')),
    execution_lane TEXT NOT NULL CHECK (
        execution_lane IN ('inline', 'cloudrun', 'gha_public', 'gha_private', 'ollama')
    ),
    status TEXT NOT NULL CHECK (
        status IN (
            'PENDING',
            'RUNNING',
            'AWAITING_APPROVAL',
            'COMPLETED',
            'FAILED',
            'CANCELLED'
        )
    ),
    objective TEXT NOT NULL,
    expected_output TEXT,
    max_depth INT DEFAULT 3,
    max_steps INT DEFAULT 10,
    council_mode BOOL DEFAULT FALSE,
    artifact_uris TEXT[] DEFAULT '{}',
    summary TEXT,
    lease_owner TEXT,
    lease_expires_at TIMESTAMPTZ,
    attempt INT DEFAULT 0,
    created_at TIMESTAMPTZ DEFAULT now(),
    updated_at TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_tasks_status_lease_expires_at
    ON tasks (status, lease_expires_at);

CREATE INDEX IF NOT EXISTS idx_tasks_trace_id
    ON tasks (trace_id);

CREATE TABLE IF NOT EXISTS approval_requests (
    approval_id UUID PRIMARY KEY,
    task_id UUID REFERENCES tasks(task_id),
    kind TEXT NOT NULL CHECK (
        kind IN (
            'sensitive_egress',
            'destructive_tool',
            'factory_promote',
            'gods_eye_injection'
        )
    ),
    redacted_preview TEXT,
    diff_payload JSONB,
    decision TEXT NOT NULL DEFAULT 'pending' CHECK (
        decision IN ('pending', 'approved', 'rejected')
    ),
    decided_by TEXT,
    expires_at TIMESTAMPTZ,
    decided_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS used_nonces (
    nonce TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_used_nonces_expires_at
    ON used_nonces (expires_at);

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    trace_id UUID,
    task_id UUID,
    actor TEXT,
    event_type TEXT,
    redacted_meta JSONB,
    created_at TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at
    ON audit_logs (created_at);

CREATE TABLE IF NOT EXISTS quota_usage (
    bucket_date DATE,
    provider TEXT,
    scope TEXT CHECK (scope IN ('owner', 'public_demo')),
    requests INT DEFAULT 0,
    tokens INT DEFAULT 0,
    PRIMARY KEY (bucket_date, provider, scope)
);

CREATE TABLE IF NOT EXISTS llm_cache (
    cache_key TEXT PRIMARY KEY,
    scope TEXT NOT NULL CHECK (scope IN ('owner', 'public_demo')),
    sensitivity TEXT NOT NULL CHECK (sensitivity IN ('public', 'internal')),
    model_alias TEXT,
    response_json JSONB,
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_llm_cache_scope_expires_at
    ON llm_cache (scope, expires_at);

CREATE TABLE IF NOT EXISTS replay_runs (
    run_id UUID PRIMARY KEY,
    title TEXT,
    is_public BOOL DEFAULT FALSE,
    sanitized_dag JSONB,
    scorecard JSONB,
    created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS agent_evals (
    eval_id UUID PRIMARY KEY,
    agent_id TEXT,
    version INT,
    suite TEXT,
    score FLOAT,
    baseline_score FLOAT,
    security_pass BOOL,
    cost_tokens INT,
    created_at TIMESTAMPTZ DEFAULT now()
);

CREATE TABLE IF NOT EXISTS memories (
    id UUID PRIMARY KEY,
    scope TEXT NOT NULL CHECK (
        scope = 'global' OR scope ~ '^(agent|project):[^[:space:]]+$'
    ),
    content TEXT,
    sensitivity TEXT NOT NULL CHECK (sensitivity IN ('public', 'internal', 'sensitive')),
    embedding vector(768),
    search_tsv tsvector GENERATED ALWAYS AS (
        to_tsvector('english', coalesce(content, ''))
    ) STORED,
    ttl_expires_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_memories_search_tsv
    ON memories USING GIN (search_tsv);

CREATE INDEX IF NOT EXISTS idx_memories_embedding_hnsw
    ON memories USING hnsw (embedding vector_cosine_ops);

-- Roles (idempotent, NOLOGIN)
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'mandala_owner') THEN
        CREATE ROLE mandala_owner NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'public_worker') THEN
        CREATE ROLE public_worker NOLOGIN;
    END IF;
END
$$;

-- Privileges: full access for mandala_owner, least privilege for public_worker.
GRANT USAGE ON SCHEMA public TO mandala_owner;
GRANT ALL ON ALL TABLES IN SCHEMA public TO mandala_owner;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO mandala_owner;

REVOKE ALL ON TABLE
    schema_migrations,
    agent_registry,
    tasks,
    approval_requests,
    used_nonces,
    audit_logs,
    quota_usage,
    llm_cache,
    replay_runs,
    agent_evals,
    memories
FROM public_worker;

REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM public_worker;

GRANT USAGE ON SCHEMA public TO public_worker;
GRANT SELECT, UPDATE ON TABLE tasks TO public_worker;
GRANT SELECT ON TABLE agent_registry TO public_worker;

-- Row-Level Security (FORCE intentionally omitted so table owner retains migration access).
ALTER TABLE schema_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_registry ENABLE ROW LEVEL SECURITY;
ALTER TABLE tasks ENABLE ROW LEVEL SECURITY;
ALTER TABLE approval_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE used_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE quota_usage ENABLE ROW LEVEL SECURITY;
ALTER TABLE llm_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE replay_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE agent_evals ENABLE ROW LEVEL SECURITY;
ALTER TABLE memories ENABLE ROW LEVEL SECURITY;

-- mandala_owner policies across all tables.
DROP POLICY IF EXISTS mandala_owner_all_schema_migrations ON schema_migrations;
CREATE POLICY mandala_owner_all_schema_migrations
    ON schema_migrations
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_agent_registry ON agent_registry;
CREATE POLICY mandala_owner_all_agent_registry
    ON agent_registry
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_tasks ON tasks;
CREATE POLICY mandala_owner_all_tasks
    ON tasks
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_approval_requests ON approval_requests;
CREATE POLICY mandala_owner_all_approval_requests
    ON approval_requests
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_used_nonces ON used_nonces;
CREATE POLICY mandala_owner_all_used_nonces
    ON used_nonces
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_audit_logs ON audit_logs;
CREATE POLICY mandala_owner_all_audit_logs
    ON audit_logs
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_quota_usage ON quota_usage;
CREATE POLICY mandala_owner_all_quota_usage
    ON quota_usage
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_llm_cache ON llm_cache;
CREATE POLICY mandala_owner_all_llm_cache
    ON llm_cache
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_replay_runs ON replay_runs;
CREATE POLICY mandala_owner_all_replay_runs
    ON replay_runs
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_agent_evals ON agent_evals;
CREATE POLICY mandala_owner_all_agent_evals
    ON agent_evals
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

DROP POLICY IF EXISTS mandala_owner_all_memories ON memories;
CREATE POLICY mandala_owner_all_memories
    ON memories
    FOR ALL
    TO mandala_owner
    USING (true)
    WITH CHECK (true);

-- public_worker policies: strictly gha_public + public tasks and public ACTIVE agents.
DROP POLICY IF EXISTS public_worker_tasks_select ON tasks;
CREATE POLICY public_worker_tasks_select
    ON tasks
    FOR SELECT
    TO public_worker
    USING (execution_lane = 'gha_public' AND sensitivity = 'public');

DROP POLICY IF EXISTS public_worker_tasks_update ON tasks;
CREATE POLICY public_worker_tasks_update
    ON tasks
    FOR UPDATE
    TO public_worker
    USING (execution_lane = 'gha_public' AND sensitivity = 'public')
    WITH CHECK (execution_lane = 'gha_public' AND sensitivity = 'public');

DROP POLICY IF EXISTS public_worker_agent_registry_select ON agent_registry;
CREATE POLICY public_worker_agent_registry_select
    ON agent_registry
    FOR SELECT
    TO public_worker
    USING (source = 'public' AND status = 'ACTIVE');
