Here is the complete, end-to-end architectural and implementation document for **`MANDALA`**, incorporating every decision we made: the **$0/month Hybrid Cloud + CI topology**, the **100% FOSS lightweight tool stack**, the **public-safe / private-ready monorepo design**, and the **concentric hierarchical execution model**.

---

`MANDALA` — Master Architecture & Implementation Plan
**Modular Agent Network for Delegation, Assembly & Layered Architecture**

---

1. Executive Summary & Design Philosophy
MANDALA is a 100% open-source, monorepo-based, hierarchical multi-agent system designed to run at **$0/month** with zero hardware ownership, while remaining fully portable to any single-node VPS (such as Oracle Cloud Ampere ARM64 or Hetzner) or local Proxmox server in the future.
Inspired by the geometry of a Mandala, the system radiates outward from a central, always-on core (**The Bindu**) through concentric rings of specialized domain managers (**Inner Ring**) and stateless, single-purpose executors (**Outer Ring**):

- **Zero Vendor Lock-In:** Every agent, tool, database call, and object storage operation uses open standards (**A2A**, **MCP**, **PostgreSQL**, **S3 API**) and permissive FOSS software.
- **Public-Core / Private-Safe Split:** Core framework code, schemas, CI workflows, and generic specialist agents live in a public GitHub repository (unlocking **unlimited free GitHub Actions runner minutes**), while all credentials, private prompts, and live state stay strictly isolated in encrypted secrets and external databases.
- **Dual-Speed Execution ($0 Compute):** Lightweight interactive tasks route to free wake-on-HTTP container endpoints, while heavy, multi-step, or scheduled pipelines execute inside ephemeral GitHub Actions runners (7–16 GB RAM) triggered via webhook.

---

2. System Topology & Concentric Architecture

![[Pasted image 20261225073904.png]]

The Three Concentric Agent Rings

1. **The Bindu (Tier 1 — Always-On Center):**
    - The sole public entry point for user messages, API calls, and external webhooks.
    - Decomposes user intent into a task graph, queries the **Mandala Registry**, dispatches sub-tasks to Tier 2 supervisors, and synthesizes final responses.
    - **Strict Rule:** Holds **zero** direct file, shell, or database mutation tools.
2. **The Inner Ring (Tier 2 — Domain Supervisors):**
    - Specialized domain managers (e.g., `engineering-lead`, `research-lead`, `ops-lead`).
    - Break domain objectives into atomic steps, fan out tasks to Tier 3 workers in parallel or sequence, validate outputs against acceptance criteria, and handle retries.
3. **The Outer Ring (Tier 3 — Leaf Workers & MCP Tool Adapters):**
    - Stateless, single-purpose executors (e.g., `sql-analyst`, `code-writer`, `web-researcher`) paired with decoupled **MCP (Model Context Protocol)** tool servers.
    - Spin up only when invoked and terminate immediately upon completion.

---

3. Concrete 100% FOSS Tech Stack & Resource Budget

|Layer / Role|Selected FOSS Tool|License|Runtime Location & RAM Budget|Key Responsibility|
|---|---|---|---|---|
|**Edge Proxy & TLS**|**[Caddy](https://github.com/caddyserver/caddy)**|Apache-2.0|Plane 1 Micro-VM (`~30 MB`)|Automatic HTTPS, request validation, and IP/token rate limiting.|
|**Admin VPN**|**[WireGuard](https://www.wireguard.com/)**|GPL-2.0|Plane 1 Micro-VM (`~15 MB`)|Private encrypted access to SSH and internal metrics; port 22 closed publicly.|
|**LLM & MCP Gateway**|**[Bifrost](https://github.com/maximhq/bifrost)**|Apache-2.0|Plane 1 Micro-VM (`~120 MB`)|Ultra-light Go proxy routing across free LLM APIs with fallback chains & spend caps.|
|**Agent Framework**|**[Google ADK](https://github.com/google/adk-python)** / **[PydanticAI](https://github.com/pydantic/pydantic-ai)**|Apache-2.0 / MIT|Plane 1 (`~140 MB`) & Plane 2|Hierarchical sub-agent orchestration, typed schemas, and A2A endpoints.|
|**Agent & Tool Protocols**|**[A2A Protocol](https://github.com/a2aproject/A2A)** + **[MCP](https://github.com/modelcontextprotocol)**|Apache-2.0 / MIT|Cross-Plane Standard|Standardized agent-to-agent delegation and decoupled tool execution.|
|**Package & Build Tool**|**[uv](https://github.com/astral-sh/uv)** + **[Docker](https://www.docker.com/)**|Apache-2.0 / MIT|Plane 1 & Plane 2B CI|Sub-second dependency resolution inside ephemeral GitHub Actions runners.|
|**Relational + Vector DB**|**[PostgreSQL 17 + pgvector](https://github.com/pgvector/pgvector)**|PostgreSQL|Plane 3 External (`0 MB` VM)|Stores `tasks`, `checkpoints`, `agent_registry`, `audit_logs`, and vector embeddings.|
|**Object Storage**|**S3 SDK (`boto3` / `minio-py`)**|Apache-2.0|Plane 3 External (`0 MB` VM)|Stores artifacts, large payloads, and execution logs (portable to MinIO).|
|**Observability**|**[OpenTelemetry](https://opentelemetry.io/)** + SQL Traces|Apache-2.0|Cross-Plane SDK|Propagates `trace_id` and `parent_task_id` across HTTP and CI runner boundaries.|

3. Concrete 100% FOSS Tech Stack & Resource Budget

**Plane 1 Micro-VM RAM Summary:** `~150 MB (OS/Docker) + ~305 MB (Caddy + WireGuard + Bifrost + Bindu) = ~455 MB used out of 1,024 MB`, leaving **>550 MB free headroom** plus a **2 GB swap file** (`vm.swappiness=10`).

---

4. Monorepo Structure (`mandala`)
Designed so every file in Git is safe for a public repository while sensitive overrides stay local or in encrypted CI secrets:

text

```
mandala/
├── LICENSE                             # Apache-2.0 or MIT license
├── README.md                           # Architecture overview, setup & CLI docs
├── pyproject.toml                      # Workspace root managed by `uv`
├── .gitignore                          # Blocks .env, deploy/live/, *.pem, local data
├── .env.example                        # Documented template for all required env vars
│
├── .github/
│   └── workflows/
│       ├── ci-validate.yml             # Lint, typecheck & unit tests on PR/push
│       ├── run-ring-pipeline.yml       # Triggered by Bindu via `repository_dispatch`
│       └── scheduled-agents.yml        # Cron-driven autonomous background workflows
│
├── packages/                           # Shared foundational libraries
│   ├── mandala-core/                   # Pydantic schemas (Manifest, TaskEnvelope, DB/S3 clients)
│   └── mcp-adapters/                   # Reusable MCP tool servers (postgres, web, filesystem)
│
├── rings/                              # The Hierarchical Agent Fleet
│   ├── bindu-orchestrator/             # Tier 1: Always-on intent router & response synthesizer
│   ├── inner-supervisors/              # Tier 2: Domain managers
│   │   ├── engineering-lead/
│   │   └── research-lead/
│   └── outer-workers/                  # Tier 3: Stateless single-purpose executors
│       ├── code-writer/
│       ├── sql-analyst/
│       └── web-researcher/
│
├── deploy/
│   ├── plane1-hub/                     # Public-safe docker-compose.yml & Caddyfile for micro-VM
│   ├── plane2-container/               # Dockerfile template for wake-on-HTTP free hosts
│   └── live/                           # [GITIGNORED] Local private overrides & WireGuard keys
│
└── scripts/                            # CLI helpers (`mandala create`, `mandala sync-registry`)
```

Use code with caution.

---

5. Core Data Contracts & Execution Flow

A. Uniform Contracts (`mandala-core`)

1. **Agent Manifest (`agent.json`):** Every supervisor and worker declares its identity, `ring_tier` (`2` or `3`), `domain`, `execution_target` (`http_container` or `github_actions`), `capabilities` tags, and JSON input/output schemas. Running `scripts/sync-registry.py` upserts all manifests into Postgres.
2. **Async Task Envelope:** Because free containers take 10–30s to wake and CI runners take 5–15s to boot, all cross-plane delegation is **asynchronous**:
    - `trace_id`: Root correlation ID spanning the entire user request.
    - `task_id` & `parent_task_id`: Forms a queryable tree in PostgreSQL.
    - `status`: `PENDING` → `RUNNING` → `AWAITING_APPROVAL` → `COMPLETED` | `FAILED`.
    - `artifact_uri`: S3/R2 pointer for large inputs/outputs (keeping DB rows and webhook payloads tiny).

B. End-to-End Request Lifecycle

1. **Ingest:** User sends a request via chat/API → **Caddy** validates TLS/auth → forwards to **Bindu (Tier 1)**.
2. **Plan & Route:** Bindu calls **Bifrost** (LLM Gateway) to classify intent, queries the `agent_registry` table in Postgres, and creates a parent `PENDING` task row.
3. **Dispatch:**
    - _Fast Task:_ Bindu sends an HTTP POST to a Tier 2/3 wake-on-HTTP endpoint (`202 Accepted`).
    - _Heavy/Batch Task:_ Bindu triggers GitHub's `repository_dispatch` API with `{ "task_id": "...", "supervisor": "engineering-lead" }`.
4. **Execute & Checkpoint:** The runner/container boots, loads task context from Postgres/R2, executes the Tier 2 → Tier 3 hierarchy (routing all LLM calls back through Bifrost), writes outputs to R2, updates Postgres to `COMPLETED`, and hits Bindu's `/callbacks/task-complete` webhook.
5. **Synthesize:** Once all child tasks in the DAG finish, Bindu aggregates the results and delivers the final response.

---

6. Security & Governance Guardrails

- **Network & Perimeter:** Plane 1 micro-VM exposes **only TCP `443`** publicly; SSH is bound strictly to the WireGuard interface.
- **Zero Raw Keys in Workers:** Ephemeral CI runners and free container workers never hold raw LLM provider keys—they authenticate to **Bifrost** using scoped virtual tokens with strict per-task rate and token caps.
- **Loop & Cost Protection:** Hard enforcement in `mandala-core` of `max_delegation_depth = 3` (Bindu → Supervisor → Worker) and `max_steps_per_task = 10` so a hallucinating loop cannot exhaust free API quotas.
- **Human-in-the-Loop Gate:** Any Tier 3 tool marked `requires_approval: true` (e.g., sending emails, merging PRs, mutating production records) pauses the task in `AWAITING_APPROVAL` state until confirmed via your chat interface.

---

7. Step-by-Step Implementation Roadmap

Phase 1: Provision Free External Data & AI Backends (Day 1)

1. Create a free **PostgreSQL + `pgvector`** project (Neon or Supabase) and run the initial migration creating `agent_registry`, `tasks`, `checkpoints`, and `memories`.
2. Create a free S3-compatible bucket (Cloudflare R2 or Backblaze B2) and generate scoped read/write API keys.
3. Collect free-tier API keys from 2–3 LLM providers (e.g., Google AI Studio, Groq, OpenRouter) to configure automatic rate-limit fallbacks in Bifrost.

Phase 2: Scaffold the Public `mandala` Monorepo (Days 2–3)

1. Initialize a public GitHub repository named `mandala` with `.gitignore`, `.env.example`, and `pyproject.toml` (`uv` workspace).
2. Implement `packages/mandala-core`: Pydantic models for `AgentManifest` and `TaskEnvelope`, async Postgres/R2 clients, and OpenTelemetry trace helpers.
3. Build `scripts/sync-registry.py` so CI automatically syncs `agent.json` files to Postgres on every merge to `main`.

Phase 3: Deploy the Plane 1 Always-On Hub (Days 4–5)

1. Provision your free micro-VM (e.g., GCP `e2-micro`), attach a `2 GB` swap file, configure WireGuard, and close all public firewall ports except `443`.
2. Deploy `deploy/plane1-hub/docker-compose.yml` running **Caddy**, **Bifrost** (configured with your free LLM fallback chain), and **Bindu (Tier 1)**.
3. Verify total steady-state RAM sits below `500 MB` via `docker stats`.

Phase 4: Build & Validate the Walking Skeleton (Days 6–8)

1. Build one minimal vertical slice: **Bindu (Tier 1) → `research-lead` (Tier 2) → `web-researcher` (Tier 3) + Web MCP Adapter**.
2. Configure `.github/workflows/run-ring-pipeline.yml` to accept `repository_dispatch` events, install dependencies via `uv`, execute the supervisor/worker tree, and post completion callbacks to Bindu.
3. Test failure recovery by simulating an LLM `429` rate limit (verifying Bifrost fallback) and a worker timeout (verifying Tier 2 retry logic).

Phase 5: Scale Out Domains & Automation (Ongoing)

1. Use `scripts/create-agent.py` to scaffold additional domain rings (`engineering-lead`, `ops-lead`) and deploy lightweight fast-path workers to free wake-on-HTTP container endpoints.
2. Enable `.github/workflows/scheduled-agents.yml` for recurring autonomous workflows (daily digests, repo audits, data syncs).
3. _(Future Migration Ready)_ Whenever you decide to move onto a dedicated VPS or home server, simply point `DATABASE_URL` and `S3_ENDPOINT` to local Postgres and MinIO containers—zero agent code changes required.

