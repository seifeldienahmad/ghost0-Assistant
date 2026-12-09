# ghost0 Assistant

ghost0 Assistant is a local-first Python modular monolith for controlled
security-assistance workflows. It combines provider-neutral LLM streaming,
conversation sessions, SQLite persistence, evidence collection, a tool
execution foundation, and an explicitly governed memory engine.

Ghost0 does not operate autonomously. It does not select or execute tools
without a host integration, perform an Agentic Loop, learn automatically, or
provide live exploitation tools.

## 1. Goals and Design Principles

- Preserve a modular monolith with clear core, provider, pipeline, persistence,
  tool, and memory boundaries.
- Keep provider-specific SDK behavior inside provider adapters.
- Keep session history and memory authoritative in local SQLite.
- Preserve transactional conversation behavior and provider streaming.
- Treat evidence and memory as untrusted context, never instructions.
- Preserve target scope, permission checks, one-use approval grants, redaction,
  audit integrity, cancellation, and timeout behavior.
- Avoid distributed infrastructure, external databases, and autonomous
  execution.

## 2. Current Implementation Status

Implemented:

- Ollama, Anthropic, OpenAI, and loopback OpenAI-compatible gateway providers.
- Provider-neutral synchronous generation and provider-side streaming.
- CLI progressive output and Ctrl+C/error handling.
- SQLite sessions, ordered messages, evidence, tool audit records, migrations,
  and memory metadata.
- Episodic, semantic, and procedural memory models.
- Explicit memory candidate, review, approval, rejection, supersession, and
  expiration lifecycle.
- Local Ollama embeddings and persistent ChromaDB vector indexing.
- Candidate creation from conversations, evidence, and execution records.
- Memory feedback and metadata/semantic retrieval.
- Typed tool contracts, scope validation, permissions, immutable approval
  previews, sanitized audit records, and tool timeouts.
- Optional local gateway startup and loopback-only key management.
- Five-level data classification, provider trust metadata, and fail-closed
  outbound execution policy with one-use Level 2 egress authorization.

Not implemented:

- Agent/decision loop or autonomous hunting.
- Automatic memory promotion or learning.
- LLM-native tool calling.
- Memory-driven authorization or stored-procedure execution.
- Web Learning, arbitrary web crawling, or knowledge extraction.
- New exploitation tools or shell execution.
- Microservices, PostgreSQL, Redis, or cloud vector databases.

## 3. Architecture Overview

The main request flow is:

```text
CLI -> Session -> Pipeline -> Prompt Builder -> LLM Provider
                          -> Evidence Collector
CLI <- streamed deltas <- Provider
Session -> SQLite transaction -> conversation history
```

Tool execution is separate from the conversational pipeline:

```text
trusted host -> Session.request_tool -> ToolRegistry
             -> PermissionEvaluator -> Approval or Execution
             -> ExecutionAuditLog/SQLite
```

Memory uses SQLite as the source of truth and ChromaDB as a derived vector
index. Retrieved memory is returned as untrusted data and is never injected as
system instructions or connected to authorization decisions. Memory storage,
review, and retrieval services exist, but `main.py` does not connect memory
retrieval to conversation turns; memory-assisted runtime retrieval is deferred.
Classification and execution-trust policy are enforced at provider transports;
the Agent Loop is not implemented.

## 4. Repository Structure

```text
bootstrap/       provider, persistence, and memory wiring
config/          YAML loading and typed configuration
core/            domain models and interfaces
evidence/        evidence collection
integrations/    local gateway manager and pinned upstream submodule
memory/          memory domain, repositories, embeddings, and retrieval
persistence/     SQLite repositories and migrations
pipeline/        evidence/prompt/provider orchestration
prompt/          prompt loading and construction
providers/       Ollama, Anthropic, OpenAI, and gateway adapters
retrieval/       web research integration
runner/          Session and CLI
tools/           contracts, registry, permissions, approval, and audit
tests/           automated tests
```

## 5. System Requirements

- Python 3.11 or newer.
- Linux or another environment supported by the Python dependencies.
- Node.js 22.19.0 or newer and npm 10 or newer only when using the optional
  local gateway. This minimum is required by `undici@8.12.3`.
- No external database server is required.
- Ollama is optional for hosted providers but required for local Ollama and local
  embedding support.

## 6. Python Environment Setup

Use the dedicated Ghost0 environment:

```text
/mnt/bigHard/0xSecHead/Projects/ghost0Env/
```

Create it only if it does not exist:

```bash
python3 -m venv /mnt/bigHard/0xSecHead/Projects/ghost0Env
```

If `pip` is missing:

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m ensurepip --upgrade
```

Never install project dependencies globally or into a repository-local
`.venv`.

## 7. Dependency Installation

Install runtime dependencies:

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pip install -r requirements.txt
```

Install development and test dependencies:

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pip install -r requirements-dev.txt
```

Verify packages:

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pip check
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pip list --format=freeze
```

Dependency notes:

- `httpx`: Ollama and embedding HTTP transport.
- `anthropic`: Anthropic API SDK.
- `openai`: OpenAI and OpenAI-compatible gateway SDK.
- `PyYAML`, `python-dotenv`: configuration and `.env` loading.
- `jsonschema`: tool input/output contract validation.
- `ddgs`: optional web evidence collection.
- `chromadb`: optional persistent memory vector storage.
- `ollama`, `langchain`, and `beautifulsoup4` are not required by the current
  Python implementation and are not declared runtime dependencies.

ChromaDB is optional. With memory disabled, Ghost0 does not initialize it.

## 8. Configuration

The primary file is `config/config.yaml`:

```yaml
providers:
  active: ollama

  ollama:
    host: "http://localhost:11434"
    timeout: 300
    models:
      chat: qwen2.5:7b
      summarizer: qwen2.5:3b

  anthropic:
    model: claude-3-5-sonnet-latest
    api_key_env: ANTHROPIC_API_KEY
    timeout: 60
    max_tokens: 1024

  openai:
    model: gpt-4o-mini
    api_key_env: OPENAI_API_KEY
    timeout: 60

  gateway:
    base_url: http://127.0.0.1:7373/v1
    model: auto
    api_key_env: GHOST0_LLM_GATEWAY_API_KEY
    timeout: 120
    port: 7373
    external_data_allowed: false
    fallback_tiers: []

external_data_policy:
  allow_external_target_data: false
  explicit_operator_consent: false
  allow_level_3_remote: false
  allowed_categories: []
  authorized_external_operations: []
  approval_ttl_seconds: 300
  pending_approval_limit: 100

database:
  backend: sqlite
  sqlite:
    path: data/ghost0.db
    timeout: 30
    enable_foreign_keys: true

memory:
  enabled: false
  backend: chromadb
  chroma:
    persist_directory: data/memory/chroma
    collection_name: ghost0_memories
  embeddings:
    provider: ollama
    model: nomic-embed-text
    timeout: 30
  retrieval:
    default_limit: 5
    include_unverified: false
```

Relative database and memory paths resolve from the project root.

## 9. Environment Variables

Copy `.env.example` only as a template and set secrets outside source control:

```bash
cp .env.example .env
chmod 600 .env
```

Common variables:

```text
ANTHROPIC_API_KEY
OPENAI_API_KEY
GHOST0_LLM_GATEWAY_API_KEY
GHOST0_APPROVAL_HMAC_KEY
OLLAMA_HOST
LOG_LEVEL
LOG_FILE
```

Hosted provider credentials are names in `api_key_env`, not credential values
in YAML. Missing credentials for an inactive provider do not prevent startup.
The selected provider may not silently fall back after failure.

`GHOST0_APPROVAL_HMAC_KEY` must contain at least 32 bytes when durable
approvals are enabled. `GHOST0_LLM_GATEWAY_API_KEY` authenticates Ghost0 to its
local Gateway only; it is not sent to model providers. The manager passes the
Gateway only an allowlisted process environment and does not inherit Ghost0's
provider credentials or approval secret.

Never commit `.env`, real API keys, authorization tokens, or gateway secrets.

## 10. First-Time Setup

1. Install Python dependencies in `ghost0Env`.
2. Confirm Ollama or hosted-provider credentials as needed.
3. Review `config/config.yaml`.
4. Leave memory disabled until a local embedding model is available.
5. Start with Ollama for fully local operation:

```bash
ollama serve
ollama pull qwen2.5:7b
ollama pull qwen2.5:3b
```

The Ollama provider uses `/api/chat`.

## 11. Running Ghost0

From the project root:

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python main.py
```

The CLI creates a session and closes the provider/persistence resources on exit.
Gateway mode may build and start the local pinned gateway on first use.

## 12. CLI Usage

The prompt is:

```text
0xdaphantom)
```

Enter a message and Ghost0 streams completed text progressively. Successful
responses are committed to the conversation only after provider completion.
Partial text from a failed or interrupted stream is not retained.

Exit with:

```text
exit
quit
kill
```

Ctrl+C during input or streaming ends input cleanly or closes the stream
without committing an incomplete assistant turn.

## 13. LLM Provider Configuration

Set `providers.active` to:

- `ollama`
- `anthropic`
- `openai`
- `gateway`

The `OllamaProvider` uses native Ollama chat APIs and streaming.
The Anthropic and OpenAI providers use their official SDKs.
Gateway is an OpenAI-compatible loopback provider backed by the pinned
`app-free-llm-gateway` submodule.

Streaming is implemented through provider-native iterators. Text is normalized
into a provider-neutral text-delta/completion event sequence. Provider
object types and SDK response objects do not escape provider adapters.

Native provider tool/function calling and structured-output orchestration are
not implemented. Provider capabilities accurately report tool calling and
structured output as unavailable.

## 14. Local Gateway Integration

Gateway mode requires Node.js 22.19.0 or newer and npm 10 or newer. Only loopback HTTP URLs are
accepted. The manager:

- Starts the gateway API if needed.
- Waits for loopback readiness.
- Requires an authenticated `/v1/models` response before returning a key.
- Stores the key in the root `.env` with owner-only permissions.
- Starts Gateway without placing credentials in process arguments or
  inheriting Ghost0's provider credentials and approval HMAC key.
- Forces `HOST=127.0.0.1` in the managed process environment, even if a
  Gateway `.env` file contains `HOST=0.0.0.0`. Standalone Gateway deployments
  remain responsible for their own documented `HOST` configuration; Compose
  intentionally bridges the container network and publishes host port 7373
  only on `127.0.0.1`.

The Gateway `MASTER_KEY` authenticates Ghost0 to the Gateway. It is distinct
from `ENCRYPTION_KEY` and upstream provider API keys. Existing valid key
material is reused; generated persisted keys are owner-only. Rotate Gateway
and Ghost0 credentials together. A successful local Gateway connection does
not establish where its selected upstream model runs. Ghost0 marks this
destination `unknown` and currently denies Gateway inference for every data
classification. Startup and authentication are implemented; inference remains
closed at the egress trust boundary.

`MASTER_KEY` generation uses `crypto.randomBytes(16)` and `ENCRYPTION_KEY`
generation uses `crypto.randomBytes(32)`. Validation requires the documented
hex formats and minimum lengths, plus rejection of known placeholders and
obviously repeated or predictable values. It does not estimate general
entropy or prove that a supplied random-looking key was generated securely;
operators remain responsible for source and handling of externally supplied
keys. Existing valid persisted keys are restored without regeneration or
automatic encryption-key rotation.

The standalone Gateway is a remote-capable proxy and may forward prompts and
metadata to selected upstream LLM services. It does not guarantee local
inference. Review provider selection, credentials, and provider data terms
before using the Gateway outside Ghost0's fail-closed adapter.

The Gateway submodule is separate upstream code. Its license and supplementary
documentation remain under `integrations/app-free-llm-gateway/`. The checked
out submodule revision is `180ca2b0f1ee68360d003f56b95260c856e00101`; the root
Gitlink currently references a different, unavailable recovered commit. The
manager keeps its expected revision check; history and Gitlink repair are
handled separately.

### Optional upstream Gateway Compose deployment

The upstream Compose stack is independent of Ghost0's local manager. Gateway
and dashboard host ports bind to loopback, while PostgreSQL and Redis remain
inside the Compose network. The Gateway container binds to its isolated bridge
interface so the sibling web container can reach it. Production startup
requires `MASTER_KEY`, `ENCRYPTION_KEY`, and `POSTGRES_PASSWORD`; keep
independently generated values outside source control. Dashboard and API
addresses are `http://127.0.0.1:3000` and `http://127.0.0.1:7373`.

```bash
cp integrations/app-free-llm-gateway/.env.example integrations/app-free-llm-gateway/.env
chmod 600 integrations/app-free-llm-gateway/.env
export MASTER_KEY="fgk-master-$(openssl rand -hex 16)"
export ENCRYPTION_KEY="$(openssl rand -hex 32)"
export POSTGRES_PASSWORD="$(openssl rand -hex 32)"
export CORS_ORIGIN="http://127.0.0.1:3000"
docker compose -f integrations/app-free-llm-gateway/docker-compose.yml up --build
```

Inspect upstream provider configuration and privacy terms before entering
prompts. Do not connect classified Ghost0 content to this standalone stack
without an approved egress path.

## 15. SQLite Persistence

SQLite is the canonical persistent relational store:

- `sessions`
- ordered `messages`
- `evidence_records`
- `tool_execution_records`
- `memories`
- `memory_provenance`
- `memory_feedback`
- `memory_outbox`
- `schema_migrations`

Migration 001 creates Phase 5 data. Migration 002 appends Memory Engine tables.
Migration 003 adds durable approval state and memory content version metadata.
Migration 004 adds engagement context columns and immutable memory revisions.
Migration 005 upgrades legacy grant metadata. The runtime uses durable pending
approval rows as its single approval lifecycle; legacy grant rows are not
reconstructed as active approvals.
Migrations are ordered and version recorded. Existing data is not silently
destroyed. Migration 004 copies customer and engagement IDs from existing
applicable context and marks rows without complete context rejected. The
columns remain nullable for compatibility; service retrieval still requires
both identifiers and revalidates every vector result against SQLite.

A normal or streaming turn builds a pending conversation copy, appends the
user message, runs generation, and persists user/assistant messages atomically.
The in-memory conversation commits only after SQLite succeeds. Provider failure
or database failure leaves no orphaned turn.

Database reopening, foreign keys, rollback, and migration behavior are covered
by temporary-database tests.

## 16. Memory Engine

Memory is disabled by default. Enable it only after selecting a local embedding
model:

```yaml
memory:
  enabled: true
```

Memory categories:

- Episodic: a specific experience or execution.
- Semantic: reusable factual claims.
- Procedural: reusable workflows and prerequisites.

Lifecycle states:

```text
candidate -> pending_review -> approved
                             -> rejected
approved -> superseded
approved -> expired
```

Approval and factual verification are separate:

- Approving retention only changes lifecycle approval.
- Verification requires `verify_memory()` with independent evidence.
- Editing factual payload content increments `content_version`, resets
  verification, and returns the memory to pending review.
- Material edits require an `expected_content_version`. Compare-and-swap,
  revision history, and the related vector outbox change are transactional.
- Rejected and expired memories cannot be edited back into service. Create a
  new candidate and review it instead.

Candidate creation is explicit. Candidates are never automatically promoted.
Verification status is separate from confidence:

```text
unverified
corroborated
verified
contradicted
```

SQLite remains authoritative. ChromaDB is a derived local vector index.
`rebuild_vector_index()` rebuilds approved memories and removes orphaned vectors.
An embedding or vector failure leaves SQLite records intact and must be
reported. The SQLite outbox records failed synchronization for retry. A real
temporary SQLite plus persistent ChromaDB lifecycle test covers approval,
retrieval, rejection, expiration, supersession, stale events, rebuild, orphan
removal, and context revalidation. ChromaDB is never an authorization source.

## 17. Evidence Collection and Research

`WebEvidenceCollector` activates only for explicit research/current-information
requests. It retains source URLs, titles, content, collection time, evidence
type, metadata, and provenance in SQLite.

Evidence is:

- Separate from conversation messages.
- Never promoted to trusted instructions.
- Persisted independently if collection succeeds but generation fails.
- Never allowed to expand scope or authorization.

External web research uses `ddgs`. It is not automatic Web Learning.

## 18. Tool Execution Foundation

Ghost0 supports typed tool contracts and a separate host-callable execution API.
The CLI does not register offensive tools or execute autonomous tools.

The foundation provides:

- Tool contract and JSON-schema registration.
- Exact target scope validation.
- Permission evaluation.
- Immutable approval previews.
- One-use, operation-bound approvals.
- Session-bound execution context.
- Sanitized output and audit records.
- Timeout, cancellation, and structured error propagation.

Tool execution is not connected to provider tool calling or an Agentic Loop.

## 19. Permissions and Approval Workflow

Approval requests are created by the executor and resolved by a trusted host/UI through
`Session.resolve_tool_approval`.

Approval resolution is:

- One-use.
- Bound to the operation fingerprint.
- Bound to the exact session and scope.
- Not restorable from SQLite as an automatically approved grant. An
  `AuthorizationGrant` object supplied by a caller cannot issue a durable grant;
  durable execution requires an approved pending request consumed in SQLite.

Approval records expire after the configured executor TTL (300 seconds by
default), are one-use, and are consumed atomically. A pending approval limit
prevents unbounded accumulation. Durable approval stores require
`GHOST0_APPROVAL_HMAC_KEY` to contain at least 32 bytes. Operation binding uses
a keyed HMAC; the key is not written to SQLite or audit records.
Rotating the key invalidates outstanding operation fingerprints; pending
approval requests are invalidated at startup and must be requested again.
Pending approvals are invalidated on application restart; operators must
submit and approve a new request. SQLite is authoritative for durable,
one-time approval consumption. No grant is reconstructed from audit history.

Missing or ambiguous scope produces clarification. Out-of-scope targets are
rejected. Memory content cannot authorize a tool or expand scope.

## 20. Security Model and Trust Boundaries

Gateway routes `/v1/*` require a valid bearer or `x-api-key` virtual key,
except public health endpoints. `/api/*` requires authentication; mutations,
configuration, key/log/quota reads, provider health probes, model probes, and
administrative reporting require an admin key. `/metrics` is disabled or admin
gated. Bootstrap endpoints return the master key only when explicitly enabled
in non-production, and wildcard CORS is rejected when that option is enabled.
Health probes intentionally reveal only process/readiness status.

External target and engagement data is denied by default. Directly constructed
providers, Ollama embedding clients, and WebResearch require an explicit policy;
the pipeline factory shares one instance across its provider and collector.
Each outbound adapter checks text before transport. Generic Internet permission
and provider API keys are not consent to disclose target data. Classification
is heuristic: common IP/domain, organization/project, engagement, and credential
patterns are recognized, but this cannot identify every company name or target
reference. It is not complete DLP. Unknown structured values fail closed.

Operator consent for target-data transmission must identify both detected
categories and the destination plus operation, for example:

```yaml
external_data_policy:
  allow_external_target_data: true
  explicit_operator_consent: true
  allowed_categories:
    - organization
    - target_domain
  authorized_external_operations:
    - openai:generate
    - web:search
```

This is a persistent configuration allowlist for those operation and
destination pairs. It is reusable and is not a one-time, per-request operator
consent grant. Ordinary text that the heuristic does not classify is allowed
without a per-request consent. Credential material remains denied. Policy
decisions contain category and reason only; a durable per-request egress-consent
audit ledger is not implemented. Those gaps mean the current egress controls do
not meet the full operator-consent requirement for external user or target data.

Ollama remains usable locally when external target-data egress is disabled.
Local Ollama endpoints remain supported. Remote endpoints require a literal IP
address, explicit category consent, and `ollama:<ip>:generate`,
`ollama:<ip>:stream`, or `ollama:<ip>:embeddings` operation authorization.
Remote hostnames are rejected to close the validation/request DNS rebinding
gap; remote access over IP still depends on network and TLS configuration.
The policy fails closed for unclassified or sensitive credential data and does
not claim that arbitrary text is sanitized or anonymized.

- Target scope is enforced independently of LLM output.
- Permission decisions are never derived from memory or evidence.
- Evidence and memory are untrusted evidence/context.
- Memory is never a system instruction.
- Approval remains explicit and human-controlled.
- Tool output is redacted according to registered sensitive fields.
- Secrets and authorization material are not stored in memory.
- Persistence boundaries apply local secret heuristics to memory, provenance,
  revisions, feedback, evidence metadata, session metadata, and audit output.
  Patterns include common API keys, bearer/JWT tokens, private keys, password
  assignments, database URLs, cloud/service tokens, and SSH keys. This cannot
  catch every secret format; rejected synthetic canaries are tested before
  SQLite writes.
- SQLite and vector data can contain sensitive local target information.
- API keys remain in environment variables or owner-only `.env` files.
- Prompt, provider-key, and audit-secret values must not be logged.

Similarity relevance is not factual correctness or confidence.

When remote processing is allowed, provider requests include the selected
model, message content, and generation parameters; provider credentials go to
the configured provider endpoint. Web research sends its query to the selected
search service. Local SQLite/Chroma data stays in the configured local storage
unless an operator backs it up or configures a remote endpoint. Classification
heuristics are not complete DLP. The legacy `external_data_policy` remains an
additional compatibility restriction; it does not override execution-trust
denials or declassify data.

## 21. Testing and Validation

Install test dependencies and run from the project root:

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pip install -r requirements-dev.txt
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pytest -q
```

Compile Python:

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m compileall -q .
```

Check the Git diff:

```bash
git diff --check
```

Targeted suites:

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pytest -q tests/test_ollama_provider.py tests/test_hosted_providers.py tests/test_provider_interface.py
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pytest -q tests/test_session.py tests/test_pipeline.py tests/test_cli.py
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pytest -q tests/test_persistence.py tests/test_memory.py tests/test_config_loader.py
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m pytest -q tests/test_tool_execution.py
```

Gateway checks (Node.js 22.19.0 or newer), from the submodule directory:

```bash
cd integrations/app-free-llm-gateway
npm ci
npm test --workspace=apps-gateway
npm run typecheck -w apps-gateway
npm run lint -w apps-gateway
npm run build:gateway
```

Python tests use mocks and temporary SQLite/ChromaDB directories. Gateway
Vitest tests are run from the submodule. Most provider calls are mocked; a
small number of gateway tests may access live metadata endpoints or require
loopback socket binding. Tests must not use real API credentials, make paid
provider calls, invoke offensive tools, or contact live targets.

The lifecycle integration test uses the installed ChromaDB client with
deterministic local fake embeddings; it contacts no external embedding service.
A skipped ChromaDB test is not an integration success.

## 22. Troubleshooting

### `python` imports a missing package

Use the dedicated interpreter explicitly:

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -c "import chromadb, httpx, pytest"
```

### `pip` is unavailable

```bash
/mnt/bigHard/0xSecHead/Projects/ghost0Env/bin/python -m ensurepip --upgrade
```

### Ollama connection fails

- Confirm `ollama serve`.
- Confirm `providers.ollama.host`.
- Confirm configured chat model is installed.
- Run `ollama list`.

### Hosted provider authentication fails

- Confirm the environment variable named by `api_key_env`.
- Confirm only the active provider is initialized.
- Never place credentials in YAML or source.

### Gateway readiness fails

- Confirm Node.js 22.19.0 or newer and npm 10 or newer.
- Confirm port 7373 is available or change `providers.gateway.port`.
- Confirm loopback URL and external-data policy.
- Inspect only redacted gateway logs; do not expose keys.

### Memory embedding fails

- Confirm Ollama is running.
- Confirm `memory.embeddings.model` exists.
- Leave memory disabled until embeddings are available.
- Check SQLite: vector outbox entries remain retryable and are not treated as
  silently successful.

### Migration fails

- Stop Ghost0.
- Back up the SQLite database.
- Inspect migration history in `schema_migrations`.
- Restore only from a known backup if recovery is required.

## 23. Data Storage and Backup

Default local state:

- SQLite: `data/ghost0.db`
- ChromaDB: `data/memory/chroma`
- Gateway data: `integrations/data/`
- Root `.env`: local secrets

Stop Ghost0 before copying SQLite or ChromaDB state. Back up:

```bash
cp data/ghost0.db data/ghost0.db.backup
```

For sensitive directories, restrict POSIX permissions:

```bash
chmod 600 data/ghost0.db .env
chmod 700 data data/memory
```

SQLite and ChromaDB are local-only. No automatic cloud backup or replication
is implemented.

## 24. Known Limitations

- SQLite is optimized for local single-process use.
- ChromaDB is a derived index; rebuilding is required after loss or corruption.
- Secret detection is pattern and field-name based, not a complete DLP system.
- Public-data and target-data classification is not perfect and may require
  operator review and explicit policy configuration.
- Ollama `/api/embed` must support the selected model.
- Embedding model/dimension changes require vector rebuild/revalidation.
- Metadata fallback may operate if vector retrieval is unavailable.
- Real hosted-provider and real gateway connectivity require separate approval
  and credentials.
- Ghost0-to-Gateway inference is currently denied because the Gateway cannot
  attest to upstream execution location. Do not bypass this by treating the
  local process as local inference.
- A standalone Gateway may forward prompts and metadata to remote providers;
  its deployment does not guarantee local inference.
- Provider-native tool calling is not implemented.
- Memory promotion is explicit; no CLI approval workflow is included.
- No agent loop, autonomous execution, or Web Learning exists.

## 25. Third-Party Resources and Attribution

### app-free-llm-gateway

- Author/owner: nbhson
- Repository: https://github.com/nbhson/app-free-llm-gateway
- License: Apache License 2.0
- Reviewed upstream commit:
  `180ca2b0f1ee68360d003f56b95260c856e00101`
- Usage: optional external loopback OpenAI-compatible gateway service.
- Ghost0 does not own or claim the upstream source.
- License and upstream details remain in
  `integrations/app-free-llm-gateway/LICENSE` and the submodule.

### FreeLLMAPI

- Repository: https://github.com/tashfeenahmed/freellmapi
- License: MIT
- Usage: inspected alternative/reference only.
- Inspected commit: `7ad9097fd9d83bc3e1af0f925ea813a913b18dde`
- It is not integrated into Ghost0.

### Python and other declared dependencies

Package authors retain their licenses and copyrights. `chromadb`, Anthropic,
OpenAI, Ollama transport dependencies, DDGS, PyYAML, httpx, jsonschema,
python-dotenv, and test tools are used through their package APIs. License text
is provided by the respective packages and distributions.

The complete third-party notice currently maintained for the gateway and
reference project is `THIRD_PARTY_NOTICES.md`.

## 26. Data Classification and Execution Trust

Ghost0 uses a five-level classification scale. Lower numbers are more
restrictive. Classification is conservative: absent or malformed labels are
`unknown`, and unknown data is not eligible for remote execution.

| Level | Meaning | Default processing |
| --- | --- | --- |
| 0 | Critical credentials and access secrets | Local only; consent cannot override |
| 1 | Target, customer, engagement, and sensitive finding data | Local only; configuration cannot downgrade |
| 2 | Sanitized confidential technical content | Local by default; remote requires exact, one-time authorization |
| 3 | Internal, non-sensitive operational context | Local; remote is disabled unless organization policy enables it |
| 4 | Public information with trusted public provenance | Local; remote only with verified public-source provenance (not implemented) |
| Unknown | Not established or malformed | Local processing only |

When content combines multiple sources, Ghost0 keeps the most restrictive
classification. The classification engine detects credential patterns,
target/finding context, source-code signals, and explicit inherited labels.
These signals are conservative heuristics, not complete DLP. Public status is
not inferred from generic wording. Evidence and tool-derived content should
inherit their source classification; moving data through prompts, memory, or
serialization does not make it less sensitive.

Providers describe their identity, actual inference destination, network use,
location (`local`, `remote`, `hybrid`, or `unknown`), residency, capabilities,
and supported levels through `ProviderTrustMetadata`. Hybrid and unknown
locations have separate policy outcomes and are not collapsed into remote.
The hosted OpenAI/Anthropic adapters use guarded SDK transports; Ollama is
local only when its validated endpoint is a loopback/local hostname. A local
Gateway process does not establish where its upstream model runs and is treated
as unknown, so nonlocal processing is denied. Codex and Claude CLI integrations
are not implemented or asserted to be local.

The execution matrix is: local providers may process all classifications;
remote providers deny Level 0, Level 1, and Unknown; remote Level 2 requires
authorization bound to session, provider, destination, operation, payload
digest, and expiry; remote Level 3 requires
`external_data_policy.allow_level_3_remote: true`; Hybrid Level 2 is denied and
Hybrid Level 3 is separately policy controlled. Level 4 stays ineligible for
remote use until trusted public-source provenance exists. The SQLite consent
ledger stores no payload and atomically consumes a consent once. Provider and
embedding consent preparation and consumption are wired, but there is no
interactive trusted-host approval UI; without an approval callback, Level 2
remote use remains denied.

No sanitizer or declassification path is implemented. The derivative helper
fails closed instead of accepting a caller's verification assertion. No
complete DLP, prompt-injection defense, or general declassification service is
claimed.

Migrations 006 and 007 add explicit classification columns. Existing rows
receive `unknown`, never Public. SQLite remains authoritative; Chroma remains a
derived index. Retrieval checks vector classification, lifecycle,
verification, and context metadata against SQLite and removes mismatched
vectors.

Implemented in this phase: classification and execution-trust contracts,
guarded transports for hosted SDKs, Ollama, and embeddings, exact-payload
Level 2 consent consumption, classification history columns, and SQLite
authoritative vector checks. Remaining limitations: DDGS does not expose a
transport hook used by this application, so its library-managed retry and
redirect behavior is not enforced at the final transport boundary; web queries
still pass classification and trust preflight only. There is no trusted-host
approval UI, verified Level 4 provenance, or deterministic sanitizer. These
restrictions keep Level 2 remote, Level 4 remote, and declassification closed
unless the required trusted mechanisms are added.

## 27. Roadmap: Agent Loop

**Agent Loop** is the next planned major milestone. Implementation and design
work have not started. Ghost0 does not currently have an Agent Loop or
autonomous tool selection. Current development focuses on completing and
securing the existing foundation first. No future architecture or design
decisions are implied here.

## 28. Contribution and Maintenance

Keep provider-specific behavior in adapters and preserve the trust boundaries
between session, persistence, memory, tools, and external services. Changes to
classification, egress, approvals, authentication, secrets, or provider
transports need focused regression tests. Review dependency licenses,
maintenance, transport security, and data handling before adding integrations.
Never commit local environment files, credentials, database state, or generated
Gateway keys. Preserve third-party license and attribution notices.

## 29. Future Development Boundaries

Future work must not bypass session persistence, scope validation, permission
evaluation, explicit human approval, approval operation/session binding, audit
integrity, secret and evidence isolation, or memory verification boundaries.
No self-modifying policy, live exploitation, memory-driven authorization, Web
Learning, or autonomous learning is part of the current implementation.
