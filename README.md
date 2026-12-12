# Ghost0 Assistant

Ghost0 Assistant is a local-first Python modular monolith for controlled
security-assistance workflows. It combines provider-neutral LLM generation,
session persistence, evidence collection, memory management, tool execution,
and outbound security controls.

Ghost0 is not an autonomous agent. It does not run an agent loop, automatically
select or execute tools, learn from conversations, crawl the web, or provide
exploitation or shell-execution features.

## Current capabilities

- Ollama text generation and streaming.
- Ollama integration for local model inference.
- SQLite-backed conversation sessions and evidence records.
- Episodic, semantic, and procedural memory models with explicit review and
  approval workflows.
- Optional local embeddings and a persistent local vector index.
- Typed tool contracts, permission checks, explicit authorization, auditable
  execution, cancellation, and timeout handling.
- Conservative data classification, secret detection, and fail-closed
  execution-trust controls.

The immediate supported runtime provider is Ollama only. Anthropic, OpenAI,
and Gateway provider implementations remain in the repository as deferred
future integrations and are not selectable by the active runtime.

## Architecture

Ghost0 uses a modular-monolith architecture:

```text
CLI -> Session -> Pipeline -> Prompt/Provider
                  -> Evidence Collector

Session -> SQLite persistence
Memory  -> SQLite and optional local vector storage
Tools   -> Contracts -> Permissions -> Authorization -> Audit
```

Major areas include:

- `bootstrap/`: application wiring.
- `config/`: typed YAML configuration.
- `core/`: provider interfaces and domain models.
- `memory/`: memory lifecycle and local retrieval.
- `persistence/`: local relational storage and migrations.
- `pipeline/`: conversation, evidence, prompt, and provider orchestration.
- `prompt/`: prompt loading and construction.
- `providers/`: Ollama runtime adapter; other provider adapters are deferred.
- `runner/`: Session and CLI behavior.
- `security/`: classification, secret detection, and egress controls.
- `tools/`: contracts, permissions, execution, and audit.
- `tests/`: unit and integration tests.

Ghost0 is not microservice-based. It does not require PostgreSQL, Redis, or a
cloud vector database.

## Security and trust model

Ghost0 applies a local-first philosophy and does not treat model output,
retrieved evidence, or memory content as trusted instructions or authorization.

The project uses data classification and execution-trust controls to reduce
accidental disclosure. The public policy distinguishes credentials and
sensitive target data, confidential technical content, internal context,
public information, and unknown or malformed classifications.

Sensitive and unknown data remains subject to restrictive local-processing
rules. Remote processing requires the data, destination, and execution model
to satisfy the applicable trust policy. Classification is heuristic, so it is
not a complete data-loss-prevention or sanitization system.

Tool execution uses scoped contracts and explicit authorization. Sensitive
operations require verifiable approval and are audited. Memory content,
evidence, and provider output cannot expand target scope or authorize tools.
Secret detection is applied to local persistence and outbound boundaries, but
it cannot detect every possible credential format.

These controls are intended to reduce risk; they do not make Ghost0 fully
secure or certify that any remote provider is appropriate for a given data
classification.

## Installation

Requirements:

- Python 3.11 or newer.
- Ollama for local Ollama inference or local embeddings.
- Node.js 22.19.0 or newer and npm 10 or newer only for the optional Gateway
  integration.

Create an isolated environment:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-dev.txt
```

Runtime dependencies include HTTPX, PyYAML, JSON Schema support,
`python-dotenv`, and the official Anthropic and OpenAI SDKs. ChromaDB and DDGS
are optional components for memory and web evidence respectively.

## Configuration

The primary configuration file is [`config/config.yaml`](config/config.yaml).

The default provider is Ollama:

```yaml
providers:
  active: ollama

  ollama:
    host: "http://localhost:11434"
    timeout: 300
    models:
      chat: qwen2.5:7b
      summarizer: qwen2.5:3b
```

Supported provider mode: `ollama`. Other provider modes are rejected by
configuration validation. Ollama credentials and a Gateway installation are not
required. No remote fallback is performed.

Copy and protect a local environment file if needed:

```bash
cp .env.example .env
chmod 600 .env
```

Never commit real credentials or secrets. Rotate credentials independently
when they are changed or exposed.

## Ollama and local-first use

Start Ollama and install the configured models:

```bash
ollama serve
ollama pull qwen2.5:7b
ollama pull qwen2.5:3b
```

The Ollama provider uses the native Ollama chat API and supports synchronous
and streaming output. For local embeddings, configure an embedding model in
the memory section of `config/config.yaml`.

Memory is disabled by default:

```yaml
memory:
  enabled: false
```

It can be enabled only after a supported local embedding provider and model are
configured.

## LLM Gateway integration

The Gateway is deferred and not selectable in the current Ollama-only runtime.
It remains preserved as a submodule and source implementation for a future
integration phase. Ghost0 does not start, build, authenticate, or persist
credentials for Gateway during Ollama operation.

Gateway inference is also not authorized for unknown upstream provenance.
No provider-attestation protocol is implemented, and no local/remote trust
status is inferred from the loopback endpoint alone.

## Memory

Memory is optional and disabled by default. It supports:

- Episodic, semantic, and procedural memory categories.
- Candidate, pending-review, approved, rejected, superseded, and expired states.
- Separate factual verification and retention approval states.
- Candidate creation from conversations, evidence, and execution records.
- Provenance and supersession tracking.
- SQLite as the authoritative store.
- An optional local vector index for similarity retrieval.

Memory candidates are not automatically promoted. Verification requires
independent evidence. Similarity is relevance, not factual correctness.
Retrieved memory is untrusted context and cannot grant tool authorization or
expand scope.

The CLI does not provide a memory-management workflow. Memory lifecycle
operations are available through the Python memory service.

## Evidence and web research

Web evidence collection is triggered only for explicit research or
current-information requests. It uses the optional DDGS dependency and records
source information separately from conversation messages.

Evidence is not automatically promoted to trusted instructions or authorization.
It cannot expand target scope or approve tool execution.

Web collection remains limited to policy-controlled research. It is not
autonomous web learning or general-purpose crawling.

## Tools and approvals

Ghost0 provides a host-callable tool foundation, independent of the
conversation pipeline:

- Typed tool contracts with JSON input/output schemas.
- Exact target-scope validation.
- Permission evaluation.
- Explicit, verifiable authorization for sensitive operations.
- Sanitized audit records.
- Timeout and cancellation support.
- Structured execution errors.

No offensive tools are built into the CLI. Provider-native tool calling and an
agent loop are not implemented.

Tool operations are exposed through the Python Session and Tool Executor APIs,
not as autonomous CLI actions.

## Persistence

SQLite is the default local relational store. It maintains conversation
sessions, messages, evidence, memory state and provenance, tool audit records,
and authorization state.

SQLite is intended for local, single-process use. Ghost0 does not include
automatic cloud backup or replication.

## Running Ghost0

Run from the repository root:

```bash
python3 main.py
```

The CLI prompt is:

```text
0xdaphantom)
```

Enter a message to generate a streamed response. Use `exit`, `quit`, or `kill`
to stop. `Ctrl+C` interrupts input or an active stream.

Successful turns are committed only after provider completion and local
persistence succeed. A failed or interrupted turn does not commit partial
assistant output.

## Testing

Install development dependencies and run:

```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q
```

Additional validation commands:

```bash
python3 -m compileall -q .
git diff --check
```

Provider tests commonly use mocks. Persistence and memory tests use temporary
local storage. Live hosted providers and the Gateway require separate operator
credentials and network access.

Gateway tests, if enabled, run from the submodule:

```bash
cd integrations/app-free-llm-gateway
npm ci
npm test --workspace=apps-gateway
npm run typecheck -w apps-gateway
npm run lint -w apps-gateway
npm run build:gateway
```

Do not use real credentials or paid provider calls in automated tests.

## Project structure

```text
bootstrap/       application wiring
config/          YAML configuration
core/            interfaces and domain models
evidence/        evidence collection
integrations/    optional Gateway integration
memory/          memory lifecycle and retrieval
persistence/     local relational storage
pipeline/        orchestration
prompt/          prompt construction
providers/       provider adapters
retrieval/       web research
runner/          Session and CLI
security/        classification and execution trust
tools/           contracts, permissions, and audit
tests/           automated tests
```

## Known limitations

- No agent loop or autonomous tool selection is implemented.
- Provider-native tool calling and structured-output orchestration are not
  implemented.
- Memory promotion and verification require explicit operations.
- Memory retrieval is not connected to the default conversation runtime.
- Secret and classification detection are heuristic, not complete DLP.
- An interactive trusted-host approval UI is not currently included.
- Public-provenance verification and deterministic sanitization are not
  implemented.
- Gateway inference is not currently available for unknown upstream locations.
- A standalone Gateway may send data to remote providers.
- Hosted-provider use requires operator credentials and external network
  approval.
- SQLite is intended for local, single-process use.

## Development status

The current foundation includes provider streaming, SQLite sessions,
classification and trust controls, memory lifecycle management, evidence
collection, tool contracts, auditable execution, and explicit authorization.

The next major planned area is an agent loop, but it has not been implemented.
Future work must preserve scope validation, approval, audit, and outbound
security boundaries.

## Third-party notices

The optional
[`app-free-llm-gateway`](integrations/app-free-llm-gateway/) submodule remains
maintained by its upstream author and retains its upstream license notice.
Ghost0 does not own or claim that upstream source.

Dependency and reference-attribution notes are maintained in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
