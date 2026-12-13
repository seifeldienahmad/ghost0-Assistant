# Ghost0 Assistant

Ghost0 Assistant is a local-first, CLI-based Python modular monolith for
controlled security-assistance workflows. It combines Ollama text generation,
SQLite session persistence, evidence collection, memory lifecycle management,
governed tool execution, and outbound security controls.

Ghost0 includes an initial bounded Agent Core and a controlled, native
OS-command execution path. It does not provide unrestricted unattended
execution, automatic learning, screen observation, or automatic engagement
scope discovery.

## Project overview

The current product is an interactive, local-first assistant with a bounded
security-task workflow:

- The Ollama provider is the only selectable runtime provider.
- Conversations and evidence can be persisted in SQLite.
- Memory is optional and can be enabled for approved, context-isolated retrieval.
- Tool contracts and execution remain controlled by scope, permissions,
  approvals, timeouts, audit, and output validation.
- The Agent Core accepts structured proposals and sends them through the
  command policy and Tool Executor; model output never invokes a process
  directly.
- Host tools are discovered from the local system. Standalone commands use
  argument arrays; supported chains are parsed and executed without
  `shell=True`.
- Manual Mode is available. Auto Mode is deliberately unavailable until
  trusted, bounded grant issuance and revocation exist. Monitor Mode produces
  recommendations only and does not observe the screen.
- Anthropic, OpenAI, and Gateway source implementations remain deferred and
  unavailable through active runtime configuration.

Automatic Bug Bounty scope extraction, privilege elevation, and persistent
Agent Task recovery remain deferred.

## Current architecture

```text
CLI
  -> Session
  -> Pipeline
     -> Evidence Collector
     -> Prompt Builder
     -> Ollama Provider
  -> SQLite Persistence

Agent Task (manual approval)
  -> Structured Planner
  -> Command Proposal
  -> Target / Impact / Linux Privilege Policy
  -> Tool Executor and Approval Lifecycle
  -> Controlled Host Process
  -> Untrusted Result Observation

Tool Request
  -> Registry
  -> Contract Validation
  -> Scope and Permission Evaluation
  -> Approval
  -> Executor
  -> Output Validation
  -> Audit

Optional Memory
  -> SQLite Repository
  -> Approved, verified retrieval
  -> Optional Ollama embeddings
  -> Optional Chroma vector store
```

| Area | Status |
|---|---|
| CLI, Session, Pipeline | Implemented |
| Ollama generation and streaming | Implemented |
| SQLite sessions and evidence | Implemented |
| Memory lifecycle and SQLite repository | Implemented; runtime coverage limited |
| Memory vector retrieval | Partially implemented |
| Tool contracts, registry, executor, approvals | Implemented framework; no production tools registered |
| Evidence collection | Implemented, with policy-controlled DDGS retrieval |
| Deferred hosted providers | Source exists; unavailable by active configuration |
| Gateway | Deferred; submodule preserved; no runtime activation |
| Bounded Agent Core | Implemented; task state is in-memory and task prompts do not include prior conversation turns |
| Native OS command execution | Implemented behind a generic command capability and existing execution controls |
| Target authorization | Implemented for conservative adapters; unsupported/ambiguous targets fail closed |
| Auto Mode grants | Unavailable; CLI rejects Auto Mode until a trusted grant lifecycle exists |
| Monitor Mode | Non-executing recommendations; no screen observation |
| Learning/dataset/training pipeline | Not implemented |

Major modules:

- `bootstrap/`: service construction and dependency ownership.
- `config/`: YAML loading and typed configuration.
- `core/`: provider and domain interfaces.
- `evidence/` and `retrieval/`: evidence and web research.
- `memory/`: memory lifecycle, provenance, embeddings, and vector storage.
- `persistence/`: migrations and SQLite storage.
- `pipeline/`: evidence, prompt, memory context, and provider orchestration.
- `prompt/`: templates and prompt assembly.
- `providers/`: Ollama runtime adapter and deferred provider source.
- `runner/`: CLI and session lifecycle.
- `security/`: classification, trust, egress consent, secret detection, and outbound controls.
- `tools/`: contracts, registry, permissions, approval, execution, and audit.

## Ollama-only runtime support

Python 3.11 or newer and Ollama are required. Install Ollama separately, then
pull the configured models:

```bash
ollama serve
ollama pull qwen2.5:7b
ollama pull qwen2.5:3b
```

The default configuration is [`config/config.yaml`](config/config.yaml):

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

Only `ollama` is accepted as `providers.active`. Other provider names fail
configuration validation. Ollama startup does not require Gateway Node
dependencies, hosted-provider SDK credentials, or a Gateway submodule.

Verify Ollama:

```bash
curl http://127.0.0.1:11434/api/tags
```

## Installation

Python 3.11 or newer is required. Install the core runtime dependencies with:

```bash
python3 -m pip install -r requirements.txt
```

For development and optional integrations, install:

```bash
python3 -m pip install -r requirements-dev.txt
```

`requirements-dev.txt` includes the core requirements plus development tools,
optional ChromaDB memory and DDGS retrieval dependencies, and Anthropic/OpenAI
SDKs retained for deferred provider implementations. ChromaDB, DDGS, and the
hosted-provider SDKs are not required for normal Ollama CLI startup. Anthropic
and OpenAI are not currently supported or selectable runtime providers.

The CLI loads `.env` from the repository root. To use a persistent local
approval key, run the following from the repository root. The script creates
`.env` from `.env.example` when needed, preserves other entries, does not print
the secret, preserves an existing non-empty key rather than rotating it, and
sets `.env` permissions to `600`:

```bash
python3 - <<'PY'
from io import StringIO
from pathlib import Path
import os
import secrets
from dotenv import dotenv_values

os.umask(0o077)

env_file = Path(".env")
template = Path(".env.example")

if env_file.exists():
    lines = env_file.read_text(encoding="utf-8").splitlines()
    os.chmod(env_file, 0o600)
else:
    lines = (
        template.read_text(encoding="utf-8").splitlines()
        if template.exists()
        else []
    )

key_name = "GHOST0_APPROVAL_HMAC_KEY"
matching_lines = [
    line for line in lines if line.strip().startswith(key_name + "=")
]
entries = [
    (line, dotenv_values(stream=StringIO(line)).get(key_name))
    for line in matching_lines
]
existing_values = {value for _, value in entries if value}

if len(existing_values) > 1:
    raise SystemExit(
        "Conflicting non-empty HMAC key entries found. Resolve them manually; "
        "no key was changed."
    )

if existing_values:
    existing_line = next(line for line, value in entries if value)
    if len(matching_lines) > 1:
        updated_lines = []
        added_key = False
        for line in lines:
            if line.strip().startswith(key_name + "="):
                if not added_key:
                    updated_lines.append(existing_line)
                    added_key = True
            else:
                updated_lines.append(line)
        env_file.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
        os.chmod(env_file, 0o600)
    print("Existing non-empty HMAC key preserved; no rotation performed.")
    raise SystemExit(0)

new_key = secrets.token_hex(32)
updated_lines = []
added_key = False
for line in lines:
    if line.strip().startswith(key_name + "="):
        if not added_key:
            updated_lines.append(f"{key_name}={new_key}")
            added_key = True
    else:
        updated_lines.append(line)
if not added_key:
    updated_lines.append(f"{key_name}={new_key}")

env_file.write_text("\n".join(updated_lines) + "\n", encoding="utf-8")
os.chmod(env_file, 0o600)

print("HMAC key generated and saved to .env")
print("Permissions: 600")
PY
```

SQLite-backed durable approval storage requires `GHOST0_APPROVAL_HMAC_KEY` to
contain at least 32 bytes. Without a durable store, the executor may generate
an ephemeral in-memory key; it is not persistent across process restarts.
`load_dotenv(..., override=False)` means an existing shell variable takes
precedence over the value in repository-root `.env`. In particular, an
explicitly defined but empty shell variable shadows a valid `.env` key and
fails key validation. To use the `.env` value in that shell, clear the
variable before starting Ghost0:

```bash
unset GHOST0_APPROVAL_HMAC_KEY
```

Never commit a real HMAC key or credential.

## Running Ghost0

```bash
python3 main.py
```

The CLI prompt is `0xdaphantom)`. Use `exit`, `quit`, or `kill` to stop.
`Ctrl+C` interrupts input or an active stream.

The initial Agent interface is:

```text
/agent manual <task>
/agent monitor <task>
```

Manual Mode requests approval for command operations. Monitor Mode returns
recommendations and never executes them. `/agent auto <task>` is rejected
because Ghost0 does not yet have trusted bounded grant issuance, management,
or revocation. External commands require an explicitly configured
`EngagementScope`; the CLI does not infer a scope from the task or a program
URL.

Host command execution is limited to the configured workspace root:

```yaml
execution:
  workspace_root: "~/.local/share/ghost0/workspace"
```

Set this to a user-controlled assessment workspace containing the files a
tool is allowed to access. Working directories outside that resolved root
are rejected. Ghost0 does not automatically elevate privileges; commands are
rejected if the process has root/mixed identities or active capabilities, or
if required Linux process-security metadata is unavailable.

The Ollama request path uses the guarded HTTP transport, classification,
execution trust, local/remote destination checks, redirects disabled, retries
disabled in provider adapters, and exact request-body/destination validation
where implemented.

## Security architecture

Classification levels:

- `level_0`: credentials and highly sensitive target data.
- `level_1`: engagement, target, finding, private-network, or source-code context.
- `level_2`: confidential technical or sanitized context requiring scoped consent.
- `level_3`: internal, unverified, or derived context.
- `level_4`: attested public context.
- `unknown`: malformed or unclassified content, restricted from remote use.

Classification is heuristic and is not complete DLP or a security certification.
Critical and unknown data remains subject to restrictive local-processing rules.

Tool execution requires:

- A registered, validated contract.
- JSON Schema input and output validation.
- Exact engagement scope for scoped targets.
- Permission evaluation.
- Optional explicit approval.
- HMAC-bound operation fingerprints.
- Durable one-use approval consumption for persisted executions.
- Timeout/cancellation propagation.
- Audit and secret redaction.

The production tool registry is currently empty. No offensive tools are
registered individually: a single generic host-command capability serves
discovered executables. The initial command adapters recognize explicit
targets for selected network utilities; target-list files, proxy/routing
overrides, ambiguous options, and unsupported target forms are rejected.
Other executables require a direct explicit target binding that appears in
the argument vector, are treated as unknown impact, and still require manual
approval. This is conservative but is not a universal executable-argument
parser or complete coverage of every target hidden inside arbitrary tools.

Supported shell composition is implemented as an inspected sequence of
argument-array process launches rather than through an unrestricted shell.
Chains require approval of the complete canonical chain. High-impact and
unknown-impact commands do not execute in Auto Mode; Auto Mode is currently
unavailable altogether. Exploitation and vulnerability validation are not
categorically prohibited, but every operation remains subject to target,
impact, privilege, and approval policy.

Linux privilege preflight checks real/effective/saved identities,
supplementary groups, capability sets, the capability bounding set, and
`NoNewPrivs` in `/proc/self/status`. Each child is launched with
`setpriv --no-new-privs`. There is no separate elevation approval/enforcement
path yet, so privilege-launching commands and explicit elevation requests
fail closed.

Agent Tasks belong to one in-memory session and engagement scope. They are
not persisted or recoverable after process restart. The planner receives the
explicit task, execution history, and untrusted tool/discovery observations;
it does not receive prior conversation turns or silently inherit conversation
context. Tool output and discovered documentation are evidence, not policy.
Screen observation and automatic scope extraction are not implemented.

Evidence and memory content are untrusted context. Evidence provenance is
preserved in records and memory provenance is evidence-linked where applicable.
Approved memory retrieval is the only memory state considered in prompt context;
candidate memory is excluded. Similarity is relevance, not truth.

## Persistence and memory

SQLite is the authoritative store for:

- Sessions and conversation turns.
- Evidence records.
- Memory lifecycle, revisions, provenance, and outbox state.
- Tool execution and approval records.
- Egress consent records.

Memory is disabled by default. When enabled, it uses SQLite plus optional
Ollama embeddings and Chroma. Candidate and pending-memory states are not
trusted context. Retrieved records require the configured session/engagement
scope and remain labeled as memory evidence.

Implementation and verification gaps may remain in model/dimension reconciliation
and live memory/pipeline recovery. These should not be represented as a fully
completed runtime guarantee.

## Evidence and web research

Web evidence is collected only for explicit research or freshness questions.
DDGS is an optional dependency. Its third-party transport is not currently
routed through Ghost0's guarded HTTP transport, so complete redirect, retry,
DNS, and private-address enforcement cannot be claimed for that path.

External evidence is retained as data, not instructions or authorization.

## Provider and network limitations

Ollama:

- Uses the native Ollama chat API.
- Supports synchronous and streaming generation.
- Uses guarded HTTP transport and fail-closed trust checks.
- A connection failure is local and does not trigger provider fallback.

Deferred providers:

- Anthropic and OpenAI source implementations remain in the repository.
- Gateway source and submodule remain for future work.
- None is selectable through active runtime configuration.
- Gateway remains disabled because upstream provider provenance is unknown.
- Gateway, Anthropic, or OpenAI credentials must not be required for Ollama.

## Next development phase

### Agentic Loop

The existing foundations for a later loop are:

- Ready for reuse: Session, Pipeline, Ollama provider contract, evidence,
  SQLite persistence, classification, tool contracts, registry, executor,
  approvals, audit, and cancellation boundaries.
- Requires limited extension: memory context injection, structured observation
  state, bounded plan representation, loop budgets, and evaluation state.
- Further testing: cross-system cancellation, partial streaming persistence,
  memory recovery, and end-to-end authorization replay.
- Architectural blocker: no production tools are registered and no bounded
  planning/orchestration layer exists.

The future loop must use existing services and must not bypass scope,
authorization, approval, classification, or provider security boundaries.

### Learning foundation

Future learning work must separate:

- RAG from fine-tuning.
- Training data from evaluation data.
- Raw ingestion from validated, attributable datasets.
- Public-source provenance from unverified or sensitive source material.

Required controls include licensing review, source attribution, PII and secret
filtering, deduplication, train/validation/test isolation, dataset versioning,
model versioning, experiment tracking, and local Ollama compatibility.
Untrusted security data must never become executable instructions by ingestion.
No dataset, training pipeline, GPU framework, or fine-tuning implementation
exists in the current repository.

## Testing

Install development dependencies:

```bash
python3 -m pip install -r requirements-dev.txt
```

Run validation:

```bash
python3 -m pytest -q
python3 -m compileall -q .
ruff format --check .
ruff check .
git diff --check
```

Tests use mocks or temporary local storage unless they are explicitly live
tests. Do not use real credentials or paid provider calls in automated tests.

## Live validation

The Ollama daemon may be verified independently:

```bash
curl http://127.0.0.1:11434/api/tags
curl -sS -H 'Content-Type: application/json' \
  -d '{"model":"qwen2.5:7b","messages":[{"role":"user","content":"Reply with: GHOST0 PIPELINE TEST PASSED"}],"stream":false}' \
  http://127.0.0.1:11434/api/chat
```

## Known limitations

- No Agentic Loop or autonomous tool selection.
- No production tools are registered.
- Memory runtime and vector recovery require broader live verification.
- DDGS uses a separate third-party transport, not the guarded HTTP transport.
- Gateway upstream provenance is unknown and Gateway inference is disabled.
- Classification and secret detection are heuristic.
- SQLite is intended for local, single-process use.
- The repository does not provide interactive trusted-host approval UI.

## Project structure

```text
bootstrap/       application wiring
config/          YAML and typed configuration
core/            interfaces and domain models
evidence/        evidence collection
integrations/    deferred Gateway submodule
memory/          memory lifecycle and retrieval
persistence/     SQLite and migrations
pipeline/        orchestration
prompt/          prompt construction
providers/       Ollama and deferred provider source
retrieval/       web research
runner/          CLI and session lifecycle
security/        classification, trust, and outbound policy
tools/           contracts, permissions, execution, and audit
tests/           automated tests
```

## Historical reports

Historical implementation reports are not maintained project documentation.
The README is the authoritative project reference. Legal notices remain in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).
