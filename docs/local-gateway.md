# Local Free LLM Gateway

Ghost0 can use the optional, self-hosted
[app-free-llm-gateway](https://github.com/nbhson/app-free-llm-gateway) through
the existing OpenAI-compatible Provider contract.

## Configuration

```yaml
providers:
  active: gateway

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
```

Only loopback gateway URLs are accepted. The gateway binds to `127.0.0.1` and
does not expose PostgreSQL, Redis, or the dashboard.

## Key handling

On first startup Ghost0:

1. Builds and starts the pinned gateway API service if needed.
2. Waits for `http://127.0.0.1:7373/health/ready`.
3. Reads the gateway-generated `MASTER_KEY` from dedicated integration data.
4. Atomically writes `GHOST0_LLM_GATEWAY_API_KEY` to the root `.env`.
5. Restricts the secret file to owner-only POSIX permissions.
6. Verifies the key with `GET /v1/models`.

Ghost0 never copies `ENCRYPTION_KEY` into its environment. Existing valid keys
are reused and are not rotated automatically. Gateway startup or key
verification failure is reported explicitly; Ollama remains independently
available.

The root `.env` is loaded with external environment variables taking precedence.
The gateway submodule `.env` is never loaded as Ghost0 configuration.

## Lifecycle

Ghost0 only stops the gateway process it started. An already-running loopback
gateway is reused after health and authentication verification. The manager
does not terminate an unrelated process that owns the port.

Node.js 22+ and npm 10+ are required. Ghost0 installs dependencies and builds
the gateway only when needed. Persistent state is kept in
`integrations/data/gateway.db` and
`integrations/data/.gateway-keys.json`.

## Provider allowlist

No upstream provider is enabled by default. The strict allowlist is empty
because the phase did not verify every provider's anonymous authorization,
rate limits, terms, and privacy treatment to the required evidence bar.

The gateway is configured with an inert fallback tier containing no eligible
provider. It therefore reports pool exhaustion instead of silently contacting
an unauthorized provider.

Pollinations is explicitly excluded: upstream labels it scraped/unlimited and
its anonymous endpoint and data terms were not accepted for default use.

The following providers were also not enabled:

| Provider | Reason |
|---|---|
| AI Horde | Anonymous text access exists, but volunteer-worker routing and prompt/data retention require operator-specific legal/privacy review. |
| LLM7.io | Public adapter exists; provider terms and data handling are not sufficiently verified for the default allowlist. |
| Ollama Cloud | Requires provider credentials or session state. |
| OpenAI, Anthropic, Groq, Gemini, and other key-based providers | Provider credentials or account terms are required. |
| Codex/Copilot adapters | Separate coding-agent integrations, not ordinary LLM API providers. |

Fallback, circuit-breaker, quota, and retry behavior belong to the upstream
gateway. Ghost0 does not implement a competing router or bypass provider terms.

## Sensitive data policy

External target-data transmission defaults to denied. The gateway provider
rejects prompts containing obvious IP addresses, target-like domains,
credential/authorization material, API-key prefixes, or private-key markers
unless external data is explicitly allowed in configuration.

The gateway itself has semantic cache, compression, cost routing, Prometheus,
mock fallback, scheduler, and Redis disabled in Ghost0-managed startup.
Request logging is restricted to warning-level output. Ghost0 does not log full
prompts or gateway keys.

## Testing

```bash
/usr/bin/python -m pytest -q
/usr/bin/python -m compileall -q .
git diff --check
```

The automated suite uses mocks. No paid API call is made.

To start the gateway manually through Ghost0, select `gateway` in
`config/config.yaml`, set the external-data policy only if approved, and run
`python main.py`. Ghost0 will perform dependency/build checks and wait for
readiness.

## Upstream and alternative references

- app-free-llm-gateway: Apache License 2.0, upstream commit
  `180ca2b0f1ee68360d003f56b95260c856e00101` is the reviewed integration point
  and exact submodule pin.
- FreeLLMAPI: MIT License; commit `7ad9097fd9d83bc3e1af0f925ea813a913b18dde`
  is the inspected alternative, but it was not integrated.

## Remaining limitations

- No upstream provider is currently anonymously eligible under this strict
  allowlist.
- Real provider fallback requires separately verified provider credentials and
  terms; those credentials are intentionally outside this phase.
- Streaming remains outside the synchronous Provider contract.
