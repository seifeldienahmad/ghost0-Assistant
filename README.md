# ghost0 Assistant

ghost0 Assistant is a Python modular monolith for conversational assistance and
controlled security-tool foundations.

## External Resources & Third-Party Integrations

### app-free-llm-gateway

- Project: `app-free-llm-gateway`
- Author/owner: [nbhson](https://github.com/nbhson)
- Canonical repository: https://github.com/nbhson/app-free-llm-gateway
- License: Apache License 2.0
- Integrated upstream commit: `180ca2b0f1ee68360d003f56b95260c856e00101`
- Role: optional, self-hosted OpenAI-compatible gateway
- Location: [integrations/app-free-llm-gateway](integrations/app-free-llm-gateway)

The upstream source is retained as a Git submodule and remains separate from
Ghost0's Python implementation. Ghost0 runs only the gateway API service,
without the upstream dashboard or PostgreSQL/Redis services.

The pinned upstream is patched locally only for:

- loopback binding on `127.0.0.1`
- persistent gateway key storage under `integrations/data`

The upstream license and attribution material remain in the submodule.

### FreeLLMAPI

[FreeLLMAPI](https://github.com/tashfeenahmed/freellmapi), authored by
tashfeenahmed, is evaluated as an alternative/reference project. It is licensed
under the MIT License. It was not selected for this integration because
`app-free-llm-gateway` provides the pinned OpenAI-compatible service and local
key-persistence behavior used for this Ghost0 integration.

## Multi-provider usage

See [docs/multi-provider.md](docs/multi-provider.md) and
[docs/local-gateway.md](docs/local-gateway.md).
