# Multi-Provider LLM Integration

Ghost0 uses the existing synchronous `Provider.generate(Prompt) -> Response`
interface and remains a single-process modular monolith. Provider selection is
configuration-driven.

## Configuration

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
```

Set `providers.active` to `ollama`, `anthropic`, or `openai`. Only the active
provider is initialized. Credentials for inactive providers are not required.
The selected provider is never silently replaced if it fails.

## Credentials

Set secrets through environment variables:

```bash
export ANTHROPIC_API_KEY="..."
export OPENAI_API_KEY="..."
```

Never place real credentials in `config/config.yaml`, `.env.example`, source
code, logs, or tests. `.env` and `.env.*` are ignored by Git. If local shell
configuration is used, load it in the shell before starting Ghost0.

## Supported capabilities

All adapters support synchronous text generation, system/user/assistant
conversation history, timeouts, and normalized provider failures. Anthropic
separates system messages into the Anthropic system field.

Streaming, tool/function calling, and structured output are not implemented.
The Provider capability descriptor explicitly reports these values as disabled.
This foundation does not add an agent decision loop or tool orchestration.

## Dependencies

Install runtime dependencies with:

```bash
python -m pip install -r requirements.txt
```

The official `anthropic` and `openai` Python SDK packages implement hosted
provider API calls. Ollama continues to use `httpx`.

## Testing

Run the complete suite:

```bash
/usr/bin/python -m pytest -q
```

Run compilation and diff checks:

```bash
/usr/bin/python -m compileall -q .
git diff --check
```

Tests use mocks and do not require API credentials or make live API calls.

## Optional connectivity smoke test

Real hosted-provider calls may incur cost. Only run them after explicitly
confirming provider usage and setting the selected credential.

```bash
export ANTHROPIC_API_KEY="..."
# or
export OPENAI_API_KEY="..."
/usr/bin/python main.py
```

No real call is executed by the automated test suite.

## Codex and GitHub Copilot

The OpenAI API adapter integrates the OpenAI model API only. It does not
integrate OpenAI Codex CLI, Codex agent services, or GitHub Copilot. GitHub
Copilot subscriptions and interactive login state do not provide ordinary API
credentials and must not be reused or reverse-engineered for this provider.
