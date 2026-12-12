# Ghost0 Final Provider Stabilization Report

## 1. Initial Repository and Submodule State

- Root branch: `main`
- Initial HEAD:
  `5fdfaf6477624fc9d666a070e5a987e74b0b0741`
- Local `main`:
  `5fdfaf6477624fc9d666a070e5a987e74b0b0741`
- `origin/main`:
  `5fdfaf6477624fc9d666a070e5a987e74b0b0741`
- Remote `main`:
  `5fdfaf6477624fc9d666a070e5a987e74b0b0741`
- Initial root working tree: clean
- Root Gitlink:
  `573b802a2ae48541492ab508c3ba51c70ef3059d`
- Submodule HEAD:
  `573b802a2ae48541492ab508c3ba51c70ef3059d`
- Submodule status:
  `v1.11.0-56-g573b802`
- Submodule remotes:
  - `origin`: `SeifEldienAhmad/app-free-llm-gateway`
  - `upstream`: `nbhson/app-free-llm-gateway`

The supplied discrepancy is resolved by the actual repository state:

- HEAD is `5fdfaf6477624fc9d666a070e5a987e74b0b0741`.
- Its parent is `18c6da226637ac793e0ba3f6251d5770f85c0718`.
- The commit is also the remote `main` ref.
- The root Gitlink and checked-out submodule commit match.

## 2. Existing Modifications Preserved

The initial inspection found no root working-tree modifications. The existing
historical reports were preserved. No commit, reset, merge, rebase, push,
submodule update, or destructive cleanup was performed.

## 3. Verified Runtime Architecture

The default configuration remains `providers.active: ollama`.

`build_pipeline()` now constructs only `OllamaProvider` for runtime use.
Anthropic, OpenAI, and Gateway providers remain as source implementations but
are not imported or constructed by the active runtime bootstrap.

Ollama requests continue through:

- `ExternalDataPolicyEngine`
- `ExecutionTrustPolicy`
- `GuardedHTTPTransport`
- `outbound_request()`

No remote fallback exists.

## 4. Gateway Build-Integrity Findings and Fixes

`_build_fingerprint()` previously listed only `dist/index.js`. It could miss
changes or additions in sibling generated modules.

The implementation now:

- Enumerates every `.js`, `.mjs`, and `.cjs` file under Gateway `dist/`.
- Stores a complete build manifest under the protected data directory.
- Stores each executable's relative path and SHA-256 digest.
- Rejects a stale build manifest or mismatched build fingerprint.
- Rejects modified `index.js`.
- Rejects modified sibling modules such as `app.js`.
- Rejects unexpected executable output files.
- Rejects missing executable output files.
- Rejects ignored build artifacts that exist without a manifest.
- Writes the manifest only after a build completes.

The generated `dist/` directory remains ignored by Git and is no longer trusted
by Git state.

## 5. Gateway Build-Integrity Regression Tests

Added coverage verifies:

- Clean manifest validation.
- `dist/index.js` modification detection.
- `dist/app.js` sibling modification detection.
- Unexpected executable detection.
- Removed executable detection.
- Legitimate rebuild manifest restoration.
- Stale ignored build artifact rejection without a manifest.

## 6. Ruff Findings and Final Results

The previous import-order problem was confirmed and corrected in
`bootstrap/factory.py`. `logging` and `ToolRegistry` are no longer positioned
after executable module state.

Exact validation commands:

```text
ruff format bootstrap/factory.py config/loader.py integrations/gateway_manager.py tests/test_factory.py tests/test_config_loader.py tests/test_gateway_integration.py
ruff format --check bootstrap/factory.py config/loader.py integrations/gateway_manager.py tests/test_factory.py tests/test_config_loader.py tests/test_gateway_integration.py
ruff check bootstrap/factory.py config/loader.py integrations/gateway_manager.py tests/test_factory.py tests/test_config_loader.py tests/test_gateway_integration.py
```

Results:

- Format: passed
- Format check: 6 files already formatted
- Ruff check: all checks passed

`config/loader.py` retains explicit `ValueError` semantics with narrowly scoped
Ruff exceptions for configuration-validation type mismatches.

## 7. Gateway Test Evidence

The exact pinned commit is:

`573b802a2ae48541492ab508c3ba51c70ef3059d`

Current declared result:

- Test files: 54 passed, 3 failed
- Tests: 401 passed, 6 failed

Exact failures:

1. `src/lib/chat-allowed.test.ts > Providers/Models/Usage manual Refresh — no auto-sync on reload`
   - Assertion expected `fetchSync`.
   - Source shape does not contain that symbol.
   - Classification: product test/source mismatch.

2. `src/lib/chat-allowed.test.ts > Providers/Models/Usage display fix — initial fetch so not empty`
   - Assertion expected `hasCache`.
   - Source shape does not contain that symbol.
   - Classification: product test/source mismatch.

3. `src/lib/chat-allowed.test.ts > i18n VI/EN coverage for 8 pages`
   - Assertion expected `useLang`.
   - Source shape does not contain that symbol.
   - Classification: product test/source mismatch.

4. `src/lib/chat-auto.test.ts > Fix 1.9.2 — free-llm-gateway/auto slow 10-15s`
   - Assertion expected a source string containing `version`.
   - The pinned package is 1.12.0 while the stale assertion expects 1.11.3-era
     behavior.
   - Classification: product test/version mismatch.

5. `src/lib/compression.test.ts > budget loop protects the summary message`
   - 5-second test timeout.
   - Classification: timing-sensitive product test failure.

6. `src/lib/compression.test.ts > respects maxTokens budget`
   - 5-second test timeout.
   - Classification: timing-sensitive product test failure.

Gateway product source and tests were not modified to obtain a green count.

## 8. Ollama-Only Acceptance Results

The final runtime provider scope is Ollama only.

| Acceptance condition | Result |
|---|---|
| Default provider is Ollama | Pass |
| `build_pipeline()` constructs only Ollama | Pass |
| GatewayManager is not imported or constructed | Pass |
| Gateway credentials are not required | Pass |
| Gateway Node dependencies are not required | Pass |
| Gateway submodule availability is not required | Pass |
| Gateway port conflict is isolated | Pass |
| Ollama failure does not fallback | Pass |
| OpenAI/Anthropic/Gateway cannot become active | Pass |
| Ollama uses external policy and guarded transport | Pass |

The configuration loader rejects `anthropic`, `openai`, and `gateway` as active
provider values. The default YAML contains only Ollama configuration.

Provider source implementations remain in the repository but are deferred.

## 9. Live Ollama Smoke Test

Live Ollama was unavailable:

- `http://127.0.0.1:11434/api/tags` returned connection refused.

No live model name or inference result is claimed.

Deterministic Ollama tests passed:

- Ollama/factory/config focused suite: 47 passed.
- Full Python suite: 278 passed, 6 skipped.

## 10. Security Controls Preserved

Preserved controls include:

- Ollama-only active provider selection.
- No implicit remote fallback.
- `ExternalDataPolicyEngine` enforcement.
- `ExecutionTrustPolicy` enforcement.
- `GuardedHTTPTransport`.
- `outbound_request()` authorization.
- `ExecutionLocation.UNKNOWN` for unknown Gateway upstream routing.
- No persistent Gateway master key.
- Managed Gateway lifecycle remains deferred.
- Gateway cannot be activated by configuration in this release.

Gateway lifecycle readiness would not authorize Gateway inference. Upstream
provider provenance remains unresolved.

## 11. Exact Changed-File List and Rationale

- `README.md`
  - Documents Ollama-only runtime support and deferred providers.

- `config/config.yaml`
  - Removes Anthropic, OpenAI, and Gateway active configuration.

- `config/loader.py`
  - Rejects every active provider except Ollama.
  - Preserves exact Ollama loopback policy.

- `bootstrap/factory.py`
  - Removes Anthropic, OpenAI, and Gateway construction branches.
  - Keeps Ollama-only runtime imports.
  - Corrects import ordering.

- `integrations/gateway_manager.py`
  - Adds full generated-JavaScript build manifest validation.
  - Rejects modified, missing, extra, and ignored build output.

- `tests/test_factory.py`
  - Adds Ollama-only/no-Gateway construction coverage.
  - Adds unsupported-provider rejection coverage.

- `tests/test_config_loader.py`
  - Updates provider mode tests for Ollama-only scope.
  - Rejects deferred provider modes.

- `tests/test_gateway_integration.py`
  - Adds clean build, sibling-tamper, extra-output, missing-output,
    rebuild, and ignored-artifact regression coverage.

No provider implementation was deleted.

## 12. Clean-Clone / Isolated Worktree Results

An isolated worktree was created from the final HEAD and root/submodule
Gitlink consistency was verified:

- Root Gitlink: `573b802a2ae48541492ab508c3ba51c70ef3059d`
- Submodule HEAD: `573b802a2ae48541492ab508c3ba51c70ef3059d`

Clean-worktree validation:

- Full Python suite: 278 passed, 6 skipped.
- Ollama/config/factory focused suite: 47 passed.
- Python `compileall`: passed.
- Ollama startup did not require Gateway installation or credentials.

Live Ollama inference was not available.

## 13. Final Provider Scope Decision

Selected outcome:

`READY — OLLAMA ONLY`

Gateway acceptance remains unresolved due to upstream provenance and current
Gateway product test failures. The bounded Gateway repair attempt stops here.

The immediate Ghost0 runtime supports Ollama only. Anthropic, OpenAI, and
Gateway remain source-deferred components and are not selectable or started by
the active runtime.

## 14. Remaining Blockers

| Severity | Blocker | Impact |
|---|---|---|
| Medium | Live Ollama daemon unavailable | Live inference is not claimed |
| Medium | Gateway upstream provenance unresolved | Gateway cloud inference remains blocked |
| Medium | 6 Gateway product test failures | Gateway optional integration is not accepted |

## 15. Final Git and Submodule State

- Root branch: `main`
- Final active HEAD:
  `5fdfaf6477624fc9d666a070e5a987e74b0b0741`
- `origin/main` matches HEAD.
- Root Gitlink:
  `573b802a2ae48541492ab508c3ba51c70ef3059d`
- Submodule HEAD:
  `573b802a2ae48541492ab508c3ba51c70ef3059d`
- Active root working tree contains the documented Ollama-only stabilization
  changes.
- No commit or push was created.
