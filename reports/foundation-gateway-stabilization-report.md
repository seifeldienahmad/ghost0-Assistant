# Ghost0 Foundation & Gateway Stabilization Report

## 1. Initial Repository and Submodule State

- Root branch: `main`
- Initial HEAD: `18c6da226637ac793e0ba3f6251d5770f85c0718`
- Root tracking branch: `origin/main`
- Initial root working tree: clean
- Root Gitlink:
  `160000 commit 573b802a2ae48541492ab508c3ba51c70ef3059d`
- Submodule HEAD:
  `573b802a2ae48541492ab508c3ba51c70ef3059d`
- Submodule status:
  `v1.11.0-56-g573b802`
- Submodule remotes:
  - `origin`: `SeifEldienAhmad/app-free-llm-gateway`
  - `upstream`: `nbhson/app-free-llm-gateway`
- Submodule working tree: clean after strict dependency installation

The root and submodule baseline were consistent. No reset, checkout,
submodule update, commit, or history operation was used to reconcile them.

## 2. Existing Changes Preserved

No user changes existed in the root working tree at inspection. The earlier
Foundation and Gateway v2 report files remained in the repository. This task
did not rewrite or remove either report.

The submodule was not modified by source edits. Gateway dependency installation
created only ignored dependency/build output.

## 3. Verified Current Architecture

`config/config.yaml` selects `ollama` as the active provider.
`build_pipeline()` selects:

- Ollama when `active=ollama`
- Anthropic only when explicitly active
- OpenAI only when explicitly active
- Gateway only when explicitly active

Ollama construction does not reference or instantiate `GatewayManager`.
Gateway configuration may exist in the YAML file without starting Gateway.

Ollama requests continue through:

- `ExternalDataPolicyEngine`
- `ExecutionTrustPolicy`
- `GuardedHTTPTransport`
- `outbound_request()`

Ollama connection failures return Ollama-specific connection or HTTP errors.
They do not start Gateway or change the provider selection.

## 4. Ollama-Default Acceptance Results

| Acceptance condition | Result | Evidence |
|---|---|---|
| Default provider is Ollama | Pass | `config/config.yaml` and loader tests |
| Ollama pipeline does not construct GatewayManager | Pass | `test_ollama_factory_never_constructs_gateway` |
| Gateway config does not start Gateway during Ollama startup | Pass | Ollama factory test |
| Gateway credentials not required | Pass | Ollama provider and factory tests |
| Gateway port conflict does not affect Ollama | Pass by separation | Ollama branch never invokes Gateway lifecycle |
| Missing Gateway submodule does not affect Ollama | Pass by separation | Ollama branch never validates submodule |
| Ollama failure does not fallback remotely | Pass | Factory test and Ollama provider error handling |

The Ollama-only path was also exercised in the isolated worktree:

- 15 Ollama/factory tests passed.
- 97 Gateway/config/factory tests passed.

No live Ollama daemon was required for deterministic acceptance tests.

## 5. Gateway Lifecycle Fixes

### Submodule commit and working-tree integrity

`GatewayManager.EXPECTED_COMMIT` was changed from the stale Gateway commit to:

`573b802a2ae48541492ab508c3ba51c70ef3059d`

Before build/start, the manager now:

- Verifies the submodule HEAD exactly.
- Runs `git status --porcelain=v1 --untracked-files=no`.
- Rejects tracked modifications and staged changes.
- Checks explicitly relevant untracked source/build paths.
- Leaves harmless ignored/generated files untouched.

Added tests prove tracked modifications and relevant untracked source are
rejected.

### Bootstrap exception safety

For active Gateway mode, `build_pipeline()` now closes the started manager if:

- Gateway provider construction fails.
- Prompt loader construction fails.
- Prompt builder construction fails.
- Evidence/research construction fails.
- Pipeline construction fails.

Cleanup failures are logged without replacing the original initialization
exception.

The successful Gateway provider owns the manager through the provider/Pipeline
close path. `Pipeline.close()` reaches `GatewayProvider.close()`, which closes
the manager exactly once.

### Loopback endpoint contract

Gateway configuration now requires:

- Scheme: `http`
- Exact hostname: `127.0.0.1`
- Optional path: empty or `/v1`
- Optional URL port: must match `providers.gateway.port`
- No userinfo, query, fragment, suffix hostname, or alternate address family

`GatewayManager` continues to bind and health-check
`127.0.0.1:<port>`, matching the exact accepted configuration.

### Persistent master-key removal

Reference search showed `_update_ghost_env()` had no runtime caller. The
function was removed because it persisted the Gateway master key into Ghost0
`.env`.

Obsolete persistent-key tests were removed. Runtime credential tests now cover:

- Runtime master-key generation.
- Runtime encryption-key generation.
- Authentication before readiness.
- Diagnostics redaction.
- Credential cleanup.

No master key is written to `.env` by the current implementation.

## 6. Gateway Upstream Provenance Status

Gateway chat remains blocked for real model processing because
`GatewayProvider._trust_metadata()` remains `ExecutionLocation.UNKNOWN`.

The Gateway implementation may:

- Pin a provider with `x-router`.
- Select providers for an alias or `auto`.
- Re-rank providers.
- Fall back across provider tiers.

Ghost0 does not possess a protocol attesting the final upstream provider.
The guarded HTTP transport stops at the local loopback request and cannot
enforce or observe Gateway's upstream route.

Therefore:

- No remote bypass was added.
- No remote fallback was enabled.
- `FALLBACK_TIERS` remains `[['none']]`.
- External data permission remains false by default.
- Unknown-upstream requests remain denied by execution-trust policy.

Provider attestation is documented as a separate future design requirement.

## 7. Security Decisions Preserved

The implementation preserves:

- Fail-closed classification and execution trust.
- Exact loopback Gateway endpoint validation.
- Runtime-generated credentials.
- No credential persistence.
- Process ownership tied to `subprocess.Popen`.
- No unrelated process reuse or termination.
- No secret-bearing diagnostic output.
- No fallback from Ollama to Gateway or remote providers.

## 8. Changed Files and Rationale

- `integrations/gateway_manager.py`
  - Updated approved submodule commit.
  - Added tracked and relevant untracked worktree validation.
  - Removed obsolete persistent `.env` master-key writer.
  - Preserved runtime state, authentication, and shutdown behavior.

- `bootstrap/factory.py`
  - Added exception-safe Gateway cleanup after `manager.start()`.
  - Preserved successful Pipeline manager ownership.

- `config/loader.py`
  - Restricted managed Gateway endpoint to exact `127.0.0.1`.

- `tests/test_factory.py`
  - Added Ollama/no-Gateway construction coverage.
  - Added bootstrap cleanup-on-failure coverage.

- `tests/test_gateway_integration.py`
  - Updated commit-pin coverage.
  - Added tracked/untracked submodule integrity tests.
  - Removed obsolete persistent-key test.

- `tests/test_config_loader.py`
  - Added `localhost` and IPv6 Gateway rejection cases.

No production Gateway source was modified.

## 9. Test Results

### Active worktree Python

| Command | Result |
|---|---|
| Full `pytest -q` | 273 passed, 0 failed, 6 skipped |
| Ollama/factory/Gateway focused suite | 97 passed |
| Ollama/factory clean-worktree suite | 15 passed |
| Python `compileall` | Passed |
| Changed-file formatting check | 6 files already formatted |

### Gateway dependency, build, and typecheck

| Command | Result |
|---|---|
| `npm ci --no-audit --no-fund --strict-allow-scripts=true` | Passed, 482 packages installed |
| `npm run typecheck` | Passed |
| `npm run build:gateway` | Passed |
| `npm test` active worktree | 402 passed, 5 failed |

### Gateway test classifications

| Failure | Classification | Evidence |
|---|---|---|
| Usage page expects `fetchSync` | Product test/source mismatch | Source currently uses `useUsageData` |
| Usage page expects `hasCache` | Product test/source mismatch | Source currently uses `useUsageData` |
| i18n page expects `useLang` | Product test/source mismatch | Assertion searches another source shape |
| Health test expects version `1.11.3` | Product test/version mismatch | Pinned package is 1.12.0 |
| Compression budget loop exceeds 5 seconds | Timing/performance | Reproduced as 6.3-second timeout in targeted rerun |

No Gateway source or test was changed to hide or suppress these failures.

## 10. Clean-Clone / Isolated Worktree Results

An isolated Git worktree was created at the same pinned commit. It was not
applied to the active repository.

The stabilization changes were applied only inside the worktree.
The submodule was recursively initialized and matched:

- Root Gitlink: `573b802a2ae48541492ab508c3ba51c70ef3059d`
- Submodule HEAD: `573b802a2ae48541492ab508c3ba51c70ef3059d`

Clean-worktree validation:

- 97 Gateway/config/factory tests passed.
- 15 Ollama/factory tests passed.
- `npm ci` passed.
- Gateway typecheck passed.
- Gateway build passed.
- Gateway tests: 401 passed, 6 failed.
- Targeted compression rerun: 23 passed, 1 failed by 5-second timeout.

The isolated worktree was removed after validation.

## 11. Remaining Blockers

| Severity | Blocker | Impact | Blocks final decision? |
|---|---|---|---|
| Medium | Gateway stale source assertions | Package test suite is not green | No, for Ollama default operation |
| Medium | Gateway compression timeout | A product test exceeds 5 seconds | No, for Ollama default operation |
| Medium | Gateway upstream provenance absent | Real Gateway cloud inference remains unsafe | Yes, while Gateway processing is claimed |
| Low | Clean-clone Gateway test suite is not green | Reproducible Gateway acceptance is incomplete | Conditional only |

## 12. Final Git and Submodule State

- Root branch: `main`
- Root HEAD:
  `18c6da226637ac793e0ba3f6251d5770f85c0718`
- Root Gitlink:
  `573b802a2ae48541492ab508c3ba51c70ef3059d`
- Submodule HEAD:
  `573b802a2ae48541492ab508c3ba51c70ef3059d`
- Submodule working tree: clean
- Root working tree: six stabilization files modified
- No commit or push was created.

## 13. Readiness Decision

`CONDITIONALLY_READY`

Ollama default operation is verified independently of Gateway installation,
startup, credentials, ports, and submodule availability.

Gateway remains optional and disabled for real inference while upstream
provenance is unknown. The remaining Gateway test mismatches and compression
timing failures are isolated to the independent product and do not affect the
verified Ollama default path.
