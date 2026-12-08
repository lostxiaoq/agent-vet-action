# Changelog

## [1.5.0] - 2026-12-08

### Added
- **Native GitHub Actions Inline PR Annotations (`annotations: "true"` / `--github-annotations`)**: Emits escaped `::error` and `::warning` workflow commands with safe repo-relative `file=` and `line=` locations directly on PR diffs (capped at 25 with a `::notice::` summary), giving immediate inline feedback even without GitHub Code Scanning.
- **Unified Suite-Wide Rule Suppression (`ignore-rules` / `--ignore-rules`)**: Suppresses comma/whitespace-separated rule codes (e.g. `CD006,MC002,SV017`) uniformly across all 6 checks while deterministically recomputing counts, statuses, SARIF, and annotations.

### Changed
- Upgraded default suite tool pins to **`v1.4.0`** across `context-doctor` (`CD018` prompt-boundary breakout & `CD019` hidden HTML comment injection), `mcp-vet` (`MV019` deceptive/contradictory annotations, `MC007` sensitive container socket/credential mounts, & `MV016` boundary tags), and `skill-vet` (`SV016` boundary breakout, `SV017` unpinned remote runners, & bundled `references/` security scanning).

## [1.4.0] - 2026-12-07

### Added
- **Automatic MCP Tool SHA-256 Rug-Pull Gate (`mcp-tools-lock` / `mcp-lock-status` / `MVLOCK`)**: Auto-detects `mcp-tools.lock.json` alongside `mcp-tools` (or in `path`) and runs `mcp-vet verify`, surfacing `MVLOCK` drifts in the unified Markdown/JSON scorecard, GitHub outputs (`mcp-lock-status`), and 6-Run SARIF 2.1.0 output.

### Changed
- Upgraded default suite tool pins to **`v1.3.0`** across `context-doctor` (`CD016`/`CD017` `@import` root-escape & cycle audits), `mcp-vet` (`MC006` URL/CLI-arg secret audit + redacted targets + `verify` SARIF), and `skill-vet` (`SV015` opaque compiled binary drop audit).
- Added `examples/sample-repo/mcp-tools.lock.json` and upgraded live `action-e2e` CI to verify all 6 checks and 6-Run SARIF 2.1.0.

## [1.3.0] - 2026-12-07

### Added
- **Unified PR Baseline Regression Gate (`baseline-json`, `fail-on-regression`, `max-token-delta`)**: Compare the current unified scorecard against a saved baseline `agent-vet.json` (e.g. from `main`) to catch new errors, status/grade drops, or token budget creep in pull requests.
- **New Outputs**: `regression-status` (`clean` / `regressed` / `skipped`) and `token-delta`, plus a `### PR Baseline Diff` Markdown table in `$GITHUB_STEP_SUMMARY` and structured `diff` object in `json-output`.
- **Graceful Baseline Validation**: Exits with code `2` and a clear stderr error message when `baseline-json` is unreadable or malformed.

### Changed
- Upgraded default suite tool pins to **`v1.2.0`** across `context-doctor`, `mcp-vet` (adding Docker/Podman `MC002`/`MC004` container security audits), and `skill-vet`.
- Updated `examples/sample-repo/.mcp.json` and `action-e2e` CI to exercise pinned Docker MCP auditing and live PR baseline self-diff verification.

## [1.2.0] - 2026-12-07

### Added
- Automatic `skills.lock.json` SHA-256 supply-chain verification (`skills-lock` input, `lock-status` output, and `SVLOCK` SARIF run).
- Machine-readable `json-output` and PR-ready `markdown-output` artifact writers.

## [1.1.0] - 2026-12-07

### Added
- **Unified Multi-Run SARIF 2.1.0 Export (`sarif-output` / `--sarif-output`)**: Combines findings from `context-doctor`, `mcp-vet` (`audit` & `check`), and `skill-vet` into a single valid SARIF 2.1.0 file preserving rule IDs, severities, file URIs, and line numbers for one-step `github/codeql-action/upload-sarif@v3` Code Scanning integration.

## [1.0.0] - 2026-12-07

### Added
- Initial release of `lostxiaoq/agent-vet-action`, a composite GitHub Action orchestrating `context-doctor` (`v1.1.0`), `mcp-vet` (`v1.0.0`), and `skill-vet` (`v1.0.0`) with zero external Python runtime dependencies.
- Automatic detection of `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` configs and `SKILL.md` directories.
- Unified `$GITHUB_STEP_SUMMARY` Markdown scorecard, structured step outputs (`overall-status`, `context-grade`, `context-tokens`, `mcp-status`, `skills-grade`, `total-errors`, `total-warnings`), and configurable `--fail-on-error` / `--fail-on-warning` gates.
- End-to-end self-testing CI workflow (`unit-tests` + live `action-e2e` job on `examples/sample-repo`).
