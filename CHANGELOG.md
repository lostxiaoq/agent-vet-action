# Changelog

## [1.1.0] - 2026-12-07

### Added
- **Unified Multi-Run SARIF 2.1.0 Export (`sarif-output` / `--sarif-output`)**: Combines findings from `context-doctor`, `mcp-vet` (`audit` & `check`), and `skill-vet` into a single valid SARIF 2.1.0 file preserving rule IDs, severities, file URIs, and line numbers for one-step `github/codeql-action/upload-sarif@v3` Code Scanning integration.

## [1.0.0] - 2026-12-07

### Added
- Initial release of `lostxiaoq/agent-vet-action`, a composite GitHub Action orchestrating `context-doctor` (`v1.1.0`), `mcp-vet` (`v1.0.0`), and `skill-vet` (`v1.0.0`) with zero external Python runtime dependencies.
- Automatic detection of `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` configs and `SKILL.md` directories.
- Unified `$GITHUB_STEP_SUMMARY` Markdown scorecard, structured step outputs (`overall-status`, `context-grade`, `context-tokens`, `mcp-status`, `skills-grade`, `total-errors`, `total-warnings`), and configurable `--fail-on-error` / `--fail-on-warning` gates.
- End-to-end self-testing CI workflow (`unit-tests` + live `action-e2e` job on `examples/sample-repo`).
