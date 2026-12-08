# agent-vet-action

[![CI](https://github.com/lostxiaoq/agent-vet-action/actions/workflows/ci.yml/badge.svg)](https://github.com/lostxiaoq/agent-vet-action/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**One-step zero-dependency GitHub Action for AI coding agent hygiene & security.**

`agent-vet-action` runs the complete `lostxiaoq` zero-dependency AI Agent DevTools Suite in a single CI step and publishes a unified **AI Agent Security & Context Scorecard** directly into `$GITHUB_STEP_SUMMARY`:

1. **[`context-doctor`](https://github.com/lostxiaoq/context-doctor)** (`v1.6.0`) — Audits `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, Cursor `.mdc` rules, startup token budgets, mirror drift (`CD013`), Trojan Source (`CD012`), plaintext secrets (`CD007`/`CD010`), `.claude/settings.json` hook RCE / wildcard permissions (`CD014`/`CD015`), `@import` root-escape / cycles (`CD016`/`CD017`), harness prompt-boundary tag breakout (`CD018`), hidden HTML comment prompt injection (`CD019`), cleartext remote `http://` MCP URLs (`CD020`), unpinned remote package runners in project MCP configs (`CD021`), Markdown/HTML image exfiltration beacons & unsafe link schemes (`CD022`), and runtime/linker injection & TLS bypass env vars (`CD023`).
2. **[`mcp-vet`](https://github.com/lostxiaoq/mcp-vet)** (`v1.6.0`) — Auto-detects `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` (plus optional `tools/list` snapshots & `mcp-tools.lock.json` rug-pull verification `MVLOCK`) to audit hardcoded secrets (`MC001`/`MC006`), unpinned `npx`/`uvx`/Docker/Podman runners, privileged containers (`MC004`), sensitive container socket/credential mounts (`MC007`), runtime/linker injection & TLS bypass env vars (`MC008`), cloud metadata IMDS SSRF & unsafe server URL schemes (`MC009`), tool poisoning, cross-tool shadowing, deceptive annotations (`MV019`), `outputSchema` compliance (`MV020`), tool/param image exfiltration beacons & unsafe links (`MV021`), and Claude/OpenAI/Gemini schema compatibility (`MC001`–`MC009`, `MV001`–`MV021`).
3. **[`skill-vet`](https://github.com/lostxiaoq/skill-vet)** (`v1.6.1`) — Scans Agent Skills (`SKILL.md`, bundled `scripts/`, & `references/`) for hidden Unicode, dangerous shell pipelines, obfuscated dynamic `exec`/`eval`, symlink/Markdown link escapes, broad `allowed-tools` grants, opaque compiled binary drops (`SV015`), prompt-boundary tag breakout (`SV016`), unpinned remote runners (`SV017`), runtime/linker injection & TLS bypass (`SV018`), Markdown image exfiltration beacons & unsafe link schemes (`SV019`), cloud metadata IMDS SSRF (`SV020`), host persistence & startup-configuration tampering (`SV021`), broken links, trigger bloat (`SV001`–`SV021`), and auto-verifies `skills.lock.json` SHA-256 integrity (`SVLOCK`).

## Quick Start

```yaml
name: AI Agent Security & Context Gate

on:
  pull_request:

jobs:
  agent-vet:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: lostxiaoq/agent-vet-action@v1
        with:
          context-max-tokens: 8000
          sarif-output: agent-vet.sarif
          fail-on-error: "true"
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: agent-vet.sarif
```

### With MCP `tools/list` Snapshot, OpenAI Strict Mode & PR Baseline Diff Gate

```yaml
- uses: lostxiaoq/agent-vet-action@v1.7.1
  with:
    path: .
    context-max-tokens: 8000
    mcp-config: .mcp.json
    mcp-tools: tools.snapshot.json
    strict-openai: "true"
    baseline-json: main-scorecard.json
    fail-on-regression: "true"
    max-token-delta: "250"
    fail-on-error: "true"
    fail-on-warning: "false"
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Repository directory to audit |
| `context-max-tokens` | `8000` | Max startup context tokens (`0` disables budget gate) |
| `mcp-config` | _(auto-detect)_ | Path to `.mcp.json` / `.cursor/mcp.json` / `.vscode/mcp.json` |
| `mcp-tools` | `""` | Optional saved MCP `tools/list` JSON snapshot |
| `mcp-tools-lock` | _(auto-detect)_ | Optional path to `mcp-tools.lock.json` for SHA-256 rug-pull verification (`MVLOCK`) |
| `strict-openai` | `"false"` | Enable OpenAI Structured Outputs (`MV015`) strict check |
| `skills-path` | `""` | Optional custom directory for Agent Skills (defaults to `path`) |
| `skills-lock` | _(auto-detect)_ | Optional path to `skills.lock.json` for SHA-256 supply-chain verification |
| `fail-on-error` | `"true"` | Fail workflow on any ERROR finding or token budget overrun |
| `fail-on-warning` | `"false"` | Fail workflow on WARNING findings |
| `min-grade` | `""` | Optional minimum required letter grade (`A`, `B`, `C`, or `D`) across all active graded checks |
| `baseline-json` | `""` | Optional previous `agent-vet.json` scorecard for PR regression diffing |
| `fail-on-regression` | `"false"` | Fail workflow if errors increase, status/grade drops, or tokens exceed `max-token-delta` |
| `max-token-delta` | `""` | Maximum allowed total token increase vs `baseline-json` (`0` = zero growth) |
| `sarif-output` | `""` | Optional path to write a unified multi-run SARIF 2.1.0 file for GitHub Code Scanning |
| `json-output` | `""` | Optional path to write the unified JSON scorecard |
| `markdown-output` | `""` | Optional path to write the unified Markdown scorecard (e.g. for PR comment bots) |
| `badge-output` | `""` | Optional path to write a unified suite health badge (`.svg` or shields.io `.json`) |
| `ignore-rules` | `""` | Optional comma- or space-separated rule codes to suppress across the suite (e.g. `CD006,SV017`) |
| `annotations` | `"true"` | Emit native GitHub Actions `::error`/`::warning` inline PR annotations |
| `context-doctor-ref` | `v1.6.0` | Pinned git ref of `lostxiaoq/context-doctor` |
| `mcp-vet-ref` | `v1.6.0` | Pinned git ref of `lostxiaoq/mcp-vet` |
| `skill-vet-ref` | `v1.6.1` | Pinned git ref of `lostxiaoq/skill-vet` |

## Outputs

| Output | Example | Description |
|---|---|---|
| `overall-status` | `pass` / `warn` / `fail` | Combined status across all executed tools |
| `context-grade` | `A` | Grade from `context-doctor` |
| `context-tokens` | `1850` | Measured startup context tokens |
| `mcp-status` | `pass` / `skipped` | Combined status from `mcp-vet` |
| `mcp-lock-status` | `pass` / `fail` / `skipped` | SHA-256 tool lockfile verification status from `mcp-vet verify` |
| `skills-grade` | `A` / `-` | Grade from `skill-vet` (`-` if no `SKILL.md` found) |
| `lock-status` | `pass` / `fail` / `skipped` | SHA-256 lockfile verification status from `skill-vet verify` |
| `total-errors` | `0` | Combined ERROR findings across all tools |
| `total-warnings` | `0` | Combined WARNING findings across all tools |
| `regression-status` | `clean` / `regressed` / `skipped` | PR baseline regression gate verdict vs `baseline-json` |
| `token-delta` | `0` / `+120` / `-45` | Signed total token change vs `baseline-json` |
| `min-grade-status` | `pass` / `fail` / `skipped` | Minimum letter grade gate verdict when `min-grade` is configured |

## License

MIT — see [LICENSE](LICENSE).
