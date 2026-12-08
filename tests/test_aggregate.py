from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import aggregate as agg  # noqa: E402


def test_parse_reports_and_render_unified_markdown() -> None:
    ctx_res, exceeded, note = agg.parse_context_report(
        {
            "summary": {
                "total_startup_tokens": 1850,
                "grade": "A",
                "health_score": 96,
            },
            "diagnostics": [],
        },
        max_tokens=8000,
    )
    assert ctx_res.status == "pass"
    assert exceeded is False
    assert note == ""

    mcp_audit = agg.parse_mcp_audit_report(
        {
            "ok": True,
            "serverCount": 1,
            "activeServerCount": 1,
            "totalEstimatedTokens": 0,
            "configFindings": [],
            "toolFindings": [],
        }
    )
    assert mcp_audit.status == "pass"

    mcp_tools = agg.parse_mcp_tools_report(
        {
            "grade": "A",
            "score": 100,
            "toolCount": 2,
            "totalEstimatedTokens": 320,
            "findings": [],
        }
    )
    assert mcp_tools.status == "pass"

    sk_res = agg.parse_skill_report(
        {
            "summary": {
                "skill_count": 1,
                "grade": "A",
                "health_score": 100,
                "errors": 0,
                "warnings": 0,
                "total_frontmatter_tokens": 22,
            },
            "skills": [{"name": "release-check"}],
            "findings": [],
        }
    )
    assert sk_res.status == "pass"

    card = agg.UnifiedScorecard(
        target=".",
        checks=(ctx_res, mcp_audit, mcp_tools, sk_res),
    )
    assert card.overall_status == "pass"
    md = agg.render_scorecard_markdown(card)
    assert "## AI Agent Security & Context Scorecard — ✅ PASS" in md
    assert "`context-doctor`" in md and "`mcp-vet (audit)`" in md and "`skill-vet`" in md


def test_budget_gate_and_error_severity_fail_overall_scorecard() -> None:
    ctx_res, exceeded, note = agg.parse_context_report(
        {
            "summary": {
                "total_startup_tokens": 12500,
                "grade": "C",
                "health_score": 72,
            },
            "diagnostics": [
                {"code": "CD014", "severity": "error", "message": "Dangerous SessionStart hook"}
            ],
        },
        max_tokens=8000,
    )
    assert exceeded is True
    assert "12,500" in note
    assert ctx_res.status == "fail"

    sk_empty = agg.parse_skill_report({"summary": {"skill_count": 0}, "skills": [], "findings": []})
    assert sk_empty.status == "skipped"

    card = agg.UnifiedScorecard(
        target=".",
        checks=(ctx_res, sk_empty),
        budget_exceeded=exceeded,
        budget_note=note,
    )
    assert card.overall_status == "fail"
    assert card.total_errors == 1
    md = agg.render_scorecard_markdown(card)
    assert "❌ FAIL" in md and "Budget Gate Failed" in md and "CD014" in md


def test_cli_writes_github_summary_and_outputs_and_enforces_gates(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    sample = tmp_path / "repo"
    sample.mkdir()
    (sample / ".mcp.json").write_text('{"mcpServers":{}}', encoding="utf-8")

    def _fake_run(cmd: list[str]) -> dict:
        if cmd[0] == "context-doctor":
            return {
                "summary": {
                    "total_startup_tokens": 900,
                    "grade": "A",
                    "health_score": 100,
                },
                "diagnostics": [],
            }
        if cmd[0] == "skill-vet":
            return {
                "summary": {
                    "skill_count": 1,
                    "grade": "B",
                    "health_score": 88,
                    "errors": 0,
                    "warnings": 1,
                    "total_frontmatter_tokens": 40,
                },
                "skills": [{"name": "demo"}],
                "findings": [
                    {"code": "SV007", "severity": "warning", "message": "Terse description"}
                ],
            }
        return {
            "ok": True,
            "serverCount": 1,
            "activeServerCount": 1,
            "totalEstimatedTokens": 0,
            "configFindings": [],
            "toolFindings": [],
        }

    monkeypatch.setattr(agg, "_run_json_cmd", _fake_run)
    summary_file = tmp_path / "summary.md"
    output_file = tmp_path / "gh_output.txt"

    # Warnings allowed when only --fail-on-error is set
    rc = agg.main(
        [
            "--path",
            str(sample),
            "--fail-on-error",
            "--format",
            "json",
            "--summary-file",
            str(summary_file),
            "--output-file",
            str(output_file),
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["overall_status"] == "warn"
    assert payload["total_warnings"] == 1
    assert "AI Agent Security & Context Scorecard" in summary_file.read_text(encoding="utf-8")
    out_txt = output_file.read_text(encoding="utf-8")
    assert "overall-status=warn" in out_txt
    assert "context-grade=A" in out_txt
    assert "skills-grade=B" in out_txt

    # --fail-on-warning exits 1 on warnings
    rc_warn = agg.main(
        [
            "--path",
            str(sample),
            "--fail-on-warning",
            "--summary-file",
            "",
            "--output-file",
            "",
        ]
    )
    assert rc_warn == 1
    capsys.readouterr()


def test_unified_sarif_export_includes_multi_tool_runs_and_locations(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    sample = tmp_path / "repo"
    sample.mkdir()
    (sample / ".mcp.json").write_text('{"mcpServers":{}}', encoding="utf-8")

    def _fake_run(cmd: list[str]) -> dict:
        if cmd[0] == "context-doctor":
            return {
                "summary": {"total_startup_tokens": 500, "grade": "C", "health_score": 75},
                "diagnostics": [
                    {
                        "code": "CD014",
                        "severity": "error",
                        "title": "High-risk shell hook",
                        "message": "Dangerous SessionStart hook",
                        "suggestion": "Remove curl | bash",
                        "path": ".claude/settings.json",
                    }
                ],
            }
        if cmd[0] == "skill-vet":
            return {
                "summary": {
                    "skill_count": 1,
                    "grade": "B",
                    "health_score": 88,
                    "errors": 0,
                    "warnings": 1,
                    "total_frontmatter_tokens": 30,
                },
                "skills": [{"name": "demo"}],
                "findings": [
                    {
                        "code": "SV007",
                        "severity": "warning",
                        "title": "Terse description",
                        "message": "Description too short",
                        "suggestion": "Expand description",
                        "path": "skills/demo/SKILL.md",
                        "line": 3,
                    }
                ],
            }
        return {
            "source": ".mcp.json",
            "ok": False,
            "serverCount": 1,
            "activeServerCount": 1,
            "totalEstimatedTokens": 0,
            "configFindings": [
                {
                    "code": "MC002",
                    "severity": "warning",
                    "title": "Unpinned MCP package runner",
                    "message": "Server uses unpinned npx",
                    "suggestion": "Pin version",
                }
            ],
            "toolFindings": [],
        }

    monkeypatch.setattr(agg, "_run_json_cmd", _fake_run)
    sarif_file = tmp_path / "out" / "agent-vet.sarif"
    rc = agg.main(
        [
            "--path",
            str(sample),
            "--sarif-output",
            str(sarif_file),
            "--summary-file",
            "",
            "--output-file",
            "",
        ]
    )
    assert rc == 0
    capsys.readouterr()

    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 3
    drivers = {r["tool"]["driver"]["name"]: r for r in sarif["runs"]}
    assert drivers["context-doctor"]["results"][0]["ruleId"] == "CD014"
    assert (
        drivers["context-doctor"]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        == ".claude/settings.json"
    )
    sv_loc = drivers["skill-vet"]["results"][0]["locations"][0]["physicalLocation"]
    assert sv_loc["artifactLocation"]["uri"] == "skills/demo/SKILL.md"
    assert sv_loc["region"]["startLine"] == 3
    assert drivers["mcp-vet (audit)"]["results"][0]["ruleId"] == "MC002"


def test_skills_lockfile_auto_detection_drift_and_file_outputs(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    sample = tmp_path / "repo"
    sample.mkdir()
    (sample / "skills.lock.json").write_text('{"schema_version":1,"skills":[]}', encoding="utf-8")

    def _fake_run(cmd: list[str]) -> dict:
        if cmd[0] == "context-doctor":
            return {
                "summary": {"total_startup_tokens": 400, "grade": "A", "health_score": 100},
                "diagnostics": [],
            }
        if cmd[:2] == ["skill-vet", "check"]:
            return {
                "summary": {
                    "skill_count": 1,
                    "grade": "A",
                    "health_score": 100,
                    "errors": 0,
                    "warnings": 0,
                    "total_frontmatter_tokens": 25,
                },
                "skills": [{"name": "demo"}],
                "findings": [],
            }
        if cmd[:2] == ["skill-vet", "verify"]:
            return {
                "ok": False,
                "expected_skills": 1,
                "actual_skills": 1,
                "drift_count": 1,
                "drifts": [
                    {
                        "kind": "modified",
                        "skill": "demo",
                        "path": "skills/demo/scripts/run.py",
                        "detail": "SHA-256 mismatch",
                    }
                ],
            }
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(agg, "_run_json_cmd", _fake_run)
    out_json = tmp_path / "artifacts" / "scorecard.json"
    out_md = tmp_path / "artifacts" / "scorecard.md"
    out_sarif = tmp_path / "artifacts" / "scorecard.sarif"
    gh_out = tmp_path / "gh_output.txt"

    rc = agg.main(
        [
            "--path",
            str(sample),
            "--fail-on-error",
            "--json-output",
            str(out_json),
            "--markdown-output",
            str(out_md),
            "--sarif-output",
            str(out_sarif),
            "--summary-file",
            "",
            "--output-file",
            str(gh_out),
        ]
    )
    assert rc == 1
    capsys.readouterr()

    card = json.loads(out_json.read_text(encoding="utf-8"))
    assert card["overall_status"] == "fail"
    assert card["total_errors"] == 1
    assert any(c["tool"] == "skill-vet (lock)" and c["status"] == "fail" for c in card["checks"])

    md_text = out_md.read_text(encoding="utf-8")
    assert "`skill-vet (lock)`" in md_text and "SVLOCK" in md_text

    sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    drivers = {r["tool"]["driver"]["name"]: r for r in sarif["runs"]}
    assert drivers["skill-vet (lock)"]["results"][0]["ruleId"] == "SVLOCK"
    assert (
        drivers["skill-vet (lock)"]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        == "skills/demo/scripts/run.py"
    )

    gh_kv = gh_out.read_text(encoding="utf-8")
    assert "lock-status=fail" in gh_kv
    assert "overall-status=fail" in gh_kv


def test_baseline_diff_detects_regressions_and_enforces_gate(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    sample = tmp_path / "repo"
    sample.mkdir()
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text(
        json.dumps(
            {
                "target": str(sample),
                "overall_status": "pass",
                "checks": [
                    {
                        "tool": "context-doctor",
                        "status": "pass",
                        "grade": "A",
                        "errors": 0,
                        "warnings": 0,
                        "tokens": 1000,
                    },
                    {
                        "tool": "mcp-vet",
                        "status": "skipped",
                        "grade": "-",
                        "errors": 0,
                        "warnings": 0,
                        "tokens": 0,
                    },
                    {
                        "tool": "skill-vet",
                        "status": "pass",
                        "grade": "A",
                        "errors": 0,
                        "warnings": 0,
                        "tokens": 40,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )

    def _fake_run(cmd: list[str]) -> dict:
        if cmd[0] == "context-doctor":
            return {
                "summary": {"total_startup_tokens": 1450, "grade": "B", "health_score": 84},
                "diagnostics": [
                    {"code": "CD004", "severity": "warning", "message": "Duplicate guidance"}
                ],
            }
        return {
            "summary": {
                "skill_count": 1,
                "grade": "A",
                "health_score": 100,
                "errors": 0,
                "warnings": 0,
                "total_frontmatter_tokens": 40,
            },
            "skills": [{"name": "demo"}],
            "findings": [],
        }

    monkeypatch.setattr(agg, "_run_json_cmd", _fake_run)
    out_json = tmp_path / "diff.json"
    out_md = tmp_path / "diff.md"
    gh_out = tmp_path / "gh_out.txt"

    rc = agg.main(
        [
            "--path",
            str(sample),
            "--baseline-json",
            str(baseline_file),
            "--max-token-delta",
            "200",
            "--fail-on-regression",
            "--json-output",
            str(out_json),
            "--markdown-output",
            str(out_md),
            "--summary-file",
            "",
            "--output-file",
            str(gh_out),
        ]
    )
    assert rc == 1
    capsys.readouterr()

    payload = json.loads(out_json.read_text(encoding="utf-8"))
    assert payload["diff"]["status"] == "regressed"
    assert payload["diff"]["token_delta"] == 450
    assert any("grade dropped (A → B)" in r for r in payload["diff"]["regressions"])
    assert any("max-token-delta" in r for r in payload["diff"]["regressions"])

    md = out_md.read_text(encoding="utf-8")
    assert "### PR Baseline Diff — ❌ REGRESSION" in md
    assert "+450" in md

    gh_kv = gh_out.read_text(encoding="utf-8")
    assert "regression-status=regressed" in gh_kv
    assert "token-delta=450" in gh_kv


def test_baseline_diff_clean_and_invalid_baseline_exits_2(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    sample = tmp_path / "repo"
    sample.mkdir()

    def _fake_run(cmd: list[str]) -> dict:
        if cmd[0] == "context-doctor":
            return {
                "summary": {"total_startup_tokens": 800, "grade": "A", "health_score": 100},
                "diagnostics": [],
            }
        return {"summary": {"skill_count": 0}, "skills": [], "findings": []}

    monkeypatch.setattr(agg, "_run_json_cmd", _fake_run)
    clean_baseline = tmp_path / "clean_baseline.json"
    clean_baseline.write_text(
        json.dumps(
            {
                "target": str(sample),
                "checks": [
                    {
                        "tool": "context-doctor",
                        "status": "pass",
                        "grade": "A",
                        "errors": 0,
                        "warnings": 0,
                        "tokens": 900,
                    },
                    {
                        "tool": "mcp-vet",
                        "status": "skipped",
                        "grade": "-",
                        "errors": 0,
                        "warnings": 0,
                        "tokens": 0,
                    },
                    {
                        "tool": "skill-vet",
                        "status": "skipped",
                        "grade": "-",
                        "errors": 0,
                        "warnings": 0,
                        "tokens": 0,
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    gh_out = tmp_path / "gh_clean.txt"
    rc_clean = agg.main(
        [
            "--path",
            str(sample),
            "--baseline-json",
            str(clean_baseline),
            "--max-token-delta",
            "0",
            "--fail-on-regression",
            "--summary-file",
            "",
            "--output-file",
            str(gh_out),
        ]
    )
    assert rc_clean == 0
    assert "Baseline diff [CLEAN]" in capsys.readouterr().out
    assert "regression-status=clean" in gh_out.read_text(encoding="utf-8")
    assert "token-delta=-100" in gh_out.read_text(encoding="utf-8")

    # Malformed baseline exits 2 gracefully
    bad_baseline = tmp_path / "bad.json"
    bad_baseline.write_text('{"not":"a scorecard"}', encoding="utf-8")
    rc_bad = agg.main(
        [
            "--path",
            str(sample),
            "--baseline-json",
            str(bad_baseline),
            "--summary-file",
            "",
            "--output-file",
            "",
        ]
    )
    assert rc_bad == 2
    assert "invalid baseline scorecard" in capsys.readouterr().err


def test_mcp_tools_lockfile_auto_detection_drift_and_sarif(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    sample = tmp_path / "repo"
    sample.mkdir()
    tools_snap = sample / "tools.snapshot.json"
    tools_snap.write_text('{"tools":[]}', encoding="utf-8")
    (sample / "mcp-tools.lock.json").write_text(
        '{"schemaVersion":1,"serverSha256":"abc","tools":[]}', encoding="utf-8"
    )

    def _fake_run(cmd: list[str]) -> dict:
        if cmd[0] == "context-doctor":
            return {
                "summary": {"total_startup_tokens": 500, "grade": "A", "health_score": 100},
                "diagnostics": [],
            }
        if cmd[0] == "skill-vet":
            return {"summary": {"skill_count": 0}, "skills": [], "findings": []}
        if cmd[:2] == ["mcp-vet", "check"]:
            return {
                "grade": "A",
                "score": 100,
                "toolCount": 1,
                "totalEstimatedTokens": 120,
                "findings": [],
            }
        if cmd[:2] == ["mcp-vet", "verify"]:
            return {
                "ok": False,
                "source": str(tools_snap),
                "lockfile": "mcp-tools.lock.json",
                "expectedTools": 1,
                "actualTools": 1,
                "drifts": [
                    {
                        "kind": "modified",
                        "tool": "search_docs",
                        "detail": "Potential rug-pull: description digest changed",
                    }
                ],
            }
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(agg, "_run_json_cmd", _fake_run)
    out_sarif = tmp_path / "mcp-lock.sarif"
    gh_out = tmp_path / "gh_mcp_lock.txt"

    rc = agg.main(
        [
            "--path",
            str(sample),
            "--mcp-tools",
            str(tools_snap),
            "--fail-on-error",
            "--sarif-output",
            str(out_sarif),
            "--summary-file",
            "",
            "--output-file",
            str(gh_out),
        ]
    )
    assert rc == 1
    capsys.readouterr()

    sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
    drivers = {r["tool"]["driver"]["name"]: r for r in sarif["runs"]}
    assert drivers["mcp-vet (lock)"]["results"][0]["ruleId"] == "MVLOCK"
    assert (
        drivers["mcp-vet (lock)"]["results"][0]["locations"][0]["physicalLocation"][
            "artifactLocation"
        ]["uri"]
        == "mcp-tools.lock.json"
    )
    gh_kv = gh_out.read_text(encoding="utf-8")
    assert "mcp-lock-status=fail" in gh_kv
    assert "mcp-status=fail" in gh_kv
    assert "overall-status=fail" in gh_kv

