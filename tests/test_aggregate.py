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
