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


def test_github_annotations_escaping_paths_and_cap() -> None:
    card = agg.UnifiedScorecard(
        target="/repo",
        checks=(
            agg.CheckResult(
                tool="context-doctor",
                status="fail",
                grade="F",
                headline="2 error(s)",
                errors=2,
                findings=(
                    agg.UnifiedFinding(
                        code="CD018",
                        severity="error",
                        title="Boundary tag: breakout, 100%",
                        message="Found </system-reminder>\nFix immediately (100%).",
                        path="CLAUDE.md",
                        line=12,
                    ),
                    agg.UnifiedFinding(
                        code="CD012",
                        severity="error",
                        title="Hidden Unicode",
                        message="Invisible char in global file",
                        path="~/.claude/CLAUDE.md",
                        line=3,
                    ),
                ),
            ),
            agg.CheckResult(
                tool="skill-vet",
                status="warn",
                grade="B",
                headline="1 warning(s)",
                warnings=1,
                findings=(
                    agg.UnifiedFinding(
                        code="SV017",
                        severity="warning",
                        title="Unpinned remote runner",
                        message="Unpinned npx package",
                        path="skills/demo/SKILL.md",
                        line=9,
                    ),
                ),
            ),
        ),
    )

    lines = agg.render_github_annotations(card, max_annotations=2)
    assert len(lines) == 3  # 2 annotations + 1 truncation notice
    assert lines[0].startswith(
        "::error file=CLAUDE.md,line=12,"
        "title=context-doctor [CD018] Boundary tag%3A breakout%2C 100%25::"
    )
    assert "%0A" in lines[0] and "100%25" in lines[0]
    # Unsafe home path must NOT be emitted as file=
    assert lines[1].startswith("::error title=context-doctor [CD012] Hidden Unicode::")
    assert "file=" not in lines[1]
    assert lines[2].startswith("::notice::")
    assert "1 additional finding" in lines[2]


def test_ignore_rules_suppresses_findings_across_tools_and_recomputes_status(
    tmp_path: Path, monkeypatch, capsys
) -> None:
    sample = tmp_path / "repo"
    sample.mkdir()
    (sample / ".mcp.json").write_text('{"mcpServers":{}}', encoding="utf-8")

    def _fake_run(cmd: list[str]) -> dict:
        if cmd[0] == "context-doctor":
            return {
                "summary": {"total_startup_tokens": 400, "grade": "C", "health_score": 70},
                "diagnostics": [
                    {
                        "code": "CD018",
                        "severity": "error",
                        "title": "Boundary tag",
                        "message": "Raw tag",
                        "path": "AGENTS.md",
                    }
                ],
            }
        if cmd[:2] == ["mcp-vet", "audit"]:
            return {
                "activeServerCount": 1,
                "configFindings": [
                    {
                        "code": "MC007",
                        "severity": "error",
                        "server": "docker_srv",
                        "title": "Sensitive mount",
                        "message": "docker.sock mount",
                    }
                ],
                "toolFindings": [],
            }
        if cmd[0] == "skill-vet":
            return {
                "summary": {"skill_count": 1, "grade": "B", "score": 88},
                "skills": [{"name": "demo", "description_tokens": 20}],
                "findings": [
                    {
                        "code": "SV017",
                        "severity": "warning",
                        "title": "Unpinned runner",
                        "message": "npx foo",
                        "path": "skills/demo/SKILL.md",
                        "line": 5,
                    }
                ],
            }
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(agg, "_run_json_cmd", _fake_run)
    sarif_out = tmp_path / "suppressed.sarif"
    gh_out = tmp_path / "gh_suppressed.txt"

    rc = agg.main(
        [
            "--path",
            str(sample),
            "--ignore-rules",
            "cd018, MC007 sv017",
            "--fail-on-error",
            "--fail-on-warning",
            "--github-annotations",
            "--sarif-output",
            str(sarif_out),
            "--summary-file",
            "",
            "--output-file",
            str(gh_out),
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    assert "::error" not in stdout
    assert "::warning" not in stdout

    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert all(len(run["results"]) == 0 for run in sarif["runs"])
    gh_kv = gh_out.read_text(encoding="utf-8")
    assert "overall-status=pass" in gh_kv
    assert "total-errors=0" in gh_kv
    assert "total-warnings=0" in gh_kv


def test_rule_counts_and_unified_badge_svg_and_json(tmp_path: Path, monkeypatch, capsys) -> None:
    pass_card = agg.UnifiedScorecard(
        target="/repo",
        checks=(
            agg.CheckResult(
                tool="context-doctor", status="pass", grade="A", headline="ok", tokens=1450
            ),
            agg.CheckResult(tool="skill-vet", status="skipped", grade="-", headline="none"),
        ),
    )
    assert pass_card.rule_counts == {}
    pass_json = json.loads(agg.render_scorecard_badge_json(pass_card))
    assert pass_json == {
        "schemaVersion": 1,
        "label": "agent vet",
        "message": "passing · 1.4k tok",
        "color": "brightgreen",
    }
    pass_svg = agg.render_scorecard_badge_svg(pass_card, label="A & B <vet>")
    assert pass_svg.startswith("<svg ")
    assert "A &amp; B &lt;vet&gt;" in pass_svg
    assert "passing · 1.4k tok" in pass_svg
    assert "#4c1" in pass_svg

    warn_card = agg.UnifiedScorecard(
        target="/repo",
        checks=(
            agg.CheckResult(
                tool="context-doctor",
                status="warn",
                grade="B",
                headline="warn",
                warnings=2,
                findings=(
                    agg.UnifiedFinding(
                        code="CD021", severity="warning", title="Unpinned", message="m1"
                    ),
                    agg.UnifiedFinding(
                        code="cd021", severity="warning", title="Unpinned", message="m2"
                    ),
                ),
            ),
        ),
    )
    assert warn_card.rule_counts == {"CD021": 2}
    warn_json = json.loads(agg.render_scorecard_badge_json(warn_card))
    assert warn_json["color"] == "yellow"
    assert warn_json["message"] == "2 warnings"

    budget_fail_card = agg.UnifiedScorecard(
        target="/repo",
        checks=(agg.CheckResult(tool="context-doctor", status="pass", grade="A", headline="ok"),),
        budget_exceeded=True,
        budget_note="over budget",
    )
    budget_json = json.loads(agg.render_scorecard_badge_json(budget_fail_card))
    assert budget_json["color"] == "red"
    assert budget_json["message"] == "budget exceeded"

    # End-to-end CLI --badge-output (.svg and .json) + rule_counts in --json-output
    sample = tmp_path / "repo"
    sample.mkdir()

    def _fake_run(cmd: list[str]) -> dict:
        if cmd[0] == "context-doctor":
            return {
                "summary": {"total_startup_tokens": 600, "grade": "C", "health_score": 70},
                "diagnostics": [
                    {
                        "code": "CD020",
                        "severity": "error",
                        "title": "Cleartext HTTP MCP",
                        "message": "http://api.example.com",
                        "path": ".mcp.json",
                    }
                ],
            }
        if cmd[0] == "skill-vet":
            return {
                "summary": {"skill_count": 1, "grade": "F", "health_score": 40, "errors": 1},
                "skills": [{"name": "demo", "description_tokens": 20}],
                "findings": [
                    {
                        "code": "SV019",
                        "severity": "error",
                        "title": "Image beacon",
                        "message": "exfil beacon",
                        "path": "skills/demo/SKILL.md",
                        "line": 7,
                    }
                ],
            }
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(agg, "_run_json_cmd", _fake_run)
    badge_svg_path = tmp_path / "out" / "badge.svg"
    badge_json_path = tmp_path / "out" / "badge.json"
    scorecard_json = tmp_path / "out" / "scorecard.json"

    rc_svg = agg.main(
        [
            "--path",
            str(sample),
            "--json-output",
            str(scorecard_json),
            "--badge-output",
            str(badge_svg_path),
            "--summary-file",
            "",
            "--output-file",
            "",
        ]
    )
    assert rc_svg == 0
    capsys.readouterr()
    sc = json.loads(scorecard_json.read_text(encoding="utf-8"))
    assert sc["rule_counts"] == {"CD020": 1, "SV019": 1}
    svg_text = badge_svg_path.read_text(encoding="utf-8")
    assert "2 errors" in svg_text and "#e05d44" in svg_text

    rc_json = agg.main(
        [
            "--path",
            str(sample),
            "--badge-output",
            str(badge_json_path),
            "--summary-file",
            "",
            "--output-file",
            "",
        ]
    )
    assert rc_json == 0
    capsys.readouterr()
    bj = json.loads(badge_json_path.read_text(encoding="utf-8"))
    assert bj["message"] == "2 errors"
    assert bj["color"] == "red"


def test_min_grade_gate_and_sticky_markdown_marker(tmp_path: Path, monkeypatch, capsys) -> None:
    card = agg.UnifiedScorecard(
        target="/repo",
        checks=(
            agg.CheckResult(tool="context-doctor", status="warn", grade="C", headline="ok"),
            agg.CheckResult(tool="mcp-vet (audit)", status="pass", grade="-", headline="ok"),
            agg.CheckResult(tool="skill-vet", status="pass", grade="A", headline="ok"),
        ),
    )
    assert agg.evaluate_min_grade(card, None) == ("skipped", ())
    assert agg.evaluate_min_grade(card, "C") == ("pass", ())
    status, violations = agg.evaluate_min_grade(card, "B")
    assert status == "fail"
    assert len(violations) == 1
    assert "context-doctor" in violations[0] and "`C`" in violations[0] and "`B`" in violations[0]

    md = agg.render_scorecard_markdown(card, min_grade="B", grade_violations=violations)
    assert md.startswith("<!-- agent-vet-action:scorecard -->\n")
    assert "Grade Gate Failed" in md and "context-doctor" in md

    # CLI end-to-end: --min-grade B fails when context-doctor is C (even without --fail-on-warning)
    sample = tmp_path / "repo"
    sample.mkdir()

    def _fake_run(cmd: list[str]) -> dict:
        if cmd[0] == "context-doctor":
            return {
                "summary": {"total_startup_tokens": 500, "grade": "C", "health_score": 72},
                "diagnostics": [],
            }
        if cmd[0] == "skill-vet":
            return {
                "summary": {"skill_count": 1, "grade": "A", "health_score": 100},
                "skills": [{"name": "demo", "description_tokens": 20}],
                "findings": [],
            }
        raise AssertionError(f"Unexpected cmd: {cmd}")

    monkeypatch.setattr(agg, "_run_json_cmd", _fake_run)
    gh_out = tmp_path / "gh_min_grade.txt"
    sc_json = tmp_path / "sc_min_grade.json"

    rc_fail = agg.main(
        [
            "--path",
            str(sample),
            "--min-grade",
            "B",
            "--json-output",
            str(sc_json),
            "--summary-file",
            "",
            "--output-file",
            str(gh_out),
        ]
    )
    assert rc_fail == 1
    capsys.readouterr()
    assert "min-grade-status=fail" in gh_out.read_text(encoding="utf-8")
    parsed_sc = json.loads(sc_json.read_text(encoding="utf-8"))
    assert parsed_sc["min_grade"] == "B"
    assert parsed_sc["min_grade_status"] == "fail"
    assert len(parsed_sc["grade_violations"]) == 1

    # Invalid --min-grade value exits 2 cleanly
    rc_invalid = agg.main(
        [
            "--path",
            str(sample),
            "--min-grade",
            "Z",
            "--summary-file",
            "",
            "--output-file",
            "",
        ]
    )
    assert rc_invalid == 2
    assert "invalid --min-grade" in capsys.readouterr().err.lower()


