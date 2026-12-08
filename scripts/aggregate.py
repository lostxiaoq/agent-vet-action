#!/usr/bin/env python3
"""Unified scorecard orchestrator & Markdown renderer for lostxiaoq/agent-vet-action.

Zero external dependencies (Python 3.10+ stdlib only). Aggregates JSON reports from:
- context-doctor (CLAUDE.md / AGENTS.md / Cursor rules / project hooks & permissions)
- mcp-vet (multi-server .mcp.json audit and/or tools/list schema vetting)
- skill-vet (Agent Skills SKILL.md & bundled scripts security audit)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as _xml_escape

_SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/"
    "sarif-schema-2.1.0.json"
)
_TOOL_URLS: dict[str, str] = {
    "context-doctor": "https://github.com/lostxiaoq/context-doctor",
    "mcp-vet (audit)": "https://github.com/lostxiaoq/mcp-vet",
    "mcp-vet (tools)": "https://github.com/lostxiaoq/mcp-vet",
    "mcp-vet (lock)": "https://github.com/lostxiaoq/mcp-vet",
    "mcp-vet": "https://github.com/lostxiaoq/mcp-vet",
    "skill-vet": "https://github.com/lostxiaoq/skill-vet",
    "skill-vet (lock)": "https://github.com/lostxiaoq/skill-vet",
}


_STATUS_RANK: dict[str, int] = {"skipped": 0, "pass": 1, "warn": 2, "fail": 3}
_GRADE_RANK: dict[str, int] = {"A": 0, "B": 1, "C": 2, "D": 3, "F": 4}
_VALID_MIN_GRADES: frozenset[str] = frozenset({"A", "B", "C", "D"})
_STICKY_COMMENT_MARKER = "<!-- agent-vet-action:scorecard -->"
_VERSION = "1.7.1"


def evaluate_min_grade(
    card: UnifiedScorecard,
    min_grade: str | None,
) -> tuple[str, tuple[str, ...]]:
    """Evaluate optional minimum letter grade (A/B/C/D) across active graded checks."""
    if not min_grade or not min_grade.strip():
        return "skipped", ()
    threshold = min_grade.strip().upper()
    if threshold not in _VALID_MIN_GRADES:
        raise ValueError(
            f"Invalid --min-grade `{min_grade}` (expected one of: A, B, C, D)."
        )
    max_rank = _GRADE_RANK[threshold]
    violations: list[str] = []
    for chk in card.checks:
        if chk.status == "skipped":
            continue
        grade = chk.grade.strip().upper()
        if grade not in _GRADE_RANK:
            continue
        if _GRADE_RANK[grade] > max_rank:
            violations.append(
                f"`{chk.tool}` grade `{grade}` is below required minimum `{threshold}`."
            )
    if violations:
        return "fail", tuple(violations)
    return "pass", ()


def parse_ignore_rules(raw: str) -> frozenset[str]:
    """Parse comma- or whitespace-separated rule codes into an uppercase frozenset."""
    if not raw or not raw.strip():
        return frozenset()
    return frozenset(tok.upper() for tok in re.split(r"[\s,;]+", raw.strip()) if tok)


def filter_ignored_checks(
    checks: list[CheckResult],
    ignored_rules: frozenset[str],
    *,
    budget_exceeded: bool = False,
) -> list[CheckResult]:
    """Filter suppressed findings across all checks and recompute per-check counts & statuses."""
    if not ignored_rules:
        return checks
    updated: list[CheckResult] = []
    for chk in checks:
        if chk.status == "skipped" or not chk.findings:
            updated.append(chk)
            continue
        kept = tuple(f for f in chk.findings if f.code.upper() not in ignored_rules)
        if len(kept) == len(chk.findings):
            updated.append(chk)
            continue
        errors = sum(1 for f in kept if f.severity == "error")
        warnings = sum(1 for f in kept if f.severity == "warning")
        is_budget_fail = chk.tool == "context-doctor" and budget_exceeded
        if errors > 0 or is_budget_fail:
            new_status = "fail"
        elif warnings > 0:
            new_status = "warn"
        else:
            new_status = "pass"
        details = tuple(f"[{f.code}] {f.message}" for f in kept[:5])
        suppressed_count = len(chk.findings) - len(kept)
        new_headline = f"{chk.headline} ({suppressed_count} suppressed)"
        updated.append(
            replace(
                chk,
                status=new_status,
                errors=errors,
                warnings=warnings,
                findings=kept,
                details=details,
                headline=new_headline,
            )
        )
    return updated


def _escape_gh_data(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def _escape_gh_prop(value: str) -> str:
    return _escape_gh_data(value).replace(":", "%3A").replace(",", "%2C")


def _is_safe_rel_path(path: str | None) -> bool:
    if not path:
        return False
    norm = path.replace("\\", "/").strip()
    if not norm or norm.startswith(("~/", "/", "../")) or "/../" in norm:
        return False
    if len(norm) >= 2 and norm[1] == ":":
        return False
    return True


def render_github_annotations(
    card: UnifiedScorecard,
    *,
    max_annotations: int = 25,
) -> list[str]:
    """Render native GitHub Actions workflow commands (::error/::warning) for findings."""
    all_items: list[tuple[str, UnifiedFinding]] = []
    for chk in card.checks:
        if chk.status == "skipped":
            continue
        for f in chk.findings:
            if f.severity in ("error", "warning"):
                all_items.append((chk.tool, f))

    lines: list[str] = []
    for tool_name, f in all_items[:max_annotations]:
        level = "error" if f.severity == "error" else "warning"
        props: list[str] = []
        if _is_safe_rel_path(f.path):
            props.append(f"file={_escape_gh_prop(str(f.path).replace(chr(92), '/'))}")
            if f.line is not None and f.line > 0:
                props.append(f"line={f.line}")
        title = f"{tool_name} [{f.code}] {f.title}"
        props.append(f"title={_escape_gh_prop(title)}")
        msg = _escape_gh_data(f.message)
        lines.append(f"::{level} {','.join(props)}::{msg}")

    overflow = len(all_items) - max_annotations
    if overflow > 0:
        lines.append(
            f"::notice::agent-vet-action omitted {overflow} additional finding(s); "
            "see Step Summary or SARIF output for the full list."
        )
    return lines


@dataclass(frozen=True)
class ToolDiff:
    """Per-tool delta between a baseline scorecard and the current scorecard."""

    tool: str
    before_status: str
    after_status: str
    before_grade: str
    after_grade: str
    error_delta: int
    warning_delta: int
    token_delta: int
    regressed: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "before_status": self.before_status,
            "after_status": self.after_status,
            "before_grade": self.before_grade,
            "after_grade": self.after_grade,
            "error_delta": self.error_delta,
            "warning_delta": self.warning_delta,
            "token_delta": self.token_delta,
            "regressed": self.regressed,
        }


@dataclass(frozen=True)
class ScorecardDiff:
    """PR baseline comparison across all tools in a UnifiedScorecard."""

    baseline_target: str
    error_delta: int
    warning_delta: int
    token_delta: int
    tool_diffs: tuple[ToolDiff, ...]
    regressions: tuple[str, ...]
    max_token_delta: int | None = None

    @property
    def regressed(self) -> bool:
        return bool(self.regressions)

    @property
    def status(self) -> str:
        return "regressed" if self.regressed else "clean"

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_target": self.baseline_target,
            "status": self.status,
            "regressed": self.regressed,
            "error_delta": self.error_delta,
            "warning_delta": self.warning_delta,
            "token_delta": self.token_delta,
            "max_token_delta": self.max_token_delta,
            "regressions": list(self.regressions),
            "tool_diffs": [td.to_dict() for td in self.tool_diffs],
        }


@dataclass(frozen=True)
class UnifiedFinding:
    """Normalized finding carrying optional file location for SARIF 2.1.0 export."""

    code: str
    severity: str  # "error" | "warning" | "info"
    title: str
    message: str
    suggestion: str = ""
    path: str | None = None
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "suggestion": self.suggestion,
            "path": self.path,
            "line": self.line,
        }


@dataclass(frozen=True)
class CheckResult:
    """Normalized summary for one tool in the unified AI Agent DevTools scorecard."""

    tool: str
    status: str  # "pass" | "warn" | "fail" | "skipped"
    grade: str  # "A".."F" or "PASS"/"FAIL"/"-"
    headline: str
    errors: int = 0
    warnings: int = 0
    tokens: int = 0
    details: tuple[str, ...] = ()
    findings: tuple[UnifiedFinding, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "status": self.status,
            "grade": self.grade,
            "headline": self.headline,
            "errors": self.errors,
            "warnings": self.warnings,
            "tokens": self.tokens,
            "details": list(self.details),
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class UnifiedScorecard:
    """Combined scorecard across context-doctor, mcp-vet, and skill-vet."""

    target: str
    checks: tuple[CheckResult, ...]
    budget_exceeded: bool = False
    budget_note: str = ""

    @property
    def total_errors(self) -> int:
        return sum(c.errors for c in self.checks)

    @property
    def total_warnings(self) -> int:
        return sum(c.warnings for c in self.checks)

    @property
    def overall_status(self) -> str:
        if self.budget_exceeded or any(c.status == "fail" for c in self.checks):
            return "fail"
        if any(c.status == "warn" for c in self.checks):
            return "warn"
        return "pass"

    @property
    def total_tokens(self) -> int:
        return sum(c.tokens for c in self.checks)

    @property
    def rule_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for chk in self.checks:
            if chk.status == "skipped":
                continue
            for finding in chk.findings:
                code = finding.code.upper()
                counts[code] = counts.get(code, 0) + 1
        return dict(sorted(counts.items()))

    def to_dict(
        self,
        diff: ScorecardDiff | None = None,
        *,
        min_grade: str | None = None,
        min_grade_status: str | None = None,
        grade_violations: tuple[str, ...] = (),
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "target": self.target,
            "overall_status": self.overall_status,
            "total_errors": self.total_errors,
            "total_warnings": self.total_warnings,
            "total_tokens": self.total_tokens,
            "budget_exceeded": self.budget_exceeded,
            "budget_note": self.budget_note,
            "rule_counts": self.rule_counts,
            "checks": [c.to_dict() for c in self.checks],
        }
        if min_grade:
            payload["min_grade"] = min_grade.strip().upper()
            payload["min_grade_status"] = min_grade_status or "skipped"
            payload["grade_violations"] = list(grade_violations)
        if diff is not None:
            payload["diff"] = diff.to_dict()
        return payload


def parse_context_report(
    data: dict[str, Any], *, max_tokens: int | None = None
) -> tuple[CheckResult, bool, str]:
    """Normalize `context-doctor scan --format json` output."""
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else data
    tokens = int(summary.get("total_startup_tokens", 0))
    grade = str(summary.get("grade", "A"))
    score = int(summary.get("health_score", 100))
    diags = data.get("diagnostics") or []
    errors = sum(1 for d in diags if isinstance(d, dict) and d.get("severity") == "error")
    warnings = sum(1 for d in diags if isinstance(d, dict) and d.get("severity") == "warning")
    budget_exceeded = bool(max_tokens is not None and max_tokens > 0 and tokens > max_tokens)
    budget_note = (
        f"Startup tokens (~{tokens:,}) exceed max budget ({max_tokens:,})."
        if budget_exceeded
        else ""
    )
    details = tuple(
        f"[{str(d.get('severity', '')).upper()}] `{d.get('code')}`: {d.get('message')}"
        for d in diags[:8]
        if isinstance(d, dict)
    )
    findings = tuple(
        UnifiedFinding(
            code=str(d.get("code", "CD000")),
            severity=str(d.get("severity", "warning")).lower(),
            title=str(d.get("title", d.get("code", "context-doctor finding"))),
            message=str(d.get("message", "")),
            suggestion=str(d.get("suggestion", "")),
            path=str(d["path"]) if isinstance(d.get("path"), str) else None,
            line=int(d["line"]) if isinstance(d.get("line"), int) else None,
        )
        for d in diags
        if isinstance(d, dict)
    )
    status = "fail" if (errors > 0 or budget_exceeded) else ("warn" if warnings > 0 else "pass")
    headline = f"Grade {grade} ({score}/100), ~{tokens:,} startup tok"
    return (
        CheckResult(
            tool="context-doctor",
            status=status,
            grade=grade,
            headline=headline,
            errors=errors,
            warnings=warnings,
            tokens=tokens,
            details=details,
            findings=findings,
        ),
        budget_exceeded,
        budget_note,
    )


def parse_mcp_audit_report(data: dict[str, Any]) -> CheckResult:
    """Normalize `mcp-vet audit --format json` output."""
    cfg_findings = data.get("configFindings") or []
    tool_findings = data.get("toolFindings") or []
    all_f = [f for f in (*cfg_findings, *tool_findings) if isinstance(f, dict)]
    errors = sum(1 for f in all_f if f.get("severity") == "error")
    warnings = sum(1 for f in all_f if f.get("severity") == "warning")
    active = int(data.get("activeServerCount", 0))
    total = int(data.get("serverCount", 0))
    tokens = int(data.get("totalEstimatedTokens", 0))
    ok = bool(data.get("ok", errors == 0))
    status = "fail" if (not ok or errors > 0) else ("warn" if warnings > 0 else "pass")
    grade = "PASS" if ok else "FAIL"
    headline = f"{active}/{total} active server(s)" + (
        f", ~{tokens:,} probed tok" if tokens > 0 else " (static config audit)"
    )
    details = tuple(
        f"[{str(f.get('severity', '')).upper()}] `{f.get('code')}`: {f.get('message')}"
        for f in all_f[:8]
    )
    source_path = str(data.get("source")) if isinstance(data.get("source"), str) else ".mcp.json"
    findings = tuple(
        UnifiedFinding(
            code=str(f.get("code", "MC000")),
            severity=str(f.get("severity", "warning")).lower(),
            title=str(f.get("title", f.get("code", "mcp-vet finding"))),
            message=str(f.get("message", "")),
            suggestion=str(f.get("suggestion", "")),
            path=source_path,
        )
        for f in all_f
    )
    return CheckResult(
        tool="mcp-vet (audit)",
        status=status,
        grade=grade,
        headline=headline,
        errors=errors,
        warnings=warnings,
        tokens=tokens,
        details=details,
        findings=findings,
    )


def parse_mcp_tools_report(data: dict[str, Any]) -> CheckResult:
    """Normalize `mcp-vet check --format json` output."""
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    errors = sum(1 for f in findings if f.get("severity") == "error")
    warnings = sum(1 for f in findings if f.get("severity") == "warning")
    grade = str(data.get("grade", "A"))
    score = int(data.get("score", 100))
    tool_count = int(data.get("toolCount", 0))
    tokens = int(data.get("totalEstimatedTokens", 0))
    status = "fail" if errors > 0 else ("warn" if warnings > 0 else "pass")
    headline = f"Grade {grade} ({score}/100), {tool_count} tool(s), ~{tokens:,} tok"
    details = tuple(
        f"[{str(f.get('severity', '')).upper()}] `{f.get('code')}`: {f.get('message')}"
        for f in findings[:8]
    )
    source_path = str(data.get("source")) if isinstance(data.get("source"), str) else None
    norm_findings = tuple(
        UnifiedFinding(
            code=str(f.get("code", "MV000")),
            severity=str(f.get("severity", "warning")).lower(),
            title=str(f.get("title", f.get("code", "mcp-vet finding"))),
            message=str(f.get("message", "")),
            suggestion=str(f.get("suggestion", "")),
            path=source_path,
        )
        for f in findings
    )
    return CheckResult(
        tool="mcp-vet (tools)",
        status=status,
        grade=grade,
        headline=headline,
        errors=errors,
        warnings=warnings,
        tokens=tokens,
        details=details,
        findings=norm_findings,
    )


def parse_mcp_lock_report(data: dict[str, Any]) -> CheckResult:
    """Normalize `mcp-vet verify --format json` SHA-256 tool lockfile output."""
    drifts = [d for d in (data.get("drifts") or []) if isinstance(d, dict)]
    drift_count = len(drifts)
    ok = bool(data.get("ok", drift_count == 0))
    expected = int(data.get("expectedTools", 0))
    actual = int(data.get("actualTools", expected))
    errors = drift_count if not ok else 0
    status = "pass" if ok else "fail"
    grade = "PASS" if ok else "FAIL"
    headline = (
        f"{actual} MCP tool(s) verified (SHA-256 lock clean)"
        if ok
        else f"{drift_count} MCP tool rug-pull/drift(s) ({actual}/{expected} tools)"
    )
    lock_path = (
        str(data.get("lockfile"))
        if isinstance(data.get("lockfile"), str)
        else "mcp-tools.lock.json"
    )
    details = tuple(
        f"[ERROR] `MVLOCK` ({d.get('kind', 'drift')}): "
        f"`{d.get('tool', 'unknown')}` — {d.get('detail', '')}"
        for d in drifts[:8]
    )
    findings = tuple(
        UnifiedFinding(
            code="MVLOCK",
            severity="error",
            title="MCP tool SHA-256 lockfile drift (potential rug-pull)",
            message=(
                f"MCP tool `{d.get('tool', 'unknown')}` ({d.get('kind', 'drift')}): "
                f"{d.get('detail', 'schema or description digest mismatch')}"
            ),
            suggestion=(
                "Inspect the MCP server diff for hidden prompt injection; "
                "run `mcp-vet lock` only if the change is trusted."
            ),
            path=lock_path,
        )
        for d in drifts
    )
    return CheckResult(
        tool="mcp-vet (lock)",
        status=status,
        grade=grade,
        headline=headline,
        errors=errors,
        warnings=0,
        tokens=0,
        details=details,
        findings=findings,
    )


def parse_skill_report(data: dict[str, Any]) -> CheckResult:
    """Normalize `skill-vet check --format json` output."""
    summary = data.get("summary") if isinstance(data.get("summary"), dict) else {}
    skill_count = int(summary.get("skill_count", len(data.get("skills") or [])))
    if skill_count == 0:
        return CheckResult(
            tool="skill-vet",
            status="skipped",
            grade="-",
            headline="No SKILL.md files found",
        )
    grade = str(summary.get("grade", "A"))
    score = int(summary.get("health_score", 100))
    errors = int(summary.get("errors", 0))
    warnings = int(summary.get("warnings", 0))
    tokens = int(summary.get("total_frontmatter_tokens", 0))
    findings = [f for f in (data.get("findings") or []) if isinstance(f, dict)]
    status = "fail" if errors > 0 else ("warn" if warnings > 0 else "pass")
    headline = f"Grade {grade} ({score}/100), {skill_count} skill(s), ~{tokens:,} desc tok"
    details = tuple(
        f"[{str(f.get('severity', '')).upper()}] `{f.get('code')}`: {f.get('message')}"
        for f in findings[:8]
    )
    norm_findings = tuple(
        UnifiedFinding(
            code=str(f.get("code", "SV000")),
            severity=str(f.get("severity", "warning")).lower(),
            title=str(f.get("title", f.get("code", "skill-vet finding"))),
            message=str(f.get("message", "")),
            suggestion=str(f.get("suggestion", "")),
            path=str(f["path"]) if isinstance(f.get("path"), str) else None,
            line=int(f["line"]) if isinstance(f.get("line"), int) else None,
        )
        for f in findings
    )
    return CheckResult(
        tool="skill-vet",
        status=status,
        grade=grade,
        headline=headline,
        errors=errors,
        warnings=warnings,
        tokens=tokens,
        details=details,
        findings=norm_findings,
    )


def parse_skill_lock_report(data: dict[str, Any]) -> CheckResult:
    """Normalize `skill-vet verify --format json` SHA-256 integrity output."""
    drifts = [d for d in (data.get("drifts") or []) if isinstance(d, dict)]
    drift_count = int(data.get("drift_count", len(drifts)))
    ok = bool(data.get("ok", drift_count == 0))
    expected = int(data.get("expected_skills", 0))
    actual = int(data.get("actual_skills", expected))
    errors = drift_count if not ok else 0
    status = "pass" if ok else "fail"
    grade = "PASS" if ok else "FAIL"
    headline = (
        f"{actual} skill(s) verified (SHA-256 lock clean)"
        if ok
        else f"{drift_count} supply-chain drift(s) vs skills.lock.json ({actual}/{expected} skills)"
    )
    details = tuple(
        f"[ERROR] `SVLOCK` ({d.get('kind', 'drift')}): "
        f"`{d.get('path', '')}` — {d.get('detail', '')}"
        for d in drifts[:8]
    )
    findings = tuple(
        UnifiedFinding(
            code="SVLOCK",
            severity="error",
            title="Agent Skill SHA-256 lockfile drift",
            message=(
                f"Skill `{d.get('skill', 'unknown')}` ({d.get('kind', 'drift')}): "
                f"{d.get('detail', 'hash mismatch')}"
            ),
            suggestion="Review the diff carefully; run `skill-vet lock` if the change is trusted.",
            path=str(d["path"]) if isinstance(d.get("path"), str) else None,
        )
        for d in drifts
    )
    return CheckResult(
        tool="skill-vet (lock)",
        status=status,
        grade=grade,
        headline=headline,
        errors=errors,
        warnings=0,
        tokens=0,
        details=details,
        findings=findings,
    )


def _fmt_signed(value: int) -> str:
    return f"+{value:,}" if value > 0 else f"{value:,}"


def diff_scorecards(
    before_data: dict[str, Any],
    after: UnifiedScorecard,
    *,
    max_token_delta: int | None = None,
) -> ScorecardDiff:
    """Compare a baseline unified JSON scorecard against the current UnifiedScorecard."""
    if not isinstance(before_data, dict) or not isinstance(before_data.get("checks"), list):
        raise ValueError(
            "Baseline JSON must be a unified agent-vet-action scorecard with 'checks'."
        )

    before_checks_list = [c for c in before_data["checks"] if isinstance(c, dict) and c.get("tool")]
    before_by_tool: dict[str, dict[str, Any]] = {str(c["tool"]): c for c in before_checks_list}
    after_by_tool: dict[str, CheckResult] = {c.tool: c for c in after.checks}

    ordered_tools: list[str] = list(after_by_tool.keys())
    for tool_name in before_by_tool:
        if tool_name not in after_by_tool:
            ordered_tools.append(tool_name)

    before_total_errors = sum(int(c.get("errors", 0)) for c in before_checks_list)
    before_total_warnings = sum(int(c.get("warnings", 0)) for c in before_checks_list)
    before_total_tokens = sum(int(c.get("tokens", 0)) for c in before_checks_list)

    error_delta = after.total_errors - before_total_errors
    warning_delta = after.total_warnings - before_total_warnings
    token_delta = after.total_tokens - before_total_tokens

    regressions: list[str] = []
    if error_delta > 0:
        regressions.append(
            f"Total errors increased by {error_delta} "
            f"({before_total_errors} → {after.total_errors})."
        )

    tool_diffs: list[ToolDiff] = []
    for tool_name in ordered_tools:
        b = before_by_tool.get(tool_name)
        a = after_by_tool.get(tool_name)
        b_status = str(b.get("status", "skipped")) if b else "skipped"
        a_status = a.status if a else "skipped"
        b_grade = str(b.get("grade", "-")) if b else "-"
        a_grade = a.grade if a else "-"
        b_err = int(b.get("errors", 0)) if b else 0
        a_err = a.errors if a else 0
        b_warn = int(b.get("warnings", 0)) if b else 0
        a_warn = a.warnings if a else 0
        b_tok = int(b.get("tokens", 0)) if b else 0
        a_tok = a.tokens if a else 0

        tool_regressed = False
        if b_status != "skipped" and a_status != "skipped":
            if _STATUS_RANK.get(a_status, 0) > _STATUS_RANK.get(b_status, 0):
                tool_regressed = True
                regressions.append(f"`{tool_name}` status degraded ({b_status} → {a_status}).")
            if (
                b_grade in _GRADE_RANK
                and a_grade in _GRADE_RANK
                and _GRADE_RANK[a_grade] > _GRADE_RANK[b_grade]
            ):
                tool_regressed = True
                regressions.append(f"`{tool_name}` grade dropped ({b_grade} → {a_grade}).")
        elif b_status == "skipped" and a_status == "fail":
            tool_regressed = True
            regressions.append(f"New failing check `{tool_name}` ({a_err} error(s)).")

        if a_err > b_err:
            tool_regressed = True

        tool_diffs.append(
            ToolDiff(
                tool=tool_name,
                before_status=b_status,
                after_status=a_status,
                before_grade=b_grade,
                after_grade=a_grade,
                error_delta=a_err - b_err,
                warning_delta=a_warn - b_warn,
                token_delta=a_tok - b_tok,
                regressed=tool_regressed,
            )
        )

    if max_token_delta is not None and token_delta > max_token_delta:
        regressions.append(
            f"Total token delta ({_fmt_signed(token_delta)}) exceeds max-token-delta "
            f"({_fmt_signed(max_token_delta)})."
        )

    return ScorecardDiff(
        baseline_target=str(before_data.get("target", "")),
        error_delta=error_delta,
        warning_delta=warning_delta,
        token_delta=token_delta,
        tool_diffs=tuple(tool_diffs),
        regressions=tuple(regressions),
        max_token_delta=max_token_delta,
    )


def render_scorecard_markdown(
    card: UnifiedScorecard,
    diff: ScorecardDiff | None = None,
    *,
    min_grade: str | None = None,
    grade_violations: tuple[str, ...] = (),
) -> str:
    """Render a GitHub Step Summary Markdown table for all executed tools."""
    icon_map = {"pass": "✅ PASS", "warn": "⚠️ WARN", "fail": "❌ FAIL", "skipped": "⏭️ SKIP"}
    overall_icon = icon_map[card.overall_status]
    lines = [
        _STICKY_COMMENT_MARKER,
        f"## AI Agent Security & Context Scorecard — {overall_icon}",
        "",
        "| Tool | Status | Grade | Errors | Warnings | Summary |",
        "|---|---|---|---:|---:|---|",
    ]
    for c in card.checks:
        lines.append(
            f"| `{c.tool}` | {icon_map[c.status]} | **{c.grade}** | "
            f"{c.errors} | {c.warnings} | {c.headline} |"
        )
    if card.budget_exceeded and card.budget_note:
        lines.extend(["", f"> **Budget Gate Failed**: {card.budget_note}"])
    if min_grade and grade_violations:
        joined = "; ".join(grade_violations)
        lines.extend(["", f"> **Grade Gate Failed (min `{min_grade.strip().upper()}`)**: {joined}"])

    if diff is not None:
        diff_badge = "❌ REGRESSION" if diff.regressed else "✅ CLEAN"
        lines.extend(
            [
                "",
                f"### PR Baseline Diff — {diff_badge}",
                "",
                f"Totals vs baseline: errors `{_fmt_signed(diff.error_delta)}`, "
                f"warnings `{_fmt_signed(diff.warning_delta)}`, "
                f"tokens `{_fmt_signed(diff.token_delta)}`.",
                "",
                "| Tool | Status | Grade | Error Δ | Warning Δ | Token Δ |",
                "|---|---|---|---:|---:|---:|",
            ]
        )
        for td in diff.tool_diffs:
            status_cell = (
                f"`{td.before_status}` → `{td.after_status}`"
                if td.before_status != td.after_status
                else f"`{td.after_status}`"
            )
            grade_cell = (
                f"**{td.before_grade} → {td.after_grade}**"
                if td.before_grade != td.after_grade
                else f"**{td.after_grade}**"
            )
            lines.append(
                f"| `{td.tool}` | {status_cell} | {grade_cell} | "
                f"{_fmt_signed(td.error_delta)} | {_fmt_signed(td.warning_delta)} | "
                f"{_fmt_signed(td.token_delta)} |"
            )
        if diff.regressions:
            lines.append("")
            for reason in diff.regressions:
                lines.append(f"- ❌ {reason}")

    any_details = [c for c in card.checks if c.details]
    if any_details:
        lines.extend(["", "### Highlights & Findings"])
        for c in any_details:
            lines.append(f"\n#### `{c.tool}`")
            for item in c.details:
                lines.append(f"- {item}")

    lines.extend(
        [
            "",
            "---",
            "_Powered by [agent-vet-action](https://github.com/lostxiaoq/agent-vet-action) "
            "([context-doctor](https://github.com/lostxiaoq/context-doctor) · "
            "[mcp-vet](https://github.com/lostxiaoq/mcp-vet) · "
            "[skill-vet](https://github.com/lostxiaoq/skill-vet))_",
        ]
    )
    return "\n".join(lines)


def render_scorecard_terminal(
    card: UnifiedScorecard,
    diff: ScorecardDiff | None = None,
    *,
    min_grade: str | None = None,
    grade_violations: tuple[str, ...] = (),
) -> str:
    """Render a compact terminal summary."""
    lines = [
        f"agent-vet-action [{card.overall_status.upper()}]  |  Target: {card.target}",
        f"Totals: {card.total_errors} error(s), {card.total_warnings} warning(s)",
        "",
    ]
    for c in card.checks:
        lines.append(
            f"  {c.tool:<16} [{c.status.upper():<7}] grade={c.grade:<4} "
            f"err={c.errors} warn={c.warnings}  {c.headline}"
        )
    if card.budget_exceeded and card.budget_note:
        lines.append(f"\nBudget exceeded: {card.budget_note}")
    if min_grade and grade_violations:
        lines.append(f"\nMinimum grade gate failed (required >= {min_grade.strip().upper()}):")
        for reason in grade_violations:
            lines.append(f"  - {reason}")
    if diff is not None:
        lines.append(
            f"\nBaseline diff [{diff.status.upper()}]: "
            f"err={_fmt_signed(diff.error_delta)} "
            f"warn={_fmt_signed(diff.warning_delta)} "
            f"tok={_fmt_signed(diff.token_delta)}"
        )
        for reason in diff.regressions:
            lines.append(f"  - {reason}")
    return "\n".join(lines)


def build_unified_sarif(card: UnifiedScorecard, version: str = _VERSION) -> dict[str, Any]:
    """Build a multi-run SARIF 2.1.0 payload ready for GitHub Code Scanning upload."""
    lvl_map = {"error": "error", "warning": "warning", "info": "note"}
    runs: list[dict[str, Any]] = []
    for check in card.checks:
        if check.status == "skipped":
            continue
        rules_map: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []
        for f in check.findings:
            level = lvl_map.get(f.severity, "warning")
            if f.code not in rules_map:
                rules_map[f.code] = {
                    "id": f.code,
                    "name": f.code,
                    "shortDescription": {"text": f.title},
                    "help": {"text": f.suggestion or f.title},
                    "defaultConfiguration": {"level": level},
                }
            msg_text = f"{f.message} Fix: {f.suggestion}" if f.suggestion else f.message
            entry: dict[str, Any] = {
                "ruleId": f.code,
                "level": level,
                "message": {"text": msg_text},
            }
            if f.path:
                phys: dict[str, Any] = {"artifactLocation": {"uri": f.path}}
                if f.line and f.line > 0:
                    phys["region"] = {"startLine": f.line}
                entry["locations"] = [{"physicalLocation": phys}]
            results.append(entry)
        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": check.tool,
                        "version": version,
                        "informationUri": _TOOL_URLS.get(
                            check.tool, "https://github.com/lostxiaoq/agent-vet-action"
                        ),
                        "rules": list(rules_map.values()),
                    }
                },
                "results": results,
            }
        )
    return {
        "$schema": _SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": runs,
    }


def render_scorecard_sarif(card: UnifiedScorecard, version: str = _VERSION) -> str:
    """Serialize unified SARIF 2.1.0 payload to formatted JSON."""
    return json.dumps(build_unified_sarif(card, version=version), indent=2, ensure_ascii=False)


def _format_compact_tokens(tokens: int) -> str:
    if tokens >= 1000:
        return f"{tokens / 1000:.1f}k tok"
    return f"{tokens} tok"


def _badge_fields(card: UnifiedScorecard, label: str = "agent vet") -> tuple[str, str, str, str]:
    """Return (label, message, shields_color, hex_color) for a unified suite badge."""
    status = card.overall_status
    if status == "pass":
        msg = (
            f"passing · {_format_compact_tokens(card.total_tokens)}"
            if card.total_tokens > 0
            else "passing"
        )
        return label, msg, "brightgreen", "#4c1"
    if status == "warn":
        noun = "warning" if card.total_warnings == 1 else "warnings"
        return label, f"{card.total_warnings} {noun}", "yellow", "#dfb317"
    if card.total_errors > 0:
        noun = "error" if card.total_errors == 1 else "errors"
        return label, f"{card.total_errors} {noun}", "red", "#e05d44"
    return label, "budget exceeded", "red", "#e05d44"


def render_scorecard_badge_json(card: UnifiedScorecard, label: str = "agent vet") -> str:
    """Render a shields.io dynamic endpoint JSON badge payload."""
    lbl, msg, color, _ = _badge_fields(card, label=label)
    payload = {
        "schemaVersion": 1,
        "label": lbl,
        "message": msg,
        "color": color,
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_scorecard_badge_svg(card: UnifiedScorecard, label: str = "agent vet") -> str:
    """Render a standalone zero-dependency flat SVG health badge."""
    lbl, msg, _, hex_color = _badge_fields(card, label=label)
    safe_label = _xml_escape(lbl)
    safe_msg = _xml_escape(msg)
    label_w = max(56, int(len(lbl) * 6.8) + 14)
    msg_w = max(56, int(len(msg) * 6.8) + 14)
    total_w = label_w + msg_w
    label_x = label_w * 5
    msg_x = (label_w + msg_w / 2) * 10
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_w}" height="20" '
        f'role="img" aria-label="{safe_label}: {safe_msg}">\n'
        f"  <title>{safe_label}: {safe_msg}</title>\n"
        f'  <linearGradient id="s" x2="0" y2="100%">\n'
        f'    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>\n'
        f'    <stop offset="1" stop-opacity=".1"/>\n'
        f"  </linearGradient>\n"
        f'  <clipPath id="r"><rect width="{total_w}" height="20" rx="3" fill="#fff"/></clipPath>\n'
        f'  <g clip-path="url(#r)">\n'
        f'    <rect width="{label_w}" height="20" fill="#555"/>\n'
        f'    <rect x="{label_w}" width="{msg_w}" height="20" fill="{hex_color}"/>\n'
        f'    <rect width="{total_w}" height="20" fill="url(#s)"/>\n'
        f"  </g>\n"
        f'  <g fill="#fff" text-anchor="middle" '
        f'font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
        f'text-rendering="geometricPrecision" font-size="110">\n'
        f'    <text x="{label_x}" y="140" transform="scale(.1)" fill="#fff">'
        f"{safe_label}</text>\n"
        f'    <text x="{msg_x:.0f}" y="140" transform="scale(.1)" fill="#fff">'
        f"{safe_msg}</text>\n"
        f"  </g>\n"
        f"</svg>"
    )


def _run_json_cmd(cmd: list[str]) -> dict[str, Any]:
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    stdout = proc.stdout.strip()
    if not stdout:
        raise RuntimeError(
            f"Command `{' '.join(cmd)}` produced no JSON output (rc={proc.returncode}): "
            f"{proc.stderr.strip()}"
        )
    parsed = json.loads(stdout)
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Expected JSON object from `{' '.join(cmd)}`.")
    return parsed


def _write_github_outputs(
    card: UnifiedScorecard,
    output_file: str | None,
    diff: ScorecardDiff | None = None,
    *,
    min_grade_status: str = "skipped",
) -> None:
    if not output_file:
        return
    by_tool = {c.tool: c for c in card.checks}
    ctx = by_tool.get("context-doctor")
    sk = by_tool.get("skill-vet")
    sk_lock = by_tool.get("skill-vet (lock)")
    mcp_lock = by_tool.get("mcp-vet (lock)")
    mcp_checks = [c for c in card.checks if c.tool.startswith("mcp-vet")]
    mcp_status = (
        "fail"
        if any(c.status == "fail" for c in mcp_checks)
        else ("warn" if any(c.status == "warn" for c in mcp_checks) else (
            "pass" if any(c.status == "pass" for c in mcp_checks) else "skipped"
        ))
    )
    kv = {
        "overall-status": card.overall_status,
        "context-grade": ctx.grade if ctx else "-",
        "context-tokens": str(ctx.tokens if ctx else 0),
        "mcp-status": mcp_status,
        "mcp-lock-status": mcp_lock.status if mcp_lock else "skipped",
        "skills-grade": sk.grade if sk else "-",
        "lock-status": sk_lock.status if sk_lock else "skipped",
        "total-errors": str(card.total_errors),
        "total-warnings": str(card.total_warnings),
        "regression-status": diff.status if diff is not None else "skipped",
        "token-delta": str(diff.token_delta if diff is not None else 0),
        "min-grade-status": min_grade_status,
    }
    with Path(output_file).open("a", encoding="utf-8") as fh:
        for k, v in kv.items():
            fh.write(f"{k}={v}\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agent-vet-aggregate",
        description="Run & aggregate context-doctor, mcp-vet, and skill-vet into one scorecard.",
    )
    parser.add_argument("--path", default=".", help="Repository root path to audit.")
    parser.add_argument("--context-max-tokens", type=int, default=8000)
    parser.add_argument("--mcp-config", default="", help="Optional .mcp.json path.")
    parser.add_argument("--mcp-tools", default="", help="Optional MCP tools/list JSON snapshot.")
    parser.add_argument(
        "--mcp-tools-lock",
        default="",
        help="Optional mcp-tools.lock.json path for MCP rug-pull verification.",
    )
    parser.add_argument("--mcp-vet-bin", default="", help="Path to built mcp-vet dist/cli.js.")
    parser.add_argument("--strict-openai", action="store_true")
    parser.add_argument("--skills-path", default="", help="Skills path (defaults to --path).")
    parser.add_argument("--skills-lock", default="", help="Optional skills.lock.json path.")
    parser.add_argument("--skip-context", action="store_true")
    parser.add_argument("--skip-skills", action="store_true")
    parser.add_argument("--fail-on-error", action="store_true")
    parser.add_argument("--fail-on-warning", action="store_true")
    parser.add_argument(
        "--min-grade",
        default="",
        help="Optional minimum required letter grade (A, B, C, or D) across active graded tools.",
    )
    parser.add_argument(
        "--baseline-json",
        default="",
        help="Optional previous agent-vet-action JSON scorecard for PR regression diffing.",
    )
    parser.add_argument(
        "--fail-on-regression",
        action="store_true",
        help="Exit 1 when --baseline-json comparison detects any regression.",
    )
    parser.add_argument(
        "--max-token-delta",
        type=int,
        default=None,
        help="Maximum allowed total token increase vs --baseline-json.",
    )
    parser.add_argument(
        "--ignore-rules",
        default="",
        help="Comma- or space-separated rule codes to suppress across all tools.",
    )
    parser.add_argument(
        "--github-annotations",
        action="store_true",
        help="Emit native GitHub Actions ::error/::warning inline PR annotations.",
    )
    parser.add_argument("--format", choices=("terminal", "markdown", "json"), default="terminal")
    parser.add_argument("--sarif-output", default="", help="Optional path to write SARIF 2.1.0.")
    parser.add_argument("--json-output", default="", help="Optional path to write JSON scorecard.")
    parser.add_argument(
        "--markdown-output", default="", help="Optional path to write Markdown scorecard."
    )
    parser.add_argument(
        "--badge-output",
        default="",
        help="Optional path to write a unified suite health badge (.svg or shields.io .json).",
    )
    parser.add_argument("--summary-file", default=os.environ.get("GITHUB_STEP_SUMMARY", ""))
    parser.add_argument("--output-file", default=os.environ.get("GITHUB_OUTPUT", ""))
    args = parser.parse_args(argv)

    min_grade_arg = args.min_grade.strip().upper()
    if min_grade_arg and min_grade_arg not in _VALID_MIN_GRADES:
        sys.stderr.write(
            f"error: invalid --min-grade `{args.min_grade}` (expected one of: A, B, C, D).\n"
        )
        return 2

    baseline_data: dict[str, Any] | None = None
    if args.baseline_json.strip():
        baseline_path = Path(args.baseline_json.strip()).expanduser()
        try:
            raw_baseline = json.loads(baseline_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            sys.stderr.write(f"error: unable to read baseline JSON `{baseline_path}`: {exc}\n")
            return 2
        if not isinstance(raw_baseline, dict) or not isinstance(raw_baseline.get("checks"), list):
            sys.stderr.write(
                f"error: invalid baseline scorecard `{baseline_path}`: missing 'checks' array.\n"
            )
            return 2
        baseline_data = raw_baseline

    root = Path(args.path).expanduser().resolve()
    checks: list[CheckResult] = []
    budget_exceeded = False
    budget_note = ""

    # 1) context-doctor
    if not args.skip_context:
        ctx_json = _run_json_cmd(["context-doctor", "scan", str(root), "--format", "json"])
        ctx_res, budget_exceeded, budget_note = parse_context_report(
            ctx_json, max_tokens=args.context_max_tokens if args.context_max_tokens > 0 else None
        )
        checks.append(ctx_res)

    # 2) mcp-vet (config audit and/or tools snapshot)
    mcp_cfg = args.mcp_config.strip()
    if not mcp_cfg:
        for cand in (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json"):
            if (root / cand).is_file():
                mcp_cfg = str(root / cand)
                break
    mcp_tools = args.mcp_tools.strip()

    def _mcp_cmd(*extra: str) -> list[str]:
        if args.mcp_vet_bin:
            return ["node", args.mcp_vet_bin, *extra]
        return ["mcp-vet", *extra]

    if mcp_cfg:
        audit_cmd = _mcp_cmd("audit", mcp_cfg, "--format", "json")
        if args.strict_openai:
            audit_cmd.append("--strict-openai")
        checks.append(parse_mcp_audit_report(_run_json_cmd(audit_cmd)))
    if mcp_tools:
        check_cmd = _mcp_cmd("check", mcp_tools, "--format", "json")
        if args.strict_openai:
            check_cmd.append("--strict-openai")
        checks.append(parse_mcp_tools_report(_run_json_cmd(check_cmd)))

        mcp_lock_str = args.mcp_tools_lock.strip()
        if not mcp_lock_str:
            tools_dir = Path(mcp_tools).expanduser().resolve().parent
            for cand_lock in (tools_dir / "mcp-tools.lock.json", root / "mcp-tools.lock.json"):
                if cand_lock.is_file():
                    mcp_lock_str = str(cand_lock)
                    break
        if mcp_lock_str:
            verify_cmd = _mcp_cmd(
                "verify",
                mcp_tools,
                "--lock",
                mcp_lock_str,
                "--format",
                "json",
            )
            checks.append(parse_mcp_lock_report(_run_json_cmd(verify_cmd)))
    if not mcp_cfg and not mcp_tools:
        checks.append(
            CheckResult(
                tool="mcp-vet",
                status="skipped",
                grade="-",
                headline="No .mcp.json or tools snapshot configured",
            )
        )

    # 3) skill-vet (security/quality scan + optional SHA-256 lockfile verification)
    if not args.skip_skills:
        sk_target = Path(args.skills_path).expanduser().resolve() if args.skills_path else root
        sk_json = _run_json_cmd(["skill-vet", "check", str(sk_target), "--format", "json"])
        checks.append(parse_skill_report(sk_json))

        lock_path_str = args.skills_lock.strip()
        if not lock_path_str:
            default_lock = sk_target / "skills.lock.json"
            if default_lock.is_file():
                lock_path_str = str(default_lock)
        if lock_path_str:
            lock_json = _run_json_cmd(
                [
                    "skill-vet",
                    "verify",
                    str(sk_target),
                    "--lock",
                    lock_path_str,
                    "--format",
                    "json",
                ]
            )
            checks.append(parse_skill_lock_report(lock_json))

    ignored_rules = parse_ignore_rules(args.ignore_rules)
    checks = filter_ignored_checks(checks, ignored_rules, budget_exceeded=budget_exceeded)

    card = UnifiedScorecard(
        target=str(root),
        checks=tuple(checks),
        budget_exceeded=budget_exceeded,
        budget_note=budget_note,
    )
    diff = (
        diff_scorecards(baseline_data, card, max_token_delta=args.max_token_delta)
        if baseline_data is not None
        else None
    )

    min_grade_status, grade_violations = evaluate_min_grade(card, min_grade_arg or None)
    md = render_scorecard_markdown(
        card,
        diff=diff,
        min_grade=min_grade_arg or None,
        grade_violations=grade_violations,
    )
    payload_json = json.dumps(
        card.to_dict(
            diff=diff,
            min_grade=min_grade_arg or None,
            min_grade_status=min_grade_status,
            grade_violations=grade_violations,
        ),
        indent=2,
        ensure_ascii=False,
    )
    if args.sarif_output:
        sarif_path = Path(args.sarif_output)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(render_scorecard_sarif(card) + "\n", encoding="utf-8")
    if args.json_output:
        json_path = Path(args.json_output)
        json_path.parent.mkdir(parents=True, exist_ok=True)
        json_path.write_text(payload_json + "\n", encoding="utf-8")
    if args.markdown_output:
        md_path = Path(args.markdown_output)
        md_path.parent.mkdir(parents=True, exist_ok=True)
        md_path.write_text(md + "\n", encoding="utf-8")
    if args.badge_output:
        badge_path = Path(args.badge_output)
        badge_path.parent.mkdir(parents=True, exist_ok=True)
        badge_content = (
            render_scorecard_badge_json(card)
            if badge_path.suffix.lower() == ".json"
            else render_scorecard_badge_svg(card)
        )
        badge_path.write_text(badge_content + "\n", encoding="utf-8")
    if args.summary_file:
        with Path(args.summary_file).open("a", encoding="utf-8") as fh:
            fh.write(md + "\n")
    _write_github_outputs(
        card,
        args.output_file or None,
        diff=diff,
        min_grade_status=min_grade_status,
    )

    if args.format == "json":
        sys.stdout.write(payload_json + "\n")
    elif args.format == "markdown":
        sys.stdout.write(md + "\n")
    else:
        sys.stdout.write(
            render_scorecard_terminal(
                card,
                diff=diff,
                min_grade=min_grade_arg or None,
                grade_violations=grade_violations,
            )
            + "\n"
        )

    if args.github_annotations:
        for ann_line in render_github_annotations(card):
            sys.stdout.write(ann_line + "\n")

    if args.fail_on_error and card.overall_status == "fail":
        return 1
    if args.fail_on_warning and card.overall_status in ("fail", "warn"):
        return 1
    if min_grade_status == "fail":
        return 1
    if args.fail_on_regression and diff is not None and diff.regressed:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
