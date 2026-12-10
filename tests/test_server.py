"""Tests for n0s1_mcp_server — Phase A1.2 refactor."""
import asyncio
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
import n0s1_mcp_server as server

from n0s1.mcp_tools import (
    AnalysisStatus,
    Finding,
    FindingsPage,
    ScanResult,
    ScanSummary,
    Severity,
    Status,
    Usage,
)

# ─── Helpers ─────────────────────────────────────────────────────────────────

_SHARED_SPEC_TOOLS = {
    "scan_jira", "scan_confluence", "scan_slack", "scan_asana", "scan_linear",
    "scan_zendesk", "scan_wrike", "scan_github", "scan_gitlab",
    "get_scan_status", "get_scan_findings",
}
_LOCAL_TOOLS = {"scan_local"}
_ANALYSIS_TOOLS = {"analyze_report"}
_ALL_TOOLS = _SHARED_SPEC_TOOLS | _LOCAL_TOOLS | _ANALYSIS_TOOLS


def _fake_scan_result(report_uuid="test-uuid"):
    return ScanResult(
        report_uuid=report_uuid,
        status="complete",
        summary=ScanSummary(
            total_findings=1,
            by_severity={Severity.high: 1},
            by_type={"aws-access-token": 1},
        ),
        findings=[
            Finding(
                file="https://jira.example.com/browse/SEC-1",
                line=None,
                type="aws-access-token",
                severity=Severity.high,
                redacted_match="AKIA****MPLE",
            )
        ],
        usage=Usage(
            tokens_in_estimate=100,
            tokens_out_actual=50,
            tokens_saved_estimate=50,
            savings_pct=50.0,
        ),
    )


# ─── Registration tests ───────────────────────────────────────────────────────

def test_list_tools_returns_all_expected_names():
    tools = asyncio.run(server.list_tools())
    names = {t.name for t in tools}
    assert names == _ALL_TOOLS


def test_shared_spec_tools_all_registered():
    tools = asyncio.run(server.list_tools())
    names = {t.name for t in tools}
    assert _SHARED_SPEC_TOOLS.issubset(names)


def test_scan_local_registered():
    tools = asyncio.run(server.list_tools())
    names = {t.name for t in tools}
    assert "scan_local" in names


def test_each_tool_has_required_fields():
    tools = asyncio.run(server.list_tools())
    for tool in tools:
        assert tool.name
        assert tool.description
        assert "properties" in tool.inputSchema
        assert "required" in tool.inputSchema


# ─── Backwards-compatible argument names ─────────────────────────────────────

def test_scan_jira_required_args():
    tools = asyncio.run(server.list_tools())
    jira = next(t for t in tools if t.name == "scan_jira")
    assert set(jira.inputSchema["required"]) == {"server", "email", "api_key"}


def test_scan_github_required_args():
    tools = asyncio.run(server.list_tools())
    gh = next(t for t in tools if t.name == "scan_github")
    assert set(gh.inputSchema["required"]) == {"api_key", "owner"}


def test_scan_slack_required_args():
    tools = asyncio.run(server.list_tools())
    sl = next(t for t in tools if t.name == "scan_slack")
    assert set(sl.inputSchema["required"]) == {"api_key"}


def test_scan_local_required_args():
    tools = asyncio.run(server.list_tools())
    loc = next(t for t in tools if t.name == "scan_local")
    assert set(loc.inputSchema["required"]) == {"scan_path"}


def test_analyze_report_registered():
    tools = asyncio.run(server.list_tools())
    assert any(t.name == "analyze_report" for t in tools)


def test_analyze_report_required_args():
    tools = asyncio.run(server.list_tools())
    ar = next(t for t in tools if t.name == "analyze_report")
    assert set(ar.inputSchema["required"]) == {"report_uuid"}


# ─── Passthrough args present in schemas ─────────────────────────────────────

@pytest.mark.parametrize("tool_name", list(_SHARED_SPEC_TOOLS - {"get_scan_status", "get_scan_findings"}) + ["scan_local"])
def test_report_format_and_show_secret_present(tool_name):
    tools = asyncio.run(server.list_tools())
    tool = next(t for t in tools if t.name == tool_name)
    props = tool.inputSchema["properties"]
    assert "report_format" in props
    assert "show_matched_secret_on_logs" in props


@pytest.mark.parametrize("tool_name", list(_SHARED_SPEC_TOOLS - {"get_scan_status", "get_scan_findings"}))
def test_ai_analysis_and_n0s1_api_key_present(tool_name):
    tools = asyncio.run(server.list_tools())
    tool = next(t for t in tools if t.name == tool_name)
    props = tool.inputSchema["properties"]
    assert "ai_analysis" in props
    assert "n0s1_api_key" in props


# ─── Round-trip tests ─────────────────────────────────────────────────────────

@pytest.mark.parametrize("tool_name,args", [
    ("scan_jira",       {"server": "https://x.atlassian.net", "email": "u@x.com", "api_key": "tok"}),
    ("scan_confluence", {"server": "https://x.atlassian.net", "email": "u@x.com", "api_key": "tok"}),
    ("scan_slack",      {"api_key": "xoxb-fake"}),
    ("scan_asana",      {"api_key": "fake"}),
    ("scan_linear",     {"api_key": "lin_api_fake"}),
    ("scan_zendesk",    {"server": "x.zendesk.com", "email": "u@x.com", "api_key": "tok"}),
    ("scan_wrike",      {"api_key": "fake"}),
    ("scan_github",     {"api_key": "ghp_fake", "owner": "spark1security"}),
    ("scan_gitlab",     {"api_key": "glpat_fake", "owner": "mygroup"}),
])
def test_call_tool_returns_valid_json_scan_result(tool_name, args, monkeypatch):
    fake = _fake_scan_result()

    # Patch the shared-spec function imported in server module.
    fn_name = tool_name  # e.g. "scan_jira"
    monkeypatch.setattr(server, fn_name, lambda *a, **kw: fake)

    results = asyncio.run(server.call_tool(tool_name, args))
    assert not results.isError
    assert results.structuredContent is not None
    parsed = ScanResult.model_validate(results.structuredContent)
    assert parsed.status == "complete"
    assert parsed.summary.total_findings == 1


def test_call_tool_scan_local_returns_valid_json(monkeypatch):
    fake = _fake_scan_result()
    monkeypatch.setattr(server, "_run_local_scan", lambda *a, **kw: fake)
    results = asyncio.run(server.call_tool("scan_local", {"scan_path": "/tmp/test"}))
    assert not results.isError
    assert results.structuredContent is not None
    parsed = ScanResult.model_validate(results.structuredContent)
    assert parsed.status == "complete"


def test_call_tool_get_scan_status(monkeypatch):
    fake_status = Status(report_uuid="abc", status="complete", progress_pct=100.0)
    monkeypatch.setattr(server, "get_scan_status", lambda *a, **kw: fake_status)
    results = asyncio.run(server.call_tool("get_scan_status", {"report_uuid": "abc"}))
    assert not results.isError
    parsed = Status.model_validate(results.structuredContent)
    assert parsed.status == "complete"


def test_call_tool_get_scan_findings(monkeypatch):
    fake_page = FindingsPage(
        report_uuid="abc",
        findings=[],
        total=0,
        usage=Usage(tokens_in_estimate=10, tokens_out_actual=5, tokens_saved_estimate=5, savings_pct=50.0),
    )
    monkeypatch.setattr(server, "get_scan_findings", lambda *a, **kw: fake_page)
    results = asyncio.run(server.call_tool("get_scan_findings", {"report_uuid": "abc"}))
    assert not results.isError
    FindingsPage.model_validate(results.structuredContent)


def test_call_tool_analyze_report_returns_valid_json(monkeypatch):
    fake_status = AnalysisStatus(
        report_uuid="abc",
        ai_analysis_status="queued",
        message="Analysis queued successfully",
    )
    monkeypatch.setattr(server, "analyze_report", lambda *a, **kw: fake_status)
    results = asyncio.run(server.call_tool("analyze_report", {"report_uuid": "abc"}))
    assert not results.isError
    parsed = AnalysisStatus.model_validate(results.structuredContent)
    assert parsed.ai_analysis_status == "queued"


def test_analyze_report_schema_has_wait_minutes():
    tools = asyncio.run(server.list_tools())
    ar = next(t for t in tools if t.name == "analyze_report")
    assert "wait_minutes" in ar.inputSchema["properties"]
    assert ar.inputSchema["properties"]["wait_minutes"]["type"] == "integer"


def test_analyze_report_forwards_wait_minutes(monkeypatch):
    captured = {}

    def fake_analyze_report(*a, **kw):
        captured.update(kw)
        return AnalysisStatus(report_uuid="abc", ai_analysis_status="complete", message="done")

    monkeypatch.setattr(server, "analyze_report", fake_analyze_report)
    asyncio.run(server.call_tool("analyze_report", {"report_uuid": "abc", "wait_minutes": 2}))
    assert captured.get("wait_minutes") == 2


def test_analyze_report_omits_wait_minutes_when_not_provided(monkeypatch):
    captured = {}

    def fake_analyze_report(*a, **kw):
        captured.update(kw)
        return AnalysisStatus(report_uuid="abc", ai_analysis_status="pending", message="pending")

    monkeypatch.setattr(server, "analyze_report", fake_analyze_report)
    asyncio.run(server.call_tool("analyze_report", {"report_uuid": "abc"}))
    assert captured.get("wait_minutes") is None


# ─── Error handling ───────────────────────────────────────────────────────────

def test_call_tool_unknown_name():
    results = asyncio.run(server.call_tool("scan_unknown", {}))
    assert results.isError
    assert "Error" in results.content[0].text


def test_call_tool_missing_required_arg():
    # scan_jira without 'server' should produce an error (KeyError)
    results = asyncio.run(server.call_tool("scan_jira", {"email": "u@x.com", "api_key": "tok"}))
    assert results.isError
    assert "Error" in results.content[0].text


# ─── Env-var fallback ─────────────────────────────────────────────────────────

def test_github_env_fallback_reaches_shared_spec(monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "env-token-999")
    captured = {}

    def fake_scan_github(*a, **kw):
        captured.update(kw)
        return _fake_scan_result()

    monkeypatch.setattr(server, "scan_github", fake_scan_github)
    asyncio.run(server.call_tool("scan_github", {"owner": "myorg"}))
    assert captured.get("api_key") == "env-token-999"


def test_jira_env_fallback_reaches_shared_spec(monkeypatch):
    monkeypatch.setenv("JIRA_TOKEN", "jira-env-tok")
    monkeypatch.setenv("JIRA_EMAIL", "env@example.com")
    captured = {}

    def fake_scan_jira(*a, **kw):
        captured.update(kw)
        return _fake_scan_result()

    monkeypatch.setattr(server, "scan_jira", fake_scan_jira)
    asyncio.run(server.call_tool("scan_jira", {"server": "https://x.atlassian.net"}))
    assert captured.get("api_key") == "jira-env-tok"
    assert captured.get("email") == "env@example.com"


# ─── stdio_context ───────────────────────────────────────────────────────────

def test_stdio_context_defaults():
    ctx = server.stdio_context()
    assert ctx.user_id is None
    assert ctx.token_id is None
    assert ctx.on_scan_event is None
    assert ctx.runner == "DOCKER"


def test_stdio_context_runner_env_override(monkeypatch):
    monkeypatch.setenv("RUNNER_ENV", "AWS")
    ctx = server.stdio_context()
    assert ctx.runner == "AWS"


# ─── server.json manifest consistency ────────────────────────────────────────

def test_server_json_version_matches_pyproject():
    import tomllib
    import pathlib
    root = pathlib.Path(__file__).parent.parent
    with open(root / "pyproject.toml", "rb") as f:
        pyproject = tomllib.load(f)
    with open(root / "server.json") as f:
        manifest = json.load(f)
    assert manifest["version"] == pyproject["project"]["version"]


def test_analyze_report_description_covers_new_statuses_and_revocation():
    tools = asyncio.run(server.list_tools())
    ar = next(t for t in tools if t.name == "analyze_report")
    for status in ("'complete'", "'failed'", "'cancelled'", "'expired'", "'revocation_pending'"):
        assert status in ar.description
    assert "Never sends a credential revocation" in ar.description


def test_get_scan_status_passes_the_api_key(monkeypatch):
    seen = {}

    def fake(report_uuid, **kw):
        seen.update(kw, report_uuid=report_uuid)
        return Status(report_uuid=report_uuid, status="complete", ai_analysis_status="cancelled")

    monkeypatch.setattr(server, "get_scan_status", fake)
    results = asyncio.run(server.call_tool("get_scan_status", {"report_uuid": "abc", "n0s1_api_key": "k"}))
    assert not results.isError
    assert seen["report_uuid"] == "abc" and seen["n0s1_token"] == "k"
    assert Status.model_validate(results.structuredContent).ai_analysis_status == "cancelled"


def test_descriptions_match_what_the_tools_do():
    tools = {t.name: t for t in asyncio.run(server.list_tools())}
    local = tools["scan_local"]
    assert "Fully local — no network calls" not in local.description
    assert "N0S1_TOKEN" in local.description and "--ai-analysis" in local.description
    assert local.annotations.openWorldHint is True
    status = tools["get_scan_status"]
    assert "backend" in status.description and "n0s1_api_key" in status.inputSchema["properties"]
    assert status.annotations.openWorldHint is True
    assert "'skipped'" in tools["analyze_report"].description
