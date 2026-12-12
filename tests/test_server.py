"""Tests for n0s1_mcp_server — Phase A1.2 refactor."""
import asyncio
import json
import os
import shutil
import subprocess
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


# ─── 1.1.8: max_items, local excludes, scan outcome, cancellation ────────────

def _tools():
    return {t.name: t for t in asyncio.run(server.list_tools())}


def test_every_scan_tool_offers_max_items():
    scans = [t for n, t in _tools().items() if n.startswith("scan_")]
    assert len(scans) == 10
    assert all(t.inputSchema["properties"]["max_items"]["type"] == "integer" for t in scans)


def test_scan_local_offers_excludes():
    props = _tools()["scan_local"].inputSchema["properties"]
    assert props["exclude"]["type"] == "array" and props["include_default_excluded"]["type"] == "boolean"


def test_max_items_reaches_the_shared_spec(monkeypatch):
    seen = {}
    monkeypatch.setattr(server, "scan_jira", lambda **kw: (seen.update(kw), _fake_scan_result())[1])
    asyncio.run(server.call_tool("scan_jira", {"server": "https://x.atlassian.net", "api_key": "k",
                                               "email": "e", "max_items": 4}))
    assert seen["max_items"] == 4


@pytest.fixture(autouse=True)
def _no_backend_calls(monkeypatch):
    """A scan without an API key sends usage data: don't count test runs."""
    from n0s1.controllers import spark1

    def blocked(*args, **kwargs):
        raise ConnectionError("tests don't contact the n0s1 backend")
    monkeypatch.setattr(spark1.Spark1, "_post_request", blocked)


def test_every_scan_tool_offers_and_passes_private(monkeypatch):
    scans = {n: t for n, t in _tools().items() if n.startswith("scan_")}
    assert len(scans) == 10
    for name, tool in scans.items():
        assert tool.inputSchema["properties"]["private"]["type"] == "boolean"
        seen = []
        target = "_run_local_scan" if name == "scan_local" else name
        monkeypatch.setattr(server, target, lambda **kw: (seen.append(kw["private"]), _fake_scan_result())[1])
        args = {k: "x" for k in tool.inputSchema.get("required", [])}
        asyncio.run(server.call_tool(name, {**args, "private": True}))
        asyncio.run(server.call_tool(name, args))
        assert seen == [True, False], name


def test_scan_local_private_reaches_the_scanner(tmp_path, monkeypatch):
    monkeypatch.setenv("N0S1_TOKEN", "key")
    from n0s1.controllers import spark1

    def contacted(*args, **kwargs):
        raise AssertionError("contacted n0s1")
    monkeypatch.setattr(spark1.Spark1, "is_connected", contacted)
    result = server._run_local_scan(str(tmp_path), private=True)
    assert (result.status, result.mode, result.uploaded) == ("complete", "community", False)


def test_scan_local_skips_dependencies_and_reports_the_outcome(tmp_path, monkeypatch):
    monkeypatch.delenv("N0S1_TOKEN", raising=False)
    secret = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
    (tmp_path / "app.py").write_text(f"k = '{secret}'\n")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "bundle.js").write_text(f"k = '{secret}'\n")
    result = server._run_local_scan(str(tmp_path))
    assert result.status == "complete"
    assert [os.path.basename(f.file).split("#")[0] for f in result.findings] == ["app.py"]
    assert (result.mode, result.uploaded, result.message) == ("community", False, None)
    everything = server._run_local_scan(str(tmp_path), include_default_excluded=True)
    assert everything.summary.total_findings == 2


def test_scan_local_returns_the_backend_uuid_when_uploaded(monkeypatch):
    class FakeScanner:
        def __init__(self, **kw):
            self.report_sensitive_json = {}
            self.raw_chars_scanned = 0
            self.mode, self.uploaded, self.connection_warning = "professional", True, None
        def scan(self):
            return {"uuid": "backend-uuid", "findings": {}}
    monkeypatch.setattr(server._scanner, "SecretScanner", FakeScanner)
    result = server._run_local_scan("/tmp/x")
    assert (result.report_uuid, result.uploaded) == ("backend-uuid", True)


def test_scan_local_failure_says_why(monkeypatch):
    class Broken:
        def __init__(self, **kw):
            raise RuntimeError("path not readable")
    monkeypatch.setattr(server._scanner, "SecretScanner", Broken)
    result = server._run_local_scan("/nope")
    assert result.status == "failed" and "path not readable" in result.message


def test_cancelling_a_call_stops_the_scan(monkeypatch):
    import threading
    started, seen = threading.Event(), {}

    def slow_scan(**kw):
        seen["stop"] = kw["stop_event"]
        started.set()
        kw["stop_event"].wait(5)          # a real scan checks it between items
        return _fake_scan_result()

    monkeypatch.setattr(server, "_run_local_scan", slow_scan)

    async def run():
        task = asyncio.create_task(server.call_tool("scan_local", {"scan_path": "/tmp/x"}))
        await asyncio.to_thread(started.wait, 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(run())
    assert seen["stop"].is_set()


# ─── Verdicts (n0s1 1.2.10) ───────────────────────────────────────────────────

def test_get_scan_findings_takes_an_api_key():
    tools = asyncio.run(server.list_tools())
    gf = next(t for t in tools if t.name == "get_scan_findings")
    assert "n0s1_api_key" in gf.inputSchema["properties"]
    assert set(gf.inputSchema["required"]) == {"report_uuid"}


def test_get_scan_findings_forwards_the_key_and_returns_verdicts(monkeypatch):
    from n0s1.mcp_tools.schemas import Finding, Severity
    seen = {}
    page = FindingsPage(
        report_uuid="abc", total=2,
        findings=[
            Finding(file="f", type="gitlab-pat-routable-versioned", severity=Severity.high,
                    redacted_match="glpa****9r", id="f1", leak_status="credential not valid",
                    leak_reason="401", rule_result="invalid"),
            Finding(file="g", type="generic-api-key", severity=Severity.high, redacted_match="Zq8L****Kd"),
        ],
        usage=Usage(tokens_in_estimate=10, tokens_out_actual=5, tokens_saved_estimate=5, savings_pct=50.0),
    )

    def fake(report_uuid, **kw):
        seen.update(kw)
        return page

    monkeypatch.setattr(server, "get_scan_findings", fake)
    res = asyncio.run(server.call_tool("get_scan_findings", {"report_uuid": "abc", "n0s1_api_key": "k"}))
    assert not res.isError
    assert seen["n0s1_token"] == "k"
    judged, unjudged = res.structuredContent["findings"]
    assert judged["leak_status"] == "credential not valid" and judged["rule_result"] == "invalid"
    assert "leak_status" not in unjudged                       # no verdict: field left out
    FindingsPage.model_validate(res.structuredContent)


def test_analyze_report_returns_verdict_counts(monkeypatch):
    fake_status = AnalysisStatus(report_uuid="abc", ai_analysis_status="complete", message="done",
                                 verdicts={"credential not valid": 2})
    monkeypatch.setattr(server, "analyze_report", lambda *a, **kw: fake_status)
    res = asyncio.run(server.call_tool("analyze_report", {"report_uuid": "abc"}))
    assert res.structuredContent["verdicts"] == {"credential not valid": 2}


# ─── git scanning: clone, git_branches, branches on findings ─────────────────

def test_git_tools_offer_clone_and_git_branches():
    tools = _tools()
    for name in ("scan_github", "scan_gitlab"):
        props = tools[name].inputSchema["properties"]
        assert props["clone"]["type"] == "boolean"
        assert "clone" not in tools[name].inputSchema["required"]
        assert "clone=true" in tools[name].description
    assert tools["scan_local"].inputSchema["properties"]["git_branches"]["type"] == "boolean"
    for name in ("scan_github", "scan_gitlab", "scan_local"):
        assert tools[name].inputSchema["properties"]["git_history"]["type"] == "boolean"


@pytest.mark.parametrize("tool_name,args", [
    ("scan_github", {"api_key": "k", "owner": "o", "repo": "r", "clone": True}),
    ("scan_gitlab", {"api_key": "k", "owner": "g", "repo": "p", "clone": True}),
])
def test_clone_reaches_the_shared_spec(monkeypatch, tool_name, args):
    seen = {}
    monkeypatch.setattr(server, tool_name, lambda **kw: (seen.update(kw), _fake_scan_result())[1])
    asyncio.run(server.call_tool(tool_name, args))
    assert seen["clone"] is True
    asyncio.run(server.call_tool(tool_name, {k: v for k, v in args.items() if k != "clone"}))
    assert seen["clone"] is False
    assert seen["git_history"] is False
    asyncio.run(server.call_tool(tool_name, {**args, "git_history": True}))
    assert seen["git_history"] is True


@pytest.mark.skipif(shutil.which("git") is None, reason="git builds the test repository")
def test_scan_local_git_branches_finds_a_secret_only_on_a_branch(tmp_path, monkeypatch):
    monkeypatch.delenv("N0S1_TOKEN", raising=False)
    git = lambda *a: subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                                     "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", *a],
                                    cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    (tmp_path / "README.md").write_text("hi\n")
    git("add", "-A"); git("commit", "-qm", "one")
    git("checkout", "-qb", "leak")
    (tmp_path / "creds.txt").write_text("k = 'ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'\n")
    git("add", "-A"); git("commit", "-qm", "two")
    git("checkout", "-q", "main")

    assert server._run_local_scan(str(tmp_path)).summary.total_findings == 0
    result = asyncio.run(server.call_tool("scan_local", {"scan_path": str(tmp_path), "git_branches": True}))
    (finding,) = ScanResult.model_validate(result.structuredContent).findings
    assert finding.file == f"{tmp_path}@leak:creds.txt#L1"
    assert (finding.line, finding.branches) == (1, ["leak"])


@pytest.mark.skipif(shutil.which("git") is None, reason="git builds the test repository")
def test_scan_local_git_history_finds_a_deleted_secret(tmp_path, monkeypatch):
    monkeypatch.delenv("N0S1_TOKEN", raising=False)
    git = lambda *a: subprocess.run(["git", "-c", "user.email=t@t", "-c", "user.name=t",
                                     "-c", "init.defaultBranch=main", "-c", "commit.gpgsign=false", *a],
                                    cwd=tmp_path, check=True, capture_output=True)
    git("init", "-q")
    (tmp_path / "creds.txt").write_text("k = 'ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8'\n")
    git("add", "-A"); git("commit", "-qm", "oops")
    git("rm", "-q", "creds.txt"); git("commit", "-qm", "remove")
    commit = subprocess.run(["git", "rev-parse", "HEAD~1"], cwd=tmp_path, capture_output=True,
                            text=True, check=True).stdout.strip()

    assert server._run_local_scan(str(tmp_path), git_branches=True).summary.total_findings == 0
    result = asyncio.run(server.call_tool("scan_local", {"scan_path": str(tmp_path), "git_history": True}))
    (finding,) = ScanResult.model_validate(result.structuredContent).findings
    assert finding.file == f"{tmp_path}@{commit[:12]}:creds.txt#L1"
    assert (finding.history, finding.branches) == (True, ["main"])
