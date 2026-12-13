import asyncio
import json
import os
import threading
import uuid

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool, ToolAnnotations

from n0s1.mcp_tools import (
    AnalysisStatus,
    Finding,
    FindingsPage,
    ScanResult,
    ScanSummary,
    Severity,
    Status,
    ToolContext,
    Usage,
    analyze_report,
    finding_branches,
    finding_history,
    get_scan_findings,
    get_scan_status,
    redact_match,
    scan_outcome,
    scan_asana,
    scan_confluence,
    scan_github,
    scan_gitlab,
    scan_jira,
    scan_linear,
    scan_slack,
    scan_wrike,
    scan_zendesk,
    usage_block,
)

try:
    import scanner as _scanner
except ImportError:
    import n0s1.scanner as _scanner

app = Server("n0s1")

# ─── stdio ToolContext factory ────────────────────────────────────────────────

def stdio_context() -> ToolContext:
    return ToolContext(
        user_id=None,
        token_id=None,
        agent_session_id=None,
        runner=os.getenv("RUNNER_ENV", "DOCKER"),
        on_scan_event=None,
    )

# ─── Local scan helper (scan_local is not in the shared spec) ────────────────

def _run_local_scan(
    scan_path: str,
    regex_file: str | None = None,
    report_format: str = "n0s1",
    show_matched_secret_on_logs: bool = False,
    report_uuid: str | None = None,
    exclude: list[str] | None = None,
    include_default_excluded: bool = False,
    max_items: int | None = None,
    private: bool = False,
    git_branches: bool = False,
    git_history: bool = False,
    stop_event: threading.Event | None = None,
) -> ScanResult:
    local_uuid = report_uuid or str(uuid.uuid4())
    kwargs: dict = {
        "scan_path": scan_path,
        "show_matched_secret_on_logs": show_matched_secret_on_logs,
        "post_comment": False,
        "report_format": report_format,
        "exclude": list(exclude or []),
        "default_excludes": not include_default_excluded,
        "git_branches": bool(git_branches),
        "git_history": bool(git_history),
    }
    if regex_file:
        kwargs["regex_file"] = regex_file
    if report_uuid:
        kwargs["report_uuid"] = report_uuid
    if max_items:
        kwargs["max_items"] = max_items
    if private:
        kwargs["private"] = True

    try:
        s = _scanner.SecretScanner(target="local_scan", **kwargs)
        s.stop_event = stop_event
        report_json = s.scan()
        sensitive_json = s.report_sensitive_json
        outcome = scan_outcome(s)
        # Uploaded: the backend assigned the UUID the dashboard shows.
        final_uuid = (report_json.get("uuid") if outcome.get("uploaded") else None) or local_uuid

        findings_list: list[Finding] = []
        for fid, f in (report_json.get("findings") or {}).items():
            matched_cfg = f.get("details", {}).get("matched_regex_config") or {}
            secret_type = matched_cfg.get("id", "unknown")
            raw = ""
            if sensitive_json:
                raw = sensitive_json.get("findings", {}).get(fid, {}).get("sensitive_secret", "")
            if not raw:
                raw = f.get("mocked_secret", "") or f.get("secret", "")
            url = f.get("url", "")
            line_number = None
            if "#L" in url:
                try:
                    line_number = int(url.split("#L")[-1])
                except (ValueError, IndexError):
                    pass
            findings_list.append(Finding(
                file=url,
                line=line_number,
                type=secret_type,
                severity=Severity.high,
                redacted_match=redact_match(str(raw), secret_type),
                branches=finding_branches(f),
                history=finding_history(f),
            ))

        by_severity: dict[Severity, int] = {}
        by_type: dict[str, int] = {}
        for finding in findings_list:
            by_severity[finding.severity] = by_severity.get(finding.severity, 0) + 1
            by_type[finding.type] = by_type.get(finding.type, 0) + 1

        summary = ScanSummary(
            total_findings=len(findings_list),
            by_severity=by_severity,
            by_type=by_type,
        )
        use = usage_block(s.raw_chars_scanned, report_json)
        return ScanResult(
            report_uuid=final_uuid,
            status="complete",
            summary=summary,
            findings=findings_list,
            usage=use,
            **outcome,
        )
    except Exception as exc:
        return ScanResult(
            report_uuid=local_uuid,
            status="failed",
            summary=ScanSummary(total_findings=0, by_severity={}, by_type={}),
            usage=Usage(
                tokens_in_estimate=0,
                tokens_out_actual=0,
                tokens_saved_estimate=0,
                savings_pct=0.0,
            ),
            message=f"Scan failed: {exc}",
        )

# ─── Output schemas (derived from Pydantic models) ───────────────────────────

_SCAN_SCHEMA     = ScanResult.model_json_schema()
_STATUS_SCHEMA   = Status.model_json_schema()
_FINDINGS_SCHEMA = FindingsPage.model_json_schema()
_ANALYSIS_SCHEMA = AnalysisStatus.model_json_schema()

# Shared annotations
# scan_* tools read from the target platform but write a report to the n0s1
# backend, so readOnlyHint=False; they never delete or modify source content.
_SCAN_ANN  = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True)
_READ_ANN  = ToolAnnotations(readOnlyHint=True,  openWorldHint=False)
_WRITE_ANN = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True)

# ─── Tool definitions ─────────────────────────────────────────────────────────

@app.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="scan_jira",
            description=(
                "Read Jira tickets and comments to detect leaked secrets (API keys, tokens, passwords). "
                "Never modifies Jira — no comments are posted, no tickets are changed. "
                "Auth: requires JIRA_TOKEN and JIRA_EMAIL env vars, or pass api_key/email directly. "
                "Side effects: a redacted scan report is uploaded to the n0s1 backend; "
                "set allow_secret_upload=True to also upload AES-encrypted secret values for AI validation. "
                "Returns redacted findings — raw secret values are never included in the output. "
                "Subject to Jira API rate limits."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "server":        {"type": "string", "description": "Jira server URL e.g. https://company.atlassian.net"},
                    "email":         {"type": "string", "description": "Jira user email (or set JIRA_EMAIL env var)"},
                    "api_key":       {"type": "string", "description": "Jira API token (or set JIRA_TOKEN env var)"},
                    "scope":         {"type": "string", "description": "JQL query e.g. jql:project = SEC"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "ai_analysis":   {"type": "boolean", "description": "Queue async AI credential validation after the scan (requires n0s1 Pro)"},
                    "n0s1_api_key":  {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                    "allow_secret_upload": {"type": "boolean", "description": "Upload AES-encrypted secret values to the n0s1 backend for AI validation (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many items (tickets, pages, messages or files). Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                },
                "required": ["server", "email", "api_key"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=_SCAN_ANN,
        ),
        Tool(
            name="scan_confluence",
            description=(
                "Read Confluence pages and comments to detect leaked secrets (API keys, tokens, passwords). "
                "Never modifies Confluence — no pages or comments are written. "
                "Auth: requires CONFLUENCE_TOKEN (falls back to JIRA_TOKEN) and CONFLUENCE_EMAIL "
                "(falls back to JIRA_EMAIL) env vars, or pass api_key/email directly. "
                "Side effects: a redacted scan report is uploaded to the n0s1 backend; "
                "set allow_secret_upload=True to also upload AES-encrypted secret values for AI validation. "
                "Returns redacted findings — raw secret values are never included in the output. "
                "Subject to Confluence API rate limits."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "server":        {"type": "string", "description": "Confluence server URL e.g. https://company.atlassian.net"},
                    "email":         {"type": "string", "description": "Confluence user email (or set CONFLUENCE_EMAIL / JIRA_EMAIL env var)"},
                    "api_key":       {"type": "string", "description": "Confluence API token (or set CONFLUENCE_TOKEN / JIRA_TOKEN env var)"},
                    "scope":         {"type": "string", "description": "CQL query e.g. cql:space=SEC and type=page"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "ai_analysis":   {"type": "boolean", "description": "Queue async AI credential validation after the scan (requires n0s1 Pro)"},
                    "n0s1_api_key":  {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                    "allow_secret_upload": {"type": "boolean", "description": "Upload AES-encrypted secret values to the n0s1 backend for AI validation (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many items (tickets, pages, messages or files). Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                },
                "required": ["server", "email", "api_key"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=_SCAN_ANN,
        ),
        Tool(
            name="scan_slack",
            description=(
                "Read Slack messages to detect leaked secrets (API keys, tokens, passwords). "
                "Never modifies Slack — no messages are posted or edited. "
                "Auth: requires a bot token with channels:history and channels:read scopes; "
                "set SLACK_TOKEN env var or pass api_key directly. "
                "Side effects: a redacted scan report is uploaded to the n0s1 backend; "
                "set allow_secret_upload=True to also upload AES-encrypted secret values for AI validation. "
                "Returns redacted findings — raw secret values are never included in the output. "
                "Subject to Slack API rate limits."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "api_key":       {"type": "string", "description": "Slack bot token with channels:history and channels:read scopes (or set SLACK_TOKEN env var)"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "ai_analysis":   {"type": "boolean", "description": "Queue async AI credential validation after the scan (requires n0s1 Pro)"},
                    "n0s1_api_key":  {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                    "allow_secret_upload": {"type": "boolean", "description": "Upload AES-encrypted secret values to the n0s1 backend for AI validation (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many items (tickets, pages, messages or files). Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                },
                "required": ["api_key"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=_SCAN_ANN,
        ),
        Tool(
            name="scan_github",
            description=(
                "Read GitHub repository code, issues, and pull requests to detect leaked secrets. "
                "Never modifies GitHub — no commits, comments, or PRs are created. "
                "Auth: requires a personal access token with repo (or public_repo) scope; "
                "set GITHUB_TOKEN env var or pass api_key directly. "
                "Side effects: a redacted scan report is uploaded to the n0s1 backend; "
                "set allow_secret_upload=True to also upload AES-encrypted secret values for AI validation. "
                "Returns redacted findings — raw secret values are never included in the output. "
                "Subject to GitHub API rate limits (5,000 req/hr authenticated); pass clone=true to "
                "scan a temporary local clone instead (faster, no rate limits; needs only read access)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "api_key": {"type": "string", "description": "GitHub personal access token with repo scope (or set GITHUB_TOKEN env var)"},
                    "owner":   {"type": "string", "description": "GitHub org or user name"},
                    "repo":    {"type": "string", "description": "Repository name (optional — omit to scan all repos for owner)"},
                    "branch":  {"type": "string", "description": "Branch to scan (optional — defaults to default branch)"},
                    "clone": {"type": "boolean", "description": "Clone each repository (bare, latest commit of every branch) into a temporary folder on this machine and scan the clone instead of fetching every file through the API: much faster for repos with many branches, and no API rate limits. The clone is deleted after each repository. Each file version is scanned once; its findings list the branches holding it and link to the commit. Default: false"},
                    "git_history": {"type": "boolean", "description": "With clone: clone the whole history and also scan every older file version of the branches, so a secret committed and deleted later is found. Such findings have history=true and link to the commit that added the file version. Slower to clone. Default: false"},
                    "scope":   {"type": "string", "description": "Search query e.g. search:org:myorg"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "ai_analysis":   {"type": "boolean", "description": "Queue async AI credential validation after the scan (requires n0s1 Pro)"},
                    "n0s1_api_key":  {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                    "allow_secret_upload": {"type": "boolean", "description": "Upload AES-encrypted secret values to the n0s1 backend for AI validation (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many items (tickets, pages, messages or files). Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                },
                "required": ["api_key", "owner"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=_SCAN_ANN,
        ),
        Tool(
            name="scan_gitlab",
            description=(
                "Read GitLab project code, issues, and merge requests to detect leaked secrets. "
                "Never modifies GitLab — no commits, comments, or MRs are created. "
                "Auth: requires a personal access token with read_api scope; "
                "set GITLAB_TOKEN env var or pass api_key directly. "
                "Side effects: a redacted scan report is uploaded to the n0s1 backend; "
                "set allow_secret_upload=True to also upload AES-encrypted secret values for AI validation. "
                "Returns redacted findings — raw secret values are never included in the output. "
                "Subject to GitLab API rate limits; pass clone=true to scan a temporary local clone "
                "instead (faster, no rate limits; needs read_repository scope)."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "api_key": {"type": "string", "description": "GitLab personal access token with read_api scope (or set GITLAB_TOKEN env var)"},
                    "server":  {"type": "string", "description": "GitLab server URL (default: https://gitlab.com or GITLAB_URL env var)"},
                    "owner":   {"type": "string", "description": "GitLab group or user name"},
                    "repo":    {"type": "string", "description": "Project name (optional — omit to scan all projects for owner)"},
                    "branch":  {"type": "string", "description": "Branch to scan (optional — defaults to default branch)"},
                    "clone": {"type": "boolean", "description": "Clone each repository (bare, latest commit of every branch) into a temporary folder on this machine and scan the clone instead of fetching every file through the API: much faster for repos with many branches, and no API rate limits. The clone is deleted after each repository. Each file version is scanned once; its findings list the branches holding it and link to the commit. Default: false"},
                    "git_history": {"type": "boolean", "description": "With clone: clone the whole history and also scan every older file version of the branches, so a secret committed and deleted later is found. Such findings have history=true and link to the commit that added the file version. Slower to clone. Default: false"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "ai_analysis":   {"type": "boolean", "description": "Queue async AI credential validation after the scan (requires n0s1 Pro)"},
                    "n0s1_api_key":  {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                    "allow_secret_upload": {"type": "boolean", "description": "Upload AES-encrypted secret values to the n0s1 backend for AI validation (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many items (tickets, pages, messages or files). Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                },
                "required": ["api_key", "owner"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=_SCAN_ANN,
        ),
        Tool(
            name="scan_zendesk",
            description=(
                "Read Zendesk tickets and comments to detect leaked secrets (API keys, tokens, passwords). "
                "Never modifies Zendesk — no tickets or comments are written. "
                "Auth: requires ZENDESK_TOKEN, ZENDESK_EMAIL, and ZENDESK_SERVER env vars, "
                "or pass server/email/api_key directly. "
                "Side effects: a redacted scan report is uploaded to the n0s1 backend; "
                "set allow_secret_upload=True to also upload AES-encrypted secret values for AI validation. "
                "Returns redacted findings — raw secret values are never included in the output. "
                "Subject to Zendesk API rate limits."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "server":  {"type": "string", "description": "Zendesk subdomain e.g. mycompany.zendesk.com (or set ZENDESK_SERVER env var)"},
                    "email":   {"type": "string", "description": "Zendesk agent email (or set ZENDESK_EMAIL env var)"},
                    "api_key": {"type": "string", "description": "Zendesk API token (or set ZENDESK_TOKEN env var)"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "ai_analysis":   {"type": "boolean", "description": "Queue async AI credential validation after the scan (requires n0s1 Pro)"},
                    "n0s1_api_key":  {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                    "allow_secret_upload": {"type": "boolean", "description": "Upload AES-encrypted secret values to the n0s1 backend for AI validation (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many items (tickets, pages, messages or files). Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                },
                "required": ["server", "email", "api_key"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=_SCAN_ANN,
        ),
        Tool(
            name="scan_linear",
            description=(
                "Read Linear issues and comments to detect leaked secrets (API keys, tokens, passwords). "
                "Never modifies Linear — no issues or comments are written. "
                "Auth: requires a Linear personal API key (lin_api_...); "
                "set LINEAR_TOKEN env var or pass api_key directly. "
                "Side effects: a redacted scan report is uploaded to the n0s1 backend; "
                "set allow_secret_upload=True to also upload AES-encrypted secret values for AI validation. "
                "Returns redacted findings — raw secret values are never included in the output. "
                "Subject to Linear API rate limits."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "api_key": {"type": "string", "description": "Linear personal API key (lin_api_...) (or set LINEAR_TOKEN env var)"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "ai_analysis":   {"type": "boolean", "description": "Queue async AI credential validation after the scan (requires n0s1 Pro)"},
                    "n0s1_api_key":  {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                    "allow_secret_upload": {"type": "boolean", "description": "Upload AES-encrypted secret values to the n0s1 backend for AI validation (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many items (tickets, pages, messages or files). Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                },
                "required": ["api_key"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=_SCAN_ANN,
        ),
        Tool(
            name="scan_asana",
            description=(
                "Read Asana tasks and comments to detect leaked secrets (API keys, tokens, passwords). "
                "Never modifies Asana — no tasks or comments are written. "
                "Auth: requires an Asana personal access token; "
                "set ASANA_TOKEN env var or pass api_key directly. "
                "Side effects: a redacted scan report is uploaded to the n0s1 backend; "
                "set allow_secret_upload=True to also upload AES-encrypted secret values for AI validation. "
                "Returns redacted findings — raw secret values are never included in the output. "
                "Subject to Asana API rate limits."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "api_key": {"type": "string", "description": "Asana personal access token (or set ASANA_TOKEN env var)"},
                    "scope":   {"type": "string", "description": "Workspace or project scope filter"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "ai_analysis":   {"type": "boolean", "description": "Queue async AI credential validation after the scan (requires n0s1 Pro)"},
                    "n0s1_api_key":  {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                    "allow_secret_upload": {"type": "boolean", "description": "Upload AES-encrypted secret values to the n0s1 backend for AI validation (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many items (tickets, pages, messages or files). Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                },
                "required": ["api_key"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=_SCAN_ANN,
        ),
        Tool(
            name="scan_wrike",
            description=(
                "Read Wrike tasks and comments to detect leaked secrets (API keys, tokens, passwords). "
                "Never modifies Wrike — no tasks or comments are written. "
                "Auth: requires a Wrike permanent access token; "
                "set WRIKE_TOKEN env var or pass api_key directly. "
                "Side effects: a redacted scan report is uploaded to the n0s1 backend; "
                "set allow_secret_upload=True to also upload AES-encrypted secret values for AI validation. "
                "Returns redacted findings — raw secret values are never included in the output. "
                "Subject to Wrike API rate limits."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "api_key": {"type": "string", "description": "Wrike permanent access token (or set WRIKE_TOKEN env var)"},
                    "scope":   {"type": "string", "description": "Folder or space scope filter"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "ai_analysis":   {"type": "boolean", "description": "Queue async AI credential validation after the scan (requires n0s1 Pro)"},
                    "n0s1_api_key":  {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                    "allow_secret_upload": {"type": "boolean", "description": "Upload AES-encrypted secret values to the n0s1 backend for AI validation (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many items (tickets, pages, messages or files). Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                },
                "required": ["api_key"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=_SCAN_ANN,
        ),
        Tool(
            name="scan_local",
            description=(
                "Scan a local filesystem path for leaked secrets (API keys, tokens, passwords). "
                "Never modifies scanned files. No authentication required. "
                "Network: with no N0S1_TOKEN set the scan is fully local and sends nothing. With "
                "N0S1_TOKEN set, the report is uploaded to the n0s1 backend (redacted: no raw "
                "secret values), as for every n0s1 Professional scan. The result's mode, uploaded and "
                "message fields say what happened: tell the user if a key was set but the report was "
                "not uploaded. "
                "Skips dependency, build and cache folders by default (node_modules, dist, __pycache__, "
                ".venv, venv, .git/objects, ...); pass exclude to skip more, or include_default_excluded "
                "to scan them too. "
                "Pass git_branches=true to also scan every branch of the git repositories found, "
                "not only the files checked out, and git_history=true to also scan every older "
                "file version in their history. "
                "AI validation of the findings isn't available from this tool; run "
                "`n0s1 local_scan --ai-analysis` from the CLI instead. "
                "Returns redacted findings — raw secret values are never included in the output."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "scan_path":     {"type": "string", "description": "Absolute or relative path to scan"},
                    "regex_file":    {"type": "string", "description": "Path to custom regex YAML file (optional)"},
                    "report_format": {"type": "string", "enum": ["n0s1", "sarif", "gitlab"], "default": "n0s1", "description": "Output report format"},
                    "show_matched_secret_on_logs": {"type": "boolean", "description": "Include redacted secret snippets in logs (default: false)"},
                    "report_uuid": {"type": "string", "description": "UUID to assign to the scan report; overrides the auto-generated one"},
                    "max_items": {"type": "integer", "minimum": 1, "description": "Stop after scanning this many files. Use a small value for a quick first pass."},
                    "private": {"type": "boolean", "description": "Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: false)"},
                    "exclude": {"type": "array", "items": {"type": "string"}, "description": "More file or folder names to skip, e.g. [\"build\", \"fixtures\"]"},
                    "include_default_excluded": {"type": "boolean", "description": "Also scan the folders skipped by default (node_modules, dist, .git/objects, ...). Default: false"},
                    "git_branches": {"type": "boolean", "description": "For git repositories in (or holding) scan_path, also scan the latest commit of every branch, local and remote-tracking, read from git without checking anything out. Each file version is scanned once; versions identical to the working tree are skipped. Findings on a branch list their branches. Default: false"},
                    "git_history": {"type": "boolean", "description": "Implies git_branches, then also scans every older file version in the history of those branches, so a secret committed and deleted later is found. Each version is scanned once; such findings have history=true, name the commit that added the file version, and list the branches whose history holds it. Default: false"},
                },
                "required": ["scan_path"],
            },
            outputSchema=_SCAN_SCHEMA,
            annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True),  # uploads with N0S1_TOKEN
        ),
        Tool(
            name="get_scan_status",
            description=(
                "Return the current status of a scan, including its AI analysis status "
                "('cancelled', 'expired', ... as analyze_report reports them). Read-only. "
                "Scans started by this server come from its own state; for a completed scan or a "
                "UUID it doesn't know (started elsewhere or before a restart) it asks the n0s1 "
                "backend when an API key is available (n0s1_api_key or N0S1_TOKEN). "
                "Returns 'pending' if the report_uuid is known neither here nor on the backend."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "report_uuid": {"type": "string", "description": "UUID returned by the originating scan_* call"},
                    "n0s1_api_key": {"type": "string", "description": "n0s1 API key; overrides the N0S1_TOKEN env var"},
                },
                "required": ["report_uuid"],
            },
            outputSchema=_STATUS_SCHEMA,
            annotations=ToolAnnotations(readOnlyHint=True, openWorldHint=True),  # may ask the n0s1 backend
        ),
        Tool(
            name="get_scan_findings",
            description=(
                "Return a paginated list of findings for a completed scan. "
                "Read-only with no side effects. "
                "All secret values are redacted — raw secrets are never returned. "
                "Once AI analysis has judged a finding, it carries its verdict: leak_status "
                "('live valid credential', 'credential not valid', 'unable to validate', 'error testing'), "
                "leak_reason, rule_result and, for a live credential, analysis. "
                "For a scan uploaded to n0s1 (or one from before a restart) it reads the backend's copy "
                "when an API key is available (n0s1_api_key or N0S1_TOKEN). "
                "Pass next_cursor from a previous response to retrieve subsequent pages."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "report_uuid": {"type": "string", "description": "UUID returned by the originating scan_* call"},
                    "n0s1_api_key": {"type": "string", "description": "n0s1 API key (or set N0S1_TOKEN env var): reads verdicts written after the scan"},
                    "page":     {"type": "string", "description": "Opaque cursor from a previous response (omit for first page)"},
                    "severity": {"type": "string", "enum": ["info", "low", "medium", "high", "critical"], "description": "Filter findings to this severity level"},
                },
                "required": ["report_uuid"],
            },
            outputSchema=_FINDINGS_SCHEMA,
            annotations=_READ_ANN,
        ),
        Tool(
            name="analyze_report",
            description=(
                "Submit or advance async AI credential validation for a previously uploaded scan report. "
                "Side effects: sends live HTTP validation requests to check whether discovered credentials "
                "are still active — this contacts the services where the secrets were found. "
                "Auth: requires n0s1_api_key or N0S1_TOKEN env var (n0s1 Professional account). "
                "Never sends a credential revocation: while one is approved for the report it runs nothing "
                "and returns 'revocation_pending' (the user runs `n0s1 analyze` instead). "
                "Call once to queue, then poll until ai_analysis_status is 'complete', 'failed', "
                "'cancelled' or 'expired'. Once there are verdicts it returns their count per leak_status "
                "in `verdicts`; get_scan_findings returns each finding's verdict. "
                "Returns 'skipped' for a scan uploaded without AI analysis: "
                "AI analysis can't be added to an existing scan, run a new scan with ai_analysis=true. "
                "Pass report_file when status is 'waiting_client' to inject credentials into validators. "
                "Pass wait_minutes to block until a terminal state or timeout; "
                "returns ai_analysis_status='timeout' if the deadline is reached without completion."
            ),
            inputSchema={
                "type": "object",
                "properties": {
                    "report_uuid":  {"type": "string", "description": "UUID returned by a scan_* tool or a previous analyze_report call"},
                    "n0s1_api_key": {"type": "string", "description": "n0s1 API key (or set N0S1_TOKEN env var) — required for AI analysis"},
                    "report_file":  {"type": "string", "description": "Path to local report JSON file — required when status is 'waiting_client'"},
                    "wait_minutes": {"type": "integer", "description": "Poll the backend (at the interval it suggests, at least every 5 s) until a terminal state or this many minutes elapse. Returns ai_analysis_status='timeout' if the deadline is reached."},
                },
                "required": ["report_uuid"],
            },
            outputSchema=_ANALYSIS_SCHEMA,
            annotations=_WRITE_ANN,
        ),
    ]

# ─── Tool handlers ────────────────────────────────────────────────────────────

def _make_result(model) -> CallToolResult:
    payload = model.model_dump(mode="json")
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(payload))],
        structuredContent=payload,
    )


@app.call_tool()
async def call_tool(name: str, arguments: dict) -> CallToolResult:
    try:
        ctx = stdio_context()
        ctx.stop_event = threading.Event()   # set below if the client cancels this call

        if name == "scan_jira":
            result = await asyncio.to_thread(
                scan_jira,
                workspace_url=arguments["server"],
                scope=arguments.get("scope"),
                api_key=arguments.get("api_key") or os.getenv("JIRA_TOKEN"),
                email=arguments.get("email") or os.getenv("JIRA_EMAIL"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                ai_analysis=arguments.get("ai_analysis", False),
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                allow_secret_upload=arguments.get("allow_secret_upload", False),
                report_uuid=arguments.get("report_uuid"),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "scan_confluence":
            result = await asyncio.to_thread(
                scan_confluence,
                workspace_url=arguments["server"],
                scope=arguments.get("scope"),
                api_key=arguments.get("api_key") or os.getenv("JIRA_TOKEN"),
                email=arguments.get("email") or os.getenv("JIRA_EMAIL"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                ai_analysis=arguments.get("ai_analysis", False),
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                allow_secret_upload=arguments.get("allow_secret_upload", False),
                report_uuid=arguments.get("report_uuid"),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "scan_slack":
            result = await asyncio.to_thread(
                scan_slack,
                api_key=arguments.get("api_key") or os.getenv("SLACK_TOKEN"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                ai_analysis=arguments.get("ai_analysis", False),
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                allow_secret_upload=arguments.get("allow_secret_upload", False),
                report_uuid=arguments.get("report_uuid"),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "scan_github":
            owner = arguments["owner"]
            repo_name = arguments.get("repo", "")
            combined = f"{owner}/{repo_name}" if repo_name else owner
            result = await asyncio.to_thread(
                scan_github,
                repo=combined,
                branch=arguments.get("branch"),
                clone=arguments.get("clone", False),
                git_history=arguments.get("git_history", False),
                scope=arguments.get("scope"),
                api_key=arguments.get("api_key") or os.getenv("GITHUB_TOKEN"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                ai_analysis=arguments.get("ai_analysis", False),
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                allow_secret_upload=arguments.get("allow_secret_upload", False),
                report_uuid=arguments.get("report_uuid"),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "scan_gitlab":
            owner = arguments["owner"]
            repo_name = arguments.get("repo", "")
            combined = f"{owner}/{repo_name}" if repo_name else owner
            result = await asyncio.to_thread(
                scan_gitlab,
                repo=combined,
                server=arguments.get("server"),
                branch=arguments.get("branch"),
                clone=arguments.get("clone", False),
                git_history=arguments.get("git_history", False),
                api_key=arguments.get("api_key") or os.getenv("GITLAB_TOKEN"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                ai_analysis=arguments.get("ai_analysis", False),
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                allow_secret_upload=arguments.get("allow_secret_upload", False),
                report_uuid=arguments.get("report_uuid"),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "scan_zendesk":
            result = await asyncio.to_thread(
                scan_zendesk,
                workspace_url=arguments["server"],
                api_key=arguments.get("api_key") or os.getenv("ZENDESK_TOKEN"),
                email=arguments.get("email") or os.getenv("ZENDESK_EMAIL"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                ai_analysis=arguments.get("ai_analysis", False),
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                allow_secret_upload=arguments.get("allow_secret_upload", False),
                report_uuid=arguments.get("report_uuid"),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "scan_linear":
            result = await asyncio.to_thread(
                scan_linear,
                api_key=arguments.get("api_key") or os.getenv("LINEAR_TOKEN"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                ai_analysis=arguments.get("ai_analysis", False),
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                allow_secret_upload=arguments.get("allow_secret_upload", False),
                report_uuid=arguments.get("report_uuid"),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "scan_asana":
            result = await asyncio.to_thread(
                scan_asana,
                scope=arguments.get("scope"),
                api_key=arguments.get("api_key") or os.getenv("ASANA_TOKEN"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                ai_analysis=arguments.get("ai_analysis", False),
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                allow_secret_upload=arguments.get("allow_secret_upload", False),
                report_uuid=arguments.get("report_uuid"),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "scan_wrike":
            result = await asyncio.to_thread(
                scan_wrike,
                scope=arguments.get("scope"),
                api_key=arguments.get("api_key") or os.getenv("WRIKE_TOKEN"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                ai_analysis=arguments.get("ai_analysis", False),
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                allow_secret_upload=arguments.get("allow_secret_upload", False),
                report_uuid=arguments.get("report_uuid"),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "scan_local":
            result = await asyncio.to_thread(
                _run_local_scan,
                scan_path=arguments["scan_path"],
                regex_file=arguments.get("regex_file"),
                report_format=arguments.get("report_format", "n0s1"),
                show_matched_secret_on_logs=arguments.get("show_matched_secret_on_logs", False),
                report_uuid=arguments.get("report_uuid"),
                exclude=arguments.get("exclude"),
                include_default_excluded=arguments.get("include_default_excluded", False),
                max_items=arguments.get("max_items"),
                private=arguments.get("private", False),
                git_branches=arguments.get("git_branches", False),
                git_history=arguments.get("git_history", False),
                stop_event=ctx.stop_event,
            )
            return _make_result(result)

        elif name == "get_scan_status":
            result = await asyncio.to_thread(
                get_scan_status,
                arguments["report_uuid"],
                n0s1_token=arguments.get("n0s1_api_key"),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "get_scan_findings":
            severity_arg = arguments.get("severity")
            severity = Severity(severity_arg) if severity_arg else None
            result = await asyncio.to_thread(   # may ask the n0s1 backend
                get_scan_findings,
                arguments["report_uuid"],
                page=arguments.get("page"),
                severity=severity,
                n0s1_token=arguments.get("n0s1_api_key"),
                ctx=ctx,
            )
            return _make_result(result)

        elif name == "analyze_report":
            wait_minutes = arguments.get("wait_minutes")
            result = await asyncio.to_thread(
                analyze_report,
                arguments["report_uuid"],
                n0s1_token=arguments.get("n0s1_api_key") or os.getenv("N0S1_TOKEN"),
                report_file=arguments.get("report_file"),
                wait_minutes=int(wait_minutes) if wait_minutes is not None else None,
                ctx=ctx,
            )
            return _make_result(result)

        else:
            raise ValueError(f"Unknown tool: {name}")

    except asyncio.CancelledError:
        # The client cancelled the call: asyncio stops waiting, but the scan keeps running in
        # its worker thread unless told to stop. It stops at its next item.
        ctx.stop_event.set()
        raise
    except Exception as e:
        return CallToolResult(
            content=[TextContent(type="text", text=f"Error running {name}: {e}")],
            isError=True,
        )

# ─── Entry point ──────────────────────────────────────────────────────────────

async def _async_main():
    async with stdio_server() as (read_stream, write_stream):
        await app.run(read_stream, write_stream, app.create_initialization_options())


def main():
    asyncio.run(_async_main())


if __name__ == "__main__":
    main()
