<!-- mcp-name: io.github.spark1security/n0s1-mcp -->
# n0s1-mcp

[![LightNow capabilities](https://lightnow.ai/badge/io.github.spark1security/n0s1-mcp)](https://lightnow.ai/servers/io.github.spark1security/n0s1-mcp)


An [MCP](https://modelcontextprotocol.io/) server that exposes [n0s1](https://github.com/spark1security/n0s1) secret-scanning capabilities as tools for AI assistants (Claude, Cursor, etc.).

Scan Jira, Confluence, Slack, GitHub, GitLab, Zendesk, Linear, Asana, Wrike, and local filesystems for leaked secrets — directly from your AI workflow.

## Quickstart

No install required. Add this to your MCP client config and run via `uvx`:

```json
{
  "mcpServers": {
    "n0s1": {
      "command": "uvx",
      "args": ["n0s1-mcp"]
    }
  }
}
```

For Claude Desktop: `~/Library/Application Support/Claude/claude_desktop_config.json`.

For Claude Code, add it from a terminal:

```bash
claude mcp add n0s1 -s user -- uvx n0s1-mcp     # every project
claude mcp add n0s1 -s project -- uvx n0s1-mcp  # this project only: writes .mcp.json in the project root
```

Then restart Claude Code and check it with `/mcp`.

### Community or Professional mode

Without an n0s1 API key, scans run in community mode: the findings stay on your machine. Only
usage data is sent to n0s1: the scan target (e.g. `jira_scan`) and the report format, and n0s1
records the public IP address and its approximate location. With `private: true` nothing is
sent. With a key in `N0S1_TOKEN` (create one in the [n0s1 dashboard](https://n0s1.spark1.us)),
scans run in Professional mode: the redacted report (no raw secret values) is uploaded so it
shows in the dashboard, and AI validation is available.

The server reads `N0S1_TOKEN` from the environment it is started in, so export it before you start
your MCP client, or put it in the client config's `env` block (see below). Every scan result has
`mode`, `uploaded` and `message` fields: when a key is set but n0s1 rejected it or could not be
reached, `uploaded` is `false` and `message` says why.

## Available Tools

| Tool | Description | Required params |
|------|-------------|-----------------|
| `scan_jira` | Scan Jira tickets | `server`, `email`, `api_key` |
| `scan_confluence` | Scan Confluence pages | `server`, `email`, `api_key` |
| `scan_slack` | Scan Slack channels | `api_key` |
| `scan_github` | Scan GitHub repositories | `api_key`, `owner` |
| `scan_gitlab` | Scan GitLab projects | `api_key`, `owner` |
| `scan_zendesk` | Scan Zendesk tickets | `server`, `email`, `api_key` |
| `scan_linear` | Scan Linear issues | `api_key` |
| `scan_asana` | Scan Asana tasks | `api_key` |
| `scan_wrike` | Scan Wrike tasks | `api_key` |
| `scan_local` | Scan a local file or folder (with `N0S1_TOKEN` set, uploads the redacted report; no AI analysis). Skips `node_modules`, `dist`, `.venv`, `.git/objects` and other dependency/cache folders by default | `scan_path` |
| `get_scan_status` | Get status of a scan, including AI analysis; asks the backend for scans this server didn't start | `report_uuid` |
| `get_scan_findings` | Get paginated findings for a completed scan, with each finding's AI analysis verdict once there is one | `report_uuid` |
| `analyze_report` | Submit or advance async AI credential validation | `report_uuid` |

All `scan_*` tools accept these optional parameters:

| Parameter | Description |
|---|---|
| `report_uuid` | UUID to assign to the scan report. When set, overrides the auto-generated UUID written to the report JSON. |
| `ai_analysis` | Queue async AI credential validation after the scan (requires n0s1 Professional) |
| `n0s1_api_key` | n0s1 API key; overrides `N0S1_TOKEN` env var |
| `allow_secret_upload` | Allow encrypted secrets to be uploaded to the n0s1 backend (default: `false`) |
| `max_items` | Stop after scanning this many items (tickets, pages, messages or files): a quick first pass over a large space |
| `private` | Send nothing to the n0s1 backend: no usage data, report upload or AI analysis, even with an API key (default: `false`). Without an API key, a scan otherwise sends its scan target and report format, never findings |

`scan_local` also takes `exclude` (more file or folder names to skip), `include_default_excluded`
(also scan the folders skipped by default) and `git_branches` (also scan every branch of the git
repositories found, read from git without checking anything out) and `git_history` (also every
older file version in their history: a secret committed and deleted later).

`scan_github` and `scan_gitlab` take `clone`: scan a temporary clone of the repository (latest
commit of every branch, deleted after the scan) instead of fetching every file through the API.
Much faster for repos with many branches, with no API rate limits. Findings from git list the
`branches` holding the leaked file version, and link to the commit and line. With `clone`,
`git_history` clones the whole history and also scans every older file version; those findings
have `history: true`.

Cancelling a scan in your MCP client stops it: the scan ends at its next item.

Pass `wait_minutes` to `analyze_report` (or directly on a scan tool alongside `ai_analysis`) to block until analysis completes.

## Environment Variables

Credentials can be passed as tool arguments or pre-set as environment variables:

| Variable | Used by |
|----------|---------|
| `N0S1_TOKEN` | All scan tools — Professional mode (report upload, AI analysis). Without it only usage data is sent, never findings, and nothing with `private` |
| `JIRA_TOKEN` | `scan_jira`, `scan_confluence` |
| `JIRA_EMAIL` | `scan_jira`, `scan_confluence` |
| `SLACK_TOKEN` | `scan_slack` |
| `GITHUB_TOKEN` | `scan_github` |
| `GITLAB_TOKEN` | `scan_gitlab` |
| `ZENDESK_TOKEN` | `scan_zendesk` |
| `ZENDESK_EMAIL` | `scan_zendesk` |
| `LINEAR_TOKEN` | `scan_linear` |
| `ASANA_TOKEN` | `scan_asana` |
| `WRIKE_TOKEN` | `scan_wrike` |

Example with env vars pre-configured:

```json
{
  "mcpServers": {
    "n0s1": {
      "command": "uvx",
      "args": ["n0s1-mcp"],
      "env": {
        "GITHUB_TOKEN": "ghp_...",
        "JIRA_TOKEN": "ATATT..."
      }
    }
  }
}
```

## Usage Examples

Once connected, ask your AI assistant:

- *"Scan my Jira project SEC for leaked secrets"*
- *"Check the GitHub org mycompany for exposed API keys"*
- *"Scan the /home/user/project directory for secrets"*
- *"Run an AI analysis on the scan report abc123"*

For full parameter reference and AI analysis workflow details, see
[docs/ai.md](https://github.com/spark1security/n0s1-mcp/blob/main/docs/ai.md).

## License

GNU General Public License v3 — same as [n0s1](https://github.com/spark1security/n0s1).
