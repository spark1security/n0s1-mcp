# Changelog

## [1.1.11] — 2026-12-12 (requires n0s1 1.2.12)

### Added
- `private` on every scan tool: send nothing to the n0s1 backend. From n0s1 1.2.12, a scan without
  an API key sends usage data (scan target and report format, never findings) unless it is set.

## [1.1.10] — 2026-12-11 (requires n0s1 1.2.11)

### Added
- `scan_github` / `scan_gitlab`: `clone` scans a temporary clone of each repository (latest commit
  of every branch, deleted after the scan) instead of fetching every file through the API.
- `scan_local`: `git_branches` also scans every branch of the git repositories found, read from
  git without checking anything out.
- Findings read from git carry `branches`: the branches holding the leaked file version.
- `git_history` (`scan_local`, and `scan_github` / `scan_gitlab` with `clone`): also scan every
  older file version in the history of the branches. Findings only in the history have
  `history: true` and name the commit that added the file version.

## [1.1.9] — 2026-12-10 (requires n0s1 1.2.10)

### Added
- Findings carry their AI analysis verdict once there is one: `id`, `leak_status`, `leak_reason`,
  `rule_result` and, for a live credential, `analysis`. Findings without a verdict are unchanged.
- `analyze_report` returns `verdicts` (findings per `leak_status`) and points to `get_scan_findings`.
- `get_scan_findings` takes `n0s1_api_key` and reads the backend's copy of an uploaded scan (or of a
  UUID from before a restart), so verdicts written after the scan are included.

### Fixed
- docs/ai.md described a `wait_minutes` on the scan tools; it is an `analyze_report` argument.

## [1.1.8] — 2026-12-10 (requires n0s1 1.2.9)

### Added
- `max_items` on every scan tool: stop after that many items, for a quick first pass.
- `scan_local`: `exclude` and `include_default_excluded`. Dependency, build and cache folders
  (`node_modules`, `dist`, `.venv`, `.git/objects`, ...) are skipped by default.
- Scan results report `mode`, `uploaded` and `message`, so a client can say whether the report
  reached n0s1 (and why not, e.g. a rejected `N0S1_TOKEN`).

### Fixed
- Cancelling a scan in the MCP client now stops it; it used to keep running in the server.
- `scan_local` returns the backend's report UUID when it uploaded the report (the one the
  dashboard shows), and says why a failed scan failed.
- A token-free scan no longer contacts n0s1 at all (n0s1 1.2.9).

### Docs
- README: correct Claude Code setup (`claude mcp add n0s1 -s user -- uvx n0s1-mcp`, or a
  project `.mcp.json`), community vs Professional mode, absolute docs link (it was broken on
  PyPI). Release steps moved to `docs/releasing.md`.

## [1.1.7] — 2026-12-10 (requires n0s1 1.2.8)

Same code as 1.1.6.1. Released under a semantic version so the MCP Registry lists it as the
latest version: it kept 1.1.6 as latest because `1.1.6.1` isn't valid semver, and 1.1.6 crashes
at startup on fresh installs (it pulls in `mcp` 2.x).

## [1.1.6.1] — 2026-12-10 (requires n0s1 1.2.8)

### Changed

- **`analyze_report` never sends a credential revocation.** While a revocation is approved
  for the report (from the dashboard or `n0s1 analyze --revoke`), the tool runs nothing and
  returns `revocation_pending`; the user sends it with `n0s1 analyze`. Revoking stays a human
  action from the CLI or the dashboard (implemented in n0s1 1.2.8).
- **New final statuses** `cancelled` (AI analysis stopped from the dashboard or with
  `n0s1 analyze --cancel`) and `expired` (the backend gave up waiting for the validation step)
  are documented in the tool description.
- `wait_minutes` polls at the interval the backend suggests instead of a fixed 30 s.
- Requires `n0s1>=1.2.8`.
- **`get_scan_status` asks the backend** for a completed scan or a UUID this server doesn't
  know (started elsewhere or before a restart), when an API key is available (new optional
  `n0s1_api_key`, else `N0S1_TOKEN`). It used to answer `pending` for any scan it hadn't
  started itself, even a cancelled or complete one.

### Fixed

- **`scan_local` description** said "fully local, no data sent". With `N0S1_TOKEN` set, the
  redacted report is uploaded to the backend; the description now says so, and that AI
  validation of local files needs the CLI (`n0s1 local_scan --ai-analysis`).
- **`analyze_report` on a scan without AI analysis** answered "Unknown status: skipped"; it now
  explains that there is nothing to advance and how to validate the credentials (n0s1 1.2.8).
- **`analyze_report` during the backend's last batch step** (`pending_step4_batch`) answered
  `skipped`; it now reports the analysis as in progress (n0s1 1.2.8).

- **Server crashed at startup with `mcp` 2.x** (`'Server' object has no attribute
  'list_tools'`): `mcp` 2.0 removed the decorator API this server uses. The dependency is
  now `mcp>=1.0.0,<2` until the server is ported to the 2.x API.

## [1.1.0] — 2026-05-05 (Phase A1.2)

### Changed

- **Refactored onto `n0s1.mcp_tools`** (Phase A1.2 of the agent-native roadmap).
  Tool logic is now implemented in the transport-agnostic `n0s1.mcp_tools` submodule
  of the `n0s1` package. The stdio server acts as a thin adapter that translates
  MCP arguments into shared-spec function calls and serialises Pydantic responses as JSON.

- **Structured JSON responses.** All tools now return a JSON object (serialised
  `ScanResult`, `Status`, or `FindingsPage`) instead of a plain-text summary. The
  structure is consistent across stdio and the future HTTP+SSE transport.

- **`scan_local` kept locally.** Not part of the shared spec; implemented directly
  in the stdio server. Behaviour and arguments are unchanged.

- **Backwards-compatible MCP argument names preserved.** All existing required and
  optional argument names (`server`, `email`, `api_key`, `owner`, `scope`, `branch`,
  `report_format`, `show_matched_secret_on_logs`) are unchanged. No edits required
  to existing Claude Desktop / Cursor / IDE configurations.

- **Env-var credential fallback preserved.** `JIRA_TOKEN`, `JIRA_EMAIL`,
  `SLACK_TOKEN`, `GITHUB_TOKEN`, `GITLAB_TOKEN`, `ZENDESK_TOKEN`, `ZENDESK_EMAIL`,
  `LINEAR_TOKEN`, `ASANA_TOKEN`, `WRIKE_TOKEN` continue to work as before.

- **`RUNNER_ENV` env var honoured** by the new `stdio_context()` factory (defaults
  to `"DOCKER"`).

### Added

- **`get_scan_status` tool.** Returns `{report_uuid, status, progress_pct, error}`
  for a previously started scan.

- **`get_scan_findings` tool.** Returns a paginated list of redacted findings for a
  completed scan. Supports `page` (cursor) and `severity` filter arguments.

- **`report_format` and `show_matched_secret_on_logs`** are now accepted by all
  `scan_*` tools (including those that previously ignored them) and passed through
  to the underlying scanner.

## [1.0.4] — prior release

See git history.
