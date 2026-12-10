# Releasing n0s1-mcp

1. Bump the version in `pyproject.toml` and `server.json` (both `version` fields), and add a
   `CHANGELOG.md` entry. Use plain semver (`1.2.3`): the MCP Registry only marks semver
   versions as latest.
2. Merge to `main`, then push a tag: `git tag v1.2.3 && git push origin v1.2.3`.
3. The tag runs **Publish to PyPI** (`publish.yml`, hatch build + trusted publishing); when it
   succeeds, **Publish to MCP Registry** (`publish-mcp.yml`) publishes `server.json`.
   `publish-mcp.yml` can also be started by hand (workflow_dispatch).
