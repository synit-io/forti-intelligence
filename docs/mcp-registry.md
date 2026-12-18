# Official MCP Registry

[server.json](../server.json) lists Forti Intelligence under `io.github.synit-io/forti-intelligence`. It links to the [manual quickstart](../README.md#get-started), not to a hosted MCP endpoint or an automatically installable package. Operators supply their own Fortinet appliances, configuration, and credentials. Do not put that information in the manifest.

## Publish a version

1. Confirm that the matching stable GitHub release is public and the quickstart on `main` covers it. Update the version in `server.json` in a reviewed pull request for later releases.
2. On GitHub, open **Actions → Publish to MCP Registry → Run workflow** on `main`. Enter the version from the manifest without the `v` prefix. The workflow verifies the release and the publisher binary before using GitHub OIDC. It needs no personal access token or registry secret.
3. After the run succeeds, find the exact server name and version in the [public MCP Registry](https://registry.modelcontextprotocol.io/docs) and open its setup link. A retry can skip an identical active entry; it does not replace different metadata for an already published version.

This workflow does not rebuild or publish Docker images and does not run on a push or pull request. An automatic install listing would need separate package metadata and ownership verification.

[Official requirements](https://github.com/modelcontextprotocol/registry/blob/main/docs/reference/server-json/official-registry-requirements.md) · [GitHub Actions publishing guide](https://github.com/modelcontextprotocol/registry/blob/main/docs/modelcontextprotocol-io/github-actions.mdx)
