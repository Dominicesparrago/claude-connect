# Claude Connect

Run a standalone Streamable HTTP MCP server alongside any trusted GitHub Codespaces project. Give Claude access to selected folders with read-only, review or edit permissions. The server exposes 30 tools for files, search, previews, controlled changes and read-only Git inspection. No changes to the target application are required.

## Install once per Codespace

Use Linux with /proc, Node 24.22 or later in the Node 24 series, npm and /usr/bin/git. Keep this checkout outside every shared project. If already cloned, skip the first command.

```bash
gh repo clone Dominicesparrago/claude-connect /workspaces/claude-connect
cd /workspaces/claude-connect
npm ci --ignore-scripts
npm run build
npm test
```

## Select a project

In the connector directory, create a local configuration once. The example has no credentials. Set the absolute project root and a comma-separated directory allowlist. Start with a disposable project and a single folder containing only test files.

```bash
umask 077
test -e .env || install -m 600 .env.example .env
code .env
```

Edit WORKSPACE_MCP_WORKSPACE_ROOT, WORKSPACE_MCP_ALLOWED_DIRECTORIES and the token and backup paths in .env. Give each project a separate private state directory. Keep the WORKSPACE_MCP_ variable names for compatibility. Never put a token in .env. Exported shell values take precedence.

**Migrating from Workspace MCP** — stop the previous instance before starting this one. To keep an existing key, expiration and recovery history, point the new configuration at the original token file and backup directory. Keep the same canonical workspace root and exact ordered directory list. Check the mode and scopes. Do not generate a new key if the existing one is active. No automatic import or rotation occurs.

## Start

```bash
export WORKSPACE_MCP_LOAD_ENV=1
npm run token:list
npm run doctor
```

If there is no suitable active token, run the following once in a private terminal. Save the key directly in a password manager.

```bash
npm run token:generate -- --name claude --scopes read --expires-days 7
```

Run `npm start`. On later starts, repeat the export in each fresh shell. Stop with Ctrl+C. Use the same configuration for every management command. Test local availability with `curl -fsS http://127.0.0.1:8765/health`.

## Connect Claude

1. Keep port 8765 private until local tests pass. Verify the actual HTTPS address in Codespaces Ports. Never expose an application development port for MCP.
2. Claude Web needs a reachable endpoint. If you accept public reachability and your organization allows it, manually change only the MCP port to Public. Verify an unauthenticated POST to /mcp returns 401. Stop if redirected. Anyone holding the key can use its full grant.
3. Add a custom connector named **Claude Connect** in Claude. Paste the verified forwarded address ending in /mcp. Select API key and Authorization: Bearer. Paste the raw key only into Claude's credential field. Never use a GitHub token.
4. Enable it in a chat and call workspace_info. Expect service claude-connect, the configured root and read-only mode. Verify a permitted read and a denied write on a disposable fixture.
5. When finished, return the port to Private and stop the server. Use `npm run token:revoke -- --id TOKEN_ID` to invalidate a credential. To intentionally replace one use `npm run token:rotate -- --id TOKEN_ID --expires-days 7` and update Claude.

## Permissions and recovery

The server mode and token scopes must both authorize an operation. Use review with read,review for previews. Edit with read,review,edit permits writes without mandatory per-change confirmation. The additional config scope is reserved for restricted configuration. Avoid granting it. Stop code watchers and production integrations before allowing edits.

Use the [tool and security guide](GUIDE.md) for workflow details. Stop the server and other writers before running `npm run recover -- list`, then `npm run recover -- show OPERATION_ID`. Restore only after inspection with `npm run recover -- restore OPERATION_ID --confirm`. Restoration can remove unchanged files created by the operation. Reconcile conflicts manually. Back up private state separately before deleting a Codespace.

This repository contains the MCP server and command-line tools. The browser dashboard is planned separately.
