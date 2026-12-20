# Claude Connect

Run a standalone Streamable HTTP MCP server on a Linux desktop or alongside a trusted GitHub Codespaces project. Give Claude access to selected folders with read-only, review or edit permissions. The server exposes 30 tools for files, search, previews, controlled changes and read-only Git inspection. No changes to the target application are required.

## CachyOS desktop upgrade and Remote Access

In your existing Claude Connect clone, use the same Linux account, Node 24.22+ and private configuration as before. Keep the clone outside shared workspaces. Check `git status --short --branch` first. If you have local edits or a divergent branch, preserve and review them before updating. Stop any running dashboard with `npm run dashboard:stop` or Ctrl+C for a foreground process. Stop a standalone MCP process separately.

```bash
git pull --ff-only origin main
npm ci --ignore-scripts
npm run check
npm run build
npm run dashboard:background
npm run dashboard:login
```

Unlock http://127.0.0.1:8766 in a private browser. Profiles, key hashes and recovery data remain in the existing state directory. Do not copy secrets into the checkout. Keep 8766 private and never tunnel the dashboard or give Claude.ai the local server address. Use only the verified public HTTPS URL ending in `/mcp`.

1. **Workspaces** → select the existing project or add a small test project with only `src` and read-only mode. Check **API keys**. Reuse an existing expiring key from your password manager. For an active permanent key, review **Change expiration**. Create a short-lived read key only if needed. An old secret cannot be recovered from a hash.
2. On **Overview**, review the project, folders and access mode beside the local MCP status. **Workspace API key** lists active, expiring keys with read access for this workspace. It selects the last valid pinned key or the only eligible key. Otherwise choose one by name, scopes, expiry and ID.
3. Click **Start with Tailscale** to activate local MCP if needed and publicly serve only `/mcp` through Funnel on this desktop. The dashboard sends the key ID and saves it with the detected hostname in the profile. It checks key metadata and the listener’s anonymous challenge. This does not test authenticated initialization.
4. **Overview** and **Remote Access** automatically show the same URL after the route and public HTTPS checks pass. See [desktop prerequisites and rollback](GUIDE.md#desktop-providers) for first-use approval. During Funnel setup both pages show the phase, elapsed time, estimated time remaining, last check and next check. [Tailscale estimates up to 10 minutes for public DNS](https://tailscale.com/docs/features/tailscale-funnel). It can take longer. The dashboard retries pending DNS or transient HTTPS failures every 30 seconds within that window. At timeout the tunnel stays active. Check DNS and Funnel status, then choose **Retry HTTPS verification** or **Stop remote access**. Verification expires after five minutes. Use **Verify HTTPS** to refresh it. Manual checks and Cloudflare remain under **Remote Access** → **Advanced** → **Auto-configure**.
5. **Copy HTTPS URL** → [Claude Customize → Connectors](https://support.claude.com/en/articles/11176164-use-connectors-to-extend-claude-s-capabilities) → Add → Custom → Web. Paste the URL ending in `/mcp`. Choose No sign in and add a fixed request header named `Authorization` with value `Bearer YOUR_KEY` (one space, replace the placeholder). If shown a dedicated Bearer field, supply the raw key there instead. If fixed credentials are unavailable, stop and check account policy. Never put the key in a URL, OAuth client secret or chat.
6. Enable the connector in a new chat and ask “Call workspace_info and report the allowed directories and access mode.” Compare with your dashboard before granting any more access. Only this test verifies the real Claude connection.
7. **Stop remote access** leaves local MCP running. **Discard setup** closes a prepared listener. Stopping or restarting local MCP also stops remote access. Locking or closing the browser leaves servers running. Use `npm run dashboard:stop` to shut down everything managed here. There is no automatic publishing on restart.

## Install once per Codespace

Use Linux with /proc, Node 24.22 or later in the Node 24 series, npm and /usr/bin/git. Keep this checkout outside every shared project. If already cloned, skip the first command.

```bash
gh repo clone Dominicesparrago/claude-connect /workspaces/claude-connect
cd /workspaces/claude-connect
npm ci --ignore-scripts
npm run build
npm test
```

## Start the dashboard

Run these commands from the Claude Connect checkout in a private terminal.

```bash
npm run dashboard:background
npm run dashboard:login
```

Open the address shown in the terminal. In Codespaces, use **Ports → Forward a Port → 8766** if it is missing, leave visibility **Private**, and open the forwarded HTTPS address in a browser. Locally use http://127.0.0.1:8766/. Bookmark that page. The server serves the root index.html and its assets. Opening the HTML directly from disk cannot control a process.

Paste the one-time dashboard code into **Unlock dashboard**. It lasts ten minutes. Never paste it into Claude. Re-run `npm run dashboard:login` if needed. Only one session is active, for at most eight hours. Lock signs out and leaves the MCP server in its current state.

**Reusing an existing key?** Before creating any dashboard profile, stop the old server and start the dashboard from the same configured shell with the original WORKSPACE_MCP_WORKSPACE_ROOT, WORKSPACE_MCP_ALLOWED_DIRECTORIES, WORKSPACE_MCP_TOKEN_FILE and WORKSPACE_MCP_BACKUP_DIR. Set WORKSPACE_MCP_MODE explicitly. If using a private connector .env, export WORKSPACE_MCP_LOAD_ENV=1. The first configured launch imports those paths without copying keys or changing expiration. If the dashboard is already running with no profiles, stop it with `npm run dashboard:stop` and restart in the configured shell. Once profiles exist they take precedence. Check **API keys** before issuing anything. A new dashboard profile gets a separate store. Process environment bearer tokens are ignored by the dashboard.

1. **Workspaces** — select the imported project or add an absolute, non-hidden project directory under /workspaces, /tmp or your home. Choose existing relative directories, an MCP port (default 8765) and read-only mode. A dot grants the full project subject to protected paths. Stop before switching profiles or editing policy. Changing the ordered directory list changes which keys qualify. Restoring a previous list can reactivate still-valid keys. Revoke unwanted keys first.
2. **API keys** — create a key only when needed. Choose read, review or edit access and 24 hours, 7/30/60/90 days, a local date and time, or no expiration. Prefer a short duration. Save the displayed secret once. **Change expiration** keeps an active key unchanged. **Regenerate** immediately invalidates the old key and displays a new one. **Revoke** disables it. Expired and revoked keys cannot be extended. Existing keys remain hashed on disk. The dashboard never grants config scope.
3. **Overview** — use Diagnostics, then Activate server. Copy URL gives the MCP endpoint. Compare it to the actual forwarded address before connecting Claude. Server status indicates the local listener managed by this process. Last authenticated request tracks accepted credentials in this process, not a continuously connected Claude session. An independently running server must be stopped separately. Port visibility is a best-effort GitHub CLI check. Unknown means verify in Ports. No command changes port visibility.
4. **Recovery** — inspect operation hashes and the redacted proposed restore diff. Stop the server, pause other editors and confirm the selected restoration. A restore can remove an unchanged file created by the operation. Resolve conflicts manually. Failed or incomplete operations require inspection before resuming writes.

Use `npm run dashboard:stop` to stop both dashboard and managed server. For foreground operation use `npm run dashboard` and request a code in another terminal. Never share the management port. Its loopback listener accepts only exact management origins and requires a separate admin session. Use a trusted single-user Codespace. Processes running as your OS user can request login codes. Keep the project, credentials and management service separate.

### Startup and persistence

The dashboard keeps profiles, per-profile credential stores and recovery journals under ~/.local/state/claude-connect/dashboard with owner-only permissions. Imported stores stay at their original locations. Keep backups outside shared projects. Use one instance per Codespace. After suspension, check the dashboard before restarting. For optional automatic management startup, add `npm --prefix /workspaces/claude-connect run dashboard:background` to your own trusted Codespace postStartCommand after the connector is installed. This starts only management. It does not activate MCP. Codespace rebuild or deletion can lose local state.

## CLI alternative · Select a project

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

## Browser verification

The core suite has no browser dependency. For the optional dashboard smoke test, run `node tests/browser.mjs` with Playwright and its Chromium browser installed. If Playwright is installed separately, set PLAYWRIGHT_MODULE to the absolute path to its index.mjs. The test launches temporary loopback listeners and uses disposable files and credentials.
