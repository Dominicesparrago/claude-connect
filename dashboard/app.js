const $ = (s) => document.querySelector(s);
const root = $('#root'),
  dialog = $('dialog');
let state,
  profile,
  page = 'Overview',
  busy = false,
  refreshing = false,
  notice,
  revision = 0;
const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const date = (x) =>
  x
    ? new Date(x).toLocaleString(undefined, {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: 'numeric',
        minute: '2-digit',
      })
    : 'Never';
const icons = {
  Overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  'API keys': 'M14 14a6 6 0 1 0-4-4L3 17v4h4v-3h3v-3zM16 8h.1',
  Recovery: 'M3 11a9 9 0 1 1 2 7M3 5v6h6M12 7v5l3 2',
  Workspaces: 'M2 6q0-2 2-2h5l3 3h8q2 0 2 2v9q0 2-2 2H4q-2 0-2-2z',
  'Remote Access': 'M12 2a10 10 0 1 0 .01 0M2 12h20M12 2q-9 10 0 20q9-10 0-20',
  moon: 'M21 13A9 9 0 0 1 11 3a9 9 0 1 0 10 10Z',
  sun: 'M17 12a5 5 0 1 1-10 0 5 5 0 1 1 10 0M12 1v2m0 18v2M1 12h2m18 0h2M4 4l2 2m12 12 2 2M4 20l2-2M18 6l2-2',
  exit: 'M10 3H4v18h6M9 12h13m-5-5 5 5-5 5',
  pulse: 'M2 12h5l3-9 4 18 3-9h5',
  plus: 'M5 12h14M12 5v14',
  copy: 'M9 9h12v12H9zM15 6V3H3v12h3',
  play: 'M6 3l14 9-14 9z',
  stop: 'M5 5h14v14H5z',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 15v2',
  shield: 'M12 2l9 4v6q-1 6-9 10-8-4-9-10V6zM8 12l3 3 5-6',
  arrow: 'M4 12h16m-6-6 6 6-6 6',
  close: 'M6 6l12 12M6 18 18 6',
  terminal: 'M4 6l6 6-6 6M12 18h8',
};
function icon(key) {
  return `<svg aria-hidden="true" class="icon" viewBox="0 0 24 24"><path d="${icons[key]}"/></svg>`;
}
const brand = `<div class="brand"><svg aria-hidden="true" viewBox="0 0 40 40"><g fill="none" stroke="currentColor" stroke-width="4.7" stroke-linecap="round">${[0, 120, 240].map((deg) => `<path transform="rotate(${deg} 20 20)" d="M26 11a10 10 0 1 0-14 14l6 6"/>`).join('')}</g></svg>Claude Connect</div>`;
function wave() {
  return `<svg class="wave" aria-hidden="true" viewBox="0 0 520 220" preserveAspectRatio="none">${Array.from({ length: 38 }, (_, i) => `<path opacity="${0.22 + i * 0.016}" d="M0 ${120 + i * 1.7} C145 ${240 - i * 6},178 ${-165 + i * 12},306 ${96 + i * 2} S446 ${270 - i * 10},540 ${40 + i * 3}"/>`).join('')}</svg>`;
}
function btn(action, label, ic = '', cls = '', id = '', disabled = false) {
  return `<button type="button" data-action="${esc(action)}" data-id="${esc(id)}" class="${cls}" ${disabled ? 'disabled' : ''}>${ic ? icon(ic) : ''}${esc(label)}</button>`;
}
function notify(msg) {
  clearTimeout(notice);
  $('#toast').textContent = msg;
  notice = setTimeout(() => ($('#toast').textContent = ''), 5000);
}
function theme() {
  document.documentElement.dataset.theme = localStorage.theme === 'light' ? 'light' : 'dark';
}
theme();
function locked(message = '') {
  choice = undefined;
  state = profile = null;
  dialog.close();
  dialog.innerHTML = '';
  root.innerHTML = `<main class="login">${brand}<section><div class="art">${wave()}</div><form id="login">
<h1>Unlock dashboard</h1><p>Run this command in a private terminal inside the Claude Connect directory.</p>
<div class="endpoint">${icon('terminal')}<code>npm run dashboard:login</code>${btn('command', 'Copy', 'copy', 'quiet')}</div>
<label>One-time code<input required type="password" autocomplete="off" name="code" placeholder="Paste your dashboard code"></label>
<small>Valid for 10 minutes. Your MCP API key is separate.</small>
<p role="alert">${esc(message)}</p><button class="primary">Unlock ${icon('arrow')}</button></form></section></main>`;
}
async function api(action, data = {}) {
  const response = await fetch('/api/' + action, {
    method: 'POST',
    redirect: 'error',
    headers: { 'Content-Type': 'application/json', 'X-Claude-Connect': '1' },
    body: JSON.stringify(data),
    signal: AbortSignal.timeout(25000),
  });
  const result = await response.json();
  if (!response.ok) {
    if (response.status === 401 && action !== 'login') locked();
    throw Error(result.error || 'Request failed');
  }
  return result;
}
const keys = () => state.tokens.filter((t) => t.active);
function remaining(t) {
  if (!t.expiresAt) return 'No expiration';
  const minutes = Math.ceil((Date.parse(t.expiresAt) - Date.now()) / 60000);
  if (minutes <= 0) return 'Expired';
  if (minutes <= 60) return minutes + ' min left';
  if (minutes <= 1440) return Math.ceil(minutes / 60) + ' hours left';
  return Math.ceil(minutes / 1440) + ' days left';
}
const modes = ['read-only', 'review', 'edit'];
const labels = ['Read-only', 'Review', 'Edit'];
const modeName = (m) => labels[modes.indexOf(m)];
const pill = (text, ok = false) => `<span class="pill ${ok ? 'green' : ''}">${esc(text)}</span>`;
function header(title, action = '') {
  return `<div class="row"><h1>${esc(title)}</h1>${action}</div>`;
}
function card(title, ic, body, extra = '') {
  return `<section class="panel"><div class="row"><h2>${icon(ic)}${title}</h2>${extra}</div>${body}</section>`;
}
function keyCard(t) {
  const expiry = t.expiresAt ? date(t.expiresAt) + (t.active ? ' · ' + remaining(t) : '') : 'Never';
  return `<section class="panel"><div class="row"><h2>${icon('API keys')}${esc(t.name)}</h2>${pill(t.active ? 'Active' : t.revokedAt ? 'Revoked' : 'Expired', t.active)}</div>
<p><code>${esc(t.id)}</code></p><div class="tags">${t.scopes.map((s) => pill(s)).join('')}</div>
<p>Created ${date(t.createdAt)}<br>Expires ${expiry}</p>
${t.active ? `<div class="buttons">${btn('expire', 'Change expiration', '', '', t.id)}${btn('rotate', 'Regenerate', '', '', t.id)}${btn('revoke', 'Revoke', '', 'danger', t.id)}</div>` : ''}</section>`;
}
function history(all = false) {
  const ops = state.operations.slice(0, all ? 200 : 4);
  return card(
    all ? `Snapshots · ${(state.storageBytes / 1048576).toFixed(2)} MiB` : 'Recent changes',
    'Recovery',
    ops.length
      ? ops
          .map(
            (o) =>
              `<div class="record"><div><strong>${esc(o.tool.replaceAll('_', ' '))}</strong><small>${esc(o.files.map((f) => f.path).join(', '))}</small></div><small>${date(o.createdAt)}</small>${pill(o.status, o.status === 'applied')}${btn('details', 'Inspect', '', '', o.id)}</div>`,
          )
          .join('')
      : `<p class="empty">No file changes yet. Connector edits will appear here.</p>`,
    all ? '' : btn('page', 'View all', 'arrow', 'quiet', 'Recovery'),
  );
}
function overview() {
  const active = keys(),
    used = state.lastUse,
    t = active[0],
    p = profile,
    up = state.running;
  const insufficient = p.mode !== 'read-only' && !active.some((k) => k.scopes.includes(p.mode));
  return (
    header('Overview', btn('doctor', 'Diagnostics', 'pulse')) +
    `<section class="hero">${wave()}<div class="hero-content"><div class="eyebrow"><i class="${up ? 'on' : ''}"></i>MCP SERVER</div>
<h2>${up ? 'Server running' : 'Server stopped'}</h2>
<p>Port ${p.port}　·　${esc(state.visibility ?? 'unknown')} visibility${up ? `　·　<span id="uptime">${uptime()}</span>` : ''}</p>
<div class="buttons">${up ? btn('stop', 'Stop server', 'stop') + btn('restart', 'Restart', 'Recovery') : active.length ? btn('start', 'Activate server', 'play', 'primary') : btn('generate', 'Create API key', 'plus', 'primary')}</div></div>
<div class="endpoint"><code>${esc(state.endpoint)}</code>${btn('endpoint', 'Copy URL', 'copy', 'quiet')}</div></section>
${connectionCard()}
${state.visibility === 'public' ? '<p class="warn">Public forwarding is enabled. Anyone with a valid key can use its permissions.</p>' : ''}
<div class="pair">
${card('API keys', 'API keys', `<h3>${active.length} active</h3><p>${t ? `${esc(t.name)} · ${remaining(t)}` : 'Create a key to activate this workspace.'}</p><small>Last authenticated request · ${used ? date(used) : 'None observed'}</small>`, btn('page', 'Manage', 'arrow', 'quiet', 'API keys'))}
${card('Access policy', 'shield', `<h3>${modeName(p.mode)}</h3><div class="tags">${p.dirs.map((d) => pill(d)).join('')}</div><small>${insufficient ? 'No active key has this scope.' : 'Each key is limited by its own scopes.'}</small>`, btn('edit', 'Configure', 'arrow', 'quiet', p.id, up))}
</div>` +
    history()
  );
}
function remotePage() {
  if (!profile)
    return (
      header(page, btn('detect', 'Auto-configure', 'pulse', 'primary')) +
      card(
        'Choose a workspace',
        'Workspaces',
        '<p>Add a project with a narrow directory list such as src. Start with read-only access.</p>' +
          btn('add', 'Add workspace', 'plus'),
      )
    );
  const r = state.remote;
  return (
    header(page) +
    `<div class="tags">${pill('Private dashboard · 8766', true)}${pill('Local MCP · ' + (state.running ? 'Running' : 'Off'), state.running)}</div>` +
    connectionCard() +
    card(
      'Connect Claude.ai',
      'arrow',
      `<p>Claude.ai needs your original bearer key in its private credential field. Customize → Connectors → Add → Custom → Web. Paste the verified URL. Choose No sign in and set the Authorization request header to <code>Bearer YOUR_KEY</code>. Never paste a key into the URL or chat.</p>
    <p>Enable the connector in a new chat and ask “Call workspace_info and report the allowed directories and access mode.”</p>`,
    ) +
    card(
      'Advanced',
      'pulse',
      `<p>Check provider and DNS settings or configure a named Cloudflare tunnel.</p>
    <div class="buttons">${btn('detect', 'Auto-configure', 'pulse', '', '', r.active)}
    ${!state.running && eligibleKeys().length ? btn('start', 'Activate local MCP', 'play') : ''}</div>`,
    )
  );
}

const eligibleKeys = () =>
  keys().filter((k) => Date.parse(k.expiresAt) > Date.now() && k.scopes.includes('read'));
let choice;
function connectionCard() {
  const r = state.remote;
  const eligible = eligibleKeys();
  const key = eligible.find((k) => k.id === r.keyId);
  const pinned = eligible.find((k) => k.id === state.funnel?.keyId);
  const selected =
    choice?.profile === profile.id
      ? eligible.find((k) => k.id === choice.id)
      : pinned || (eligible.length === 1 ? eligible[0] : undefined);
  const ready = r.url && r.checked && key && Date.now() - r.checked < 300000;
  const status = ready
    ? 'Verified'
    : {
        prepared: r.authenticated ? 'Local authentication passed' : 'Local challenge passed',
        starting: 'Starting…',
        setup: 'Setup required',
        route: 'Funnel route verified · HTTPS unchecked',
        checking: 'Checking DNS and HTTPS…',
        unverified: 'HTTPS unchecked',
        dns: 'DNS pending',
        tls: 'HTTPS pending',
        timeout: 'Verification timed out',
        failed: 'HTTPS check failed',
      }[r.phase] || 'Off';
  return card(
    'Remote connection',
    'shield',
    `<p>${esc(profile.name)} · ${esc(modeName(profile.mode))} · ${esc(profile.root)} · ${esc(profile.dirs.join(', '))}</p>
    ${
      r.readyAt && (r.automatic || r.phase === 'timeout' || r.phase === 'checking')
        ? `
    <div id="route-wait">
      <p>Funnel route verified. Tailscale estimates up to 10 minutes for public DNS. It can take longer.</p>
      <dl>
        <div><dt>Elapsed</dt><dd id="elapsed"></dd></div>
        <div><dt>Estimated remaining</dt><dd id="estimate"></dd></div>
        <div><dt>Last check</dt><dd>${r.lastCheck ? new Date(r.lastCheck).toLocaleTimeString() : 'None yet'}</dd></div>
        <div><dt>Next verification</dt><dd id="next-check"></dd></div>
      </dl>
    </div>`
        : ''
    }
    ${r.phase === 'timeout' ? '<p class="warn">Automatic checks stopped after 10 minutes. The tunnel remains active. Check public DNS, TLS and tailscale funnel status, then retry HTTPS verification or stop remote access.</p>' : ''}
    ${r.error && r.phase !== 'checking' ? '<p class="warn">' + esc(r.error) + '</p>' : ''}
    ${
      r.prepared
        ? `<p>${esc(r.target.provider)} · <code>${esc(r.target.host)}</code></p>
    <p>${r.authenticated ? 'Local authentication passed' : 'Key metadata and local 401 checked'} · ${esc(key?.name)} · ${esc(key?.scopes.join(', '))} · Expires ${date(key?.expiresAt)}</p>
    <div class="buttons">${r.active ? btn('checkPublic', r.error || r.phase === 'timeout' ? 'Retry HTTPS verification' : 'Verify HTTPS', 'pulse', '', '', r.phase === 'checking') : btn('publish', 'Start public tunnel', 'play', 'primary')}
    ${btn('remoteStop', r.active ? 'Stop remote access' : 'Discard setup', 'stop', 'danger')}</div>`
        : `<p>Start activates local MCP if needed and publishes only /mcp over public HTTPS on this Tailscale device until stopped. Anyone with the selected key can use its permissions. The dashboard stays private.</p>
          ${
            eligible.length
              ? `<label>Workspace API key<select id="remote-key">
          <option value="">Choose a key</option>
          ${eligible.map((k) => `<option value="${esc(k.id)}" ${selected === k ? 'selected' : ''}>${esc(k.name)} · ${esc(k.scopes.join(', '))} · Expires ${date(k.expiresAt)} · ${esc(k.id)}</option>`).join('')}
          </select></label>
          <p id="key-detail">${selected ? keyDetail(selected) : 'Select a key to enable Start.'}</p>`
              : '<p>Create a read key or set an expiration on an existing read key in API keys.</p>'
          }
          <div class="buttons">${btn('connect', 'Start with Tailscale', 'play', 'primary', '', !selected)}
          ${!eligible.length ? btn('page', 'Manage keys', 'API keys', '', 'API keys') : ''}</div>`
    }
    ${ready ? `<div class="endpoint"><code>${esc(r.url)}</code>${btn('copyRemote', 'Copy HTTPS URL', 'copy')}</div><small>TLS and anonymous 401 verified ${date(r.checked)}</small>` : ''}
    ${r.active ? '<p>Use the original bearer key in Claude.ai. Verify the connection with workspace_info.</p>' : ''}`,
    '<span role="status">' + pill('Public HTTPS · ' + status, ready) + '</span>',
  );
}

function keyDetail(k) {
  return esc(k.name) + ' · ' + esc(k.scopes.join(', ')) + ' · Expires ' + date(k.expiresAt);
}

function updateWait() {
  if (!$('#route-wait')) return;
  const r = state.remote;
  const now = Date.now();
  const duration = (seconds) => Math.floor(seconds / 60) + 'm ' + (seconds % 60) + 's';
  const left = Math.ceil((r.deadline - now) / 1000);
  $('#elapsed').textContent = duration(Math.max(0, Math.floor((now - r.readyAt) / 1000)));
  $('#estimate').textContent = left > 0 ? 'Up to ' + duration(left) : 'Estimate exceeded';
  $('#next-check').textContent =
    r.phase === 'checking'
      ? 'In progress'
      : !r.nextCheck || left <= 0
        ? 'None scheduled'
        : r.nextCheck <= now
          ? 'Due now'
          : 'In ' + Math.ceil((r.nextCheck - now) / 1000) + 's';
}

async function wizard() {
  const d = await api('detect');
  const ts = d.funnel && d.loggedIn && d.host && d.magicDNS !== false;
  const integration = d.warning || (d.network && (!d.resolved || !d.stub));
  const canPrepare =
    state.running && keys().some((k) => k.expiresAt && k.scopes.includes('read')) && (ts || d.cloudflare);
  modal(
    'Auto-configure',
    `
    <p>Tailscale · ${!d.tailscale ? 'Install tailscale and start tailscaled' : !d.loggedIn ? 'Check tailscaled and run tailscale login' : !d.funnel ? 'Update Tailscale for Funnel support' : 'Signed in · ' + esc(d.host || 'Check device DNS name')} · MagicDNS ${d.magicDNS === null ? 'unknown' : d.magicDNS ? 'on' : 'off — review tailnet DNS settings'}</p>
    <p>Cloudflare · ${d.cloudflare ? 'cloudflared installed' : 'Install cloudflared for named tunnels'}</p>
    <small>NetworkManager ${d.network ? 'active' : 'inactive or unknown'} · systemd-resolved ${d.resolved ? 'active' : 'inactive or unknown'} · stub resolver ${d.stub ? 'linked' : 'not detected'}</small>
    ${integration ? '<p class="warn">Review DNS integration. Inspect resolvectl status, readlink -f /etc/resolv.conf and NetworkManager --print-config. For resolved-managed DNS, back up current settings, review enabling systemd-resolved, setting NetworkManager dns=systemd-resolved and linking /etc/resolv.conf to /run/systemd/resolve/stub-resolv.conf. See GUIDE.md before changing anything.</p>' : ''}
    ${
      canPrepare
        ? `<label>Provider<select name="provider">
    ${ts ? '<option value="tailscale">Tailscale Funnel · ' + esc(d.host) + '</option>' : ''}
    ${d.cloudflare ? '<option value="cloudflare">Named Cloudflare Tunnel</option>' : ''}</select></label>
    <input type="hidden" name="device" value="${esc(d.host)}">
    ${d.cloudflare ? '<div id="cloud" ' + (ts ? 'hidden' : '') + '><p>Use an unused dedicated tunnel with a DNS route and local credentials. See GUIDE.md.</p><label>Exact hostname<input name="host" placeholder="mcp.example.com"></label><label>Tunnel UUID<input name="tunnel"></label></div>' : ''}
    ${field('Existing expiring workspace key', 'key', '', 'password', 'autocomplete="off"')}
    <small>Checked locally only. Review the route before publishing.</small>`
        : '<p>Activate local MCP with an expiring key and make a provider available. Then run Auto-configure again.</p>'
    }`,
    canPrepare ? 'prepare' : '',
    'Test locally',
  );
}
function content() {
  if (page === 'Remote Access') return remotePage();
  if (!profile || page === 'Workspaces')
    return (
      header('Workspaces', btn('add', 'Add workspace', 'plus', 'primary', '', state.running)) +
      (state.running ? '<p>Stop the server before switching or changing workspaces.</p>' : '') +
      (state.profiles
        .map((p) =>
          card(
            esc(p.name),
            'Workspaces',
            `<p><code>${esc(p.root)}</code></p><p>${modeName(p.mode)} · Port ${p.port}</p><div class="tags">${p.dirs.map((d) => pill(d)).join('')}</div>`,
            p.id === state.selected
              ? btn('edit', 'Configure', '', '', p.id, state.running)
              : btn('select', 'Select', '', '', p.id, state.running),
          ),
        )
        .join('') ||
        `<section class="hero">${wave()}<div class="hero-content"><div class="eyebrow">GET STARTED</div><h2>Connect a project</h2><p>Choose a folder and grant read-only access first.</p>${btn('add', 'Add workspace', 'plus', 'primary')}</div></section>`)
    );
  if (page === 'API keys')
    return (
      header(page, btn('generate', 'New key', 'plus', 'primary')) +
      `<p>Keys survive restarts. Only newly issued keys can be copied.</p>` +
      (state.tokens.map(keyCard).join('') || '<p>No keys issued for this directory list.</p>')
    );
  if (page === 'Recovery')
    return header(page) + `<p>Stop the server and pause other writers before restoring.</p>` + history(true);
  return overview();
}
function uptime() {
  const s = Math.max(0, Math.floor((Date.now() - state.startedAt) / 1000));
  return Math.floor(s / 3600) + 'h ' + (Math.floor(s / 60) % 60) + 'm ' + (s % 60) + 's';
}
function render() {
  profile = state.profiles.find((p) => p.id === state.selected);
  if (!profile && page !== 'Remote Access') page = 'Workspaces';
  const focus = document.activeElement?.dataset;
  root.innerHTML = `<div class="shell"><aside>${brand}<div class="workspace"><small>Workspace</small><select aria-label="Active workspace" id="switch" ${state.running || !profile ? 'disabled' : ''}>${state.profiles.map((p) => `<option value="${esc(p.id)}" ${p.id === state.selected ? 'selected' : ''}>${esc(p.name)}</option>`).join('') || '<option>None selected</option>'}</select></div>
<nav>${Object.keys(icons)
    .slice(0, 5)
    .map((k) =>
      btn(
        'page',
        k,
        k,
        page === k ? 'current' : '',
        k,
        !profile && !['Workspaces', 'Remote Access'].includes(k),
      ),
    )
    .join('')}</nav>
<footer>${icon('lock')} Management · 8766</footer></aside><main><div class="top"><div><strong>${esc(profile?.name || 'Claude Connect')}</strong><small>${esc(profile?.root || 'Workspace setup')}</small></div><div class="buttons">${btn('theme', 'Theme', document.documentElement.dataset.theme === 'dark' ? 'sun' : 'moon', 'quiet')}${btn('logout', 'Lock', 'lock', 'quiet')}</div></div>
<div id="error" role="alert">${esc(state.error)}</div>
${state.operations.some((o) => ['failed', 'interrupted', 'applying', 'prepared', 'restore_failed'].includes(o.status)) ? '<p class="warn">An unfinished operation needs review. Check Recovery before editing.</p>' : ''}
${content()}</main></div>`;
  updateWait();
  if (focus?.action)
    Array.from(root.querySelectorAll('button'))
      .find((b) => b.dataset.action === focus.action && b.dataset.id === focus.id)
      ?.focus({ preventScroll: true });
}
async function refresh(poll = false) {
  const sequence = ++revision;
  const next = await api('state');
  if (
    sequence !== revision ||
    (poll && (dialog.open || busy || document.activeElement?.tagName === 'SELECT'))
  )
    return;
  if (!poll || JSON.stringify(next) !== JSON.stringify(state)) {
    state = next;
    render();
  } else if ($('#error')?.textContent.startsWith('Connection lost.'))
    $('#error').textContent = state.error || '';
}
function modal(title, body, action = '', submit = 'Save', id = '') {
  dialog.innerHTML = `<form id="modal"><div class="row"><h2 id="dialog-title">${esc(title)}</h2>${btn('close', 'Close', 'close', 'quiet')}</div>${body}
<div role="alert"></div>${action ? `<div class="buttons end">${btn('close', 'Cancel')}<button class="primary" data-submit="${action}" data-id="${esc(id)}">${submit}</button></div>` : ''}</form>`;
  if (!dialog.open) dialog.showModal();
  else dialog.querySelector('input,select,button')?.focus();
}
const field = (label, name, value = '', type = 'text', attrs = '') =>
  `<label>${label}<input name="${name}" type="${type}" value="${esc(value)}" required ${attrs}></label>`;
const modeSelect = (value = 'read-only') =>
  `<label>Access level<select name="mode">${modes.map((m, i) => `<option value="${m}" ${value === m ? 'selected' : ''}>${labels[i]}</option>`).join('')}</select></label>`;
function edit(p) {
  modal(
    p ? 'Configure workspace' : 'Add workspace',
    field('Workspace name', 'name', p?.name, 'text', 'maxlength="100" placeholder="My project"') +
      field(
        'Absolute project path',
        'root',
        p?.root,
        'text',
        p ? 'readonly' : 'placeholder="/workspaces/my-project"',
      ) +
      field('Allowed directories, separated by commas', 'dirs', p?.dirs.join(', ') ?? 'src') +
      `<small>Use existing folders. A dot grants the entire project subject to protected paths.${p ? ' Changing directories makes existing keys unusable for the new list.' : ''}</small>` +
      `<div class="pair">${modeSelect(p?.mode)}${field('MCP port', 'port', p?.port ?? 8765, 'number', 'min="1024" max="65535"')}</div>
<p>Edit permits file changes for keys with edit scope. Stop automatic builds before granting write access.</p>`,
    'save',
    'Save workspace',
    p?.id,
  );
}
function keyForm(action, t) {
  const rotate = action === 'rotate',
    expire = action === 'expire';
  modal(
    expire ? 'Change expiration' : rotate ? 'Regenerate API key' : 'Create API key',
    (rotate
      ? '<p class="warn">The existing key will immediately stop working. Update Claude with the new key.</p>'
      : '') +
      (t
        ? `<p>${esc(t.name)} · Current expiration ${date(t.expiresAt)}</p>`
        : field('Key name', 'name', 'Claude Web', 'text', 'maxlength="100"')) +
      (expire
        ? '<p>The key itself stays the same.</p>'
        : modeSelect(
            t?.scopes.includes('edit') ? 'edit' : t?.scopes.includes('review') ? 'review' : 'read-only',
          )) +
      `<label>Expiration<select name="days" id="days">${rotate ? '<option value="keep">Keep current expiration</option>' : ''}${[1, 7, 30, 60, 90].map((d) => `<option value="${d}" ${!rotate && d === 30 ? 'selected' : ''}>${d === 1 ? '24 hours' : d + ' days'}</option>`).join('')}<option value="custom">Custom date and time</option><option value="never">Never expires</option></select></label>
<div id="custom" hidden>${field('Local date and time', 'until', '', 'datetime-local', 'disabled')}</div>
<p id="risk" hidden class="warn">A leaked key remains valid until revoked. Prefer a short lifetime.</p>
${!expire ? '<small>Review includes reading. Edit includes both reading and review. The workspace mode caps these permissions.</small>' : ''}`,
    action,
    expire ? 'Save expiration' : rotate ? 'Regenerate' : 'Create key',
    t?.id,
  );
}
async function details(id) {
  const o = state.operations.find((o) => o.id === id);
  let preview;
  try {
    preview = (await api('preview', { id, profileId: state.selected })).diff;
  } catch (e) {
    if (!state) throw e;
    preview = e.message;
  }
  modal(
    'Recovery details',
    `<p>${esc(id)} · ${esc(o.status)}</p>${o.files.map((f) => `<p>${esc(f.path)}<small>Before · ${esc(f.beforeHash || 'New file')}</small><small>After · ${esc(f.afterHash || 'Unavailable')}</small></p>`).join('')}<pre>${esc(preview || 'No differences')}</pre>
${state.running ? '<p>Stop the server before restoring.</p>' : o.status === 'restored' ? '' : `<label class="confirm"><input type="checkbox" required>Restore this snapshot, including removing unchanged files created by this operation.</label>`}`,
    !state.running && o.status !== 'restored' ? 'restore' : '',
    'Restore snapshot',
    id,
  );
}
async function mutate(action, data = {}) {
  const result = await api(action, { ...data, profileId: state.selected, revision: state.revision });
  if (result.token) {
    modal(
      'Save your API key',
      `<p>This is the only time the full key is available. Save it in a password manager and use it in the Authorization request header.</p>
<label>New API key<input id="secret" type="password" readonly autocomplete="off"></label><div class="buttons">${btn('secret', 'Copy key', 'copy', 'primary')}${btn('reveal', 'Show')}${btn('close', 'Done')}</div>`,
    );
    $('#secret').value = result.token;
  } else {
    dialog.close();
    if (action === 'save' || action === 'select') page = 'Overview';
    notify(
      {
        prepare: 'Local authentication passed',
        publish: 'Tunnel started. Checking HTTPS…',
        remoteStop: 'Remote access stopped',
        checkPublic: 'HTTPS check finished',
        start: 'Server activated',
        stop: 'Server stopped',
        restart: 'Server restarted',
        expire: 'Expiration updated',
        revoke: 'Key revoked',
        restore: 'Snapshot restored',
        save: 'Workspace saved',
        select: 'Workspace selected',
      }[action],
    );
  }
  await refresh();
}
async function run(task) {
  if (busy) return;
  busy = true;
  revision++;
  const target = dialog.open ? dialog : root;
  target.setAttribute('aria-busy', 'true');
  try {
    await task();
  } catch (e) {
    const el = dialog.open ? $('dialog [role=alert]') : $('#login [role=alert]') || $('#error');
    if (el) el.textContent = e.message;
    else notify(e.message);
  } finally {
    busy = false;
    target.removeAttribute('aria-busy');
  }
}
document.addEventListener('click', (e) => {
  const button = e.target.closest('[data-action]');
  if (!button) return;
  const { action, id } = button.dataset;
  run(async () => {
    if (['command', 'secret', 'endpoint'].includes(action)) {
      await navigator.clipboard.writeText(
        action === 'secret'
          ? $('#secret').value
          : action === 'endpoint'
            ? state.endpoint
            : 'npm run dashboard:login',
      );
      button.textContent = 'Copied';
      setTimeout(() => {
        button.textContent = action === 'secret' ? 'Copy key' : action === 'endpoint' ? 'Copy URL' : 'Copy';
      }, 1500);
      return;
    }
    switch (action) {
      case 'connect': {
        const keyId = $('#remote-key').value;
        if (!eligibleKeys().some((k) => k.id === keyId)) throw Error('Select an eligible key.');
        modal(
          'Starting Tailscale',
          '<p id="progress" role="status">Starting local MCP and checking the public Funnel route…</p>',
        );
        try {
          const { host } = await api('detect');
          if (!host) throw Error('Check Tailscale login and MagicDNS in Remote Access.');
          await api('connect', {
            keyId,
            host,
            confirm: true,
            profileId: state.selected,
            revision: state.revision,
          });
          choice = undefined;
          dialog.close();
          await refresh();
        } catch (e) {
          dialog.close();
          await refresh();
          throw e;
        }
        return;
      }
      case 'detect':
        return wizard();
      case 'remoteStop':
      case 'checkPublic':
        return mutate(action);
      case 'copyRemote':
        await refresh();
        if (
          !state.remote.url ||
          !eligibleKeys().some((k) => k.id === state.remote.keyId) ||
          Date.now() - state.remote.checked >= 300000
        )
          throw Error('Verify HTTPS again.');
        await navigator.clipboard.writeText(state.remote.url);
        return notify('URL copied');
      case 'publish':
        return modal(
          'Publish MCP publicly?',
          `<p>Start ${esc(state.remote.target.provider)} for ${esc(state.remote.target.host)}. Anyone with the selected key can access ${esc(profile.root)} within the displayed permissions. The tunnel runs until stopped or the dashboard shuts down.</p>`,
          'publish',
          'Publish now',
        );
      case 'close':
        return dialog.close();
      case 'theme':
        localStorage.theme = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
        theme();
        return render();
      case 'page':
        page = id;
        render();
        window.scrollTo(0, 0);
        return;
      case 'logout':
        await api('logout');
        return locked();
      case 'add':
        return edit();
      case 'edit':
        return edit(profile);
      case 'generate':
      case 'rotate':
      case 'expire':
        return keyForm(
          action,
          state.tokens.find((k) => k.id === id),
        );
      case 'reveal':
        $('#secret').type = $('#secret').type === 'password' ? 'text' : 'password';
        button.textContent = $('#secret').type === 'password' ? 'Show' : 'Hide';
        return;
      case 'revoke':
        return modal(
          'Revoke API key?',
          `<p>Claude will immediately lose access through ${esc(state.tokens.find((k) => k.id === id).name)}. This cannot be undone.</p>`,
          'revoke',
          'Revoke key',
          id,
        );
      case 'details':
        return details(id);
      case 'doctor': {
        const { checks } = await api('doctor', { profileId: state.selected });
        return modal(
          'Diagnostics',
          checks
            .map(
              (c) =>
                `<div class="check"><div><strong>${esc(c.name)}</strong><small>${esc(c.detail)}</small></div>${pill(c.ok ? 'Pass' : 'Check', c.ok)}</div>`,
            )
            .join(''),
        );
      }
      case 'start':
        if (state.visibility === 'public' || profile.mode === 'edit')
          return modal(
            'Activate server?',
            `<p>${esc(profile.name)} · ${modeName(profile.mode)} · ${esc(state.visibility ?? 'unknown')} forwarding</p><p>Anyone able to reach the server with a valid key can use its granted access.</p>`,
            'start',
            'Activate',
          );
        return mutate('start');
      case 'select':
        return mutate('select', { id });
      case 'restart':
      case 'stop':
        return mutate(action);
    }
  });
});
document.addEventListener('change', (e) => {
  if (e.target.id === 'remote-key') {
    choice = { profile: profile.id, id: e.target.value };
    const key = eligibleKeys().find((k) => k.id === choice.id);
    $('[data-action=connect]').disabled = !key;
    $('#key-detail').innerHTML = key ? keyDetail(key) : 'Select a key to enable Start.';
  }
  if (e.target.id === 'switch')
    run(async () => {
      try {
        await mutate('select', { id: e.target.value });
      } finally {
        render();
      }
    });
  if (e.target.name === 'provider' && $('#cloud')) $('#cloud').hidden = e.target.value !== 'cloudflare';
  if (e.target.id === 'days') {
    const custom = e.target.value === 'custom';
    $('#custom').hidden = !custom;
    $('#custom input').disabled = !custom;
    $('#risk').hidden = e.target.value !== 'never';
  }
});
document.addEventListener('submit', (e) => {
  e.preventDefault();
  run(async () => {
    const data = Object.fromEntries(new FormData(e.target));
    if (e.target.id === 'login') {
      await api('login', { code: data.code.trim() });
      e.target.reset();
      page = 'Overview';
      return refresh();
    }
    const { submit, id } = e.target.querySelector('[data-submit]').dataset;
    if (submit === 'prepare') {
      const { provider, device, host, tunnel, key } = data;
      return mutate('prepare', {
        key: key.trim(),
        target: { provider, host: provider === 'tailscale' ? device : host, tunnel },
      });
    }
    if (submit === 'publish') {
      $('dialog [role=alert]').textContent = 'Starting provider and checking route…';
      try {
        await mutate('publish', { confirm: true });
      } catch (e) {
        dialog.close();
        await refresh();
        throw e;
      }
      return;
    }
    if (submit === 'save')
      return mutate('save', {
        ...data,
        id: id || undefined,
        port: Number(data.port),
        dirs: data.dirs.split(',').map((s) => s.trim()),
      });
    if (submit === 'restore' || submit === 'revoke' || submit === 'start')
      return mutate(submit, { id, confirm: true });
    const expiresAt =
      data.days === 'keep'
        ? (state.tokens.find((t) => t.id === id).expiresAt ?? null)
        : data.days === 'never'
          ? null
          : data.days === 'custom'
            ? new Date(data.until).toISOString()
            : new Date(Date.now() + Number(data.days) * 86400000).toISOString();
    if (expiresAt && Date.parse(expiresAt) <= Date.now()) throw Error('Choose a future expiration.');
    return mutate(submit, {
      id,
      name: data.name,
      scopes: data.mode ? ['read', 'review', 'edit'].slice(0, modes.indexOf(data.mode) + 1) : undefined,
      expiresAt,
    });
  });
});
dialog.addEventListener('close', () => {
  dialog.innerHTML = '';
});
dialog.addEventListener('cancel', (e) => {
  if (busy) e.preventDefault();
});
setInterval(() => {
  if (state?.running && $('#uptime')) $('#uptime').textContent = uptime();
  updateWait();
}, 1000);
let lastPoll = 0;
setInterval(async () => {
  const r = state?.remote;
  const due =
    r?.phase === 'checking' || r?.nextCheck <= Date.now() || (r?.automatic && r.deadline <= Date.now());
  if (!due && Date.now() - lastPoll < 10000) return;
  if (!state || document.hidden || busy || dialog.open || refreshing) return;
  lastPoll = Date.now();
  refreshing = true;
  try {
    await refresh(true);
  } catch {
    if ($('#error')) $('#error').textContent = 'Connection lost. Showing previous data. Retrying…';
  } finally {
    refreshing = false;
  }
}, 1000);
refresh().catch((e) => {
  if (!$('#login')) locked(e.message);
});
