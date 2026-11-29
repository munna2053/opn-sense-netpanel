import { html, useState, useMemo, useEffect, useRef } from '/vendor/preact.js';
import { api, enc, live, useStore, useAction, useLoad, clientLabel, shortPolicy, fmtTime, fmtDateTime, baseDomain, confirmDialog } from '../lib.js';
import { Icon, IconButton, Button, Badge, Toggle, Modal, Field, Segmented, SearchInput, Empty, Spinner } from '../ui.js';

/* ------------------------------------------------- shared: block a domain */

export function BlockDomainModal({ domain, onClose }) {
  const L = useStore(live);
  const policies = L.policies || [];
  const base = baseDomain(domain);
  const [target, setTarget] = useState(base);
  const [uuid, setUuid] = useState(policies[0]?.uuid || '');
  const [busy, run] = useAction();
  const add = async () => {
    const r = await run('add', () => api(`/blocking/${uuid}/domains`, { method: 'POST', body: { domains: [target] } }), (x) =>
      x.added ? `${target} added to ${shortPolicy(policies.find((p) => p.uuid === uuid)?.name)}` : `${target} was already blocked there`,
    );
    if (r) onClose();
  };
  return html`<${Modal}
    title="Block a website"
    size="sm"
    onClose=${onClose}
    footer=${policies.length ? html`<${Button} onClick=${onClose}>Cancel<//><${Button} variant="primary" loading=${busy === 'add'} disabled=${!uuid} onClick=${add}>Block<//>` : null}
  >
    ${policies.length
      ? html`<${Field} label="What to block" block>
            ${[...new Set([base, domain])].map(
              (d) => html`<label class="check" key=${d}>
                <input type="radio" name="dom" checked=${target === d} onChange=${() => setTarget(d)} />
                <span><b>${d}</b>${d === base && d !== domain ? html` <span class="muted">— the whole site</span>` : d !== base ? html` <span class="muted">— only this name and below</span>` : null}</span>
              </label>`,
            )}
          <//>
          <${Field} label="Add to block rule" block>
            ${policies.map(
              (p) => html`<label class="check" key=${p.uuid}>
                <input type="radio" name="pol" checked=${uuid === p.uuid} onChange=${() => setUuid(p.uuid)} />
                <span>${p.name}${p.mode === 'everyone' ? html` <span class="muted">(every device)</span>` : null}</span>
              </label>`,
            )}
          <//>`
      : html`<p class="sub">You don't have a block rule yet. <a href="#/blocking" onClick=${onClose}>Create one under Blocking</a>, then come back.</p>`}
  <//>`;
}

/* ------------------------------------------------------------------ view */

export function DnsView() {
  const [tab, setTab] = useState('log');
  return html`<section>
    <div class="page-head">
      <div>
        <h1>DNS</h1>
        <p>See which websites devices look up, what got blocked, and give local devices friendly names.</p>
      </div>
      <${Segmented}
        value=${tab}
        onChange=${setTab}
        options=${[
          { value: 'log', label: 'Live lookups' },
          { value: 'stats', label: 'Statistics' },
          { value: 'names', label: 'Local names' },
        ]}
      />
    </div>
    ${tab === 'log' ? html`<${LogTab} />` : tab === 'stats' ? html`<${StatsTab} />` : html`<${NamesTab} />`}
  </section>`;
}

function resultBadge(r) {
  if (r.action === 'Block') return html`<${Badge} tone="bad" title=${r.policy || r.blocklist}>Blocked<//>`;
  if (r.rcode === 'NXDOMAIN') return html`<${Badge}>No such site<//>`;
  if (r.source === 'Cache') return html`<${Badge} tone="info">Cached<//>`;
  if (r.source === 'Local') return html`<${Badge} tone="accent">Local<//>`;
  return html`<${Badge} tone="ok">Looked up<//>`;
}

function LogTab() {
  const L = useStore(live);
  const clients = useMemo(() => (L.clients || []).filter((c) => c.ip).sort((a, b) => clientLabel(a).localeCompare(clientLabel(b))), [L.clients]);
  const [client, setClient] = useState('');
  const [q, setQ] = useState('');
  const [blocked, setBlocked] = useState(false);
  const [auto, setAuto] = useState(true);
  const [rows, setRows] = useState(null);
  const [err, setErr] = useState('');
  const [blockDomain, setBlockDomain] = useState(null);
  const qRef = useRef(q);
  qRef.current = q;

  const load = async () => {
    const params = new URLSearchParams({ limit: '200' });
    if (client) params.set('client', client);
    if (qRef.current.trim()) params.set('q', qRef.current.trim());
    if (blocked) params.set('blocked', '1');
    try {
      setRows((await api(`/dns/queries?${params}`)).rows);
      setErr('');
    } catch (e) {
      setErr(e.message);
    }
  };

  useEffect(() => {
    const t = setTimeout(load, 300);
    return () => clearTimeout(t);
  }, [client, q, blocked]);
  useEffect(() => {
    if (!auto) return undefined;
    const t = setInterval(() => !document.hidden && load(), 5000);
    return () => clearInterval(t);
  }, [auto, client, blocked]);

  return html`<div>
    <div class="toolbar">
      <${SearchInput} value=${q} onInput=${setQ} placeholder="Search websites" />
      <select class="input" style="width:auto;min-width:200px" value=${client} onChange=${(e) => setClient(e.target.value)}>
        <option value="">All devices</option>
        ${clients.map((c) => html`<option value=${c.ip} key=${c.mac}>${clientLabel(c)} (${c.ip})</option>`)}
      </select>
      <label class="check"><input type="checkbox" checked=${blocked} onChange=${(e) => setBlocked(e.target.checked)} />Blocked only</label>
      <span class="spacer"></span>
      <label class="check"><${Toggle} label="Auto refresh" checked=${auto} onChange=${setAuto} /> Auto refresh</label>
    </div>
    ${blocked ? html`<p class="field-hint" style="margin:-4px 0 10px">Searches the latest 1,000 lookups${client ? ' from this device' : ''}. See Statistics for older blocks.</p>` : null}
    ${err ? html`<div class="form-error" style="margin-bottom:12px">${err}</div>` : null}
    <div class="card table dnslog">
      <div class="thead"><span>Time</span><span>Device</span><span>Website</span><span>Type</span><span>Result</span><span></span></div>
      ${rows === null
        ? html`<${Spinner} />`
        : rows.length
          ? rows.map(
              (r, i) => html`<div class="trow li" key=${i}>
                <span class="q-time muted num">${fmtTime(r.time)}</span>
                <span class="q-client ell" title=${r.client}>${r.clientName || r.client}</span>
                <span class="ell" title=${r.domain}>${r.domain}</span>
                <span class="q-type muted">${r.type}</span>
                <span>${resultBadge(r)}</span>
                <span>${r.action !== 'Block' && r.client !== 'localhost' ? html`<${IconButton} icon="ban" label=${`Block ${r.domain}`} size=${15} class="sm hover-act" onClick=${() => setBlockDomain(r.domain)} />` : null}</span>
              </div>`,
            )
          : html`<${Empty} icon="globe" title="No lookups match" />`}
    </div>
    ${blockDomain ? html`<${BlockDomainModal} domain=${blockDomain} onClose=${() => setBlockDomain(null)} />` : null}
  </div>`;
}

function Bars({ items, bad }) {
  const max = Math.max(1, ...items.map((x) => x.total));
  return html`<div class="bars">
    ${items.map(
      (x) => html`<div class="bar-row" key=${x.domain}>
        <div class="bar-label" title=${x.domain}><span class=${`bar-fill ${bad ? 'bad' : ''}`} style=${{ width: `${(x.total / max) * 100}%` }}></span><span>${x.domain}</span></div>
        <span class="num muted" style="text-align:right">${x.total.toLocaleString()}</span>
      </div>`,
    )}
  </div>`;
}

function StatsTab() {
  const { data, loading, error, reload } = useLoad(() => api('/dns/stats'), []);
  const blocking = useLoad(() => api('/blocking'), []);
  const [busy, run] = useAction();
  if (loading && !data) return html`<${Spinner} />`;
  if (error && !data) return html`<div class="form-error">${error}</div>`;
  const pct = (v) => `${(v || 0).toFixed(1)}%`;
  const flushOn = blocking.data?.cacheFlush;
  const setFlush = (enabled) =>
    run('flush', () => api('/dns/cache-flush', { method: 'PUT', body: { enabled } }), enabled ? 'Cache flushing on' : 'Cache flushing off').then((r) => r && blocking.reload(true));
  return html`<div class="stack">
    <div class="stats">
      <div class="card stat"><div class="tile-label">Lookups</div><div class="tile-value">${data.total.toLocaleString()}</div><div class="field-hint">since ${data.since ? fmtDateTime(data.since) : '—'}</div></div>
      <div class="card stat"><div class="tile-label">Blocked</div><div class="tile-value">${data.blocked.total.toLocaleString()}</div><div class="field-hint">${pct(data.blocked.pcnt)} of all lookups</div></div>
      <div class="card stat"><div class="tile-label">Looked up online</div><div class="tile-value">${pct(data.resolved.pcnt)}</div><div class="field-hint">the rest came from cache or local names</div></div>
      <div class="card stat"><div class="tile-label">Websites blocked</div><div class="tile-value">${data.blocklistSize.toLocaleString()}</div><div class="field-hint">across all block rules</div></div>
    </div>
    <div class="two-col">
      <div class="card pad"><div class="section-title">Most looked-up</div><${Bars} items=${data.top} /></div>
      <div class="card pad">
        <div class="section-title">Most blocked</div>
        ${data.topBlocked.length ? html`<${Bars} items=${data.topBlocked} bad />` : html`<p class="muted">Nothing blocked yet.</p>`}
      </div>
    </div>
    <div class="card pad">
      <div class="section-title">DNS cache</div>
      <div class="opt-row">
        <span class="opt-text">
          <div class="opt-title">Flush DNS cache on reload</div>
          <div class="opt-sub">Needed for new blocks to apply straight away. OPNsense otherwise keeps its cache across restarts and serves cached sites even to blocked devices.</div>
        </span>
        ${blocking.data ? html`<${Toggle} label="Flush DNS cache on reload" checked=${flushOn} busy=${busy === 'flush'} onChange=${setFlush} />` : null}
      </div>
      <div class="opt-row">
        <span class="opt-text"><div class="opt-title">Restart DNS</div><div class="opt-sub">Takes about a second. ${flushOn ? 'Clears the cache.' : 'Keeps the cache while flushing is off.'}</div></span>
        <${Button} size="sm" icon="refresh" loading=${busy === 'restart'} onClick=${() => run('restart', () => api('/dns/restart', { method: 'POST' }), 'DNS restarted').then(() => reload(true))}>Restart<//>
      </div>
    </div>
  </div>`;
}

function NamesTab() {
  const { data, loading, error, reload } = useLoad(() => api('/dns/hosts'), []);
  const [edit, setEdit] = useState(null);
  const [busy, run] = useAction();
  const remove = async (h) => {
    const ok = await confirmDialog({ title: `Delete ${h.hostname}.${h.domain}?`, message: 'Devices will no longer be able to reach it by this name.', confirm: 'Delete', danger: true });
    if (ok) run(`d:${h.uuid}`, () => api(`/dns/hosts/${enc(h.uuid)}`, { method: 'DELETE' }), 'Name deleted').then((r) => r && reload(true));
  };
  const toggle = (h, enabled) => run(`t:${h.uuid}`, () => api(`/dns/hosts/${enc(h.uuid)}`, { method: 'PUT', body: { ...h, enabled } })).then((r) => r && reload(true));
  return html`<div>
    <div class="toolbar">
      <p class="sub grow">Give a local device a name, like <span class="mono">nas.home.arpa</span>, that every device on the network can use.</p>
      <${Button} variant="primary" icon="plus" onClick=${() => setEdit({})}>Add name<//>
    </div>
    ${error ? html`<div class="form-error" style="margin-bottom:12px">${error}</div>` : null}
    ${loading && !data
      ? html`<${Spinner} />`
      : html`<div class="card table hosts">
          <div class="thead"><span></span><span>Name</span><span>Type</span><span>Points to</span><span>Description</span><span></span></div>
          ${data?.rows.length
            ? data.rows.map(
                (h) => html`<div class="trow" key=${h.uuid}>
                  <${Toggle} label="Enabled" checked=${h.enabled} busy=${busy === `t:${h.uuid}`} onChange=${(v) => toggle(h, v)} />
                  <span class="ell mono">${h.hostname ? `${h.hostname}.` : ''}${h.domain}</span>
                  <span class="h-type muted">${h.rr}</span>
                  <span class="h-ip mono">${h.server}</span>
                  <span class="h-desc ell muted">${h.description}</span>
                  <span class="rule-actions" style="justify-content:flex-end">
                    <${IconButton} icon="edit" label="Edit" size=${16} onClick=${() => setEdit(h)} />
                    <${IconButton} icon="trash" label="Delete" size=${16} onClick=${() => remove(h)} />
                  </span>
                </div>`,
              )
            : html`<${Empty} icon="globe" title="No local names yet" />`}
        </div>`}
    ${edit
      ? html`<${HostEditor}
          host=${edit}
          onClose=${() => setEdit(null)}
          onSaved=${() => {
            setEdit(null);
            reload(true);
          }}
        />`
      : null}
  </div>`;
}

function HostEditor({ host, onClose, onSaved }) {
  const L = useStore(live);
  const isNew = !host.uuid;
  const [f, setF] = useState({ hostname: host.hostname || '', domain: host.domain || 'home.arpa', rr: host.rr || 'A', server: host.server || '', description: host.description || '', enabled: host.enabled ?? true });
  const [busy, run] = useAction();
  const set = (patch) => setF((s) => ({ ...s, ...patch }));
  const devices = (L.clients || []).filter((c) => c.ip).sort((a, b) => clientLabel(a).localeCompare(clientLabel(b)));
  const save = async () => {
    const r = await run('save', () => api(isNew ? '/dns/hosts' : `/dns/hosts/${enc(host.uuid)}`, { method: isNew ? 'POST' : 'PUT', body: f }), isNew ? 'Name added' : 'Name saved');
    if (r) onSaved();
  };
  return html`<${Modal}
    title=${isNew ? 'Add local name' : 'Edit local name'}
    onClose=${onClose}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} variant="primary" loading=${busy === 'save'} onClick=${save}>${isNew ? 'Add' : 'Save'}<//>`}
  >
    <div class="grid-2">
      <${Field} label="Name" hint="Leave empty to point the domain itself."><input class="mono" value=${f.hostname} placeholder="nas" onInput=${(e) => set({ hostname: e.target.value })} /><//>
      <${Field} label="Domain"><input class="mono" value=${f.domain} placeholder="home.arpa" onInput=${(e) => set({ domain: e.target.value })} /><//>
    </div>
    <div class="grid-2">
      <${Field} label="Type">
        <select value=${f.rr} onChange=${(e) => set({ rr: e.target.value })}>
          <option value="A">IPv4 (A)</option>
          <option value="AAAA">IPv6 (AAAA)</option>
        </select>
      <//>
      <${Field} label="Points to">
        <input class="mono" value=${f.server} placeholder="192.168.1.10" list="np-device-ips" onInput=${(e) => set({ server: e.target.value })} />
        <datalist id="np-device-ips">${devices.map((c) => html`<option value=${c.ip} key=${c.mac}>${clientLabel(c)}</option>`)}</datalist>
      <//>
    </div>
    <${Field} label="Description"><input value=${f.description} onInput=${(e) => set({ description: e.target.value })} /><//>
    <p class="field-hint">Full name: <span class="mono">${f.hostname ? `${f.hostname}.` : ''}${f.domain || '…'}</span></p>
  <//>`;
}
