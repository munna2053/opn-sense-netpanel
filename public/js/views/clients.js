import { html, useState, useMemo, useEffect } from '/vendor/preact.js';
import { api, enc, live, useStore, useAction, fmtRate, ago, ipNum, clientLabel, shortPolicy, refreshLive, confirmDialog, fmtTime, fmtDateTime, toast } from '../lib.js';
import { Icon, IconButton, Button, Badge, Toggle, Drawer, Segmented, SearchInput, StatusDot, KindIcon, Empty, Spinner } from '../ui.js';
import { BlockDomainModal } from './dns.js';

const STATUS_TEXT = { active: 'Active now', online: 'Online', offline: 'Offline' };

function subtitle(c) {
  const parts = [];
  if (c.name && c.hostname && c.hostname !== c.name) parts.push(c.hostname);
  if (c.vendor) parts.push(c.vendor);
  if (!parts.length) parts.push(c.mac);
  if (c.ifaceLabel && c.iface !== 'lan') parts.push(c.ifaceLabel);
  return parts.join(' · ');
}

const ACCESS_BADGE = { protect: 'Protected', limit: 'Limited' };

function ClientBadges({ c, policies, knownOnly }) {
  return html`${c.policies.map((u) => {
    const p = policies.find((x) => x.uuid === u);
    return html`<${Badge} tone="warn" icon="shield" title=${p?.name} key=${u}>${shortPolicy(p?.name)}<//>`;
  })}
  ${c.access.map((a) => html`<${Badge} tone="info" icon="lock" title=${a.name} key=${a.uuid}>${ACCESS_BADGE[a.kind]}<//>`)}
  ${c.paused ? html`<${Badge} tone="bad" icon="pause">Internet paused<//>` : null}
  ${knownOnly && !c.known ? html`<${Badge} tone="bad" icon="ban" title="Not a known device, so it can't use the internet">Not allowed online<//>` : null}
  ${c.warnings.length ? html`<${Badge} tone="bad" icon="alert" title=${c.warnings.map((w) => w.text).join('\n')}>Needs fix<//>` : null}`;
}

export function ClientsView() {
  const L = useStore(live);
  const [q, setQ] = useState('');
  const [filter, setFilter] = useState('all');
  const [sort, setSort] = useState({ key: 'status', dir: 1 });
  const [open, setOpen] = useState(null);
  const clients = L.clients || [];
  const policies = L.policies || [];
  const knownOnly = !!L.overview?.knownOnly;
  const isRestricted = (c) => c.policies.length || c.paused || c.access.length || (knownOnly && !c.known);
  const waiting = knownOnly ? clients.filter((c) => !c.known && c.status !== 'offline').length : 0;

  const counts = useMemo(
    () => ({
      all: clients.length,
      online: clients.filter((c) => c.status !== 'offline').length,
      active: clients.filter((c) => c.status === 'active').length,
      restricted: clients.filter(isRestricted).length,
      offline: clients.filter((c) => c.status === 'offline').length,
    }),
    [clients, knownOnly],
  );

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const keep = {
      all: () => true,
      online: (c) => c.status !== 'offline',
      restricted: isRestricted,
      offline: (c) => c.status === 'offline',
    }[filter];
    const r = clients.filter(keep).filter((c) => !needle || [clientLabel(c), c.hostname, c.ip, c.mac, c.vendor].join(' ').toLowerCase().includes(needle));
    const on = (c) => (c.status === 'offline' ? 1 : 0); // active/online share a rank so rows don't jump every few seconds
    const cmp = {
      status: (a, b) => on(a) - on(b) || ipNum(a.ip) - ipNum(b.ip),
      name: (a, b) => clientLabel(a).localeCompare(clientLabel(b)),
      ip: (a, b) => ipNum(a.ip) - ipNum(b.ip),
      down: (a, b) => b.rateIn - a.rateIn || on(a) - on(b),
      up: (a, b) => b.rateOut - a.rateOut || on(a) - on(b),
      seen: (a, b) => (b.lastSeen || 0) - (a.lastSeen || 0),
    }[sort.key];
    return [...r].sort((a, b) => cmp(a, b) * sort.dir);
  }, [clients, q, filter, sort, knownOnly]);

  const th = (key, label, cls = '') =>
    html`<button class=${`th ${cls} ${sort.key === key ? 'sorted' : ''}`} onClick=${() => setSort((s) => ({ key, dir: s.key === key ? -s.dir : 1 }))}>
      ${label}${sort.key === key ? html`<${Icon} name=${sort.dir > 0 ? 'chevDown' : 'chevUp'} size=${13} />` : null}
    </button>`;

  return html`<section>
    <div class="page-head">
      <div>
        <h1>Clients</h1>
        <p>Every device on your network, live. Click a device to block sites, pause its internet or fix its IP.</p>
      </div>
    </div>

    <div class="toolbar">
      <${SearchInput} value=${q} onInput=${setQ} placeholder="Search name, IP or MAC" />
      <${Segmented}
        label="Filter"
        value=${filter}
        onChange=${setFilter}
        options=${[
          { value: 'all', label: 'All', count: counts.all },
          { value: 'online', label: 'Online', count: counts.online },
          { value: 'restricted', label: 'Restricted', count: counts.restricted },
          { value: 'offline', label: 'Offline', count: counts.offline },
        ]}
      />
    </div>

    <div class="summary">
      <span><b>${counts.online}</b> online</span>
      <span><b>${counts.active}</b> using data now</span>
      <span><b>${counts.offline}</b> offline</span>
      ${waiting ? html`<a href="#/access">${waiting} new, not allowed online</a>` : null}
      <span class="spacer"></span>
      <span class="live-dot"><span class=${`dot ${L.error ? 'dot-offline' : 'dot-active'}`}></span>${L.error ? 'Not updating' : 'Live, every 3 s'}</span>
    </div>

    <div class="card table clients">
      <div class="thead">
        ${th('name', 'Device')} ${th('ip', 'IP address')} ${th('down', 'Download', 'right')} ${th('up', 'Upload', 'right')}
        <span>Rules</span> ${th('seen', 'Seen', 'right')}
      </div>
      ${!L.loaded
        ? html`<${Spinner} />`
        : rows.length
          ? rows.map(
              (c) => html`<div
                class=${`trow click ${c.status}`}
                role="button"
                tabindex="0"
                key=${c.mac}
                onClick=${() => setOpen(c.mac)}
                onKeyDown=${(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), setOpen(c.mac))}
              >
                <div class="c-dev">
                  <span class="kind"><${KindIcon} kind=${c.kind} /><${StatusDot} status=${c.status} /></span>
                  <div class="c-names">
                    <div class="c-name">${clientLabel(c)}</div>
                    <div class="c-sub">${subtitle(c)}</div>
                  </div>
                </div>
                <div class="c-ip mono">${c.ip || '—'}${c.reservation ? html`<span class="tag" title="Reserved: this device always gets this IP">fixed</span>` : null}</div>
                <div class=${`c-rate ${c.rateIn ? '' : 'idle'}`}>${c.status === 'offline' ? '' : fmtRate(c.rateIn)}</div>
                <div class=${`c-rate ${c.rateOut ? '' : 'idle'}`}>${c.status === 'offline' ? '' : fmtRate(c.rateOut)}</div>
                <div class="c-mrates">
                  ${c.status !== 'offline' ? html`<span>↓ ${fmtRate(c.rateIn)}</span><span>↑ ${fmtRate(c.rateOut)}</span>` : html`<span class="mono">${c.ip}</span>`}
                </div>
                <div class="c-badges"><${ClientBadges} c=${c} policies=${policies} knownOnly=${knownOnly} /></div>
                <div class="c-seen">${c.status === 'offline' ? ago(c.lastSeen) : STATUS_TEXT[c.status]}</div>
              </div>`,
            )
          : html`<${Empty} icon="search" title="No devices match" />`}
    </div>
    ${open ? html`<${ClientDrawer} mac=${open} onClose=${() => setOpen(null)} />` : null}
  </section>`;
}

/* ================================================================ drawer */

export function ClientDrawer({ mac, onClose }) {
  const L = useStore(live);
  const c = (L.clients || []).find((x) => x.mac === mac);
  const policies = L.policies || [];
  const [busy, run] = useAction();
  const [reconnect, setReconnect] = useState(true);
  const [naming, setNaming] = useState(null);
  const [resv, setResv] = useState(null);
  const [queries, setQueries] = useState(null);
  const [blockDomain, setBlockDomain] = useState(null);

  const loadQueries = async () => {
    try {
      setQueries((await api(`/clients/${enc(mac)}/queries`)).rows);
    } catch (e) {
      setQueries([]);
      toast(e.message, 'bad');
    }
  };
  useEffect(() => {
    loadQueries();
  }, [mac]);

  if (!c) {
    return html`<${Drawer} onClose=${onClose} label="Device"><${Empty} title="Device not found" /><//>`;
  }
  const label = clientLabel(c);
  const after = async (r) => {
    await refreshLive();
    return r;
  };

  const saveName = () =>
    run('name', () => api(`/clients/${enc(mac)}`, { method: 'PATCH', body: { name: naming } }).then(after), 'Name saved').then((r) => r && setNaming(null));

  const setPolicy = (p, member) =>
    run(`pol:${p.uuid}`, () => api(`/clients/${enc(mac)}/policies/${p.uuid}`, { method: 'PUT', body: { member, disconnect: reconnect } }).then(after), (r) =>
      member ? `${shortPolicy(p.name)} is now blocked on ${label}${r?.dropped ? ` (reconnected ${r.dropped} connections)` : ''}` : `${shortPolicy(p.name)} is allowed again on ${label}`,
    );

  const setPaused = (paused) =>
    run('pause', () => api(`/clients/${enc(mac)}/internet`, { method: 'PUT', body: { paused, disconnect: reconnect } }).then(after), paused ? `Internet paused for ${label}` : `Internet back on for ${label}`);

  const setKnown = (known) =>
    run('known', () => api(`/clients/${enc(mac)}/known`, { method: 'PUT', body: { known, disconnect: reconnect } }).then(after), known ? `${label} can use the internet` : `${label} can no longer use the internet`);

  const fix = () => run('fix', () => api(`/clients/${enc(mac)}/fix`, { method: 'POST' }).then(after), 'Fixed');

  const saveReservation = (ip) =>
    run('resv', () => api(`/clients/${enc(mac)}/reservation`, { method: 'PUT', body: { ip } }).then(after), `${label} now always gets ${ip}`).then((r) => r && setResv(null));

  const removeReservation = async () => {
    const ok = await confirmDialog({ title: 'Remove IP reservation?', message: `${label} may get a different IP address next time it connects.`, confirm: 'Remove' });
    if (ok) run('resv', () => api(`/clients/${enc(mac)}/reservation`, { method: 'DELETE' }).then(after), 'Reservation removed');
  };

  const disconnect = () => run('disc', () => api(`/clients/${enc(mac)}/disconnect`, { method: 'POST' }), (r) => `Reset ${r.dropped} connections for ${label}`);

  const forget = async () => {
    const ok = await confirmDialog({ title: `Forget ${label}?`, message: 'It disappears from the list until it connects again. Its custom name is lost.', confirm: 'Forget', danger: true });
    if (ok && (await run('forget', () => api(`/clients/${enc(mac)}`, { method: 'DELETE' }).then(after), 'Device forgotten'))) onClose();
  };

  const selectable = policies.filter((p) => p.mode === 'selected' || !p.enabled);
  const everyone = policies.filter((p) => p.mode === 'everyone' && p.enabled);

  return html`<${Drawer} onClose=${onClose} label=${label}>
    <header class="drawer-head">
      <span class="kind"><${KindIcon} kind=${c.kind} size=${22} /><${StatusDot} status=${c.status} /></span>
      <div style="flex:1;min-width:0">
        ${naming === null
          ? html`<div class="title-edit">
              <h2>${label}</h2>
              <${IconButton} icon="edit" label="Rename" size=${16} class="sm" onClick=${() => setNaming(c.name || '')} />
            </div>`
          : html`<form class="row" onSubmit=${(e) => (e.preventDefault(), saveName())}>
              <input class="input" autofocus value=${naming} placeholder=${c.hostname || 'Name'} onInput=${(e) => setNaming(e.target.value)} />
              <${Button} size="sm" variant="primary" type="submit" loading=${busy === 'name'}>Save<//>
              <${Button} size="sm" variant="ghost" onClick=${() => setNaming(null)}>Cancel<//>
            </form>`}
        <div class="c-sub" style="margin-top:2px">${STATUS_TEXT[c.status]}${c.status === 'offline' ? ` · last seen ${ago(c.lastSeen)}` : ''} · ${c.ifaceLabel || 'LAN'}</div>
      </div>
      <${IconButton} icon="x" label="Close" onClick=${onClose} />
    </header>

    <div class="drawer-body">
      ${c.warnings.length
        ? html`<div class="warn-box" role="alert">
            <b>Blocking is not fully set up for this device</b>
            <ul>${c.warnings.map((w) => html`<li key=${w.code}>${w.text}</li>`)}</ul>
            ${c.warnings.some((w) => w.code !== 'ip-mismatch')
              ? html`<div><${Button} size="sm" variant="primary" icon="wrench" loading=${busy === 'fix'} onClick=${fix}>Fix it<//></div>`
              : null}
          </div>`
        : null}

      ${c.status !== 'offline'
        ? html`<div>
            <div class="section-title">Right now</div>
            <div class="tiles">
              <div class="tile"><div class="tile-label"><${Icon} name="down" size=${13} />Download</div><div class="tile-value">${fmtRate(c.rateIn)}</div></div>
              <div class="tile"><div class="tile-label"><${Icon} name="up" size=${13} />Upload</div><div class="tile-value">${fmtRate(c.rateOut)}</div></div>
            </div>
            ${c.peers.length
              ? html`<div class="list-plain" style="margin-top:8px">
                  ${c.peers.filter((p) => p.rate > 0).slice(0, 5).map((p) => html`<div class="li" key=${p.address}><span class="grow mono">${p.address}</span><span class="num muted">${fmtRate(p.rate)}</span></div>`)}
                </div>`
              : null}
          </div>`
        : null}

      <div>
        <div class="section-title">Restrictions</div>
        <div>
          ${L.overview?.knownOnly
            ? html`<div class="opt-row">
                <span class="opt-text">
                  <div class="opt-title">Known device</div>
                  <div class="opt-sub">${c.known ? 'It may use the internet' : "It can't use the internet until you allow it"}</div>
                </span>
                <${Toggle} label="Known device, may use the internet" checked=${c.known} busy=${busy === 'known'} onChange=${setKnown} />
              </div>`
            : null}
          ${c.access.map(
            (a) => html`<div class="opt-row" key=${a.uuid}>
              <span class="opt-text">
                <div class="opt-title">${a.kind === 'protect' ? 'Only chosen devices can reach it' : 'Can only reach chosen servers'}</div>
                <div class="opt-sub">${a.name}</div>
              </span>
              <a class="btn btn-secondary btn-sm" href=${`#/access/${a.uuid}`}>Edit</a>
            </div>`,
          )}
          ${selectable.map(
            (p) => html`<div class="opt-row" key=${p.uuid}>
              <span class="opt-text">
                <div class="opt-title">Block ${shortPolicy(p.name)}</div>
                <div class="opt-sub">${p.domainCount} websites${!p.enabled ? ' · rule is switched off' : ''}</div>
              </span>
              <${Toggle} label=${`Block ${p.name}`} checked=${c.policies.includes(p.uuid)} busy=${busy === `pol:${p.uuid}`} onChange=${(v) => setPolicy(p, v)} />
            </div>`,
          )}
          <div class="opt-row">
            <span class="opt-text">
              <div class="opt-title">Pause internet</div>
              <div class="opt-sub">Blocks everything for this device until you turn it back on</div>
            </span>
            <${Toggle} label="Pause internet" checked=${c.paused} busy=${busy === 'pause'} onChange=${setPaused} />
          </div>
          ${everyone.map(
            (p) => html`<div class="opt-row muted" key=${p.uuid}><${Icon} name="shield" size=${16} /><span class="opt-text">${shortPolicy(p.name)} — applies to every device</span></div>`,
          )}
        </div>
        <label class="check" style="margin-top:8px;font-size:13px">
          <input type="checkbox" checked=${reconnect} onChange=${(e) => setReconnect(e.target.checked)} />
          Reset its connections when blocking, so it applies straight away
        </label>
        ${!selectable.length ? html`<p class="field-hint" style="margin-top:8px">No block rules yet. Create one under <a href="#/blocking">Blocking</a>.</p>` : null}
      </div>

      <div>
        <div class="section-title">IP address</div>
        ${resv !== null
          ? html`<form class="row" onSubmit=${(e) => (e.preventDefault(), saveReservation(resv))}>
              <input class="input mono" value=${resv} onInput=${(e) => setResv(e.target.value)} />
              <${Button} size="sm" variant="primary" type="submit" loading=${busy === 'resv'}>Save<//>
              <${Button} size="sm" variant="ghost" onClick=${() => setResv(null)}>Cancel<//>
            </form>`
          : c.reservation
            ? html`<div class="opt-row">
                <span class="opt-text"><div class="opt-title mono">${c.reservation.ip}</div><div class="opt-sub">Reserved — this device always gets this address</div></span>
                <${Button} size="sm" onClick=${() => setResv(c.reservation.ip)}>Change<//>
                <${Button} size="sm" variant="ghost" loading=${busy === 'resv'} onClick=${removeReservation}>Remove<//>
              </div>`
            : html`<div class="opt-row">
                <span class="opt-text"><div class="opt-title mono">${c.ip || '—'}</div><div class="opt-sub">Not reserved — it can change</div></span>
                ${c.ip ? html`<${Button} size="sm" icon="pin" loading=${busy === 'resv'} onClick=${() => saveReservation(c.ip)}>Reserve this IP<//>` : null}
                <${Button} size="sm" variant="ghost" onClick=${() => setResv(c.ip || '')}>Other…<//>
              </div>`}
      </div>

      <div>
        <div class="row" style="margin-bottom:6px">
          <div class="section-title" style="margin:0">Recent websites (DNS lookups)</div>
          <span class="spacer"></span>
          <${IconButton} icon="refresh" label="Refresh" size=${16} class="sm" onClick=${loadQueries} />
        </div>
        ${queries === null
          ? html`<${Spinner} />`
          : queries.length
            ? html`<div class="list-plain">
                ${queries.slice(0, 40).map(
                  (r, i) => html`<div class="li" key=${i}>
                    <span class="muted num" style="white-space:nowrap;flex:none">${fmtTime(r.time)}</span>
                    <span class="grow" title=${r.domain}>${r.domain}</span>
                    ${r.action === 'Block' ? html`<${Badge} tone="bad">Blocked<//>` : null}
                    ${r.action !== 'Block' ? html`<${IconButton} icon="ban" label=${`Block ${r.domain}`} size=${15} class="sm hover-act" onClick=${() => setBlockDomain(r.domain)} />` : null}
                  </div>`,
                )}
              </div>`
            : html`<p class="muted">No recent lookups from this device.</p>`}
      </div>

      <div>
        <div class="section-title">Details</div>
        <dl class="facts">
          <dt>MAC address</dt><dd class="mono">${c.mac}${c.randomMac ? html` <span class="muted" style="font-family:var(--font)">(private / randomised)</span>` : null}</dd>
          ${c.hostname ? html`<dt>Host name</dt><dd>${c.hostname}</dd>` : null}
          ${c.vendor ? html`<dt>Maker</dt><dd>${c.vendor}</dd>` : null}
          <dt>Network</dt><dd>${c.ifaceLabel || '—'}</dd>
          ${c.leaseType ? html`<dt>DHCP lease</dt><dd>${c.leaseType}${c.leaseExpire ? `, renews by ${fmtDateTime(c.leaseExpire)}` : ''}</dd>` : null}
          ${c.firstSeen ? html`<dt>First seen</dt><dd>${fmtDateTime(c.firstSeen)}</dd>` : null}
          ${c.lastActive ? html`<dt>Last used data</dt><dd>${ago(c.lastActive)}</dd>` : null}
        </dl>
      </div>
    </div>

    <footer class="drawer-foot">
      ${c.status !== 'offline' ? html`<${Button} size="sm" icon="plug" loading=${busy === 'disc'} onClick=${disconnect}>Reset connections<//>` : null}
      <span class="spacer"></span>
      ${c.status === 'offline' && !c.reservation ? html`<${Button} size="sm" variant="danger" icon="trash" loading=${busy === 'forget'} onClick=${forget}>Forget device<//>` : null}
    </footer>
    ${blockDomain ? html`<${BlockDomainModal} domain=${blockDomain} onClose=${() => setBlockDomain(null)} />` : null}
  <//>`;
}
