import { html, useState, useMemo, useEffect } from '/vendor/preact.js';
import { api, live, useStore, useAction, useLoad, clientLabel, refreshLive, confirmDialog } from '../lib.js';
import { IconButton, Button, Badge, Modal, Field, SearchInput, DevicePicker, Empty, Spinner } from '../ui.js';

const TYPE_LABEL = { mac: 'Devices', host: 'Hosts', network: 'Networks', port: 'Ports', url: 'URL list', urltable: 'URL table', geoip: 'Countries', asn: 'ASN', external: 'External', internal: 'Built-in' };

export function AliasesView() {
  const L = useStore(live);
  const clients = L.clients || [];
  const { data, loading, error, reload } = useLoad(() => api('/aliases'), []);
  const [q, setQ] = useState('');
  const [showSystem, setShowSystem] = useState(false);
  const [edit, setEdit] = useState(null);
  const [busy, run] = useAction();
  const byMac = useMemo(() => new Map(clients.map((c) => [c.mac, c])), [clients]);

  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    return (data?.aliases || [])
      .filter((a) => showSystem || !a.system)
      .filter((a) => !needle || `${a.name} ${a.description} ${a.content.join(' ')}`.toLowerCase().includes(needle))
      .sort((a, b) => a.name.localeCompare(b.name));
  }, [data, q, showSystem]);

  const preview = (a) => {
    const items = a.type === 'mac' ? a.content.map((m) => (byMac.get(m) ? clientLabel(byMac.get(m)) : m)) : a.content;
    return items.length ? items.slice(0, 4).join(', ') + (items.length > 4 ? ` +${items.length - 4}` : '') : 'Empty';
  };

  const remove = async (a) => {
    if (a.usedBy.length) {
      const ok = await confirmDialog({ title: `${a.name} is in use`, message: `It's used by: ${a.usedBy.join('; ')}. OPNsense will refuse to delete it until those are changed.`, confirm: 'Try anyway', danger: true });
      if (!ok) return;
    } else {
      const ok = await confirmDialog({ title: `Delete ${a.name}?`, message: 'The alias is removed from the firewall.', confirm: 'Delete', danger: true });
      if (!ok) return;
    }
    run(`d:${a.uuid}`, () => api(`/aliases/${a.uuid}`, { method: 'DELETE' }), 'Alias deleted').then((r) => r && (reload(true), refreshLive()));
  };

  return html`<section>
    <div class="page-head">
      <div>
        <h1>Aliases</h1>
        <p>Named groups of devices, addresses or ports that firewall rules use. Change an alias and every rule using it follows.</p>
      </div>
      <div class="page-actions"><${Button} variant="primary" icon="plus" onClick=${() => setEdit({})} disabled=${!data}>New alias<//></div>
    </div>
    <div class="toolbar">
      <${SearchInput} value=${q} onInput=${setQ} placeholder="Search aliases" />
      <label class="check"><input type="checkbox" checked=${showSystem} onChange=${(e) => setShowSystem(e.target.checked)} />Show built-in</label>
    </div>
    ${error ? html`<div class="form-error" style="margin-bottom:14px">${error}</div>` : null}
    ${loading && !data
      ? html`<${Spinner} />`
      : html`<div class="card table aliases">
          <div class="thead"><span>Name</span><span>Type</span><span>Contains</span><span>Used by</span><span></span></div>
          ${rows.length
            ? rows.map(
                (a) => html`<div class="trow" key=${a.uuid}>
                  <div class="ell">
                    <div class="c-name">${a.name}</div>
                    <div class="c-sub">${a.description || (a.system ? 'Managed by OPNsense' : '')}</div>
                  </div>
                  <span class="a-type"><${Badge}>${TYPE_LABEL[a.type] || a.type}<//></span>
                  <span class="a-content ell sub" title=${a.content.join('\n')}>${preview(a)}</span>
                  <span class="a-used muted" title=${a.usedBy.join('\n')}>${a.usedBy.length ? `${a.usedBy.length} ${a.usedBy.length === 1 ? 'place' : 'places'}` : 'Not used'}</span>
                  <span class="rule-actions" style="justify-content:flex-end">
                    ${a.system
                      ? null
                      : html`<${IconButton} icon="edit" label="Edit" size=${16} onClick=${() => setEdit(a)} /><${IconButton}
                            icon="trash"
                            label="Delete"
                            size=${16}
                            disabled=${busy === `d:${a.uuid}`}
                            onClick=${() => remove(a)}
                          />`}
                  </span>
                </div>`,
              )
            : html`<${Empty} icon="tag" title="No aliases match" />`}
        </div>`}
    ${edit
      ? html`<${AliasEditor}
          alias=${edit}
          types=${data.types}
          clients=${clients}
          onClose=${() => setEdit(null)}
          onSaved=${() => {
            setEdit(null);
            reload(true);
            refreshLive();
          }}
        />`
      : null}
  </section>`;
}

function AliasEditor({ alias, types, clients, onClose, onSaved }) {
  const isNew = !alias.uuid;
  const [f, setF] = useState({
    name: alias.name || '',
    type: alias.type || 'mac',
    description: alias.description || '',
    content: alias.content || [],
    enabled: alias.enabled ?? true,
    updatefreq: alias.updatefreq || '1',
  });
  const [text, setText] = useState('');
  const [resolved, setResolved] = useState(null);
  const [busy, run] = useAction();
  const set = (patch) => setF((s) => ({ ...s, ...patch }));
  const knownMacs = new Set(clients.map((c) => c.mac));

  useEffect(() => {
    if (isNew) return;
    api(`/aliases/${alias.uuid}`)
      .then((d) => setResolved(d.resolved))
      .catch(() => setResolved([]));
  }, [alias.uuid]);

  useEffect(() => {
    // For device aliases the picker handles known devices; the text box keeps any other MACs.
    setText((f.type === 'mac' ? f.content.filter((m) => !knownMacs.has(m)) : f.content).join('\n'));
  }, [f.type]);

  const contentOut = () => {
    const typed = text.split(/[\n,]+/).map((s) => s.trim()).filter(Boolean);
    return f.type === 'mac' ? [...new Set([...f.content.filter((m) => knownMacs.has(m)), ...typed.map((m) => m.toLowerCase())])] : typed;
  };

  const save = async () => {
    const r = await run('save', () => api(isNew ? '/aliases' : `/aliases/${alias.uuid}`, { method: isNew ? 'POST' : 'PUT', body: { ...f, content: contentOut() } }), isNew ? 'Alias created' : 'Alias saved');
    if (r) onSaved();
  };

  const hint = {
    mac: 'Other MAC addresses, one per line (a partial MAC like aa:bb:cc matches a whole maker).',
    host: 'One per line: IP addresses or host names such as example.com.',
    network: 'One per line, e.g. 192.168.1.0/24 or 10.0.0.5.',
    port: 'One per line, e.g. 443 or 1000-2000.',
    url: 'One URL per line, pointing to a list of IPs.',
    urltable: 'One URL per line, pointing to a list of IPs. Refreshed on the schedule below.',
  }[f.type] || 'One entry per line.';

  return html`<${Modal}
    title=${isNew ? 'New alias' : `Edit ${alias.name}`}
    size="lg"
    onClose=${onClose}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} variant="primary" loading=${busy === 'save'} onClick=${save}>${isNew ? 'Create' : 'Save'}<//>`}
  >
    <div class="grid-2">
      <${Field} label="Name" hint=${isNew ? 'Letters, digits and underscores; must start with a letter.' : 'Names cannot be changed once created.'}>
        <input class="mono" value=${f.name} disabled=${!isNew} onInput=${(e) => set({ name: e.target.value })} />
      <//>
      <${Field} label="Type">
        <select value=${f.type} disabled=${!isNew} onChange=${(e) => set({ type: e.target.value, content: [] })}>
          ${(types.some((t) => t.value === f.type) ? types : [...types, { value: f.type, label: f.type }]).map((t) => html`<option value=${t.value} key=${t.value}>${t.label}</option>`)}
        </select>
      <//>
    </div>
    <${Field} label="Description"><input value=${f.description} onInput=${(e) => set({ description: e.target.value })} /><//>
    ${f.type === 'mac'
      ? html`<${Field} label="Devices" block>
          <${DevicePicker} clients=${clients} selected=${f.content.filter((m) => knownMacs.has(m))} onChange=${(sel) => set({ content: [...sel, ...f.content.filter((m) => !knownMacs.has(m))] })} />
        <//>`
      : null}
    <${Field} label=${f.type === 'mac' ? 'Other entries' : 'Entries'} hint=${hint}>
      <textarea rows="6" value=${text} onInput=${(e) => setText(e.target.value)}></textarea>
    <//>
    ${f.type === 'urltable'
      ? html`<${Field} label="Refresh every (days)"><input type="number" min="1" value=${f.updatefreq} onInput=${(e) => set({ updatefreq: e.target.value })} /><//>`
      : null}
    ${!isNew
      ? html`<div>
          <div class="section-title">Resolves to right now</div>
          ${resolved === null
            ? html`<span class="muted">Loading…</span>`
            : resolved.length
              ? html`<div class="chip-list">${resolved.slice(0, 60).map((ip) => html`<span class="chip static mono" key=${ip}>${ip}</span>`)}</div>`
              : html`<span class="muted">Nothing yet. Device aliases only resolve while the devices are online.</span>`}
        </div>`
      : null}
  <//>`;
}
