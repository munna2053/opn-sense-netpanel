import { html, useState, useMemo } from '/vendor/preact.js';
import { api, live, useStore, useAction, useLoad, clientLabel, refreshLive, confirmDialog, normDomain } from '../lib.js';
import { Icon, Button, Badge, Toggle, Modal, Field, Segmented, ChipsInput, DevicePicker, Empty, Spinner } from '../ui.js';

function CacheNotice({ on, reload }) {
  const [busy, run] = useAction();
  const turnOn = () =>
    run('flush', () => api('/dns/cache-flush', { method: 'PUT', body: { enabled: true } }), 'DNS cache will now be cleared after each change').then((r) => r && reload(true));
  const clearNow = () => run('restart', () => api('/dns/restart', { method: 'POST' }), 'DNS restarted and cache cleared');
  if (on) {
    return html`<div class="banner banner-info">
      <${Icon} name="info" />
      <div class="banner-body">
        <span>NetPanel clears the DNS cache after each change, so new blocks work straight away. A site another device opened in the last few minutes can still get through until its cached entry expires.</span>
        <div><${Button} size="sm" icon="refresh" loading=${busy === 'restart'} onClick=${clearNow}>Clear DNS cache now<//></div>
      </div>
    </div>`;
  }
  return html`<div class="banner">
    <${Icon} name="alert" />
    <div class="banner-body">
      <b>Blocking can leak through OPNsense's DNS cache</b>
      <span class="sub">
        If any device recently opened a site, OPNsense gives its saved (cached) answer to blocked devices too, without checking the block. That cache also
        survives restarts. Turn on "Flush DNS cache on reload" so NetPanel can clear it after every change. The trade-off: DNS restarts for a second each time.
      </span>
      <div><${Button} size="sm" variant="primary" loading=${busy === 'flush'} onClick=${turnOn}>Turn on cache flushing<//></div>
    </div>
  </div>`;
}

export function BlockingView() {
  const L = useStore(live);
  const { data, loading, error, reload } = useLoad(() => api('/blocking'), []);
  const [edit, setEdit] = useState(null);
  const [busy, run] = useAction();
  const clients = L.clients || [];
  const byMac = useMemo(() => new Map(clients.map((c) => [c.mac, c])), [clients]);
  const lists = useMemo(() => new Map((data?.listTypes || []).map((t) => [t.value, t.label])), [data]);

  const toggle = (p, enabled) =>
    run(`t:${p.uuid}`, () => api(`/blocking/${p.uuid}/enabled`, { method: 'PUT', body: { enabled } }), enabled ? 'Block rule switched on' : 'Block rule switched off').then(
      (r) => r && (reload(true), refreshLive()),
    );

  const remove = async (p) => {
    const ok = await confirmDialog({ title: 'Delete block rule?', message: `"${p.name}" will be removed and its devices can open these sites again.`, confirm: 'Delete', danger: true });
    if (ok) run(`d:${p.uuid}`, () => api(`/blocking/${p.uuid}`, { method: 'DELETE' }), 'Block rule deleted').then((r) => r && (reload(true), refreshLive()));
  };

  return html`<section>
    <div class="page-head">
      <div>
        <h1>Blocking</h1>
        <p>Block websites and apps for chosen devices. Blocking works through DNS, and those devices are forced to use this firewall's DNS so they can't get around it.</p>
      </div>
      <div class="page-actions"><${Button} variant="primary" icon="plus" onClick=${() => setEdit({})}>New block rule<//></div>
    </div>

    ${data ? html`<div style="margin-bottom:16px"><${CacheNotice} on=${data.cacheFlush} reload=${reload} /></div>` : null}
    ${error ? html`<div class="form-error" style="margin-bottom:14px">${error}</div>` : null}

    ${loading && !data
      ? html`<${Spinner} />`
      : data?.policies.length
        ? html`<div class="cards">
            ${data.policies.map((p) => {
              const devs = p.devices.map((m) => byMac.get(m)).filter(Boolean);
              const shown = p.domains.slice(0, 9);
              return html`<article class=${`card pcard ${p.enabled ? '' : 'off'}`} key=${p.uuid}>
                <div class="pcard-head">
                  <h3>${p.name}</h3>
                  <${Toggle} label=${p.enabled ? 'Switch off' : 'Switch on'} checked=${p.enabled} busy=${busy === `t:${p.uuid}`} onChange=${(v) => toggle(p, v)} />
                </div>
                <div>
                  <div class="pcard-label">Applies to</div>
                  <div class="chip-list">
                    ${p.mode === 'everyone'
                      ? html`<${Badge} tone="info">Every device<//>`
                      : devs.length || p.networks.length
                        ? html`${devs.map((c) => html`<span class="chip static" key=${c.mac}>${clientLabel(c)}</span>`)}${p.networks.map(
                            (n) => html`<span class="chip static mono" key=${n}>${n}</span>`,
                          )}`
                        : html`<span class="muted">No devices</span>`}
                  </div>
                </div>
                <div>
                  <div class="pcard-label">${p.domains.length} websites${p.lists.length ? ` · ${p.lists.length} ready-made lists` : ''}${p.allow.length ? ` · ${p.allow.length} exceptions` : ''}</div>
                  <div class="chip-list">
                    ${shown.map((d) => html`<span class="chip static" key=${d}>${d}</span>`)}
                    ${p.domains.length > shown.length ? html`<span class="chip static muted">+${p.domains.length - shown.length} more</span>` : null}
                    ${p.lists.map((l) => html`<${Badge} tone="accent" key=${l}>${lists.get(l) || l}<//>`)}
                  </div>
                </div>
                <div class="pcard-foot">
                  <${Button} size="sm" icon="edit" onClick=${() => setEdit(p)}>Edit<//>
                  <${Button} size="sm" variant="ghost" icon="trash" loading=${busy === `d:${p.uuid}`} onClick=${() => remove(p)}>Delete<//>
                </div>
              </article>`;
            })}
          </div>`
        : html`<div class="card"><${Empty} icon="shield" title="No block rules yet">Create one to block sites like YouTube or TikTok on chosen devices.<//></div>`}

    ${edit && data
      ? html`<${PolicyEditor}
          policy=${edit}
          info=${data}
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

function PolicyEditor({ policy, info, clients, onClose, onSaved }) {
  const isNew = !policy.uuid;
  const [f, setF] = useState(() => ({
    name: policy.name || '',
    enabled: policy.enabled ?? true,
    appliesTo: policy.mode || 'selected',
    devices: policy.devices || [],
    networks: policy.networks || [],
    domains: policy.domains || [],
    exact: policy.exact || [],
    allow: policy.allow || [],
    lists: policy.lists || [],
    urls: policy.urls || [],
    nxdomain: policy.nxdomain || false,
  }));
  const [err, setErr] = useState('');
  const [busy, run] = useAction();
  const set = (patch) => setF((s) => ({ ...s, ...patch }));

  const groups = useMemo(() => {
    const g = new Map();
    for (const t of info.listTypes) {
      if (!g.has(t.group)) g.set(t.group, []);
      g.get(t.group).push(t);
    }
    return [...g.entries()];
  }, [info]);

  const presetOn = (p) => p.domains.every((d) => f.domains.includes(d));
  const togglePreset = (p) =>
    set({ domains: presetOn(p) ? f.domains.filter((d) => !p.domains.includes(d)) : [...new Set([...f.domains, ...p.domains])] });

  const save = async () => {
    setErr('');
    if (!f.name.trim()) return setErr('Give the block rule a name.');
    if (!f.domains.length && !f.exact.length && !f.lists.length && !f.urls.length) return setErr('Add at least one website or ready-made list.');
    if (f.appliesTo === 'everyone') {
      const ok = await confirmDialog({
        title: 'Block for every device?',
        message: 'This rule will apply to every device on the network, including yours.',
        confirm: 'Yes, every device',
      });
      if (!ok) return;
    }
    const r = await run('save', () => api(isNew ? '/blocking' : `/blocking/${policy.uuid}`, { method: isNew ? 'POST' : 'PUT', body: f }), isNew ? 'Block rule created' : 'Block rule saved');
    if (r) onSaved();
  };

  return html`<${Modal}
    title=${isNew ? 'New block rule' : 'Edit block rule'}
    size="lg"
    onClose=${onClose}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} variant="primary" loading=${busy === 'save'} onClick=${save}>${isNew ? 'Create' : 'Save'}<//>`}
  >
    <${Field} label="Name">
      <input value=${f.name} placeholder="e.g. YouTube & TikTok for kids" onInput=${(e) => set({ name: e.target.value })} />
    <//>

    <${Field} label="Applies to" block>
      <${Segmented}
        value=${f.appliesTo}
        onChange=${(v) => set({ appliesTo: v })}
        options=${[
          { value: 'selected', label: 'Chosen devices' },
          { value: 'everyone', label: 'Every device' },
        ]}
      />
      ${f.appliesTo === 'selected'
        ? html`<${DevicePicker} clients=${clients} selected=${f.devices} onChange=${(devices) => set({ devices })} />
            <span class="field-hint">Each chosen device gets a fixed IP and is forced to use this firewall's DNS.</span>`
        : null}
    <//>

    <${Field} label="Websites to block" hint="Blocks each site and everything under it, e.g. youtube.com also blocks m.youtube.com." block>
      <div class="presets">
        ${info.presets.map(
          (p) => html`<button type="button" class=${`preset ${presetOn(p) ? 'on' : ''}`} onClick=${() => togglePreset(p)} key=${p.id}>
            ${presetOn(p) ? html`<${Icon} name="check" size=${13} />` : html`<${Icon} name="plus" size=${13} />`}${p.label}
          </button>`,
        )}
      </div>
      <${ChipsInput} values=${f.domains} onChange=${(domains) => set({ domains })} normalize=${normDomain} placeholder="Type a website and press Enter" />
    <//>

    <${Field} label="Ready-made lists" hint="Lists maintained by others, downloaded by OPNsense. Big lists can block more than you expect." block>
      <div class="list-groups card pad">
        ${groups.map(
          ([g, items]) => html`<div class="list-group" key=${g}>
            <h4>${g || 'Lists'}</h4>
            <div class="opts">
              ${items.map(
                (t) => html`<label class="check" key=${t.value}>
                  <input type="checkbox" checked=${f.lists.includes(t.value)} onChange=${(e) => set({ lists: e.target.checked ? [...f.lists, t.value] : f.lists.filter((x) => x !== t.value) })} />
                  ${t.label}
                </label>`,
              )}
            </div>
          </div>`,
        )}
      </div>
    <//>

    <${Field} label="Always allow" hint="Exceptions that stay reachable even if a list above would block them." block>
      <${ChipsInput} values=${f.allow} onChange=${(allow) => set({ allow })} normalize=${normDomain} placeholder="e.g. classroom.google.com" />
    <//>

    <details class="adv">
      <summary>Advanced</summary>
      <div>
        <${Field} label="Exact names only" hint="Blocks just this name, not its subdomains." block>
          <${ChipsInput} values=${f.exact} onChange=${(exact) => set({ exact })} normalize=${normDomain} placeholder="e.g. ads.example.com" />
        <//>
        <${Field} label="Custom list URLs" hint="Links to plain-text domain lists." block>
          <${ChipsInput} values=${f.urls} onChange=${(urls) => set({ urls })} normalize=${(s) => (/^https?:\/\/\S+$/i.test(s) ? s : null)} placeholder="https://…" mono />
        <//>
        ${f.appliesTo === 'selected'
          ? html`<${Field} label="Extra IPs or networks" hint="Optional. Use this for devices that aren't in the list, e.g. 192.168.1.0/24." block>
              <${ChipsInput} values=${f.networks} onChange=${(networks) => set({ networks })} normalize=${(s) => (/^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/.test(s) ? s : null)} placeholder="192.168.1.50" mono />
            <//>`
          : null}
        <label class="check"><input type="checkbox" checked=${f.nxdomain} onChange=${(e) => set({ nxdomain: e.target.checked })} />Answer "does not exist" instead of 0.0.0.0</label>
        <label class="check"><input type="checkbox" checked=${f.enabled} onChange=${(e) => set({ enabled: e.target.checked })} />Rule is switched on</label>
      </div>
    </details>
    ${err ? html`<div class="form-error">${err}</div>` : null}
  <//>`;
}
