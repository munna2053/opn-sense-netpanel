import { html, useState, useMemo } from '/vendor/preact.js';
import { api, live, useStore, useAction, useLoad, clientLabel, refreshLive, confirmDialog } from '../lib.js';
import { Icon, IconButton, Button, Badge, Toggle, Modal, Field, Segmented, DevicePicker, Empty, Spinner } from '../ui.js';

const ACTIONS = {
  reject: { label: 'Block', tone: 'bad' },
  block: { label: 'Drop', tone: 'bad' },
  pass: { label: 'Allow', tone: 'ok' },
};

const PORT_PRESETS = [
  { label: 'Any port', value: '' },
  { label: 'Web (80, 443)', value: '80,443' },
  { label: 'DNS (53)', value: '53' },
  { label: 'DNS over TLS (853)', value: '853' },
  { label: 'SSH (22)', value: '22' },
  { label: 'Remote Desktop (3389)', value: '3389' },
  { label: 'Email sending (25, 465, 587)', value: '25,465,587' },
];

function useCtx(data, clients) {
  return useMemo(() => {
    const ifaces = new Map((data?.interfaces || []).map((i) => [i.id, i.label]));
    const aliases = new Map((data?.aliases || []).map((a) => [a.name, a]));
    const byMac = new Map(clients.map((c) => [c.mac, c]));
    return { ifaces, aliases, byMac };
  }, [data, clients]);
}

function endpointText(net, not, ctx) {
  let s;
  if (!net || net === 'any') s = 'anywhere';
  else if (net === '(self)') s = 'this firewall';
  else if (ctx.ifaces.has(net)) s = `${ctx.ifaces.get(net)} devices`;
  else if (ctx.aliases.has(net)) {
    const a = ctx.aliases.get(net);
    if (a.type === 'mac') {
      const names = a.content.map((m) => (ctx.byMac.get(m) ? clientLabel(ctx.byMac.get(m)) : m));
      s = names.length ? (names.length <= 2 ? names.join(' and ') : `${names.slice(0, 2).join(', ')} +${names.length - 2}`) : `${net} (empty)`;
      if (!net.startsWith('NP_')) s = `${net}: ${s}`;
    } else if (net.startsWith('NP_')) s = a.content.slice(0, 3).join(', ') + (a.content.length > 3 ? ` +${a.content.length - 3}` : '');
    else s = net;
  } else s = net;
  return not ? `anything except ${s}` : s;
}

function portText(port, ctx) {
  if (!port) return '';
  const a = ctx.aliases.get(port);
  if (a && port.startsWith('NP_')) return ` on ports ${a.content.map((p) => p.replace(':', '-')).join(', ')}`;
  return ` on port ${port}`;
}

function RuleSentence({ r, ctx }) {
  const proto = r.protocol && r.protocol !== 'any' ? `${r.protocol} ` : '';
  // Kept on one line: htm drops whitespace at line breaks, which would glue "to" to the next word.
  return html`<div class="rule-sentence">${ACTIONS[r.action]?.label || r.action} ${proto}from <span class="ep">${endpointText(r.source.net, r.source.not, ctx)}</span> to <span class="ep">${endpointText(r.destination.net, r.destination.not, ctx)}</span>${portText(r.destination.port, ctx)}</div>`;
}

export function FirewallView() {
  const L = useStore(live);
  const clients = L.clients || [];
  const { data, loading, error, reload } = useLoad(() => api('/firewall'), []);
  const [edit, setEdit] = useState(null);
  const [showSystem, setShowSystem] = useState(false);
  const [busy, run] = useAction();
  const ctx = useCtx(data, clients);

  const done = (r) => r && (reload(true), refreshLive());
  const toggle = (r, enabled) => run(`t:${r.uuid}`, () => api(`/firewall/rules/${r.uuid}/enabled`, { method: 'PUT', body: { enabled } }), enabled ? 'Rule switched on' : 'Rule switched off').then(done);
  const move = (r, direction) => run(`m:${r.uuid}`, () => api(`/firewall/rules/${r.uuid}/move`, { method: 'POST', body: { direction } })).then(done);
  const remove = async (r) => {
    const ok = await confirmDialog({ title: 'Delete rule?', message: `"${r.description || 'This rule'}" will be removed from the firewall.`, confirm: 'Delete', danger: true });
    if (ok) run(`d:${r.uuid}`, () => api(`/firewall/rules/${r.uuid}`, { method: 'DELETE' }), 'Rule deleted').then(done);
  };

  const rules = data?.rules || [];
  return html`<section>
    <div class="page-head">
      <div>
        <h1>Firewall</h1>
        <p>Rules run from top to bottom and the first one that matches wins. New rules go above the "Default allow" rule so they take effect. To choose who can reach a device or what it can reach, use <a href="#/access">Access</a>.</p>
      </div>
      <div class="page-actions"><${Button} variant="primary" icon="plus" onClick=${() => setEdit({})} disabled=${!data}>New rule<//></div>
    </div>
    ${error ? html`<div class="form-error" style="margin-bottom:14px">${error}</div>` : null}

    ${loading && !data
      ? html`<${Spinner} />`
      : html`<div class="card table rules">
          ${rules.length
            ? rules.map(
                (r, i) => html`<div class=${`trow ${r.enabled ? '' : 'disabled'}`} key=${r.uuid}>
                  <span class="r-tog"><${Toggle} label=${r.enabled ? 'Switch off' : 'Switch on'} checked=${r.enabled} busy=${busy === `t:${r.uuid}`} onChange=${(v) => toggle(r, v)} /></span>
                  <span class="seqno">#${i + 1}</span>
                  <span class="r-badge"><${Badge} tone=${ACTIONS[r.action]?.tone}>${ACTIONS[r.action]?.label || r.action}<//></span>
                  <div class="rule-text">
                    <${RuleSentence} r=${r} ctx=${ctx} />
                    <div class="rule-desc">
                      ${r.description || 'No description'} · ${r.interfaces.map((x) => ctx.ifaces.get(x) || x).join(', ')}${r.ipprotocol === 'inet46' ? ' · IPv4+IPv6' : r.ipprotocol === 'inet6' ? ' · IPv6' : ''}${r.log ? ' · logged' : ''}
                    </div>
                  </div>
                  <div class="rule-actions">
                    <${IconButton} icon="arrowUp" label="Move up" size=${16} disabled=${i === 0 || !!busy} onClick=${() => move(r, 'up')} />
                    <${IconButton} icon="arrowDown" label="Move down" size=${16} disabled=${i === rules.length - 1 || !!busy} onClick=${() => move(r, 'down')} />
                    <${IconButton} icon="edit" label="Edit" size=${16} onClick=${() => (r.access ? (location.hash = `#/access/${r.uuid}`) : setEdit(r))} />
                    <${IconButton} icon="trash" label="Delete" size=${16} disabled=${busy === `d:${r.uuid}`} onClick=${() => remove(r)} />
                  </div>
                </div>`,
              )
            : html`<${Empty} icon="wall" title="No rules of your own yet" />`}
        </div>`}

    ${data
      ? html`<div style="margin-top:18px">
          <button class="btn btn-ghost btn-sm" onClick=${() => setShowSystem(!showSystem)}>
            <${Icon} name=${showSystem ? 'chevDown' : 'chevRight'} size=${15} />Built-in rules OPNsense adds automatically (${data.system.length})
          </button>
          ${showSystem
            ? html`<div class="card" style="margin-top:8px">
                <div class="list-plain pad">
                  ${data.system.map(
                    (s, i) => html`<div class="li" key=${i}>
                      <${Badge} tone=${ACTIONS[s.action]?.tone}>${ACTIONS[s.action]?.label || s.action}<//>
                      <span class="grow">${s.description}</span>
                      <span class="muted">${s.interface ? ctx.ifaces.get(s.interface) || s.interface : 'all'} · ${s.direction}</span>
                    </div>`,
                  )}
                </div>
              </div>`
            : null}
        </div>`
      : null}

    ${edit
      ? html`<${RuleEditor}
          rule=${edit}
          data=${data}
          clients=${clients}
          onClose=${() => setEdit(null)}
          onSaved=${() => {
            setEdit(null);
            reload(true);
          }}
        />`
      : null}
  </section>`;
}

/* ================================================================ editor */

const TEMPLATES = [
  { id: 'devices-internet', title: 'Block devices from the internet', text: 'Chosen devices lose all internet access.' },
  { id: 'port', title: 'Block a service or port', text: 'e.g. stop everyone sending email on port 25.' },
  { id: 'address', title: 'Block an address', text: 'Stop devices reaching a specific IP or server.' },
  { id: 'custom', title: 'Custom rule', text: 'Choose everything yourself.' },
];

function blankForm(lan) {
  return {
    description: '',
    enabled: true,
    action: 'reject',
    interfaces: [lan],
    protocol: 'any',
    ipprotocol: 'inet',
    source: { type: 'net', iface: lan, not: false, devices: [], alias: '', address: '' },
    destination: { type: 'any', not: false, devices: [], alias: '', address: '', iface: lan },
    port: '',
    position: 'beforeAllow',
    log: false,
  };
}

function templateForm(id, lan) {
  const f = blankForm(lan);
  if (id === 'devices-internet') return { ...f, description: 'Block internet for chosen devices', source: { ...f.source, type: 'devices' } };
  if (id === 'port') return { ...f, description: 'Block a service', protocol: 'TCP/UDP', port: '25' };
  if (id === 'address') return { ...f, description: 'Block an address', source: { ...f.source, type: 'devices' }, destination: { ...f.destination, type: 'address' } };
  return f;
}

function endpointForm(net, not, data, lan) {
  const base = { not, devices: [], alias: '', address: '', iface: lan };
  if (!net || net === 'any') return { ...base, type: 'any' };
  if (net === '(self)') return { ...base, type: 'self' };
  if (data.interfaces.some((i) => i.id === net)) return { ...base, type: 'net', iface: net };
  const a = data.aliases.find((x) => x.name === net);
  if (a && net.startsWith('NP_') && a.type === 'mac') return { ...base, type: 'devices', devices: a.content };
  if (a && net.startsWith('NP_') && ['host', 'network'].includes(a.type)) return { ...base, type: 'address', address: a.content.join(' ') };
  if (a) return { ...base, type: 'alias', alias: net };
  return { ...base, type: 'address', address: net };
}

function ruleToForm(r, data) {
  const lan = data.lan[0] || 'lan';
  const portAlias = data.aliases.find((a) => a.name === r.destination.port);
  return {
    description: r.description,
    enabled: r.enabled,
    action: r.action,
    interfaces: r.interfaces,
    protocol: r.protocol || 'any',
    ipprotocol: r.ipprotocol || 'inet',
    source: endpointForm(r.source.net, r.source.not, data, lan),
    destination: endpointForm(r.destination.net, r.destination.not, data, lan),
    port: portAlias && r.destination.port.startsWith('NP_') ? portAlias.content.map((p) => p.replace(':', '-')).join(',') : r.destination.port,
    position: 'keep',
    log: r.log,
  };
}

function EndpointEditor({ title, value, onChange, data, clients, kind }) {
  const types =
    kind === 'source'
      ? [
          { value: 'net', label: 'A whole network' },
          { value: 'devices', label: 'Chosen devices' },
          { value: 'alias', label: 'An alias' },
          { value: 'address', label: 'IP address or range' },
          { value: 'any', label: 'Anywhere' },
        ]
      : [
          { value: 'any', label: 'Anywhere (internet and local)' },
          { value: 'self', label: 'This firewall' },
          { value: 'net', label: 'A whole network' },
          { value: 'devices', label: 'Chosen devices' },
          { value: 'alias', label: 'An alias' },
          { value: 'address', label: 'IP address, range or host name' },
        ];
  const set = (patch) => onChange({ ...value, ...patch });
  const aliasOptions = data.aliases.filter((a) => !a.name.startsWith('NP_') && a.type !== 'port');
  return html`<div class="endpoint">
    <div class="row wrap">
      <span class="field-label" style="min-width:44px">${title}</span>
      <select class="input" style="flex:1;min-width:200px" value=${value.type} onChange=${(e) => set({ type: e.target.value })}>
        ${types.map((t) => html`<option value=${t.value} key=${t.value}>${t.label}</option>`)}
      </select>
    </div>
    ${value.type === 'net'
      ? html`<select class="input" value=${value.iface} onChange=${(e) => set({ iface: e.target.value })}>
          ${data.interfaces.map((i) => html`<option value=${i.id} key=${i.id}>${i.label}</option>`)}
        </select>`
      : null}
    ${value.type === 'devices' ? html`<${DevicePicker} clients=${clients} selected=${value.devices} onChange=${(devices) => set({ devices })} />` : null}
    ${value.type === 'alias'
      ? html`<select class="input" value=${value.alias} onChange=${(e) => set({ alias: e.target.value })}>
          <option value="">Choose an alias…</option>
          ${aliasOptions.map((a) => html`<option value=${a.name} key=${a.name}>${a.name}${a.description ? ` — ${a.description.slice(0, 50)}` : ''}</option>`)}
        </select>`
      : null}
    ${value.type === 'address'
      ? html`<input class="input mono" value=${value.address} placeholder=${kind === 'source' ? '192.168.1.50 or 192.168.1.0/24' : '1.2.3.4 10.0.0.0/8 example.com'} onInput=${(e) => set({ address: e.target.value })} />
          <span class="field-hint">Several entries? Separate them with spaces. NetPanel puts them in a helper alias for you.</span>`
      : null}
    ${value.type !== 'any'
      ? html`<label class="check" style="font-size:13px"><input type="checkbox" checked=${value.not} onChange=${(e) => set({ not: e.target.checked })} />Everything except this</label>`
      : null}
  </div>`;
}

function RuleEditor({ rule, data, clients, onClose, onSaved }) {
  const isNew = !rule.uuid;
  const lan = data.lan[0] || 'lan';
  const [tpl, setTpl] = useState(isNew ? 'devices-internet' : null);
  const [f, setF] = useState(() => (isNew ? templateForm('devices-internet', lan) : ruleToForm(rule, data)));
  const [err, setErr] = useState('');
  const [busy, run] = useAction();
  const set = (patch) => setF((s) => ({ ...s, ...patch }));
  const pickTemplate = (id) => {
    setTpl(id);
    setF(templateForm(id, lan));
  };
  const portPreset = PORT_PRESETS.some((p) => p.value === f.port) ? f.port : 'custom';

  const save = async () => {
    setErr('');
    if (!f.description.trim()) return setErr('Give the rule a short description.');
    if (!f.interfaces.length) return setErr('Pick at least one network.');
    if ([f.source, f.destination].some((e) => e.type === 'devices' && !e.devices.length)) return setErr('Pick at least one device.');
    if (f.port && !['TCP', 'UDP', 'TCP/UDP'].includes(f.protocol)) return setErr('Ports only work with TCP and/or UDP.');
    const r = await run('save', () => api(isNew ? '/firewall/rules' : `/firewall/rules/${rule.uuid}`, { method: isNew ? 'POST' : 'PUT', body: f }), isNew ? 'Rule added and applied' : 'Rule saved and applied');
    if (r) onSaved();
  };

  return html`<${Modal}
    title=${isNew ? 'New firewall rule' : 'Edit firewall rule'}
    size="lg"
    onClose=${onClose}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} variant="primary" loading=${busy === 'save'} onClick=${save}>${isNew ? 'Add rule' : 'Save'}<//>`}
  >
    ${isNew
      ? html`<div class="templates">
          ${TEMPLATES.map(
            (t) => html`<button type="button" class=${`template ${tpl === t.id ? 'on' : ''}`} onClick=${() => pickTemplate(t.id)} key=${t.id}><b>${t.title}</b><span>${t.text}</span></button>`,
          )}
        </div>`
      : null}

    <div class="grid-2">
      <${Field} label="Description"><input value=${f.description} onInput=${(e) => set({ description: e.target.value })} /><//>
      <${Field} label="Action" block>
        <${Segmented}
          value=${f.action}
          onChange=${(action) => set({ action })}
          options=${[
            { value: 'reject', label: 'Block' },
            { value: 'block', label: 'Drop silently' },
            { value: 'pass', label: 'Allow' },
          ]}
        />
      <//>
    </div>

    <${EndpointEditor} title="From" kind="source" value=${f.source} onChange=${(source) => set({ source })} data=${data} clients=${clients} />
    <${EndpointEditor} title="To" kind="destination" value=${f.destination} onChange=${(destination) => set({ destination })} data=${data} clients=${clients} />

    <div class="grid-2">
      <${Field} label="Service / port" block>
        <select
          class="input"
          value=${portPreset}
          onChange=${(e) => {
            const v = e.target.value;
            if (v === 'custom') return set({ port: f.port || '' });
            set({ port: v, protocol: v && !['TCP', 'UDP', 'TCP/UDP'].includes(f.protocol) ? 'TCP/UDP' : f.protocol });
          }}
        >
          ${PORT_PRESETS.map((p) => html`<option value=${p.value} key=${p.label}>${p.label}</option>`)}
          <option value="custom">Other port…</option>
        </select>
        ${portPreset === 'custom' || f.port
          ? html`<input
              class="input mono"
              value=${f.port}
              placeholder="e.g. 8080, 1000-2000"
              onInput=${(e) => set({ port: e.target.value, protocol: e.target.value && !['TCP', 'UDP', 'TCP/UDP'].includes(f.protocol) ? 'TCP/UDP' : f.protocol })}
            />`
          : null}
      <//>
      <${Field} label="Protocol">
        <select value=${f.protocol} onChange=${(e) => set({ protocol: e.target.value })}>
          <option value="any">Any</option>
          <option value="TCP/UDP">TCP and UDP</option>
          <option value="TCP">TCP</option>
          <option value="UDP">UDP</option>
          <option value="ICMP">ICMP (ping)</option>
        </select>
      <//>
    </div>

    <details class="adv">
      <summary>More options</summary>
      <div>
        <${Field} label="Networks this rule watches" block>
          <div class="row wrap">
            ${data.interfaces.map(
              (i) => html`<label class="check" key=${i.id}>
                <input type="checkbox" checked=${f.interfaces.includes(i.id)} onChange=${(e) => set({ interfaces: e.target.checked ? [...f.interfaces, i.id] : f.interfaces.filter((x) => x !== i.id) })} />
                ${i.label}
              </label>`,
            )}
          </div>
        <//>
        <div class="grid-2">
          <${Field} label="IP version">
            <select value=${f.ipprotocol} onChange=${(e) => set({ ipprotocol: e.target.value })}>
              <option value="inet">IPv4</option>
              <option value="inet46">IPv4 and IPv6</option>
              <option value="inet6">IPv6</option>
            </select>
          <//>
          ${isNew
            ? html`<${Field} label="Position">
                <select value=${f.position} onChange=${(e) => set({ position: e.target.value })}>
                  <option value="beforeAllow">Above "Default allow" (recommended)</option>
                  <option value="top">At the very top</option>
                </select>
              <//>`
            : null}
        </div>
        <label class="check"><input type="checkbox" checked=${f.log} onChange=${(e) => set({ log: e.target.checked })} />Log matching traffic</label>
        <label class="check"><input type="checkbox" checked=${f.enabled} onChange=${(e) => set({ enabled: e.target.checked })} />Rule is switched on</label>
      </div>
    </details>
    ${err ? html`<div class="form-error">${err}</div>` : null}
  <//>`;
}
