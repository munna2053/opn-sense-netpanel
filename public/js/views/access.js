import { html, useState, useMemo, useEffect } from '/vendor/preact.js';
import { api, enc, live, useStore, useAction, useLoad, clientLabel, refreshLive, confirmDialog, ago, tidyNet, normHost, netsOverlap, rangeText } from '../lib.js';
import { Icon, IconButton, Button, Badge, Toggle, Modal, Field, ChipsInput, DevicePicker, Empty, Spinner } from '../ui.js';

const KINDS = {
  protect: {
    title: 'Who can reach a device',
    text: 'Only the devices and addresses you list can open it, for example a security camera. Everyone else is blocked.',
    add: 'Protect a device',
    subject: 'Protect',
    subjectHint: 'The camera, server or other device to protect.',
    only: 'Only these can reach it',
    empty: 'Nothing is protected yet',
    icon: 'lock',
  },
  limit: {
    title: 'What a device can reach',
    text: 'The device can only connect to the servers you list. The rest of the internet and your other networks are blocked for it.',
    add: 'Limit a device',
    subject: 'Limit',
    subjectHint: 'The TV, camera or other device to limit.',
    only: 'It can only reach these',
    empty: 'No device is limited yet',
    icon: 'plug',
  },
};

const labels = (side, byMac) => [...side.devices.map((m) => clientLabel(byMac.get(m) || { mac: m })), ...side.addresses];
const short = (list, max = 3) => (list.length > max ? `${list.slice(0, max).join(', ')} +${list.length - max}` : list.join(', '));

export function AccessView() {
  const L = useStore(live);
  const clients = L.clients || [];
  const { data, loading, error, reload } = useLoad(() => api('/access'), []);
  const [edit, setEdit] = useState(null);
  const [busy, run] = useAction();
  const byMac = useMemo(() => new Map(clients.map((c) => [c.mac, c])), [clients]);
  const done = (r) => r && (reload(true), refreshLive());

  // #/access/<rule id> (links from the Firewall and Clients pages) opens that rule.
  useEffect(() => {
    const id = location.hash.split('/')[2];
    const rule = id && data?.rules.find((r) => r.uuid === id);
    if (!rule) return;
    history.replaceState(null, '', '#/access');
    setEdit(rule);
  }, [data]);

  const toggle = (r, enabled) =>
    run(`t:${r.uuid}`, () => api(`/firewall/rules/${r.uuid}/enabled`, { method: 'PUT', body: { enabled } }), enabled ? 'Rule switched on' : 'Rule switched off').then(done);
  const remove = async (r) => {
    const ok = await confirmDialog({ title: 'Delete access rule?', message: `"${r.name}" will be removed and its limits no longer apply.`, confirm: 'Delete', danger: true });
    if (ok) run(`d:${r.uuid}`, () => api(`/firewall/rules/${r.uuid}`, { method: 'DELETE' }), 'Access rule deleted').then(done);
  };

  return html`<section>
    <div class="page-head">
      <div>
        <h1>Access</h1>
        <p>Decide who may use the internet, who can reach a device, and what a device can reach.</p>
      </div>
    </div>
    ${error ? html`<div class="form-error" style="margin-bottom:14px">${error}</div>` : null}
    ${loading && !data ? html`<${Spinner} />` : null}
    ${data
      ? html`<div class="stack access">
          <${KnownOnly} known=${data.known} clients=${clients} onChanged=${done} />
          ${data.ipv6
            ? html`<div class="banner">
                <${Icon} name="alert" />
                <div class="banner-body"><b>Your network also uses IPv6</b><span class="sub">The two kinds of rules below only cover IPv4, so a device can get around them over IPv6. "Only known devices" covers both.</span></div>
              </div>`
            : null}
          ${Object.entries(KINDS).map(([kind, k]) => {
            const rules = data.rules.filter((r) => r.kind === kind);
            return html`<div key=${kind}>
              <div class="access-head">
                <div><h2>${k.title}</h2><p class="sub">${k.text}</p></div>
                <${Button} icon="plus" onClick=${() => setEdit({ kind })}>${k.add}<//>
              </div>
              <div class="card table rules">
                ${rules.length
                  ? rules.map((r) => html`<${AccessRow} key=${r.uuid} r=${r} byMac=${byMac} busy=${busy} onToggle=${toggle} onEdit=${setEdit} onDelete=${remove} />`)
                  : html`<${Empty} icon=${k.icon} title=${k.empty} />`}
              </div>
            </div>`;
          })}
        </div>`
      : null}
    ${edit
      ? html`<${AccessEditor}
          rule=${edit}
          lan=${data.lan}
          clients=${clients}
          onClose=${() => setEdit(null)}
          onSaved=${() => {
            setEdit(null);
            done(true);
          }}
        />`
      : null}
  </section>`;
}

function AccessRow({ r, byMac, busy, onToggle, onEdit, onDelete }) {
  const who = short(labels(r.subject, byMac));
  const only = short([...labels(r.only, byMac), ...(r.firewall ? ['DNS'] : [])], 4);
  const net = r.sameNet.join(', ');
  return html`<div class=${`trow ${r.enabled ? '' : 'disabled'}`}>
    <span class="r-tog"><${Toggle} label=${r.enabled ? 'Switch off' : 'Switch on'} checked=${r.enabled} busy=${busy === `t:${r.uuid}`} onChange=${(v) => onToggle(r, v)} /></span>
    <span class="r-badge">
      ${!r.enabled ? html`<${Badge}>Off<//>` : r.effect === 'none' ? html`<${Badge} tone="bad" icon="alert">No effect<//>` : r.effect === 'partial' ? html`<${Badge} tone="warn">Partly<//>` : html`<${Badge} tone="ok">Active<//>`}
    </span>
    <div class="rule-text">
      ${r.kind === 'protect'
        ? html`<div class="rule-sentence">Only <span class="ep">${only}</span> can reach <span class="ep">${who}</span></div>`
        : html`<div class="rule-sentence"><span class="ep">${who}</span> can only reach <span class="ep">${only}</span></div>`}
      <div class="rule-desc">${r.name}${r.log ? ' · logged' : ''}</div>
      ${r.effect === 'none' ? html`<${SameNetworkNote} who=${who} net=${net} />` : null}
      ${r.effect === 'partial' ? html`<div class="access-note">Devices on ${net} share its network and can still reach it directly.</div>` : null}
      ${r.kind === 'limit' && r.sameNet.length ? html`<div class="access-note muted">It can still reach devices on its own network, ${net}. That traffic doesn't pass the firewall.</div>` : null}
    </div>
    <div class="rule-actions">
      <${IconButton} icon="edit" label="Edit" size=${16} onClick=${() => onEdit(r)} />
      <${IconButton} icon="trash" label="Delete" size=${16} disabled=${busy === `d:${r.uuid}`} onClick=${() => onDelete(r)} />
    </div>
  </div>`;
}

const SameNetworkNote = ({ who, net }) => html`<div class="warn-box access-warn" role="alert">
  <b>OPNsense can't enforce this yet</b>
  <span>${who} is on the same network as everyone else, ${net}. Devices on one network talk to each other directly through the switch or Wi-Fi, so the firewall never sees that traffic. Move the device to a network of its own (a VLAN or a separate OPNsense port), give it a new reserved IP there, and this rule starts working.</span>
</div>`;

/* ===================================================== known devices only */

function KnownOnly({ known, clients, onChanged }) {
  const [picking, setPicking] = useState(false);
  const [busy, run] = useAction();
  const waiting = clients.filter((c) => !c.known).sort((a, b) => (b.lastSeen || 0) - (a.lastSeen || 0));
  const put = (body, ok) => run('known', () => api('/access/known-only', { method: 'PUT', body }), ok).then((r) => (r && onChanged(r), r));
  const turnOff = async () => {
    const ok = await confirmDialog({ title: 'Let every device online?', message: 'Any device that joins your network can use the internet again. Your list of known devices is kept.', confirm: 'Turn off' });
    if (ok) put({ enabled: false }, 'Every device can use the internet');
  };
  const allow = (c) => run(`k:${c.mac}`, () => api(`/clients/${enc(c.mac)}/known`, { method: 'PUT', body: { known: true } }), `${clientLabel(c)} can use the internet`).then(onChanged);

  return html`<div class="card pad">
    <div class="opt-row">
      <span class="opt-text">
        <div class="opt-title">Only known devices can use the internet</div>
        <div class="opt-sub">
          ${known.enabled
            ? `On. ${known.macs.length} known ${known.macs.length === 1 ? 'device' : 'devices'}. A new device can join your network but stays offline until you allow it.`
            : 'Off. Any device that joins your network can go online.'}
        </div>
      </span>
      ${known.enabled ? html`<${Button} size="sm" icon="list" onClick=${() => setPicking(true)}>Known devices<//>` : null}
      <${Toggle} label="Only known devices can use the internet" checked=${known.enabled} busy=${busy === 'known'} onChange=${(v) => (v ? setPicking(true) : turnOff())} />
    </div>
    ${known.enabled && known.missing.length
      ? html`<div class="warn-box" style="margin-top:10px">
          <span>${known.missing.join(', ')} was added after this was turned on and is not covered yet.</span>
          <div><${Button} size="sm" loading=${busy === 'known'} onClick=${() => put({ enabled: true }, 'All networks are covered')}>Cover it<//></div>
        </div>`
      : null}
    ${known.enabled && waiting.length
      ? html`<div style="margin-top:12px">
          <div class="section-title">Not allowed online (${waiting.length})</div>
          <div class="list-plain">
            ${waiting.map(
              (c) => html`<div class="li" key=${c.mac}>
                <span class="grow">${clientLabel(c)} <span class="muted">${c.vendor || ''}</span></span>
                <span class="mono muted">${c.ip || c.mac}</span>
                <span class="muted">${c.status === 'offline' ? ago(c.lastSeen) : 'Connected'}</span>
                <${Button} size="sm" loading=${busy === `k:${c.mac}`} onClick=${() => allow(c)}>Allow<//>
              </div>`,
            )}
          </div>
        </div>`
      : null}
    ${picking ? html`<${KnownPicker} known=${known} clients=${clients} busy=${busy === 'known'} onClose=${() => setPicking(false)} onSave=${(macs) => put({ enabled: true, macs }, known.enabled ? 'Known devices saved' : 'Only known devices can use the internet now').then((r) => r && setPicking(false))} />` : null}
  </div>`;
}

function KnownPicker({ known, clients, busy, onClose, onSave }) {
  const [listed] = useState(() => new Set(clients.map((c) => c.mac)));
  // First time: start from every device seen so far, so turning this on doesn't cut anyone off.
  const [sel, setSel] = useState(() => (known.macs.length ? clients.filter((c) => c.known).map((c) => c.mac) : [...listed]));
  // Entries that are not a device in the list (a partial MAC, or one NetPanel hasn't seen) are kept.
  const others = known.macs.filter((m) => !listed.has(m.toLowerCase()));
  const off = clients.filter((c) => !sel.includes(c.mac) && c.status !== 'offline').length;
  return html`<${Modal}
    title=${known.enabled ? 'Known devices' : 'Turn on "Only known devices"'}
    size="lg"
    onClose=${onClose}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} variant="primary" loading=${busy} disabled=${!sel.length && !others.length} onClick=${() => onSave([...sel, ...others])}>${known.enabled ? 'Save' : 'Turn on'}<//>`}
  >
    <p class="sub">Ticked devices can use the internet. All others, and any device that joins later, can only reach your own network. Untick anything you don't recognise.</p>
    <div class="row wrap">
      <${Button} size="sm" onClick=${() => setSel([...listed])}>Select all<//>
      <${Button} size="sm" onClick=${() => setSel([])}>Select none<//>
    </div>
    <${DevicePicker} clients=${clients} selected=${sel} onChange=${setSel} />
    ${others.length ? html`<span class="field-hint">Plus ${others.length} more in the alias that ${others.length === 1 ? "isn't" : "aren't"} in this list. Edit them under Aliases.</span>` : null}
    ${off ? html`<div class="warn-box"><span>${off} connected ${off === 1 ? 'device' : 'devices'} will lose internet access.</span></div>` : null}
    <span class="field-hint">Devices are recognised by MAC address. A phone that changes its private Wi-Fi address counts as new, and a skilled person can copy a known address, so keep a strong Wi-Fi password too. A newly allowed device can take up to a minute to get online.</span>
  <//>`;
}

/* ================================================================ editor */

const emptySide = { devices: [], addresses: [] };

function SideEditor({ label, hint, value, onChange, clients, names }) {
  const set = (patch) => onChange({ ...value, ...patch });
  const ranges = value.addresses.map((a) => [a, rangeText(a)]).filter(([, t]) => t);
  return html`<div class="endpoint">
    <span class="field-label">${label}</span>
    ${hint ? html`<span class="field-hint">${hint}</span>` : null}
    <${DevicePicker} clients=${clients} selected=${value.devices} onChange=${(devices) => set({ devices })} />
    <${ChipsInput}
      values=${value.addresses}
      onChange=${(addresses) => set({ addresses })}
      normalize=${(s) => tidyNet(s) || (names ? normHost(s) : null)}
      placeholder=${names ? 'IP, range or host name: 1.2.3.4, 10.0.0.0/8, example.com' : 'IP or range: 192.168.1.50, 192.168.1.64/28'}
      mono
    />
    ${ranges.map(([a, t]) => html`<span class="field-hint" key=${a}><span class="mono">${a}</span> covers ${t}</span>`)}
  </div>`;
}

function AccessEditor({ rule, lan, clients, onClose, onSaved }) {
  const isNew = !rule.uuid;
  const { kind } = rule;
  const k = KINDS[kind];
  const [f, setF] = useState(() => ({
    kind,
    name: rule.name || '',
    subject: rule.subject || emptySide,
    only: rule.only || emptySide,
    firewall: rule.firewall ?? true,
    enabled: rule.enabled ?? true,
    log: rule.log ?? false,
    disconnect: true,
  }));
  const [err, setErr] = useState('');
  const [busy, run] = useAction();
  const set = (patch) => setF((s) => ({ ...s, ...patch }));
  const byMac = new Map(clients.map((c) => [c.mac, c]));
  const who = short(labels(f.subject, byMac), 2);
  const autoName = who && (kind === 'protect' ? `Only chosen devices can reach ${who}` : `${who} can only reach chosen servers`);

  // Same check as the server: is the protected device on the network all other devices are on?
  const nets = [...f.subject.devices.map((m) => byMac.get(m)?.reservation?.ip || byMac.get(m)?.ip), ...f.subject.addresses].filter(Boolean);
  const pointless = kind === 'protect' && nets.length > 0 && lan.length > 0 && nets.every((n) => lan.every((l) => netsOverlap(l.net, n)));

  const save = async () => {
    setErr('');
    if (!f.subject.devices.length && !f.subject.addresses.length) return setErr(`Pick at least one device or address to ${kind}.`);
    if (!f.only.devices.length && !f.only.addresses.length) return setErr(kind === 'protect' ? 'Pick at least one device or address that may reach it.' : 'Add at least one server it may reach. To block everything, use "Pause internet" on the device.');
    const body = { ...f, name: f.name.trim() || autoName };
    const r = await run('save', () => api(isNew ? '/access/rules' : `/access/rules/${rule.uuid}`, { method: isNew ? 'POST' : 'PUT', body }), isNew ? 'Access rule added and applied' : 'Access rule saved and applied');
    if (r) onSaved();
  };

  return html`<${Modal}
    title=${isNew ? k.add : 'Edit access rule'}
    size="lg"
    onClose=${onClose}
    footer=${html`<${Button} onClick=${onClose}>Cancel<//><${Button} variant="primary" loading=${busy === 'save'} onClick=${save}>${isNew ? 'Add rule' : 'Save'}<//>`}
  >
    <${SideEditor} label=${k.subject} hint=${k.subjectHint} value=${f.subject} onChange=${(subject) => set({ subject })} clients=${clients} />
    ${pointless ? html`<${SameNetworkNote} who=${who} net=${lan.map((l) => `${l.label} (${l.net})`).join(', ')} />` : null}
    <${SideEditor} label=${k.only} value=${f.only} onChange=${(only) => set({ only })} clients=${clients} names=${kind === 'limit'} />
    ${kind === 'limit'
      ? html`<label class="check"><input type="checkbox" checked=${f.firewall} onChange=${(e) => set({ firewall: e.target.checked })} />Also let it use this firewall for DNS. Most devices need this to find servers by name.</label>`
      : null}
    <${Field} label="Name"><input value=${f.name} placeholder=${autoName || 'e.g. Cameras: family phones only'} onInput=${(e) => set({ name: e.target.value })} /><//>
    <label class="check"><input type="checkbox" checked=${f.disconnect} onChange=${(e) => set({ disconnect: e.target.checked })} />Reset open connections, so it applies straight away</label>
    <label class="check"><input type="checkbox" checked=${f.log} onChange=${(e) => set({ log: e.target.checked })} />Log blocked traffic</label>
    <span class="field-hint">Every chosen device gets its current IP reserved, so the rule keeps matching it.</span>
    ${err ? html`<div class="form-error">${err}</div>` : null}
  <//>`;
}
