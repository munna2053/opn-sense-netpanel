import { options } from './opnsense.js';
import {
  parsePolicies,
  parseAliases,
  normalizeRule,
  isUserRule,
  isDefaultAllow,
  parseAccess,
  accessKind,
  accessReach,
  isAccessAlias,
  isKnownOnlyRule,
  macListed,
  SUBJECT_PREFIX,
  ONLY_PREFIX,
  FIREWALL_ALIAS,
  PRESETS,
} from './model.js';
import {
  httpError,
  createMutex,
  normMac,
  isIPv4,
  isCidr4,
  isIPv6,
  cidrContains,
  cidrNetwork,
  ipRange,
  tidyNet,
  netsOverlap,
  normDomain,
  normHost,
  ALIAS_NAME_RE,
  hostLabel,
  isPort,
  uniq,
  asArray,
  intToIp,
} from './util.js';

const UUID_RE = /^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$/i;
const checkUuid = (u) => {
  if (!UUID_RE.test(String(u || ''))) throw httpError(400, 'Invalid id');
  return u;
};

export const ALIAS_TYPES = [
  { value: 'mac', label: 'Devices (MAC addresses)' },
  { value: 'host', label: 'Hosts (IP addresses or host names)' },
  { value: 'network', label: 'Networks (IP ranges like 192.168.1.0/24)' },
  { value: 'port', label: 'Ports' },
  { value: 'url', label: 'URL — downloaded IP list' },
  { value: 'urltable', label: 'URL table — IP list refreshed on a schedule' },
];

const DOH_RESOLVERS = ['8.8.8.8', '8.8.4.4', '1.1.1.1', '1.0.0.1', '1.1.1.2', '1.0.0.2', '1.1.1.3', '1.0.0.3', '9.9.9.9', '149.112.112.112', '208.67.222.222', '208.67.220.220', '94.140.14.14', '94.140.15.15', '45.90.28.0/24', '45.90.30.0/24'];

// Everything that is not "the internet": private, loopback, link-local and multicast ranges.
const LOCAL_NETS = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '127.0.0.0/8', '169.254.0.0/16', '224.0.0.0/4', '255.255.255.255', 'fc00::/7', 'fe80::/10', 'ff00::/8'];
const LOCAL_NETS_ALIAS = 'NetPanel_LocalNets';

export function createActions({ opn, config, store, poller }) {
  const lock = createMutex();
  const snap = () => poller.snapshot();
  const lanIds = () => (poller.state.lan.ids.length ? poller.state.lan.ids : ['lan']);
  const knownIfaces = () => poller.state.ifaces.map((i) => i.id).filter((id) => id !== 'lo0');

  function findClient(macIn) {
    const mac = normMac(macIn);
    if (!mac) throw httpError(400, 'Invalid MAC address');
    const c = snap().clients.find((x) => x.mac === mac);
    if (!c) throw httpError(404, 'Device not found');
    return c;
  }
  const clientIps = (c) => uniq([c.reservation?.ip, c.ip].filter(isIPv4));
  const policyHas = (p, c) => !!c && clientIps(c).some((ip) => p.nets.some((n) => cidrContains(n, ip)));

  /* --------------------------------------------------------------- applying */

  let savepointSupported = true;
  async function applyFilter() {
    // Use OPNsense's savepoint + auto-rollback where the version supports it.
    let rev = null;
    if (savepointSupported) {
      try {
        rev = (await opn.post('firewall/filter/savepoint')).revision || null;
      } catch (e) {
        if (/not found/i.test(e.message)) savepointSupported = false;
        else throw e;
      }
    }
    await opn.post(rev ? `firewall/filter/apply/${encodeURIComponent(rev)}` : 'firewall/filter/apply', {}, { timeout: 90_000 });
    if (rev) {
      await new Promise((r) => setTimeout(r, 1500));
      await opn.get('firewall/alias/search_item'); // proves the API is still reachable
      await opn.post(`firewall/filter/cancel_rollback/${encodeURIComponent(rev)}`);
    }
  }

  /**
   * OPNsense answers from Unbound's cache without checking per-device block rules, and keeps
   * the cache across restarts unless "Flush DNS cache during reload" is on. When it is on,
   * we restart Unbound after block-rule changes so they apply to cached names immediately.
   */
  const cacheFlushOn = () => String(poller.state.ub?.unbound?.general?.cacheflush) === '1';

  async function apply(ch = {}) {
    if (ch.dhcp) await opn.post('dnsmasq/service/reconfigure', {}, { timeout: 60_000 });
    if (ch.alias) await opn.post('firewall/alias/reconfigure', {}, { timeout: 60_000 });
    if (ch.filter) await applyFilter();
    if (ch.dnsbl) await opn.post('unbound/service/dnsbl', {}, { timeout: 180_000 });
    if (ch.unbound) await opn.post('unbound/service/reconfigure', {}, { timeout: 90_000 });
    else if (ch.dnsbl && cacheFlushOn()) await opn.post('unbound/service/restart', {}, { timeout: 90_000 });
  }

  function setCacheFlush(enabled) {
    return lock(async () => {
      await opn.mutate('unbound/settings/set', { unbound: { general: { cacheflush: enabled ? '1' : '0' } } });
      await opn.post('unbound/service/reconfigure', {}, { timeout: 90_000 });
      await poller.refresh();
      return { ok: true, cacheFlush: cacheFlushOn() };
    });
  }

  function restartDns() {
    return lock(async () => {
      await opn.post('unbound/service/restart', {}, { timeout: 90_000 });
      return { ok: true, flushed: cacheFlushOn() };
    });
  }

  async function killStates(ip) {
    if (!isIPv4(ip)) return 0;
    const r = await opn.post('diagnostics/firewall/kill_states', { filter: ip });
    opn.closeIdle(); // our own connection may have been one of them
    return Number(r?.dropped_states) || 0;
  }

  /** Same for a list of addresses and ranges. OPNsense's filter takes single IPs only, so ranges are resolved to the devices in them. */
  async function killStatesIn(nets) {
    const online = snap().clients.filter((c) => c.status !== 'offline').map((c) => c.ip);
    const ips = uniq([...nets.filter(isIPv4), ...online.filter((ip) => nets.some((n) => netsOverlap(n, ip)))]);
    let dropped = 0;
    for (const ip of ips) dropped += await killStates(ip);
    return dropped;
  }

  /* ---------------------------------------------------------------- aliases */

  const aliasRows = async () => parseAliases((await opn.get('firewall/alias/search_item')).rows);

  /** Add/remove entries, creating the alias if needed. Returns true when something changed. */
  async function editAliasEntries(name, { add = [], remove = [] }, create) {
    const a = (await aliasRows()).find((x) => x.name === name);
    const key = (s) => String(s).toLowerCase();
    if (!a) {
      if (!create || !add.length) return false;
      await opn.mutate('firewall/alias/add_item', {
        alias: { enabled: '1', name, type: create.type, content: uniq(add).join('\n'), description: create.description },
      });
      return true;
    }
    const rm = new Set(remove.map(key));
    const next = a.content.filter((x) => !rm.has(key(x)));
    for (const x of add) if (!next.some((y) => key(y) === key(x))) next.push(x);
    if (next.length === a.content.length && next.every((x, i) => x === a.content[i])) return false;
    await opn.mutate(`firewall/alias/set_item/${a.uuid}`, { alias: { content: next.join('\n') } });
    return true;
  }

  /** Creates or updates a helper alias; new ones are recorded in ch.created so a failed save can undo them. */
  async function upsertAlias(name, type, content, description, aliases, ch) {
    const a = aliases.find((x) => x.name === name);
    const alias = { enabled: '1', type, content: content.join('\n'), description };
    if (a) {
      await opn.mutate(`firewall/alias/set_item/${a.uuid}`, { alias });
    } else {
      const { uuid } = await opn.mutate('firewall/alias/add_item', { alias: { ...alias, name } });
      aliases.push({ uuid, name, type, content, description, system: false });
      (ch.created ||= []).push(uuid);
    }
  }

  /**
   * OPNsense's "network" aliases take ranges but no host names, "host" aliases the reverse.
   * Host aliases do accept "first-last", so ranges are written that way when a list has both.
   */
  function addressAlias(list) {
    const hasNames = list.some((x) => !ipRange(x) && !isIPv6(x) && x !== FIREWALL_ALIAS);
    if (!hasNames) return { type: list.some((x) => x.includes('/') || x.includes('-')) ? 'network' : 'host', content: list };
    if (list.some((x) => isIPv6(x) && x.includes('/'))) throw httpError(400, 'IPv6 networks and host names cannot be combined in one list');
    const spelled = (x) => {
      const r = x.includes('/') && ipRange(x);
      return r ? `${intToIp(r[0])}-${intToIp(r[1])}` : x;
    };
    return { type: 'host', content: list.map(spelled) };
  }

  /** What an alias resolves to in the running firewall. */
  const aliasTable = async (name) => ((await opn.get(`firewall/alias_util/list/${encodeURIComponent(name)}`)).rows || []).map((r) => r.ip).filter(Boolean);

  async function undoCreated(ch) {
    for (const uuid of ch.created || []) await opn.mutate(`firewall/alias/del_item/${uuid}`).catch(() => {});
  }

  const MAX_ALIAS = 31; // OPNsense: "less than 32 characters"
  function uniqueAliasName(base, aliases) {
    let clean = base.replace(/[^A-Za-z0-9_]+/g, '_').replace(/_+/g, '_').replace(/_$/, '').slice(0, MAX_ALIAS);
    if (!/^[A-Za-z]/.test(clean)) clean = `NP_${clean}`.slice(0, MAX_ALIAS);
    const taken = new Set(aliases.map((a) => a.name.toLowerCase()));
    if (!taken.has(clean.toLowerCase())) return clean;
    for (let i = 2; i < 100; i++) {
      const n = `${clean.slice(0, MAX_ALIAS - String(i).length - 1)}_${i}`;
      if (!taken.has(n.toLowerCase())) return n;
    }
    throw httpError(409, 'Could not find a free alias name');
  }

  /* ------------------------------------------------------------ DHCP / DNS */

  async function hostRows() {
    return (await opn.get('dnsmasq/settings/search_host')).rows || [];
  }

  async function addReservationRow(mac, ip, label) {
    const host = { host: label, domain: '', local: '0', ip, hwaddr: mac, ignore: '0', descr: 'Reserved by NetPanel' };
    try {
      return (await opn.mutate('dnsmasq/settings/add_host', { host })).uuid;
    } catch (e) {
      if (label && e.validations && Object.keys(e.validations).some((k) => k.endsWith('.host'))) {
        return (await opn.mutate('dnsmasq/settings/add_host', { host: { ...host, host: '' } })).uuid; // name clash: keep it nameless
      }
      throw e;
    }
  }

  /** Pins the device to its current IP so IP-based block rules keep matching it. */
  async function ensureReservation(c) {
    if (c.reservation) return { ip: c.reservation.ip, changed: false };
    if (!isIPv4(c.ip)) throw httpError(400, 'This device has no IP address yet. Try again once it is online.');
    const taken = (await hostRows()).find(
      (h) => String(h.ip).split(',').includes(c.ip) && normMac(String(h.hwaddr).split(',')[0]) !== c.mac,
    );
    if (taken) {
      throw httpError(409, `${c.ip} is already reserved for ${taken.host || taken.hwaddr || 'another device'}. Reserve a different IP for this device first.`);
    }
    await addReservationRow(c.mac, c.ip, hostLabel(c.name || c.hostname));
    return { ip: c.ip, changed: true };
  }

  /* ---------------------------------------------------------- firewall rules */

  async function userRules() {
    const r = await opn.get('firewall/filter/search_rule');
    return (r.rows || []).filter(isUserRule).map(normalizeRule).sort((a, b) => a.sequence - b.sequence);
  }
  const firstAllowIndex = (rules) => {
    const i = rules.findIndex(isDefaultAllow);
    return i < 0 ? rules.length : i;
  };

  /** Returns a sequence number that puts a new rule at `index`, renumbering only when there is no gap. */
  async function sequenceAt(rules, index) {
    const sorted = [...rules].sort((a, b) => a.sequence - b.sequence);
    const i = Math.max(0, Math.min(index, sorted.length));
    const prev = i > 0 ? sorted[i - 1].sequence : 0;
    const next = i < sorted.length ? sorted[i].sequence : prev + 20;
    if (next - prev >= 2) return Math.floor((prev + next) / 2);
    let s = 10;
    for (let k = 0; k < sorted.length; k++) {
      if (k === i) s += 10;
      if (sorted[k].sequence !== s) await opn.mutate(`firewall/filter/set_rule/${sorted[k].uuid}`, { rule: { sequence: String(s) } });
      s += 10;
    }
    return (i + 1) * 10;
  }

  async function addRule(fields, rules, index) {
    const sequence = String(await sequenceAt(rules, index));
    return (await opn.mutate('firewall/filter/add_rule', { rule: { ...fields, sequence } })).uuid;
  }

  /** The three "force DNS through the firewall" rules for the enforcement alias (only if missing). */
  async function ensureEnforcementRules() {
    let rules = await userRules();
    if (rules.some((r) => r.source.net === config.enforceAlias)) return false;
    const dohName = 'NetPanel_DoH_Resolvers';
    if (!(await aliasRows()).some((a) => a.name === dohName)) {
      await opn.mutate('firewall/alias/add_item', {
        alias: { enabled: '1', name: dohName, type: 'network', content: DOH_RESOLVERS.join('\n'), description: 'NetPanel: public DNS-over-HTTPS resolvers' },
      });
    }
    const base = {
      enabled: '1', action: 'reject', quick: '1', interface: lanIds().join(','), direction: 'in', ipprotocol: 'inet',
      protocol: 'TCP/UDP', source_net: config.enforceAlias, source_not: '0', log: '1',
    };
    const defs = [
      { destination_net: '(self)', destination_not: '1', destination_port: '53', description: `${config.enforceAlias}: force DNS through this firewall` },
      { destination_net: 'any', destination_not: '0', destination_port: '853', description: `${config.enforceAlias}: block DNS-over-TLS` },
      { destination_net: dohName, destination_not: '0', destination_port: '443', description: `${config.enforceAlias}: block public DNS-over-HTTPS resolvers` },
    ];
    for (const d of defs) {
      await addRule({ ...base, ...d }, rules, firstAllowIndex(rules));
      rules = await userRules();
    }
    return true;
  }

  async function ensurePauseRule() {
    const rules = await userRules();
    const existing = rules.find((r) => r.source.net === config.noInternetAlias && r.action !== 'pass');
    if (existing) {
      if (existing.enabled) return false;
      await opn.mutate(`firewall/filter/set_rule/${existing.uuid}`, { rule: { enabled: '1' } });
      return true;
    }
    await addRule(
      {
        enabled: '1', action: 'reject', quick: '1', interface: lanIds().join(','), direction: 'in', ipprotocol: 'inet46',
        protocol: 'any', source_net: config.noInternetAlias, source_not: '0', destination_net: 'any', destination_not: '0',
        log: '1', description: `NetPanel: pause internet for devices in ${config.noInternetAlias}`,
      },
      rules,
      0,
    );
    return true;
  }

  /* ================================================================ clients */

  function updateClient(mac, body = {}) {
    const c = findClient(mac);
    const d = store.device(c.mac);
    if (body.name !== undefined) {
      const name = String(body.name).trim().slice(0, 64);
      if (name) d.name = name;
      else delete d.name;
    }
    store.saveNow();
    poller.invalidate();
    return { ok: true };
  }

  function forgetClient(mac) {
    return lock(async () => {
      const c = findClient(mac);
      if (c.status !== 'offline') throw httpError(400, 'Only offline devices can be forgotten.');
      if (c.reservation) throw httpError(400, 'Remove the IP reservation first.');
      // A forgotten device is a new device again, so it must not keep its internet permission.
      if (c.known) {
        await dropKnown(c, await knownState());
        await apply({ alias: true });
        await poller.refresh();
      }
      delete store.data.devices[c.mac];
      store.saveNow();
      poller.invalidate();
      return { ok: true };
    });
  }

  function setReservation(mac, body = {}) {
    return lock(async () => {
      const c = findClient(mac);
      const ip = String(body.ip || c.reservation?.ip || c.ip || '').trim();
      if (!isIPv4(ip)) throw httpError(400, 'Enter a valid IPv4 address');
      const nets = poller.state.lan.nets;
      if (nets.length && !nets.some((n) => cidrContains(n, ip))) throw httpError(400, `${ip} is not inside your LAN (${nets.join(', ')})`);
      const taken = (await hostRows()).find((h) => String(h.ip).split(',').includes(ip) && normMac(String(h.hwaddr).split(',')[0]) !== c.mac);
      if (taken) throw httpError(409, `${ip} is already reserved for ${taken.host || taken.hwaddr || 'another device'}`);
      const ownerNow = snap().clients.find((x) => x.mac !== c.mac && x.ip === ip && x.status !== 'offline');
      if (ownerNow) throw httpError(409, `${ip} is in use by ${ownerNow.name || ownerNow.hostname || ownerNow.mac} right now`);

      const ch = { dhcp: true };
      if (c.reservation) {
        const host = { ip };
        if (body.hostname !== undefined) host.host = hostLabel(body.hostname);
        await opn.mutate(`dnsmasq/settings/set_host/${c.reservation.uuid}`, { host });
      } else {
        await addReservationRow(c.mac, ip, hostLabel(body.hostname ?? (c.name || c.hostname)));
      }
      // Keep access and block rules pointing at the device's new address.
      const oldIp = c.reservation?.ip || c.ip;
      if (oldIp && oldIp !== ip) {
        for (const a of await aliasRows()) {
          if (!isAccessAlias(a.name) || !a.content.includes(oldIp)) continue;
          await opn.mutate(`firewall/alias/set_item/${a.uuid}`, { alias: { content: uniq(a.content.map((x) => (x === oldIp ? ip : x))).join('\n') } });
          ch.alias = true;
        }
        for (const p of parsePolicies(await opn.get('unbound/settings/get'))) {
          if (p.mode !== 'selected' || !p.nets.some((n) => n === oldIp || n === `${oldIp}/32`)) continue;
          const next = uniq(p.nets.map((n) => (n === oldIp || n === `${oldIp}/32` ? `${ip}/32` : n)));
          await opn.mutate(`unbound/settings/set_dnsbl/${p.uuid}`, { blocklist: { source_nets: next.join(',') } });
          ch.dnsbl = true;
        }
      }
      await apply(ch);
      await poller.refresh();
      return { ok: true, note: ip !== c.ip ? `The device moves to ${ip} the next time it reconnects (turn its Wi-Fi off and on).` : '' };
    });
  }

  function deleteReservation(mac) {
    return lock(async () => {
      const c = findClient(mac);
      if (!c.reservation) return { ok: true };
      if (c.policies.length) throw httpError(409, 'This device is in a block rule, which needs a fixed IP. Remove it from the block rule first.');
      const access = parseAccess(await userRules(), await aliasRows()).find((a) => [...a.subject, ...a.only].includes(c.reservation.ip));
      if (access) throw httpError(409, `This device is in the access rule "${access.name}", which needs a fixed IP. Remove it from that rule first.`);
      await opn.mutate(`dnsmasq/settings/del_host/${c.reservation.uuid}`);
      await apply({ dhcp: true });
      await poller.refresh();
      return { ok: true };
    });
  }

  /** Block-rule membership = reserved IP in the policy + MAC in the DNS-enforcement alias. */
  function setPolicyMember(mac, uuid, member, { disconnect = true } = {}) {
    checkUuid(uuid);
    return lock(async () => {
      const c = findClient(mac);
      const policies = parsePolicies(await opn.get('unbound/settings/get'));
      const p = policies.find((x) => x.uuid === uuid);
      if (!p) throw httpError(404, 'Block rule not found');
      const ch = {};
      let note = '';
      if (member) {
        if (p.mode === 'everyone' && p.enabled) throw httpError(400, `"${p.name}" already applies to every device.`);
        const r = await ensureReservation(c);
        ch.dhcp = r.changed;
        const body = {};
        if (!p.nets.some((n) => cidrContains(n, r.ip))) body.source_nets = [...p.nets, `${r.ip}/32`].join(',');
        if (!p.enabled) body.enabled = '1';
        if (Object.keys(body).length) {
          await opn.mutate(`unbound/settings/set_dnsbl/${uuid}`, { blocklist: body });
          ch.dnsbl = true;
        }
        ch.alias = await editAliasEntries(config.enforceAlias, { add: [c.mac] }, { type: 'mac', description: 'NetPanel: devices whose DNS must go through this firewall' });
        ch.filter = await ensureEnforcementRules();
        if (ch.filter) ch.alias = true;
      } else {
        const ips = clientIps(c);
        const exact = new Set(ips.flatMap((ip) => [ip, `${ip}/32`]));
        const next = p.nets.filter((n) => !exact.has(n));
        const covering = next.find((n) => ips.some((ip) => cidrContains(n, ip)));
        if (covering) throw httpError(400, `"${p.name}" blocks the whole network ${covering}, which includes this device. Edit the block rule to change that.`);
        if (next.length !== p.nets.length) {
          const body = { source_nets: next.join(',') };
          if (!next.length) {
            body.enabled = '0'; // an empty device list would otherwise mean "everyone"
            note = `"${p.name}" has no devices left, so it was switched off.`;
          }
          await opn.mutate(`unbound/settings/set_dnsbl/${uuid}`, { blocklist: body });
          ch.dnsbl = true;
        }
        const stillIn = policies.some((x) => x.uuid !== uuid && x.mode === 'selected' && x.enabled && policyHas(x, c));
        if (!stillIn) ch.alias = await editAliasEntries(config.enforceAlias, { remove: [c.mac] });
      }
      await apply(ch);
      const dropped = member && disconnect ? await killStates(c.ip) : 0;
      await poller.refresh();
      return { ok: true, dropped, note };
    });
  }

  /** Repairs a half-configured restricted device (the situation NetPanel was built to avoid). */
  function fixClient(mac) {
    return lock(async () => {
      const c = findClient(mac);
      if (!c.policies.length) return { ok: true };
      const r = await ensureReservation(c);
      const ch = { dhcp: r.changed };
      ch.alias = await editAliasEntries(config.enforceAlias, { add: [c.mac] }, { type: 'mac', description: 'NetPanel: devices whose DNS must go through this firewall' });
      ch.filter = await ensureEnforcementRules();
      if (ch.filter) ch.alias = true;
      await apply(ch);
      await poller.refresh();
      return { ok: true };
    });
  }

  function setPaused(mac, paused, { disconnect = true } = {}) {
    return lock(async () => {
      const c = findClient(mac);
      const ch = {};
      if (paused) {
        ch.alias = await editAliasEntries(config.noInternetAlias, { add: [c.mac] }, { type: 'mac', description: 'NetPanel: devices with internet paused' });
        ch.filter = await ensurePauseRule();
      } else {
        ch.alias = await editAliasEntries(config.noInternetAlias, { remove: [c.mac] });
      }
      await apply(ch);
      const dropped = paused && disconnect ? await killStates(c.ip) : 0;
      await poller.refresh();
      return { ok: true, dropped };
    });
  }

  async function disconnectClient(mac) {
    const c = findClient(mac);
    if (!c.ip) throw httpError(400, 'Device has no IP address');
    return { ok: true, dropped: await killStates(c.ip) };
  }

  /* ================================================================ DNS */

  async function dnsQueries({ q = '', client = '', limit = 200, blocked = false } = {}) {
    const want = Math.min(1000, Math.max(10, Number(limit) || 200));
    const needle = String(q || '').trim().toLowerCase();
    const ip = isIPv4(client) ? client : '';
    const filtering = (ip && needle) || blocked;
    const r = await opn.post('unbound/overview/search_queries', { current: 1, rowCount: filtering ? 1000 : want, searchPhrase: ip || needle });
    let rows = (r.rows || []).map((x) => ({
      time: Number(x.time) * 1000,
      client: x.client,
      domain: String(x.domain || '').replace(/\.$/, ''),
      type: x.type,
      action: x.action,
      source: x.source,
      rcode: x.rcode,
      blocklist: x.blocklist || '',
      policy: x.policy || '',
      ms: x.resolve_time_ms,
    }));
    if (ip) rows = rows.filter((x) => x.client === ip);
    if (ip && needle) rows = rows.filter((x) => x.domain.includes(needle));
    if (blocked) rows = rows.filter((x) => x.action === 'Block');
    const names = new Map(snap().clients.filter((c) => c.ip).map((c) => [c.ip, c.name || c.hostname || '']));
    return { rows: rows.slice(0, want).map((x) => ({ ...x, clientName: names.get(x.client) || '' })) };
  }

  async function clientQueries(mac) {
    const c = findClient(mac);
    if (!c.ip) return { rows: [] };
    return dnsQueries({ client: c.ip, limit: 80 });
  }

  async function dnsStats() {
    const t = await opn.get('unbound/overview/totals/10');
    const list = (o) => Object.entries(o || {}).map(([domain, v]) => ({ domain: domain.replace(/\.$/, ''), total: Number(v.total) || 0, pcnt: Number(v.pcnt) || 0, blocklist: v.blocklist || '' }));
    const part = (v) => ({ total: Number(v?.total) || 0, pcnt: Number(v?.pcnt) || 0 });
    return {
      total: Number(t.total) || 0,
      blocklistSize: Number(t.blocklist_size) || 0,
      since: Number(t.start_time) * 1000 || null,
      resolved: part(t.resolved),
      blocked: part(t.blocked),
      local: part(t.local),
      cached: part(t.cached),
      top: list(t.top),
      topBlocked: list(t.top_blocked),
    };
  }

  async function dnsHosts() {
    const r = await opn.get('unbound/settings/search_host_override');
    return {
      rows: (r.rows || []).map((h) => ({
        uuid: h.uuid, enabled: String(h.enabled) === '1', hostname: h.hostname || '', domain: h.domain || '',
        rr: h.rr || 'A', server: h.server || '', description: h.description || '',
      })),
    };
  }

  function dnsHostFields(b) {
    const hostname = String(b.hostname ?? '').trim().toLowerCase();
    const domain = String(b.domain ?? '').trim().toLowerCase().replace(/^\.+|\.+$/g, '');
    const rr = b.rr === 'AAAA' ? 'AAAA' : 'A';
    const server = String(b.server ?? '').trim();
    if (hostname && hostname !== '*' && !/^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?$/.test(hostname)) throw httpError(400, 'Host name may only use letters, digits and dashes (or * for every name)');
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$/.test(domain)) throw httpError(400, 'Enter a valid domain, for example home.arpa or internal');
    if (rr === 'A' ? !isIPv4(server) : !isIPv6(server)) throw httpError(400, rr === 'A' ? 'Enter a valid IPv4 address' : 'Enter a valid IPv6 address');
    return { enabled: b.enabled === false ? '0' : '1', hostname, domain, rr, server, description: String(b.description || '').slice(0, 255) };
  }

  function saveDnsHost(uuid, body) {
    if (uuid) checkUuid(uuid);
    return lock(async () => {
      const host = dnsHostFields(body);
      const r = uuid
        ? await opn.mutate(`unbound/settings/set_host_override/${uuid}`, { host })
        : await opn.mutate('unbound/settings/add_host_override', { host });
      await apply({ unbound: true });
      return { ok: true, uuid: uuid || r.uuid };
    });
  }

  function deleteDnsHost(uuid) {
    checkUuid(uuid);
    return lock(async () => {
      await opn.mutate(`unbound/settings/del_host_override/${uuid}`);
      await apply({ unbound: true });
      return { ok: true };
    });
  }

  /* ============================================================ block rules */

  function withDevices(p, clients) {
    const devices = [];
    const networks = [];
    for (const n of p.nets) {
      const ip = n.endsWith('/32') ? n.slice(0, -3) : isIPv4(n) ? n : null;
      const c = ip && (clients.find((x) => x.reservation?.ip === ip) || clients.find((x) => x.ip === ip));
      if (c) devices.push(c.mac);
      else networks.push(n);
    }
    return { ...p, devices: uniq(devices), networks };
  }

  async function blockingInfo() {
    const ub = await opn.get('unbound/settings/get');
    const first = Object.values(ub?.unbound?.dnsbl?.blocklist || {})[0];
    let listTypes = first ? options(first.type) : [];
    if (!listTypes.length) listTypes = options((await opn.get('unbound/settings/get_dnsbl'))?.blocklist?.type);
    const clients = snap().clients;
    return {
      policies: parsePolicies(ub).map((p) => withDevices(p, clients)),
      listTypes,
      presets: PRESETS,
      enforceAlias: config.enforceAlias,
      cacheFlush: String(ub?.unbound?.general?.cacheflush) === '1',
    };
  }

  function policyFields(b, clients) {
    const name = String(b.name || '').trim().slice(0, 255);
    if (!name) throw httpError(400, 'Give the block rule a name');
    const bad = [];
    const doms = (arr) =>
      uniq(
        asArray(arr)
          .map((d) => {
            const n = normDomain(d);
            if (!n) bad.push(String(d));
            return n;
          })
          .filter(Boolean),
      );
    // "www.example.com" typed as a website to block means the whole site.
    const domains = uniq(doms(b.domains).map((d) => (d.startsWith('www.') && d.split('.').length > 2 ? d.slice(4) : d)));
    const exact = doms(b.exact);
    const allow = doms(b.allow);
    if (bad.length) throw httpError(400, `Not valid domain names: ${bad.slice(0, 5).join(', ')}`);
    const urls = uniq(asArray(b.urls).map((s) => String(s).trim()).filter(Boolean));
    for (const u of urls) if (!/^https?:\/\/\S+$/i.test(u)) throw httpError(400, `Not a valid list URL: ${u}`);
    const lists = uniq(asArray(b.lists).map(String).filter((s) => /^[a-z0-9_-]{1,40}$/i.test(s)));
    if (!domains.length && !exact.length && !lists.length && !urls.length) throw httpError(400, 'Add at least one website or ready-made list to block');
    const everyone = b.appliesTo === 'everyone';
    const devClients = everyone
      ? []
      : uniq(asArray(b.devices).map(normMac).filter(Boolean)).map((m) => {
          const c = clients.find((x) => x.mac === m);
          if (!c) throw httpError(400, `Unknown device ${m}`);
          return c;
        });
    const nets = everyone
      ? []
      : uniq(
          asArray(b.networks)
            .map((s) => String(s).trim())
            .filter(Boolean)
            .map((n) => {
              if (!isCidr4(n)) throw httpError(400, `${n} is not a valid IPv4 address or network`);
              return n.includes('/') ? n : `${n}/32`;
            }),
        );
    return { name, domains, exact, allow, urls, lists, everyone, devClients, nets, nxdomain: !!b.nxdomain, enabled: b.enabled !== false };
  }

  function savePolicy(uuid, body) {
    if (uuid) checkUuid(uuid);
    return lock(async () => {
      const clients = snap().clients;
      const f = policyFields(body, clients);
      const before = parsePolicies(await opn.get('unbound/settings/get'));
      const prev = uuid ? before.find((p) => p.uuid === uuid) : null;
      if (uuid && !prev) throw httpError(404, 'Block rule not found');
      const ch = { dnsbl: true };
      const devNets = [];
      for (const c of f.devClients) {
        const r = await ensureReservation(c);
        ch.dhcp ||= r.changed;
        devNets.push(`${r.ip}/32`);
      }
      const sourceNets = f.everyone ? [] : uniq([...devNets, ...f.nets]);
      let enabled = f.enabled;
      let note = '';
      if (!f.everyone && !sourceNets.length) {
        enabled = false;
        note = 'No devices are selected, so the block rule was saved switched off.';
      }
      const fields = {
        enabled: enabled ? '1' : '0',
        description: f.name,
        wildcards: f.domains.join(','),
        blocklists: f.exact.join(','),
        allowlists: f.allow.join(','),
        type: f.lists.join(','),
        lists: f.urls.join(','),
        source_nets: sourceNets.join(','),
        nxdomain: f.nxdomain ? '1' : '0',
      };
      let id = uuid;
      if (uuid) await opn.mutate(`unbound/settings/set_dnsbl/${uuid}`, { blocklist: fields });
      else id = (await opn.mutate('unbound/settings/add_dnsbl', { blocklist: fields })).uuid;

      // Keep the DNS-enforcement alias in step with who is in a block rule.
      const after = parsePolicies(await opn.get('unbound/settings/get'));
      const nowMacs = f.devClients.map((c) => c.mac);
      if (nowMacs.length && enabled) {
        ch.alias = await editAliasEntries(config.enforceAlias, { add: nowMacs }, { type: 'mac', description: 'NetPanel: devices whose DNS must go through this firewall' });
        if (await ensureEnforcementRules()) ch.alias = ch.filter = true;
      }
      const prevMacs = prev ? withDevices(prev, clients).devices : [];
      const candidates = uniq([...prevMacs, ...(enabled ? [] : nowMacs)]);
      const removed = candidates.filter(
        (m) => !(enabled && nowMacs.includes(m)) && !after.some((p) => p.uuid !== id && p.mode === 'selected' && p.enabled && policyHas(p, clients.find((c) => c.mac === m))),
      );
      if (removed.length && (await editAliasEntries(config.enforceAlias, { remove: removed }))) ch.alias = true;

      await apply(ch);
      await poller.refresh();
      return { ok: true, uuid: id, note };
    });
  }

  function setPolicyEnabled(uuid, enabled) {
    checkUuid(uuid);
    return lock(async () => {
      const p = parsePolicies(await opn.get('unbound/settings/get')).find((x) => x.uuid === uuid);
      if (!p) throw httpError(404, 'Block rule not found');
      await opn.mutate(`unbound/settings/set_dnsbl/${uuid}`, { blocklist: { enabled: enabled ? '1' : '0' } });
      await apply({ dnsbl: true });
      await poller.refresh();
      return { ok: true };
    });
  }

  function deletePolicy(uuid) {
    checkUuid(uuid);
    return lock(async () => {
      const clients = snap().clients;
      const policies = parsePolicies(await opn.get('unbound/settings/get'));
      const p = policies.find((x) => x.uuid === uuid);
      if (!p) throw httpError(404, 'Block rule not found');
      await opn.mutate(`unbound/settings/del_dnsbl/${uuid}`);
      const ch = { dnsbl: true };
      const orphans = withDevices(p, clients).devices.filter(
        (m) => !policies.some((x) => x.uuid !== uuid && x.mode === 'selected' && x.enabled && policyHas(x, clients.find((c) => c.mac === m))),
      );
      if (orphans.length) ch.alias = await editAliasEntries(config.enforceAlias, { remove: orphans });
      await apply(ch);
      await poller.refresh();
      return { ok: true };
    });
  }

  function addPolicyDomains(uuid, domains) {
    checkUuid(uuid);
    return lock(async () => {
      const add = uniq(asArray(domains).map(normDomain).filter(Boolean));
      if (!add.length) throw httpError(400, 'No valid domain given');
      const p = parsePolicies(await opn.get('unbound/settings/get')).find((x) => x.uuid === uuid);
      if (!p) throw httpError(404, 'Block rule not found');
      const next = uniq([...p.domains, ...add]);
      if (next.length !== p.domains.length) {
        await opn.mutate(`unbound/settings/set_dnsbl/${uuid}`, { blocklist: { wildcards: next.join(',') } });
        await apply({ dnsbl: true });
        await poller.refresh();
      }
      return { ok: true, added: next.length - p.domains.length };
    });
  }

  /* =============================================================== firewall */

  async function firewallInfo() {
    const [r, aliases] = await Promise.all([opn.get('firewall/filter/search_rule'), aliasRows()]);
    const rows = r.rows || [];
    const rules = rows.filter(isUserRule).map(normalizeRule).sort((a, b) => a.sequence - b.sequence);
    return {
      rules: rules.map((x) => ({ ...x, access: accessKind(x) || (isKnownOnlyRule(x, config.knownAlias) ? 'known' : null) })),
      system: rows
        .filter((x) => !isUserRule(x))
        .map((x) => ({ uuid: x.uuid, action: x.action || 'pass', description: x.description || '', interface: x.interface || '', direction: x.direction || '' })),
      interfaces: poller.state.ifaces.filter((i) => i.id !== 'lo0').map((i) => ({ id: i.id, label: i.label })),
      aliases: aliases.filter((a) => !a.system || a.type === 'external').map(({ name, type, description, content }) => ({
        name,
        type,
        description,
        content: name.startsWith('NP_') && type === 'host' ? content.map(tidyNet) : content,
      })),
      lan: lanIds(),
      noInternetAlias: config.noInternetAlias,
      enforceAlias: config.enforceAlias,
    };
  }

  async function endpointValue(e = {}, { kind, desc, existing, aliases, ch }) {
    const not = !!e.not;
    const reuse = (types) => (existing && existing.startsWith('NP_') && aliases.some((a) => a.name === existing && types.includes(a.type)) ? existing : null);
    switch (e.type || 'any') {
      case 'any':
        return { net: 'any', not };
      case 'self':
        return { net: '(self)', not };
      case 'net':
        if (!knownIfaces().includes(e.iface)) throw httpError(400, 'Pick a valid network');
        return { net: e.iface, not };
      case 'alias':
        if (!aliases.some((a) => a.name === e.alias)) throw httpError(400, `Alias "${e.alias}" does not exist`);
        return { net: e.alias, not };
      case 'devices': {
        const macs = uniq(asArray(e.devices).map(normMac).filter(Boolean));
        if (!macs.length) throw httpError(400, 'Pick at least one device');
        const name = reuse(['mac']) || uniqueAliasName(`NP_${kind === 'source' ? '' : 'To_'}${desc}`, aliases);
        await upsertAlias(name, 'mac', macs, `NetPanel: devices for rule "${desc}"`, aliases, ch);
        ch.alias = true;
        return { net: name, not };
      }
      case 'address': {
        const list = uniq(String(e.address || '').split(/[\s,;]+/).filter(Boolean));
        if (!list.length) throw httpError(400, `Enter a ${kind} address`);
        for (const a of list) {
          if (!ipRange(a) && !isIPv6(a) && !normHost(a)) throw httpError(400, `${a} is not an IP address, network or host name`);
        }
        if (list.length === 1 && (isCidr4(list[0]) || isIPv6(list[0]))) return { net: list[0], not };
        const { type, content } = addressAlias(list);
        const name = reuse(['host', 'network']) || uniqueAliasName(`NP_${kind === 'source' ? 'From' : 'To'}_${desc}`, aliases);
        await upsertAlias(name, type, content, `NetPanel: addresses for rule "${desc}"`, aliases, ch);
        ch.alias = true;
        return { net: name, not };
      }
      default:
        throw httpError(400, `Unknown ${kind} type`);
    }
  }

  async function portValue(p, { desc, existing, aliases, ch }) {
    const list = uniq(String(p || '').split(/[\s,;]+/).filter(Boolean));
    if (!list.length) return '';
    if (list.length === 1 && aliases.some((a) => a.name === list[0] && a.type === 'port')) return list[0];
    for (const x of list) if (!isPort(x)) throw httpError(400, `${x} is not a valid port or port range`);
    if (list.length === 1) return list[0].replace(':', '-');
    const name =
      existing && existing.startsWith('NP_') && aliases.some((a) => a.name === existing && a.type === 'port')
        ? existing
        : uniqueAliasName(`NP_Ports_${desc}`, aliases);
    await upsertAlias(name, 'port', list.map((x) => x.replace('-', ':')), `NetPanel: ports for rule "${desc}"`, aliases, ch);
    ch.alias = true;
    return name;
  }

  async function ruleFields(f, existing, ch) {
    const desc = String(f.description || '').trim();
    if (!desc) throw httpError(400, 'Give the rule a short description');
    if (!['pass', 'block', 'reject'].includes(f.action)) throw httpError(400, 'Pick an action');
    const ifs = uniq(asArray(f.interfaces)).filter((i) => knownIfaces().includes(i));
    if (!ifs.length) throw httpError(400, 'Pick at least one network');
    const protocol = ['any', 'TCP', 'UDP', 'TCP/UDP', 'ICMP'].includes(f.protocol) ? f.protocol : 'any';
    const ipprotocol = ['inet', 'inet6', 'inet46'].includes(f.ipprotocol) ? f.ipprotocol : 'inet';
    const aliases = await aliasRows();
    const src = await endpointValue(f.source, { kind: 'source', desc, existing: existing?.source.net, aliases, ch });
    const dst = await endpointValue(f.destination, { kind: 'destination', desc, existing: existing?.destination.net, aliases, ch });
    const port = await portValue(f.port, { desc, existing: existing?.destination.port, aliases, ch });
    if (port && !['TCP', 'UDP', 'TCP/UDP'].includes(protocol)) throw httpError(400, 'Ports only work with TCP and/or UDP. Change the protocol.');
    return {
      fields: {
        enabled: f.enabled === false ? '0' : '1',
        action: f.action,
        quick: '1',
        interface: ifs.join(','),
        direction: existing?.direction || 'in',
        ipprotocol,
        protocol,
        source_net: src.net,
        source_not: src.not ? '1' : '0',
        source_port: existing?.source.port || '',
        destination_net: dst.net,
        destination_not: dst.not ? '1' : '0',
        destination_port: port,
        log: f.log ? '1' : '0',
        description: desc.slice(0, 255),
      },
    };
  }

  /** Delete NetPanel helper aliases (NP_*) that no rule uses any more. */
  async function cleanupAliases(names) {
    const np = uniq(names.filter((n) => n && n.startsWith('NP_')));
    if (!np.length) return false;
    const rows = (await opn.get('firewall/filter/search_rule')).rows || [];
    const used = new Set(rows.flatMap((r) => [r.source_net, r.destination_net, r.source_port, r.destination_port]));
    const aliases = await aliasRows();
    let changed = false;
    for (const n of np) {
      const a = aliases.find((x) => x.name === n);
      if (a && !used.has(n)) {
        await opn.mutate(`firewall/alias/del_item/${a.uuid}`).catch(() => {});
        changed = true;
      }
    }
    return changed;
  }

  function createRule(f = {}) {
    return lock(async () => {
      const ch = {};
      let uuid;
      try {
        const { fields } = await ruleFields(f, null, ch);
        const rules = await userRules();
        uuid = await addRule(fields, rules, f.position === 'top' ? 0 : firstAllowIndex(rules));
      } catch (e) {
        await undoCreated(ch);
        throw e;
      }
      await apply({ alias: ch.alias, filter: true });
      return { ok: true, uuid };
    });
  }

  function updateRule(uuid, f = {}) {
    checkUuid(uuid);
    return lock(async () => {
      const rules = await userRules();
      const existing = rules.find((r) => r.uuid === uuid);
      if (!existing) throw httpError(404, 'Rule not found');
      const ch = {};
      let fields;
      try {
        ({ fields } = await ruleFields(f, existing, ch));
        await opn.mutate(`firewall/filter/set_rule/${uuid}`, { rule: fields });
      } catch (e) {
        await undoCreated(ch);
        throw e;
      }
      const dropped = [existing.source.net, existing.destination.net, existing.destination.port].filter(
        (n) => ![fields.source_net, fields.destination_net, fields.destination_port].includes(n),
      );
      if (await cleanupAliases(dropped)) ch.alias = true;
      await apply({ alias: ch.alias, filter: true });
      return { ok: true };
    });
  }

  function setRuleEnabled(uuid, enabled) {
    checkUuid(uuid);
    return lock(async () => {
      const [rules, aliases] = await Promise.all([userRules(), aliasRows()]);
      const rule = rules.find((r) => r.uuid === uuid);
      if (!rule) throw httpError(404, 'Rule not found');
      if (enabled && isKnownOnlyRule(rule, config.knownAlias)) await enableKnownOnly(rules);
      else {
        await opn.mutate(`firewall/filter/set_rule/${uuid}`, { rule: { enabled: enabled ? '1' : '0' } });
        await apply({ filter: true });
      }
      const access = enabled && parseAccess([rule], aliases)[0];
      const dropped = access ? await killStatesIn(access.subject) : 0;
      await poller.refresh();
      return { ok: true, dropped };
    });
  }

  function moveRule(uuid, direction) {
    checkUuid(uuid);
    return lock(async () => {
      const rules = await userRules();
      const i = rules.findIndex((r) => r.uuid === uuid);
      if (i < 0) throw httpError(404, 'Rule not found');
      const j = direction === 'up' ? i - 1 : i + 1;
      if (j < 0 || j >= rules.length) return { ok: true };
      const a = rules[i];
      const b = rules[j];
      if (a.sequence !== b.sequence) {
        await opn.mutate(`firewall/filter/set_rule/${a.uuid}`, { rule: { sequence: String(b.sequence) } });
        await opn.mutate(`firewall/filter/set_rule/${b.uuid}`, { rule: { sequence: String(a.sequence) } });
      } else {
        const order = [...rules];
        [order[i], order[j]] = [order[j], order[i]];
        for (let k = 0; k < order.length; k++) {
          const s = (k + 1) * 10;
          if (order[k].sequence !== s) await opn.mutate(`firewall/filter/set_rule/${order[k].uuid}`, { rule: { sequence: String(s) } });
        }
      }
      await apply({ filter: true });
      return { ok: true };
    });
  }

  function deleteRule(uuid) {
    checkUuid(uuid);
    return lock(async () => {
      const existing = (await userRules()).find((r) => r.uuid === uuid);
      if (!existing) throw httpError(404, 'Rule not found');
      await opn.mutate(`firewall/filter/del_rule/${uuid}`);
      const aliasChanged = await cleanupAliases([existing.source.net, existing.destination.net, existing.destination.port]);
      await apply({ alias: aliasChanged, filter: true });
      await poller.refresh();
      return { ok: true };
    });
  }

  /* ================================================================ access */

  const lanNets = () =>
    poller.state.ifaces
      .filter((i) => lanIds().includes(i.id))
      .flatMap((i) => i.nets.map((n) => ({ id: i.id, label: i.label, ip: n.split('/')[0], net: cidrNetwork(n) })))
      .filter((l) => l.net);

  async function knownState() {
    const [rules, aliases] = await Promise.all([userRules(), aliasRows()]);
    const rule = rules.find((r) => isKnownOnlyRule(r, config.knownAlias));
    return { rules, aliases, rule, on: !!rule?.enabled, macs: aliases.find((a) => a.name === config.knownAlias)?.content || [] };
  }

  async function accessInfo() {
    const { rules, aliases, rule, on, macs } = await knownState();
    const { clients } = snap();
    const lan = lanNets();
    const byReservation = new Map(clients.filter((c) => c.reservation).map((c) => [c.reservation.ip, c.mac]));
    const split = (nets) => ({
      devices: uniq(nets.map((n) => byReservation.get(n)).filter(Boolean)),
      addresses: nets.filter((n) => !byReservation.has(n)),
    });
    return {
      rules: parseAccess(rules, aliases).map((a) => ({
        uuid: a.uuid, kind: a.kind, name: a.name, enabled: a.enabled, log: a.log, firewall: a.firewall,
        subject: split(a.subject),
        only: split(a.only),
        ...accessReach(a, lan),
      })),
      known: {
        enabled: on,
        macs,
        // Networks added to OPNsense after the rule was made are not covered until it is saved again.
        missing: rule ? uniq(lan.filter((l) => !rule.interfaces.includes(l.id)).map((l) => l.label)) : [],
      },
      lan: lan.map(({ label, net }) => ({ label, net })),
      ipv6: poller.state.ifaces.some((i) => lanIds().includes(i.id) && i.ipv6),
    };
  }

  function accessSide(side, what, { names = false } = {}) {
    const devices = uniq(asArray(side?.devices).map(normMac).filter(Boolean)).map(findClient);
    const addresses = uniq(
      asArray(side?.addresses)
        .flatMap((s) => String(s).split(/[\s,;]+/))
        .filter(Boolean)
        .map((s) => {
          const r = ipRange(s);
          if (r && r[1] - r[0] === 2 ** 32 - 1) throw httpError(400, `${s} means every address. Enter a smaller range.`);
          const v = r ? tidyNet(s) : names && normHost(s);
          if (!v) throw httpError(400, `${s} is not an IPv4 address or range like 192.168.1.0/28${names ? ', or a host name' : ''}`);
          return v;
        }),
    );
    if (!devices.length && !addresses.length) throw httpError(400, `Pick at least one device or address ${what}`);
    return { devices, addresses };
  }

  async function ensureFirewallAlias(aliases, ch) {
    const content = uniq([...lanNets().map((l) => l.ip), '127.0.0.1']); // 127.0.0.1: where redirected DNS ends up
    const a = aliases.find((x) => x.name === FIREWALL_ALIAS);
    if (a && a.content.join() === content.join()) return;
    await upsertAlias(FIREWALL_ALIAS, 'host', content, "NetPanel: this firewall's own addresses", aliases, ch);
  }

  function saveAccess(uuid, b = {}) {
    if (uuid) checkUuid(uuid);
    return lock(async () => {
      const { kind } = b;
      if (!['protect', 'limit'].includes(kind)) throw httpError(400, 'Pick a kind of access rule');
      const name = String(b.name || '').trim().slice(0, 255);
      if (!name) throw httpError(400, 'Give the rule a name');
      const subject = accessSide(b.subject, kind === 'protect' ? 'to protect' : 'to limit');
      const only = accessSide(b.only, kind === 'protect' ? 'that may reach it' : 'it may reach', { names: kind === 'limit' });
      const own = kind === 'protect' && lanNets().find((l) => subject.addresses.some((n) => netsOverlap(n, l.ip)));
      if (own) throw httpError(400, `That range includes the firewall itself (${own.ip}), so DNS would stop working for everyone else. Use a smaller range.`);

      const [rules, aliases] = await Promise.all([userRules(), aliasRows()]);
      const prev = uuid ? parseAccess(rules, aliases).find((a) => a.uuid === uuid) : null;
      if (uuid && !prev) throw httpError(404, 'Access rule not found');
      if (prev && prev.kind !== kind) throw httpError(400, 'The kind of an access rule cannot be changed');

      const ch = { alias: true, filter: true };
      const notes = [];
      const reserved = new Map();
      const nets = async (side) => {
        for (const c of side.devices) {
          if (reserved.has(c.mac)) continue;
          const r = await ensureReservation(c);
          ch.dhcp ||= r.changed;
          reserved.set(c.mac, r.ip);
          if (c.status !== 'offline' && c.ip !== r.ip) notes.push(`${c.name || c.hostname || c.mac} still uses ${c.ip}. The rule fits once it reconnects and gets ${r.ip}.`);
        }
        return uniq([...side.devices.map((c) => reserved.get(c.mac)), ...side.addresses]);
      };
      const enabled = b.enabled !== false;
      let subjectNets;
      let id = uuid;
      try {
        subjectNets = await nets(subject);
        const onlyNets = await nets(only);
        if (kind === 'limit' && b.firewall !== false) {
          await ensureFirewallAlias(aliases, ch);
          onlyNets.push(FIREWALL_ALIAS);
        }
        const list = async (existing, prefix, items, text) => {
          const alias = existing || uniqueAliasName(`${prefix}${name}`, aliases);
          const { type, content } = addressAlias(items);
          await upsertAlias(alias, type, content, text, aliases, ch);
          return alias;
        };
        const subjectAlias = await list(prev?.subjectAlias, SUBJECT_PREFIX, subjectNets, `NetPanel: who the access rule "${name}" is about`.slice(0, 255));
        const onlyAlias = await list(prev?.onlyAlias, ONLY_PREFIX, onlyNets, `NetPanel: the only addresses the access rule "${name}" lets through`.slice(0, 255));
        const protect = kind === 'protect';
        const fields = {
          enabled: enabled ? '1' : '0', action: 'reject', quick: '1', interface: lanIds().join(','), direction: 'in', ipprotocol: 'inet', protocol: 'any',
          source_net: protect ? onlyAlias : subjectAlias, source_not: protect ? '1' : '0',
          destination_net: protect ? subjectAlias : onlyAlias, destination_not: protect ? '0' : '1', destination_port: '',
          log: b.log ? '1' : '0', description: name,
        };
        // It only ever blocks, so the top is the safe place: no "allow" rule can come before it.
        if (uuid) await opn.mutate(`firewall/filter/set_rule/${uuid}`, { rule: fields });
        else id = await addRule(fields, rules, 0);
      } catch (e) {
        await undoCreated(ch);
        throw e;
      }
      await apply(ch);
      const dropped = enabled && b.disconnect !== false ? await killStatesIn(subjectNets) : 0;
      await poller.refresh();
      return { ok: true, uuid: id, dropped, note: notes.join(' ') };
    });
  }

  /** Switches the "known devices only" rule on, but not before the firewall has the list: an empty one would cut everybody off. */
  async function enableKnownOnly(rules) {
    await apply({ alias: true });
    if (!(await aliasTable(config.knownAlias)).length) {
      throw httpError(409, 'OPNsense has not matched any known device to an IP address yet, so the rule was not switched on. Try again in a minute.');
    }
    const aliases = await aliasRows();
    if (!aliases.some((a) => a.name === LOCAL_NETS_ALIAS)) {
      await upsertAlias(LOCAL_NETS_ALIAS, 'network', LOCAL_NETS, 'NetPanel: addresses that are not the internet', aliases, {});
      await apply({ alias: true });
    }
    const fields = {
      enabled: '1', action: 'reject', quick: '1', interface: lanIds().join(','), direction: 'in', ipprotocol: 'inet46', protocol: 'any',
      source_net: config.knownAlias, source_not: '1', destination_net: LOCAL_NETS_ALIAS, destination_not: '1', log: '1',
      description: 'NetPanel: only known devices can use the internet',
    };
    const rule = rules.find((r) => isKnownOnlyRule(r, config.knownAlias));
    if (rule) await opn.mutate(`firewall/filter/set_rule/${rule.uuid}`, { rule: fields });
    else await addRule(fields, rules, 0);
    await apply({ filter: true });
  }

  function setKnownOnly(b = {}) {
    return lock(async () => {
      const { rules, aliases, rule, on, macs: before } = await knownState();
      const enabled = b.enabled === undefined ? on : b.enabled === true;
      const macs =
        b.macs === undefined
          ? before
          : uniq(asArray(b.macs).map((m) => String(m).trim().toLowerCase().replace(/-/g, ':')));
      const bad = macs.find((m) => !/^([0-9a-f]{2}:){1,5}[0-9a-f]{2}$/i.test(m));
      if (bad) throw httpError(400, `${bad} is not a MAC address`);
      if (enabled && !macs.length) throw httpError(400, 'Pick at least one device, or nothing in your home could use the internet.');
      if (macs.length || before.length) await upsertAlias(config.knownAlias, 'mac', macs, KNOWN_DESCR, aliases, {});
      if (enabled) await enableKnownOnly(rules);
      else {
        if (on) await opn.mutate(`firewall/filter/set_rule/${rule.uuid}`, { rule: { enabled: '0' } });
        await apply({ alias: true, filter: on });
      }
      await poller.refresh();
      let dropped = 0;
      if (enabled) {
        for (const c of snap().clients) if (!c.known && c.status !== 'offline') dropped += await killStates(c.ip);
      }
      return { ok: true, dropped };
    });
  }

  const KNOWN_DESCR = 'NetPanel: known devices, allowed to use the internet';

  async function dropKnown(c, { on, macs }) {
    const next = macs.filter((m) => m.toLowerCase() !== c.mac);
    if (macListed(next, c.mac)) throw httpError(400, `The alias ${config.knownAlias} allows every device whose MAC starts with a shorter entry that matches this one. Edit it under Aliases.`);
    if (on && !next.length) throw httpError(400, 'This is the last known device. Turn off "Only known devices" first.');
    return editAliasEntries(config.knownAlias, { remove: [c.mac] });
  }

  function setKnown(mac, known, { disconnect = true } = {}) {
    return lock(async () => {
      const c = findClient(mac);
      const state = await knownState();
      const alias = known
        ? await editAliasEntries(config.knownAlias, { add: [c.mac] }, { type: 'mac', description: KNOWN_DESCR })
        : await dropKnown(c, state);
      await apply({ alias });
      const dropped = !known && state.on && disconnect ? await killStates(c.ip) : 0;
      await poller.refresh();
      return { ok: true, dropped };
    });
  }

  /* ========================================================== alias editor */

  async function aliasesInfo() {
    const [aliases, r] = await Promise.all([aliasRows(), opn.get('firewall/filter/search_rule')]);
    const rows = r.rows || [];
    const usage = new Map();
    const use = (name, what) => {
      if (!name) return;
      if (!usage.has(name)) usage.set(name, []);
      usage.get(name).push(what);
    };
    for (const x of rows) {
      for (const f of ['source_net', 'destination_net', 'source_port', 'destination_port']) {
        for (const n of String(x[f] || '').split(',')) use(n, `Rule: ${x.description || x.uuid}`);
      }
    }
    for (const a of aliases) for (const n of a.content) if (aliases.some((b) => b.name === n)) use(n, `Alias: ${a.name}`);
    return {
      aliases: aliases.map((a) => ({ ...a, usedBy: uniq(usage.get(a.name) || []) })),
      types: ALIAS_TYPES,
      enforceAlias: config.enforceAlias,
      noInternetAlias: config.noInternetAlias,
    };
  }

  async function aliasDetail(uuid) {
    checkUuid(uuid);
    const a = (await aliasRows()).find((x) => x.uuid === uuid);
    if (!a) throw httpError(404, 'Alias not found');
    const resolved = await aliasTable(a.name).catch(() => []); // table may not exist yet
    return { ...a, resolved };
  }

  function aliasContent(type, content) {
    const items = uniq(
      asArray(content)
        .flatMap((s) => String(s).split(/[\n,]+/))
        .map((s) => s.trim())
        .filter(Boolean),
    );
    if (type === 'mac') {
      return items.map((m) => {
        const v = m.toLowerCase().replace(/-/g, ':');
        if (!/^([0-9a-f]{2}:){2,5}[0-9a-f]{2}$/.test(v)) throw httpError(400, `${m} is not a MAC address`);
        return v;
      });
    }
    if (type === 'port') return items.map((p) => p.replace(/^(\d+)-(\d+)$/, '$1:$2'));
    if (type === 'url' || type === 'urltable') {
      for (const u of items) if (!/^https?:\/\/\S+$/i.test(u)) throw httpError(400, `${u} is not a URL`);
    }
    return items;
  }

  function saveAlias(uuid, b = {}) {
    if (uuid) checkUuid(uuid);
    return lock(async () => {
      const aliases = await aliasRows();
      const existing = uuid ? aliases.find((a) => a.uuid === uuid) : null;
      if (uuid && !existing) throw httpError(404, 'Alias not found');
      if (existing?.system) throw httpError(400, 'Built-in aliases cannot be edited');
      const type = existing ? existing.type : String(b.type || '');
      if (!existing && !ALIAS_TYPES.some((t) => t.value === type)) throw httpError(400, 'Pick an alias type');
      const alias = {
        enabled: b.enabled === false ? '0' : '1',
        content: aliasContent(type, b.content).join('\n'),
        description: String(b.description || '').slice(0, 255),
      };
      if (type === 'urltable') alias.updatefreq = String(Number(b.updatefreq) > 0 ? Number(b.updatefreq) : 1);
      let id = uuid;
      if (existing) {
        await opn.mutate(`firewall/alias/set_item/${uuid}`, { alias });
      } else {
        const name = String(b.name || '').trim();
        if (!ALIAS_NAME_RE.test(name)) throw httpError(400, 'Name: start with a letter, then letters, digits or underscores (max 31)');
        if (aliases.some((a) => a.name.toLowerCase() === name.toLowerCase())) throw httpError(409, `An alias called ${name} already exists`);
        id = (await opn.mutate('firewall/alias/add_item', { alias: { ...alias, name, type } })).uuid;
      }
      await apply({ alias: true });
      await poller.refresh();
      return { ok: true, uuid: id };
    });
  }

  function deleteAlias(uuid) {
    checkUuid(uuid);
    return lock(async () => {
      const a = (await aliasRows()).find((x) => x.uuid === uuid);
      if (!a) throw httpError(404, 'Alias not found');
      if (a.system) throw httpError(400, 'Built-in aliases cannot be deleted');
      await opn.mutate(`firewall/alias/del_item/${uuid}`);
      await apply({ alias: true });
      await poller.refresh();
      return { ok: true };
    });
  }

  return {
    live: snap,
    updateClient,
    forgetClient,
    setReservation,
    deleteReservation,
    setPolicyMember,
    fixClient,
    setPaused,
    disconnectClient,
    clientQueries,
    dnsQueries,
    dnsStats,
    dnsHosts,
    saveDnsHost,
    deleteDnsHost,
    setCacheFlush,
    restartDns,
    blockingInfo,
    savePolicy,
    setPolicyEnabled,
    deletePolicy,
    addPolicyDomains,
    accessInfo,
    saveAccess,
    setKnownOnly,
    setKnown,
    firewallInfo,
    createRule,
    updateRule,
    setRuleEnabled,
    moveRule,
    deleteRule,
    aliasesInfo,
    aliasDetail,
    saveAlias,
    deleteAlias,
  };
}
