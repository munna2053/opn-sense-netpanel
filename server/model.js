import { selected } from './opnsense.js';
import { normMac, isIPv4, cidrContains, isRandomMac, netsOverlap, tidyNet } from './util.js';

/* ----------------------------------------------------------------- policies */

/** Unbound DNS blocklist policies (Services > Unbound DNS > Blocklist). */
export function parsePolicies(ub) {
  const bl = ub?.unbound?.dnsbl?.blocklist || {};
  return Object.entries(bl).map(([uuid, b]) => {
    const nets = selected(b.source_nets);
    return {
      uuid,
      enabled: String(b.enabled) === '1',
      name: b.description || 'Unnamed block rule',
      domains: selected(b.wildcards), // domain + all subdomains
      exact: selected(b.blocklists), // exact host names only
      allow: selected(b.allowlists),
      lists: selected(b.type), // ready-made lists shipped with OPNsense
      urls: selected(b.lists), // custom list URLs
      nets,
      mode: nets.length ? 'selected' : 'everyone',
      nxdomain: String(b.nxdomain) === '1',
    };
  });
}

/* ------------------------------------------------------------------ aliases */

export function parseAliases(rows) {
  return (rows || []).map((a) => ({
    uuid: a.uuid,
    name: a.name,
    type: a.type,
    enabled: String(a.enabled) === '1',
    description: a.description || '',
    content: String(a.content || '')
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean),
    system: ['internal', 'external'].includes(a.type) || String(a.name).startsWith('__'),
    updatefreq: a.updatefreq || '',
  }));
}

export function aliasMembers(aliases, name) {
  return aliases.find((a) => a.name === name)?.content || [];
}

/* ------------------------------------------------------------------ clients */

export function guessKind(text, mac) {
  const n = String(text || '').toLowerCase();
  if (/(iphone|ipad|android|galaxy|pixel|redmi|xiaomi|poco|vivo|oppo|realme|oneplus|huawei|honor|nokia|moto|phone|tecno|infinix|\b(sm|gt)-|-a\d{2}\b|-s\d{2}\b)/.test(n)) return 'phone';
  if (/(\btv\b|-tv|tv-|roku|chromecast|firetv|fire-tv|shield|bravia|webos|tizen|androidtv)/.test(n)) return 'tv';
  if (/(cam|camera|esp|tasmota|shelly|sonoff|tuya|printer|plug|bulb|iot|cudy|router|switch|\bap\b|\bwr\d{3,4}\b|tplink|tp-link|mesh)/.test(n)) return 'device';
  if (/(pc|desktop|laptop|notebook|macbook|imac|mac-mini|win|server|nas|-lan|proxmox|ubuntu|debian|xps|thinkpad|surface|lenovo|dell|hp-|asus)/.test(n)) return 'computer';
  if (isRandomMac(mac)) return 'phone';
  return 'unknown';
}

/**
 * Merges every source of "who is on the network": the ARP table (recently active),
 * DHCP leases, DHCP reservations and devices NetPanel has seen before. The ARP table
 * alone misses idle devices, so this is what makes the list complete.
 */
export function buildClients(st, store, config) {
  const now = Date.now();
  const lanDev = st.lan.devices;
  const lanIds = new Set(st.lan.ids);
  const ifaceByDev = new Map(st.ifaces.map((i) => [i.device, i]));
  const ifaceById = new Map(st.ifaces.map((i) => [i.id, i]));
  const m = new Map();
  const get = (mac) => {
    let c = m.get(mac);
    if (!c) m.set(mac, (c = { mac }));
    return c;
  };

  for (const a of st.arp) {
    const mac = normMac(a.mac);
    if (!mac || a.permanent || !isIPv4(a.ip)) continue;
    if (lanDev.size && !lanDev.has(a.intf)) continue;
    const c = get(mac);
    c.ip = a.ip;
    c.inArp = !a.expired;
    c.iface = ifaceByDev.get(a.intf)?.id || a.intf;
    c.arpHost = a.hostname || '';
    c.vendor = a.manufacturer || '';
  }
  for (const l of st.leases) {
    const mac = normMac(l.hwaddr);
    if (!mac || !isIPv4(l.address)) continue;
    if (lanIds.size && l.if_name && !lanIds.has(l.if_name)) continue;
    const c = get(mac);
    c.leaseIp = l.address;
    c.ip ||= l.address;
    c.leaseHost = l.hostname && l.hostname !== '*' ? l.hostname : '';
    c.leaseExpire = Number(l.expire) ? Number(l.expire) * 1000 : null;
    c.leaseType = l.lease_type || '';
    c.iface ||= l.if_name;
  }
  for (const h of st.hosts) {
    const mac = normMac(String(h.hwaddr || '').split(',')[0]);
    if (!mac) continue;
    const c = get(mac);
    c.reservation = { uuid: h.uuid, ip: String(h.ip || '').split(',')[0], host: h.host || '', descr: h.descr || '' };
    c.ip ||= c.reservation.ip;
  }
  for (const [mac, d] of Object.entries(store.data.devices)) {
    const c = get(mac);
    c.ip ||= d.lastIp || '';
    c.iface ||= d.iface || '';
  }

  const policies = parsePolicies(st.ub).filter((p) => p.mode === 'selected');
  const aliases = parseAliases(st.aliases);
  const enforce = new Set(aliasMembers(aliases, config.enforceAlias).map(normMac).filter(Boolean));
  const paused = new Set(aliasMembers(aliases, config.noInternetAlias).map(normMac).filter(Boolean));
  const known = aliasMembers(aliases, config.knownAlias);
  const access = parseAccess(st.rules.filter(isUserRule).map(normalizeRule), aliases).filter((a) => a.enabled);
  const trafficFresh = now - st.at.traffic < 45_000;

  return [...m.values()].map((c) => {
    const d = store.data.devices[c.mac] || {};
    const t = trafficFresh && c.ip ? st.traffic.get(c.ip) : null;
    const rateIn = t ? t.in : 0;
    const rateOut = t ? t.out : 0;
    const status = c.inArp ? (rateIn + rateOut > 0 ? 'active' : 'online') : 'offline';
    const hostname = c.reservation?.host || c.leaseHost || c.arpHost || d.hostname || '';
    const ips = [...new Set([c.ip, c.reservation?.ip, c.leaseIp].filter(Boolean))];
    const inPolicies = policies.filter((p) => ips.some((ip) => p.nets.some((n) => cidrContains(n, ip))));

    const warnings = [];
    if (inPolicies.length) {
      if (!c.reservation) warnings.push({ code: 'no-reservation', text: 'Its IP is not reserved. If the device gets a new IP, blocking stops working for it.' });
      if (!enforce.has(c.mac)) warnings.push({ code: 'not-enforced', text: `It is not in the ${config.enforceAlias} alias, so it can get around blocking by using its own DNS server.` });
      if (c.reservation && c.leaseIp && c.reservation.ip !== c.leaseIp) {
        warnings.push({ code: 'ip-mismatch', text: `It is still using ${c.leaseIp}. It moves to the reserved ${c.reservation.ip} after it reconnects to Wi-Fi.` });
      }
    }

    return {
      mac: c.mac,
      ip: c.ip || '',
      name: d.name || '',
      hostname,
      vendor: c.vendor || '',
      iface: c.iface || '',
      ifaceLabel: ifaceById.get(c.iface)?.label || c.iface || '',
      status,
      rateIn,
      rateOut,
      peers: t?.peers || [],
      lastSeen: status !== 'offline' ? now : d.lastSeen || null,
      firstSeen: d.firstSeen || null,
      lastActive: d.lastActive || null,
      randomMac: isRandomMac(c.mac),
      kind: guessKind(`${d.name || ''} ${hostname}`, c.mac),
      reservation: c.reservation || null,
      leaseType: c.leaseType || '',
      leaseExpire: c.leaseExpire || null,
      policies: inPolicies.map((p) => p.uuid),
      enforced: enforce.has(c.mac),
      paused: paused.has(c.mac),
      known: macListed(known, c.mac),
      access: access.filter((a) => ips.some((ip) => a.subject.some((n) => netsOverlap(n, ip)))).map(({ uuid, kind, name }) => ({ uuid, kind, name })),
      warnings,
    };
  });
}

/* -------------------------------------------------------------------- rules */

export function isUserRule(r) {
  return r && r.sequence !== undefined && r.sequence !== null && r.sequence !== '';
}

export function normalizeRule(r) {
  return {
    uuid: r.uuid,
    sequence: Number(r.sequence),
    enabled: String(r.enabled) === '1',
    action: r.action || 'pass',
    interfaces: String(r.interface || '').split(',').filter(Boolean),
    direction: r.direction || 'in',
    ipprotocol: r.ipprotocol || 'inet',
    protocol: r.protocol || 'any',
    source: { net: r.source_net || 'any', not: String(r.source_not) === '1', port: r.source_port || '' },
    destination: { net: r.destination_net || 'any', not: String(r.destination_not) === '1', port: r.destination_port || '' },
    log: String(r.log) === '1',
    description: r.description || '',
  };
}

/** MAC aliases may hold partial addresses ("aa:bb:cc"), which match every device starting with them. */
export const macListed = (list, mac) => list.some((m) => mac.startsWith(m.toLowerCase()));

/* ------------------------------------------------------------ access rules */

/**
 * Access rules are ordinary firewall rules that block everything except one list. Each uses two
 * aliases, recognised by their prefix: who the rule is about, and the only addresses let through.
 *   protect: block from !only to subject   (only these may reach the camera)
 *   limit:   block from subject to !only   (the TV may only reach these servers)
 */
export const SUBJECT_PREFIX = 'NP_For_';
export const ONLY_PREFIX = 'NP_Only_';
/** Shared alias inside an "only" list: this firewall's own addresses, so DNS keeps working. */
export const FIREWALL_ALIAS = 'NetPanel_Firewall';
export const isAccessAlias = (name) => name.startsWith(SUBJECT_PREFIX) || name.startsWith(ONLY_PREFIX);

export function accessKind(r) {
  const is = (end, prefix, not) => end.not === not && end.net.startsWith(prefix);
  if (r.action === 'pass') return null;
  if (is(r.source, ONLY_PREFIX, true) && is(r.destination, SUBJECT_PREFIX, false)) return 'protect';
  if (is(r.source, SUBJECT_PREFIX, false) && is(r.destination, ONLY_PREFIX, true)) return 'limit';
  return null;
}

export function parseAccess(rules, aliases) {
  return rules.flatMap((r) => {
    const kind = accessKind(r);
    if (!kind) return [];
    const [subjectEnd, onlyEnd] = kind === 'protect' ? [r.destination, r.source] : [r.source, r.destination];
    const only = aliasMembers(aliases, onlyEnd.net);
    return [
      {
        uuid: r.uuid,
        kind,
        name: r.description,
        enabled: r.enabled,
        log: r.log,
        interfaces: r.interfaces,
        subjectAlias: subjectEnd.net,
        onlyAlias: onlyEnd.net,
        subject: aliasMembers(aliases, subjectEnd.net).map(tidyNet),
        only: only.filter((x) => x !== FIREWALL_ALIAS).map(tidyNet),
        firewall: only.includes(FIREWALL_ALIAS),
      },
    ];
  });
}

export const isKnownOnlyRule = (r, knownAlias) => r.action !== 'pass' && r.source.not && r.source.net === knownAlias;

/**
 * The firewall only sees traffic that passes through it. Devices on the same network reach each
 * other directly, so a "protect" rule does nothing for a subject whose network holds everyone else.
 * `lan` is [{label, net}]. Returns the networks a subject is on and whether the rule can work.
 */
export function accessReach(a, lan) {
  const on = a.subject.map((s) => lan.filter((l) => netsOverlap(l.net, s)));
  const sameNet = [...new Set(on.flat().map((l) => `${l.label} (${l.net})`))];
  if (a.kind === 'limit' || !sameNet.length) return { sameNet, effect: 'full' };
  return { sameNet, effect: on.every((x) => x.length === lan.length) ? 'none' : 'partial' };
}

/** The stock "Default allow LAN to any rule" (and IPv6 twin). New rules go above it. */
export function isDefaultAllow(rule) {
  return (
    rule.action === 'pass' &&
    rule.interfaces.length === 1 &&
    rule.source.net === rule.interfaces[0] &&
    rule.destination.net === 'any' &&
    !rule.destination.port &&
    (rule.protocol === 'any' || !rule.protocol)
  );
}

/* ------------------------------------------------------------------ presets */

export const PRESETS = [
  { id: 'youtube', label: 'YouTube', domains: ['youtube.com', 'youtu.be', 'yt.be', 'youtube-nocookie.com', 'youtubekids.com', 'youtubei.googleapis.com', 'youtube.googleapis.com', 'youtubeembeddedplayer.googleapis.com', 'googlevideo.com', 'ytimg.com', 'yt3.ggpht.com', 'yt4.ggpht.com'] },
  { id: 'tiktok', label: 'TikTok', domains: ['tiktok.com', 'tiktokv.com', 'tiktokv.us', 'tiktokv.eu', 'tiktokcdn.com', 'tiktokcdn-us.com', 'tiktokcdn-eu.com', 'tiktokw.us', 'tiktokw.eu', 'tiktokd.net', 'tiktokd.org', 'ttwstatic.com', 'ttlivecdn.com', 'byteoversea.com', 'byteoversea.net', 'ibytedtos.com', 'ibyteimg.com', 'ipstatp.com', 'muscdn.com', 'musical.ly', 'tik-tokapi.com', 'isnssdk.com', 'sgsnssdk.com', 'bytedapm.com', 'byteintlapi.com', 'bytefcdn-oversea.com', 'bytefcdn-ttpeu.com'] },
  { id: 'facebook', label: 'Facebook', domains: ['facebook.com', 'fb.com', 'fb.watch', 'fbcdn.net', 'facebook.net', 'fbsbx.com'] },
  { id: 'instagram', label: 'Instagram', domains: ['instagram.com', 'cdninstagram.com', 'ig.me', 'instagr.am'] },
  { id: 'snapchat', label: 'Snapchat', domains: ['snapchat.com', 'snap.com', 'sc-cdn.net', 'snapkit.co', 'snap-dev.net'] },
  { id: 'x', label: 'X / Twitter', domains: ['twitter.com', 'x.com', 'twimg.com', 't.co'] },
  { id: 'netflix', label: 'Netflix', domains: ['netflix.com', 'netflix.net', 'nflxvideo.net', 'nflximg.net', 'nflxext.com', 'nflxso.net'] },
  { id: 'roblox', label: 'Roblox', domains: ['roblox.com', 'rbxcdn.com', 'robloxlabs.com'] },
  { id: 'freefire', label: 'Free Fire', domains: ['freefiremobile.com', 'garena.com', 'garenanow.com'] },
  { id: 'pubg', label: 'PUBG Mobile', domains: ['pubgmobile.com', 'igamecj.com', 'proximabeta.com'] },
];
