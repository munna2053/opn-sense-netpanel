import { normMac, isIPv4, cidrNetwork, isPrivate4 } from './util.js';
import { buildClients, parsePolicies, isUserRule, normalizeRule, isKnownOnlyRule } from './model.js';

/**
 * Collects state from OPNsense in the background so browsers only read a cache.
 *  - fast loop:    ARP table, DHCP leases, interface byte counters  (every POLL_MS)
 *  - traffic loop: per-host bandwidth (OPNsense samples ~4 s per interface)
 *  - slow loop:    reservations, aliases, block policies, gateways, interfaces
 * When nobody has the app open for a minute it slows right down.
 */
export function createPoller({ opn, config, store }) {
  const st = {
    arp: [],
    leases: [],
    hosts: [],
    aliases: [],
    rules: [],
    ub: null,
    gateways: [],
    ifaces: [],
    lan: { ids: [], devices: new Set(), nets: [] },
    traffic: new Map(),
    counters: null,
    rates: {},
    errors: {},
    at: { fast: 0, slow: 0, traffic: 0 },
  };
  let lastTouch = 0;
  let snap = null;
  const isActive = () => Date.now() - lastTouch < 60_000;

  function loop(name, fn, delay) {
    let timer = null;
    let running = null;
    let again = false;
    async function run() {
      clearTimeout(timer);
      timer = null;
      if (running) {
        again = true;
        return running;
      }
      running = (async () => {
        try {
          await fn();
          delete st.errors[name];
        } catch (e) {
          if (st.errors[name] !== e.message) console.warn(`[poll:${name}] ${e.message}`);
          st.errors[name] = e.message;
        }
      })();
      await running;
      running = null;
      snap = null;
      if (again) {
        again = false;
        return run();
      }
      timer = setTimeout(run, delay());
    }
    return { run };
  }

  async function slow() {
    const [hosts, ub, aliases, rules, gw, ifinfo] = await Promise.all([
      opn.get('dnsmasq/settings/search_host'),
      opn.get('unbound/settings/get'),
      opn.get('firewall/alias/search_item'),
      opn.get('firewall/filter/search_rule'),
      opn.get('routes/gateway/status').catch(() => null),
      opn.get('interfaces/overview/interfaces_info'),
    ]);
    st.hosts = hosts.rows || [];
    st.ub = ub;
    st.aliases = aliases.rows || [];
    st.rules = rules.rows || [];
    st.gateways = gw?.items || [];
    st.ifaces = (ifinfo.rows || [])
      .filter((r) => r.identifier)
      .map((r) => ({
        id: r.identifier,
        device: r.device,
        label: r.description || r.identifier,
        nets: (r.ipv4 || []).map((x) => x.ipaddr).filter(Boolean),
        ipv6: (r.ipv6 || []).some((x) => /^[23]/.test(x.ipaddr || '')), // has a public IPv6 address
        gateways: r.gateways || [],
        status: r.status,
      }));
    const ids = config.lanInterfaces.length
      ? config.lanInterfaces
      : st.ifaces
          .filter((i) => i.id !== 'wan' && i.id !== 'lo0' && !i.gateways.length && i.nets.some(isPrivate4))
          .map((i) => i.id);
    const lan = st.ifaces.filter((i) => ids.includes(i.id));
    st.lan = { ids, devices: new Set(lan.map((i) => i.device)), nets: lan.flatMap((i) => i.nets.map(cidrNetwork).filter(Boolean)) };
    st.at.slow = Date.now();
  }

  async function fast() {
    const [arp, leases, ifs] = await Promise.all([
      opn.get('diagnostics/interface/get_arp'),
      opn.get('dnsmasq/leases/search'),
      opn.get('diagnostics/traffic/interface').catch(() => null),
    ]);
    const now = Date.now();
    st.arp = Array.isArray(arp) ? arp : arp?.rows || [];
    st.leases = leases?.rows || [];

    if (ifs?.interfaces) {
      const prev = st.counters;
      st.counters = { at: now, v: {} };
      for (const [id, v] of Object.entries(ifs.interfaces)) {
        st.counters.v[id] = { rx: Number(v['bytes received']) || 0, tx: Number(v['bytes transmitted']) || 0 };
      }
      const dt = prev ? (now - prev.at) / 1000 : 0;
      if (dt > 0.5) {
        for (const [id, b] of Object.entries(st.counters.v)) {
          const a = prev.v[id];
          if (a) st.rates[id] = { rx: Math.max(0, ((b.rx - a.rx) * 8) / dt), tx: Math.max(0, ((b.tx - a.tx) * 8) / dt) };
        }
      }
    }

    // Remember everything we see so idle devices still show up later as "offline".
    for (const a of st.arp) {
      const mac = normMac(a.mac);
      if (!mac || a.permanent || a.expired || !isIPv4(a.ip)) continue;
      if (st.lan.devices.size && !st.lan.devices.has(a.intf)) continue;
      const d = store.device(mac);
      d.firstSeen ||= now;
      d.lastSeen = now;
      d.lastIp = a.ip;
      d.iface = st.ifaces.find((i) => i.device === a.intf)?.id || d.iface;
      if (a.hostname) d.hostname = a.hostname;
    }
    for (const l of st.leases) {
      const mac = normMac(l.hwaddr);
      if (!mac || !isIPv4(l.address)) continue;
      if (st.lan.ids.length && l.if_name && !st.lan.ids.includes(l.if_name)) continue;
      const d = store.device(mac);
      d.firstSeen ||= now;
      d.lastIp ||= l.address;
      if (l.hostname && l.hostname !== '*') d.hostname = l.hostname;
    }
    store.markDirty();
    st.at.fast = now;
  }

  async function traffic() {
    // Only sample interfaces that actually have clients; each call takes a few seconds.
    const ids = st.lan.ids.filter((id) => {
      const dev = st.ifaces.find((i) => i.id === id)?.device;
      return st.arp.some((a) => a.intf === dev && !a.permanent);
    });
    if (!ids.length) return;
    const results = await Promise.all(ids.map((id) => opn.get(`diagnostics/traffic/top/${id}`, { timeout: 30_000 })));
    const now = Date.now();
    const map = new Map();
    for (const r of results) {
      for (const v of Object.values(r || {})) {
        for (const rec of v?.records || []) {
          if (!isIPv4(rec.address)) continue;
          map.set(rec.address, {
            in: Number(rec.rate_bits_in) || 0,
            out: Number(rec.rate_bits_out) || 0,
            peers: (rec.details || [])
              .map((p) => ({ address: p.address, rate: Number(p.rate_bits) || 0 }))
              .sort((a, b) => b.rate - a.rate)
              .slice(0, 6),
          });
        }
      }
    }
    st.traffic = map;
    st.at.traffic = now;
    const macByIp = new Map(st.arp.filter((a) => !a.permanent).map((a) => [a.ip, normMac(a.mac)]));
    for (const [ip, t] of map) {
      const mac = macByIp.get(ip);
      if (mac && t.in + t.out > 0) store.device(mac).lastActive = now;
    }
  }

  const loops = {
    slow: loop('slow', slow, () => (isActive() ? 20_000 : 60_000)),
    fast: loop('fast', fast, () => (isActive() ? config.pollMs : config.idlePollMs)),
    traffic: loop('traffic', traffic, () => (isActive() ? 1_000 : 120_000)),
  };

  function snapshot() {
    if (snap) return snap;
    const clients = buildClients(st, store, config);
    const counts = { active: 0, online: 0, offline: 0 };
    for (const c of clients) {
      if (c.status === 'active') counts.active++;
      if (c.status !== 'offline') counts.online++;
      else counts.offline++;
    }
    snap = {
      clients,
      policies: parsePolicies(st.ub).map(({ uuid, name, enabled, mode, domains }) => ({ uuid, name, enabled, mode, domainCount: domains.length })),
      overview: {
        gateways: st.gateways.map((g) => ({ name: g.name, status: g.status_translated || g.status, delay: g.delay, loss: g.loss })),
        wan: st.rates.wan || null,
        counts,
        total: clients.length,
        errors: { ...st.errors },
        at: { ...st.at },
        lan: st.lan.ids.map((id) => ({ id, label: st.ifaces.find((i) => i.id === id)?.label || id })),
        knownOnly: st.rules.filter(isUserRule).map(normalizeRule).some((r) => r.enabled && isKnownOnlyRule(r, config.knownAlias)),
        enforceAlias: config.enforceAlias,
        noInternetAlias: config.noInternetAlias,
      },
    };
    return snap;
  }

  return {
    state: st,
    async start() {
      await loops.slow.run(); // interfaces first, so the other loops know what "LAN" is
      loops.fast.run();
      loops.traffic.run();
    },
    touch() {
      const wasIdle = !isActive();
      lastTouch = Date.now();
      if (wasIdle) {
        loops.fast.run();
        loops.traffic.run();
      }
    },
    /** Re-read OPNsense right away (after a change). */
    async refresh() {
      await Promise.all([loops.slow.run(), loops.fast.run()]);
      snap = null;
    },
    snapshot,
    invalidate() {
      snap = null;
    },
    healthy: () => !st.errors.fast && Date.now() - st.at.fast < 120_000,
  };
}
