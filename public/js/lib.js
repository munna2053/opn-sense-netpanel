import { useState, useEffect, useCallback } from '/vendor/preact.js';

/* ---------------------------------------------------------------- stores */

export function createStore(initial) {
  let state = initial;
  const subs = new Set();
  return {
    get: () => state,
    set(next) {
      state = typeof next === 'function' ? next(state) : next;
      subs.forEach((f) => f(state));
    },
    subscribe(f) {
      subs.add(f);
      return () => subs.delete(f);
    },
  };
}

export function useStore(store) {
  const [s, set] = useState(store.get());
  useEffect(() => {
    set(store.get());
    return store.subscribe(set);
  }, [store]);
  return s;
}

export const authState = createStore('unknown'); // unknown | in | out
export const live = createStore({ clients: [], policies: [], overview: null, at: 0, error: null, loaded: false });
export const toasts = createStore([]);
export const confirmState = createStore(null);

/* ------------------------------------------------------------------- api */

export async function api(path, { method = 'GET', body } = {}) {
  const opts = { method, credentials: 'same-origin', headers: { Accept: 'application/json' } };
  if (method !== 'GET') {
    opts.headers['Content-Type'] = 'application/json';
    opts.headers['X-NetPanel'] = '1';
    opts.body = JSON.stringify(body ?? {});
  }
  let res;
  try {
    res = await fetch(`/api${path}`, opts);
  } catch {
    throw new Error('Cannot reach the NetPanel server');
  }
  let data = null;
  try {
    data = await res.json();
  } catch {
    /* empty */
  }
  if (res.status === 401 && !path.startsWith('/auth/')) authState.set('out');
  if (!res.ok) {
    const e = new Error(data?.error || `Request failed (${res.status})`);
    e.status = res.status;
    throw e;
  }
  return data;
}

export const enc = encodeURIComponent;

/* ------------------------------------------------------------ live poll */

let timer = null;
let running = false;
let inflight = false;

async function tick() {
  clearTimeout(timer);
  timer = null;
  if (!running || inflight) return;
  if (!document.hidden) {
    inflight = true;
    try {
      const d = await api('/live');
      live.set({ ...d, at: Date.now(), error: null, loaded: true });
    } catch (e) {
      live.set((s) => ({ ...s, error: e.message }));
    } finally {
      inflight = false;
    }
  }
  if (running && !timer) timer = setTimeout(tick, 3000);
}
const onVisible = () => !document.hidden && running && tick();

export function startLive() {
  if (running) return;
  running = true;
  document.addEventListener('visibilitychange', onVisible);
  tick();
}
export function stopLive() {
  running = false;
  clearTimeout(timer);
  document.removeEventListener('visibilitychange', onVisible);
}
export async function refreshLive() {
  try {
    const d = await api('/live');
    live.set({ ...d, at: Date.now(), error: null, loaded: true });
  } catch {
    /* next tick will retry */
  }
}

/* ---------------------------------------------------- feedback helpers */

let toastId = 0;
export function toast(message, tone = 'ok', ms = 4200) {
  const id = ++toastId;
  toasts.set((t) => [...t, { id, message, tone }]);
  setTimeout(() => toasts.set((t) => t.filter((x) => x.id !== id)), ms);
}

export function confirmDialog(opts) {
  return new Promise((resolve) => confirmState.set({ ...opts, resolve }));
}

/** [busyKey, run(key, fn, successMessage)] — run never throws; it toasts errors and returns null. */
export function useAction() {
  const [busy, setBusy] = useState(null);
  const run = useCallback(async (key, fn, ok) => {
    setBusy(key);
    try {
      const r = await fn();
      if (ok) toast(typeof ok === 'function' ? ok(r) : ok);
      if (r?.note) toast(r.note, 'info', 7000);
      return r ?? true;
    } catch (e) {
      toast(e.message, 'bad', 8000);
      return null;
    } finally {
      setBusy(null);
    }
  }, []);
  return [busy, run];
}

export function useLoad(fn, deps = []) {
  const [state, setState] = useState({ loading: true, data: null, error: null });
  // eslint-disable-next-line react-hooks/exhaustive-deps
  const reload = useCallback(async (quiet = false) => {
    if (!quiet) setState((s) => ({ ...s, loading: true }));
    try {
      const data = await fn();
      setState({ loading: false, data, error: null });
    } catch (e) {
      setState((s) => ({ loading: false, data: s.data, error: e.message }));
    }
  }, deps);
  useEffect(() => {
    reload();
  }, [reload]);
  return { ...state, reload };
}

/* ------------------------------------------------------------ formatting */

export function fmtRate(bits) {
  if (!bits) return '0';
  const u = ['b/s', 'Kb/s', 'Mb/s', 'Gb/s'];
  let v = bits;
  let i = 0;
  while (v >= 1000 && i < u.length - 1) {
    v /= 1000;
    i++;
  }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
}

export function ago(ts) {
  if (!ts) return 'never';
  const s = Math.max(0, Math.round((Date.now() - ts) / 1000));
  if (s < 10) return 'just now';
  if (s < 60) return `${s}s ago`;
  const m = Math.round(s / 60);
  if (m < 60) return `${m} min ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h} h ago`;
  const d = Math.round(h / 24);
  return d < 60 ? `${d} days ago` : new Date(ts).toLocaleDateString();
}

export const fmtTime = (ts) => new Date(ts).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
export const fmtDateTime = (ts) => new Date(ts).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
export const ipNum = (ip) => String(ip || '').split('.').reduce((a, o) => a * 256 + (Number(o) || 0), 0);
export const clientLabel = (c) => c?.name || c?.hostname || c?.ip || c?.mac || 'Unknown device';

/** "Block YouTube (incl. Shorts) and TikTok for Restricted_Devices (...)" -> "YouTube and TikTok" */
export function shortPolicy(name) {
  let n = String(name || '')
    .replace(/\s*\([^)]*\)/g, '')
    .replace(/\s+for\s+.*$/i, '')
    .replace(/^block\s+/i, '')
    .trim();
  if (!n) n = String(name || 'Block rule');
  return n.length > 28 ? `${n.slice(0, 27)}…` : n;
}

export function normDomain(s) {
  let d = String(s || '').trim().toLowerCase();
  d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '');
  d = d.replace(/^\*\./, '').replace(/^\.+|\.+$/g, '');
  return /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(d) ? d : null;
}

/** Like normDomain, but refuses mistyped addresses such as 192.168.1.300. */
export function normHost(s) {
  const d = normDomain(s);
  return d && !/\.\d+$/.test(d) ? d : null;
}

/* Address ranges. Mirrors server/util.js, which has the final say. */
const isIPv4 = (s) => /^\d{1,3}(\.\d{1,3}){3}$/.test(s) && s.split('.').every((o) => Number(o) <= 255);
const intToIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');

/** "192.168.1.5/24", "10.0.0.7" or "10.0.0.5-10.0.0.9" -> [first, last] as integers, or null. */
export function ipRange(s) {
  const v = String(s || '').trim();
  const ends = v.split('-');
  if (ends.length === 2) {
    if (!ends.every(isIPv4)) return null;
    const [lo, hi] = ends.map(ipNum);
    return lo <= hi ? [lo, hi] : null;
  }
  const m = v.match(/^([\d.]+)(?:\/(\d{1,2}))?$/);
  if (!m || !isIPv4(m[1]) || Number(m[2] ?? 32) > 32) return null;
  const size = 2 ** (32 - Number(m[2] ?? 32));
  const lo = Math.floor(ipNum(m[1]) / size) * size;
  return [lo, lo + size - 1];
}
/** "192.168.1.5/24" -> "192.168.1.0/24"; null when it is not an address or range. */
export function tidyNet(s) {
  const r = ipRange(s);
  if (!r) return null;
  const bits = Math.log2(r[1] - r[0] + 1);
  if (!Number.isInteger(bits) || r[0] % 2 ** bits !== 0) return r.map(intToIp).join('-');
  return bits ? `${intToIp(r[0])}/${32 - bits}` : intToIp(r[0]);
}
export function netsOverlap(a, b) {
  const x = ipRange(a);
  const y = ipRange(b);
  return !!x && !!y && x[0] <= y[1] && y[0] <= x[1];
}
/** "192.168.1.64/28" -> "192.168.1.64 to 192.168.1.79 (16 addresses)"; empty for a single address. */
export function rangeText(s) {
  const r = ipRange(s);
  return r && r[1] > r[0] ? `${intToIp(r[0])} to ${intToIp(r[1])} (${(r[1] - r[0] + 1).toLocaleString()} addresses)` : '';
}

/** Best-effort "site" for a host name: m.youtube.com -> youtube.com, www.bbc.co.uk -> bbc.co.uk */
export function baseDomain(host) {
  const p = String(host || '').split('.');
  if (p.length <= 2) return host;
  const sld = p[p.length - 2];
  const twoPart = p[p.length - 1].length === 2 && ['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne'].includes(sld);
  return p.slice(twoPart ? -3 : -2).join('.');
}
