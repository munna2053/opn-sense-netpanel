export function httpError(status, message, extra = {}) {
  const e = new Error(message);
  e.status = status;
  Object.assign(e, extra);
  return e;
}

/** Serialises async work: each call waits for the previous one to finish. */
export function createMutex() {
  let tail = Promise.resolve();
  return (fn) => {
    const run = tail.then(() => fn());
    tail = run.catch(() => {});
    return run;
  };
}

export const uniq = (arr) => [...new Set(arr)];

const MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/;
export function normMac(m) {
  const s = String(m || '').trim().toLowerCase().replace(/-/g, ':');
  return MAC_RE.test(s) ? s : null;
}
/** Locally administered bit set = randomised "private" MAC (Android/iOS per-network MACs). */
export function isRandomMac(mac) {
  const first = parseInt(String(mac).slice(0, 2), 16);
  return Number.isFinite(first) && (first & 2) === 2;
}

const OCTET = '(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IPV4_RE = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`);
export const isIPv4 = (s) => IPV4_RE.test(String(s || ''));
export function isCidr4(s) {
  const [ip, len, extra] = String(s || '').split('/');
  if (extra !== undefined || !isIPv4(ip)) return false;
  return len === undefined || (/^\d{1,2}$/.test(len) && +len <= 32);
}
export function isIPv6(s) {
  const v = String(s || '').split('/')[0];
  return v.includes(':') && /^[0-9a-f:.]+$/i.test(v);
}
export const ipToInt = (ip) => ip.split('.').reduce((a, o) => a * 256 + Number(o), 0);
export const intToIp = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');

export function cidrContains(cidr, ip) {
  const [net, lenS] = String(cidr).split('/');
  const len = lenS === undefined ? 32 : Number(lenS);
  if (!isIPv4(net) || !isIPv4(ip) || !(len >= 0 && len <= 32)) return false;
  const size = 2 ** (32 - len);
  return Math.floor(ipToInt(net) / size) === Math.floor(ipToInt(ip) / size);
}
/** "192.168.1.1/24" -> "192.168.1.0/24" */
export function cidrNetwork(cidr) {
  const [ip, lenS] = String(cidr).split('/');
  if (!isIPv4(ip)) return null;
  const len = lenS === undefined ? 32 : Number(lenS);
  const size = 2 ** (32 - len);
  return `${intToIp(Math.floor(ipToInt(ip) / size) * size)}/${len}`;
}
/**
 * "192.168.1.5/24", "10.0.0.7" or "10.0.0.5-10.0.0.9" -> [first, last] address as integers, or null.
 */
export function ipRange(s) {
  const v = String(s || '').trim();
  const ends = v.split('-');
  if (ends.length === 2) {
    if (!ends.every(isIPv4)) return null;
    const [lo, hi] = ends.map(ipToInt);
    return lo <= hi ? [lo, hi] : null;
  }
  if (!isCidr4(v)) return null;
  const [ip, len] = v.split('/');
  const size = 2 ** (32 - (len === undefined ? 32 : Number(len)));
  const lo = Math.floor(ipToInt(ip) / size) * size;
  return [lo, lo + size - 1];
}
/** Shortest way to write an address or range: "192.168.1.5/24" -> "192.168.1.0/24", "10.0.0.7/32" -> "10.0.0.7". Anything else is returned unchanged. */
export function tidyNet(s) {
  const r = ipRange(s);
  if (!r) return s;
  const [lo, hi] = r;
  const bits = Math.log2(hi - lo + 1);
  if (!Number.isInteger(bits) || lo % 2 ** bits !== 0) return `${intToIp(lo)}-${intToIp(hi)}`;
  return bits ? `${intToIp(lo)}/${32 - bits}` : intToIp(lo);
}
export function netsOverlap(a, b) {
  const x = ipRange(a);
  const y = ipRange(b);
  return !!x && !!y && x[0] <= y[1] && y[0] <= x[1];
}
export function isPrivate4(cidr) {
  const ip = String(cidr).split('/')[0];
  return ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'].some((n) => cidrContains(n, ip));
}

/** Accepts "https://www.Example.com/path" and returns "www.example.com", or null. */
export function normDomain(s) {
  let d = String(s || '').trim().toLowerCase();
  d = d.replace(/^[a-z][a-z0-9+.-]*:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '');
  d = d.replace(/^\*\./, '').replace(/^\.+|\.+$/g, '');
  const ok = /^(?=.{1,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}$/.test(d);
  return ok ? d : null;
}

/** Like normDomain, but refuses mistyped addresses such as 192.168.1.300. */
export function normHost(s) {
  const d = normDomain(s);
  return d && !/\.\d+$/.test(d) ? d : null;
}

// OPNsense: starts with a letter or single underscore, fewer than 32 characters.
export const ALIAS_NAME_RE = /^(?:[A-Za-z]|_(?!_))[A-Za-z0-9_]{0,30}$/;

/** Hostname label usable in DHCP reservations. */
export function hostLabel(s) {
  return String(s || '')
    .trim()
    .replace(/[^A-Za-z0-9-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 63);
}

export function isPort(s) {
  const v = String(s || '').trim();
  const one = (p) => /^\d{1,5}$/.test(p) && +p >= 1 && +p <= 65535;
  if (one(v)) return true;
  const m = v.match(/^(\d{1,5})[-:](\d{1,5})$/);
  return !!m && one(m[1]) && one(m[2]) && +m[1] < +m[2];
}

export const asArray = (v) => (Array.isArray(v) ? v : v === undefined || v === null || v === '' ? [] : [v]);
