import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

// Minimal .env loader (Docker passes env vars directly; this is for running with plain `node`).
function loadDotEnv(file) {
  if (!fs.existsSync(file)) return;
  for (const raw of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = raw.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$/);
    if (!m) continue;
    let v = m[2];
    if (/^(['"]).*\1$/.test(v)) v = v.slice(1, -1);
    if (process.env[m[1]] === undefined) process.env[m[1]] = v;
  }
}
loadDotEnv(path.join(ROOT, '.env'));

// Reads the file OPNsense offers for download when an API key is created (key=... / secret=...).
function readKeyFile(file) {
  const out = {};
  for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
    const m = line.match(/^\s*(key|secret)\s*=\s*(.+?)\s*$/);
    if (m) out[m[1]] = m[2];
  }
  return out;
}

const env = process.env;
const bool = (v, d) => (v === undefined || v === '' ? d : /^(1|true|yes|on)$/i.test(v));
const int = (v, d) => {
  const n = parseInt(v, 10);
  return Number.isFinite(n) ? n : d;
};

let key = env.OPNSENSE_KEY || '';
let secret = env.OPNSENSE_SECRET || '';
let keyFileError = '';
if ((!key || !secret) && env.OPNSENSE_APIKEY_FILE) {
  const file = path.resolve(ROOT, env.OPNSENSE_APIKEY_FILE);
  try {
    const k = readKeyFile(file);
    key ||= k.key || '';
    secret ||= k.secret || '';
    if (!key || !secret) keyFileError = `OPNSENSE_APIKEY_FILE ${file} has no key=... / secret=... lines`;
  } catch (e) {
    keyFileError = `cannot read OPNSENSE_APIKEY_FILE ${file} (${e.code || e.message})`;
    if (e.code === 'ENOENT' && fs.existsSync('/.dockerenv')) {
      keyFileError += '. In Docker, put apikey.txt in the secrets folder next to docker-compose.yml (mounted at /app/secrets)';
    }
  }
}

export const config = {
  port: int(env.PORT, 8080),
  host: env.HOST || '0.0.0.0',
  dataDir: path.resolve(ROOT, env.DATA_DIR || 'data'),
  opnsense: {
    url: (env.OPNSENSE_URL || 'https://192.168.1.1').replace(/\/+$/, ''),
    key,
    secret,
    verifyTls: bool(env.OPNSENSE_VERIFY_TLS, false),
    caFile: env.OPNSENSE_CA_FILE || '',
  },
  appPassword: env.APP_PASSWORD || '',
  sessionSecret: env.SESSION_SECRET || '',
  sessionDays: int(env.SESSION_DAYS, 365),
  cookieSecure: (env.COOKIE_SECURE || 'auto').toLowerCase(),
  trustProxy: bool(env.TRUST_PROXY, false),
  // OPNsense interface identifiers that hold clients (e.g. "lan,opt3"). Empty = auto-detect.
  lanInterfaces: (env.LAN_INTERFACES || '').split(',').map((s) => s.trim()).filter(Boolean),
  // MAC alias used by the "force DNS through the firewall" rules for devices in block policies.
  enforceAlias: env.ENFORCE_ALIAS || 'Restricted_Devices',
  // MAC alias + rule NetPanel creates the first time you pause a device's internet.
  noInternetAlias: env.NO_INTERNET_ALIAS || 'NetPanel_NoInternet',
  // MAC alias listing the devices that may use the internet when "only known devices" is on.
  knownAlias: env.KNOWN_ALIAS || 'NetPanel_KnownDevices',
  pollMs: Math.max(2000, int(env.POLL_MS, 4000)),
  idlePollMs: Math.max(5000, int(env.IDLE_POLL_MS, 30000)),
};

export function validateConfig() {
  const errs = [];
  if (keyFileError) errs.push(keyFileError);
  else if (!config.opnsense.key || !config.opnsense.secret) {
    errs.push('OPNsense API credentials missing: set OPNSENSE_KEY and OPNSENSE_SECRET, or OPNSENSE_APIKEY_FILE');
  }
  if (!config.appPassword || config.appPassword.length < 8) {
    errs.push('APP_PASSWORD must be set and at least 8 characters long');
  }
  if (!/^[A-Za-z0-9_]{1,32}$/.test(config.enforceAlias)) errs.push('ENFORCE_ALIAS is not a valid alias name');
  if (!/^[A-Za-z0-9_]{1,32}$/.test(config.noInternetAlias)) errs.push('NO_INTERNET_ALIAS is not a valid alias name');
  if (!/^[A-Za-z0-9_]{1,31}$/.test(config.knownAlias)) errs.push('KNOWN_ALIAS is not a valid alias name');
  return errs;
}
