import https from 'node:https';
import http from 'node:http';
import fs from 'node:fs';

export class OpnError extends Error {
  constructor(message, { status = 502, validations = null } = {}) {
    super(message);
    this.status = status;
    this.validations = validations;
  }
}

/** Thin JSON client for the OPNsense REST API (HTTP basic auth with key/secret). */
export class OPNsense {
  constructor({ url, key, secret, verifyTls, caFile }) {
    this.base = new URL(url);
    this.auth = 'Basic ' + Buffer.from(`${key}:${secret}`).toString('base64');
    const isHttps = this.base.protocol === 'https:';
    this.mod = isHttps ? https : http;
    this.agent = new this.mod.Agent({
      keepAlive: true,
      maxSockets: 8,
      ...(isHttps ? { rejectUnauthorized: verifyTls, ca: caFile ? fs.readFileSync(caFile) : undefined } : {}),
    });
  }

  async request(method, apiPath, body, opts = {}) {
    try {
      return await this.send(method, apiPath, body, opts);
    } catch (e) {
      // OPNsense closes idle keep-alive connections; if we raced that, the request never arrived. Retry once.
      if (e.retryable) return this.send(method, apiPath, body, opts);
      throw e;
    }
  }

  send(method, apiPath, body, { timeout = 25000 } = {}) {
    const url = new URL(`/api/${apiPath.replace(/^\/+/, '')}`, this.base);
    const payload = method === 'GET' ? null : Buffer.from(JSON.stringify(body ?? {}));
    const headers = { Authorization: this.auth, Accept: 'application/json' };
    if (payload) {
      headers['Content-Type'] = 'application/json';
      headers['Content-Length'] = payload.length;
    }
    const where = apiPath.split('?')[0];
    return new Promise((resolve, reject) => {
      const req = this.mod.request(url, { method, headers, agent: this.agent, timeout }, (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const text = Buffer.concat(chunks).toString('utf8');
          let data = null;
          try {
            data = text ? JSON.parse(text) : {};
          } catch {
            /* not JSON */
          }
          if (res.statusCode === 401 || res.statusCode === 403) {
            return reject(new OpnError(`OPNsense refused the API key for ${where} (HTTP ${res.statusCode}). Check the key and the user's privileges.`));
          }
          if (res.statusCode >= 400) {
            const msg = data?.message || data?.errorMessage || '';
            return reject(new OpnError(`OPNsense error ${res.statusCode} on ${where}${msg ? `: ${msg}` : ''}`));
          }
          if (data === null) return reject(new OpnError(`OPNsense returned a non-JSON reply for ${where}`));
          if (data && typeof data === 'object' && data.errorMessage) {
            return reject(new OpnError(`OPNsense: ${data.errorMessage} (${where})`));
          }
          resolve(data);
        });
      });
      req.on('timeout', () => req.destroy(new OpnError(`OPNsense did not answer in time (${where})`, { status: 504 })));
      req.on('error', (err) => {
        if (err instanceof OpnError) return reject(err);
        const e = new OpnError(`Cannot reach OPNsense at ${this.base.host} (${err.code || err.message})`);
        e.retryable = req.reusedSocket && ['ECONNRESET', 'EPIPE'].includes(err.code);
        reject(e);
      });
      if (payload) req.write(payload);
      req.end();
    });
  }

  /** Drop unused keep-alive connections, e.g. after a state reset that may have cut them. */
  closeIdle() {
    for (const s of Object.values(this.agent.freeSockets).flat()) s.destroy();
  }

  get(p, o) {
    return this.request('GET', p, null, o);
  }

  post(p, body = {}, o) {
    return this.request('POST', p, body, o);
  }

  /** add/set/del endpoints answer {result: "saved" | "deleted" | "failed", validations}. */
  async mutate(p, body = {}) {
    const r = await this.post(p, body);
    const ok = r && ['saved', 'deleted', 'ok'].includes(String(r.result).toLowerCase());
    if (!ok) {
      const v = r?.validations && Object.keys(r.validations).length ? r.validations : null;
      const msg = v
        ? Object.entries(v)
            .map(([k, m]) => `${k.split('.').pop()}: ${[].concat(m).join(', ')}`)
            .join('; ')
        : r?.message || `OPNsense rejected the change (${r?.result ?? 'no result'})`;
      throw new OpnError(msg, { status: 400, validations: v });
    }
    return r;
  }
}

/** OPNsense option maps ({key: {value, selected}}) -> array of selected keys. */
export function selected(v) {
  if (Array.isArray(v)) return v.filter((x) => x !== '');
  if (v && typeof v === 'object') {
    return Object.entries(v)
      .filter(([k, o]) => k !== '' && o && typeof o === 'object' && Number(o.selected) === 1)
      .map(([k]) => k);
  }
  if (typeof v === 'string') return v.split(',').map((s) => s.trim()).filter(Boolean);
  return [];
}

/** OPNsense option maps -> [{value, label, group}]. */
export function options(v) {
  if (!v || typeof v !== 'object') return [];
  return Object.entries(v)
    .filter(([k]) => k !== '')
    .map(([k, o]) => ({ value: k, label: o?.value ?? k, group: o?.optgroup || '' }));
}
