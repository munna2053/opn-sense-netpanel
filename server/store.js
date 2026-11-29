import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

/**
 * Small JSON store for things OPNsense does not keep: friendly device names,
 * first/last seen times, and the session generation (for "sign out everywhere").
 */
export class Store {
  constructor(dir) {
    this.dir = dir;
    fs.mkdirSync(dir, { recursive: true });
    this.file = path.join(dir, 'store.json');
    this.data = { devices: {}, sessionGeneration: 1 };
    try {
      Object.assign(this.data, JSON.parse(fs.readFileSync(this.file, 'utf8')));
    } catch (e) {
      if (e.code !== 'ENOENT') console.warn(`store: could not read ${this.file}, starting fresh (${e.message})`);
    }
    this.dirty = false;
    // Background bookkeeping (last seen etc.) is flushed at most once a minute.
    this.timer = setInterval(() => this.dirty && this.flush(), 60_000);
    this.timer.unref();
  }

  device(mac) {
    return (this.data.devices[mac] ||= {});
  }

  markDirty() {
    this.dirty = true;
  }

  saveNow() {
    this.flush();
  }

  flush() {
    const tmp = `${this.file}.tmp`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(this.data, null, 1));
      fs.renameSync(tmp, this.file);
      this.dirty = false;
    } catch (e) {
      console.error(`store: write failed (${e.message})`);
    }
  }

  /** Persistent random secret for signing session cookies. */
  secret() {
    const f = path.join(this.dir, 'session.key');
    try {
      const s = fs.readFileSync(f, 'utf8').trim();
      if (s.length >= 32) return s;
    } catch {
      /* create below */
    }
    const s = crypto.randomBytes(32).toString('hex');
    fs.writeFileSync(f, s, { mode: 0o600 });
    return s;
  }
}
