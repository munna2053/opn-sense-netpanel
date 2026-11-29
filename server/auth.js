import crypto from 'node:crypto';

const COOKIE = 'np_session';
const MAX_FAILS = 5;
const LOCK_MS = 15 * 60_000;

/**
 * One shared app password. A successful login sets a signed, HttpOnly cookie that
 * lasts SESSION_DAYS (default a year), so each device signs in once.
 */
export function createAuth({ config, store }) {
  const salt = crypto.randomBytes(16);
  const pwHash = crypto.scryptSync(config.appPassword, salt, 32);
  const secret = config.sessionSecret || store.secret();
  const maxAgeMs = config.sessionDays * 86_400_000;
  const failures = new Map(); // ip -> { n, until }

  setInterval(() => {
    const now = Date.now();
    for (const [ip, f] of failures) if (f.until < now) failures.delete(ip);
  }, LOCK_MS).unref();

  const sign = (s) => crypto.createHmac('sha256', secret).update(s).digest('base64url');

  function issue() {
    const payload = `${Date.now() + maxAgeMs}.${store.data.sessionGeneration}.${crypto.randomBytes(6).toString('base64url')}`;
    return `${payload}.${sign(payload)}`;
  }

  function verify(token) {
    if (!token) return null;
    const i = token.lastIndexOf('.');
    if (i < 0) return null;
    const payload = token.slice(0, i);
    const sig = Buffer.from(token.slice(i + 1));
    const good = Buffer.from(sign(payload));
    if (sig.length !== good.length || !crypto.timingSafeEqual(sig, good)) return null;
    const [exp, gen] = payload.split('.');
    if (!(Number(exp) > Date.now()) || Number(gen) !== store.data.sessionGeneration) return null;
    return { exp: Number(exp) };
  }

  function cookies(req) {
    const out = {};
    for (const part of (req.headers.cookie || '').split(';')) {
      const i = part.indexOf('=');
      if (i > 0) {
        try {
          out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
        } catch {
          /* ignore malformed */
        }
      }
    }
    return out;
  }

  function setCookie(req, res, value, ageMs) {
    const secure = config.cookieSecure === 'true' || (config.cookieSecure === 'auto' && req.secure);
    res.append(
      'Set-Cookie',
      `${COOKIE}=${value}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${Math.floor(ageMs / 1000)}${secure ? '; Secure' : ''}`,
    );
  }

  const session = (req) => verify(cookies(req)[COOKIE]);

  function checkPassword(pw) {
    const h = crypto.scryptSync(String(pw ?? ''), salt, 32);
    return crypto.timingSafeEqual(h, pwHash);
  }

  function login(req, res) {
    const ip = req.ip;
    const now = Date.now();
    const f = failures.get(ip);
    if (f && f.until > now && f.n >= MAX_FAILS) {
      const mins = Math.ceil((f.until - now) / 60_000);
      return res.status(429).json({ error: `Too many wrong passwords. Try again in ${mins} min.` });
    }
    if (!checkPassword(req.body?.password)) {
      const n = (f && f.until > now ? f.n : 0) + 1;
      failures.set(ip, { n, until: now + LOCK_MS });
      console.warn(`auth: wrong password from ${ip} (${n}/${MAX_FAILS})`);
      setTimeout(() => res.status(401).json({ error: 'Wrong password' }), 700);
      return;
    }
    failures.delete(ip);
    setCookie(req, res, issue(), maxAgeMs);
    console.log(`auth: signed in from ${ip}`);
    res.json({ ok: true });
  }

  function logout(req, res) {
    setCookie(req, res, '', 0);
    res.json({ ok: true });
  }

  function logoutAll(req, res) {
    store.data.sessionGeneration += 1;
    store.saveNow();
    setCookie(req, res, issue(), maxAgeMs); // keep this device signed in
    console.log(`auth: all other sessions revoked from ${req.ip}`);
    res.json({ ok: true });
  }

  function requireAuth(req, res, next) {
    const s = session(req);
    if (!s) return res.status(401).json({ error: 'Not signed in' });
    // CSRF guard: browsers cannot add custom headers cross-site without CORS approval.
    if (req.method !== 'GET' && req.get('x-netpanel') !== '1') {
      return res.status(403).json({ error: 'Missing X-NetPanel header' });
    }
    if (s.exp - Date.now() < maxAgeMs / 2) setCookie(req, res, issue(), maxAgeMs); // sliding renewal
    next();
  }

  return { login, logout, logoutAll, requireAuth, session };
}
