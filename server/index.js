import express from 'express';
import path from 'node:path';
import { config, validateConfig, ROOT } from './config.js';
import { OPNsense } from './opnsense.js';
import { Store } from './store.js';
import { createAuth } from './auth.js';
import { createPoller } from './poller.js';
import { createActions } from './actions.js';
import { apiRouter } from './routes.js';

const problems = validateConfig();
if (problems.length) {
  for (const p of problems) console.error(`config: ${p}`);
  console.error('NetPanel cannot start. See .env.example.');
  process.exit(1);
}

const opn = new OPNsense(config.opnsense);
const store = new Store(config.dataDir);
const auth = createAuth({ config, store });
const poller = createPoller({ opn, config, store });
const actions = createActions({ opn, config, store, poller });

const app = express();
app.disable('x-powered-by');
if (config.trustProxy) app.set('trust proxy', true);

app.use((req, res, next) => {
  res.set({
    'X-Content-Type-Options': 'nosniff',
    'X-Frame-Options': 'DENY',
    'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy':
      "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  });
  next();
});

app.get('/healthz', (req, res) => res.status(poller.healthy() ? 200 : 503).json({ ok: poller.healthy() }));

app.use('/api', express.json({ limit: '256kb' }));
app.use('/api', (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  next();
});
app.post('/api/auth/login', auth.login);
app.get('/api/auth/status', (req, res) => res.json({ authenticated: !!auth.session(req) }));
app.post('/api/auth/logout', auth.logout);
app.use('/api', auth.requireAuth, (req, res, next) => {
  poller.touch();
  next();
});
app.post('/api/auth/logout-all', auth.logoutAll);
app.use('/api', apiRouter(actions));
app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));

app.get('/vendor/preact.js', (req, res) => {
  res.set('Cache-Control', 'public, max-age=86400');
  res.sendFile(path.join(ROOT, 'node_modules/htm/preact/standalone.module.js'));
});
app.use(express.static(path.join(ROOT, 'public'), { index: 'index.html', setHeaders: (res) => res.set('Cache-Control', 'no-cache') }));

// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error(`[${req.method} ${req.path}]`, err.message);
  res.status(status).json({ error: status >= 500 && !err.status ? 'Server error' : err.message, validations: err.validations || undefined });
});

const server = app.listen(config.port, config.host, () => {
  console.log(`NetPanel on http://${config.host}:${config.port}  ->  OPNsense ${config.opnsense.url}`);
});
poller.start().catch((e) => console.error('poller:', e.message));

const shutdown = () => {
  store.flush();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
};
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
