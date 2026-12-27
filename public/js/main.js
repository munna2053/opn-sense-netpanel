import { html, render, useState, useEffect } from '/vendor/preact.js';
import { api, authState, live, useStore, startLive, stopLive, fmtRate, confirmDialog, toast } from './lib.js';
import { Icon, Logo, Toasts, ConfirmHost, Spinner } from './ui.js';
import { LoginView } from './views/login.js';
import { ClientsView } from './views/clients.js';
import { BlockingView } from './views/blocking.js';
import { AccessView } from './views/access.js';
import { FirewallView } from './views/firewall.js';
import { AliasesView } from './views/aliases.js';
import { DnsView } from './views/dns.js';

const ROUTES = [
  { id: 'clients', label: 'Clients', icon: 'devices', view: ClientsView },
  { id: 'blocking', label: 'Blocking', icon: 'shield', view: BlockingView },
  { id: 'access', label: 'Access', icon: 'lock', view: AccessView },
  { id: 'firewall', label: 'Firewall', icon: 'wall', view: FirewallView },
  { id: 'aliases', label: 'Aliases', icon: 'tag', view: AliasesView },
  { id: 'dns', label: 'DNS', icon: 'globe', view: DnsView },
];

const routeId = () => {
  const id = location.hash.replace(/^#\/?/, '').split(/[/?]/)[0];
  return ROUTES.some((r) => r.id === id) ? id : 'clients';
};

function useRoute() {
  const [r, setR] = useState(routeId());
  useEffect(() => {
    const f = () => setR(routeId());
    window.addEventListener('hashchange', f);
    return () => window.removeEventListener('hashchange', f);
  }, []);
  return r;
}

function StatusBar() {
  const L = useStore(live);
  const [, force] = useState(0);
  useEffect(() => {
    const t = setInterval(() => force((x) => x + 1), 5000);
    return () => clearInterval(t);
  }, []);
  const o = L.overview;
  const gw = o?.gateways?.[0];
  const up = gw && /online|none/i.test(gw.status);
  const stale = !!L.error || (L.at && Date.now() - L.at > 15000);
  const tone = stale ? 'pill-bad' : up ? 'pill-ok' : 'pill-warn';
  const text = stale ? 'Disconnected' : up ? 'Online' : gw?.status || 'Connecting';
  return html`<div class="status">
    ${o?.wan
      ? html`<span class="rates">
          <span title="Internet download right now"><${Icon} name="down" size=${14} />${fmtRate(o.wan.rx)}</span>
          <span title="Internet upload right now"><${Icon} name="up" size=${14} />${fmtRate(o.wan.tx)}</span>
        </span>`
      : null}
    <span class=${`pill ${tone}`} title=${L.error || (gw ? `${gw.name}: ${gw.status}` : '')}>
      <span class=${`dot ${stale ? 'dot-offline' : 'dot-online'}`}></span><span class="pill-text">${text}</span>
    </span>
  </div>`;
}

function Menu() {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    if (!open) return undefined;
    const close = () => setOpen(false);
    const t = setTimeout(() => window.addEventListener('click', close), 0);
    return () => {
      clearTimeout(t);
      window.removeEventListener('click', close);
    };
  }, [open]);
  const logout = async () => {
    await api('/auth/logout', { method: 'POST' }).catch(() => {});
    authState.set('out');
  };
  const logoutOthers = async () => {
    const ok = await confirmDialog({
      title: 'Sign out other devices?',
      message: 'Every other phone or computer signed in to NetPanel will need the password again. This device stays signed in.',
      confirm: 'Sign out others',
      danger: true,
    });
    if (!ok) return;
    try {
      await api('/auth/logout-all', { method: 'POST' });
      toast('Other devices were signed out');
    } catch (e) {
      toast(e.message, 'bad');
    }
  };
  return html`<div class="menu">
    <button class="icon-btn" aria-label="Menu" aria-expanded=${open} onClick=${(e) => {
      e.stopPropagation();
      setOpen(!open);
    }}><${Icon} name="dots" /></button>
    ${open
      ? html`<div class="menu-pop" role="menu">
          <button role="menuitem" onClick=${logoutOthers}><${Icon} name="lock" size=${16} />Sign out other devices</button>
          <button role="menuitem" onClick=${logout}><${Icon} name="logout" size=${16} />Sign out</button>
        </div>`
      : null}
  </div>`;
}

function ErrorBanner() {
  const L = useStore(live);
  const errs = Object.values(L.overview?.errors || {});
  if (!L.error && !errs.length) return null;
  return html`<div class="banner banner-bad top-banner" role="alert">
    <${Icon} name="alert" />
    <div class="banner-body">
      <b>${L.error ? 'Lost contact with the NetPanel server' : 'Problem talking to OPNsense'}</b>
      <span class="sub">${L.error || errs[0]}</span>
    </div>
  </div>`;
}

function Shell() {
  const route = useRoute();
  const r = ROUTES.find((x) => x.id === route);
  useEffect(() => {
    document.title = `${r.label} · NetPanel`;
  }, [route]);
  const View = r.view;
  return html`<div class="app">
    <header class="topbar">
      <a class="brand" href="#/clients"><${Logo} /><span>NetPanel</span></a>
      <nav class="nav" aria-label="Sections">
        ${ROUTES.map(
          (x) => html`<a href=${`#/${x.id}`} class=${x.id === route ? 'active' : ''} aria-current=${x.id === route ? 'page' : undefined} key=${x.id}>
            <${Icon} name=${x.icon} /><span>${x.label}</span>
          </a>`,
        )}
      </nav>
      <div class="topbar-right"><${StatusBar} /><${Menu} /></div>
    </header>
    <${ErrorBanner} />
    <main class="main"><${View} key=${route} /></main>
    <${Toasts} />
    <${ConfirmHost} />
  </div>`;
}

function App() {
  const auth = useStore(authState);
  useEffect(() => {
    api('/auth/status')
      .then((r) => authState.set(r.authenticated ? 'in' : 'out'))
      .catch(() => authState.set('out'));
  }, []);
  useEffect(() => {
    if (auth !== 'in') return undefined;
    startLive();
    return () => stopLive();
  }, [auth]);
  if (auth === 'unknown') return html`<div class="boot"><${Spinner} /></div>`;
  if (auth === 'out') return html`<${LoginView} /><${Toasts} />`;
  return html`<${Shell} />`;
}

render(html`<${App} />`, document.getElementById('app'));
