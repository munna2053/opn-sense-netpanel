import { html, useState, useEffect, useMemo } from '/vendor/preact.js';
import { useStore, toasts, confirmState, clientLabel } from './lib.js';

/* ------------------------------------------------------------------ icons */

const P = {
  devices: '<rect x="2.5" y="4" width="13" height="10" rx="1.5"/><path d="M6 18h6M9 14v4"/><rect x="17.5" y="8" width="4.5" height="12" rx="1"/>',
  shield: '<path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.3-7.5 9.5-4.3-1.2-7.5-4.9-7.5-9.5V6z"/>',
  wall: '<rect x="3" y="4.5" width="18" height="15" rx="1.5"/><path d="M3 9.5h18M3 14.5h18M9 4.5v5M15 4.5v5M6 9.5v5M12 9.5v5M18 9.5v5M9 14.5v5M15 14.5v5"/>',
  tag: '<path d="M3.5 12.2V4.5a1 1 0 011-1h7.7l8.8 8.8a1 1 0 010 1.4l-7.3 7.3a1 1 0 01-1.4 0z"/><circle cx="8" cy="8" r="1.4"/>',
  globe: '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.4 2.6 3.6 5.6 3.6 9s-1.2 6.4-3.6 9c-2.4-2.6-3.6-5.6-3.6-9S9.6 5.6 12 3z"/>',
  search: '<circle cx="11" cy="11" r="6.5"/><path d="M20 20l-4.2-4.2"/>',
  plus: '<path d="M12 5v14M5 12h14"/>',
  edit: '<path d="M4 20h4.5L19 9.5 14.5 5 4 15.5z"/><path d="M12.5 7l4.5 4.5"/>',
  trash: '<path d="M4 7h16M10 3.5h4M6.5 7l.9 12.1a1 1 0 001 .9h7.2a1 1 0 001-.9L17.5 7M10 11v5.5M14 11v5.5"/>',
  x: '<path d="M6 6l12 12M18 6L6 18"/>',
  check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
  chevDown: '<path d="M6 9l6 6 6-6"/>',
  chevUp: '<path d="M6 15l6-6 6 6"/>',
  chevRight: '<path d="M9 6l6 6-6 6"/>',
  down: '<path d="M12 4v15M6 13l6 6 6-6"/>',
  up: '<path d="M12 20V5M6 11l6-6 6 6"/>',
  pause: '<rect x="6.5" y="5" width="3.5" height="14" rx="1"/><rect x="14" y="5" width="3.5" height="14" rx="1"/>',
  refresh: '<path d="M20 12a8 8 0 11-2.3-5.6M20 4.5V9h-4.5"/>',
  logout: '<path d="M14.5 4H19a1 1 0 011 1v14a1 1 0 01-1 1h-4.5M10 16l4-4-4-4M14 12H4"/>',
  alert: '<path d="M12 3.5l9.5 16.5h-19z"/><path d="M12 10v4.5M12 17.5v.01"/>',
  info: '<circle cx="12" cy="12" r="9"/><path d="M12 11v5.5M12 7.5v.01"/>',
  phone: '<rect x="7" y="2.5" width="10" height="19" rx="2.2"/><path d="M11 18.5h2"/>',
  computer: '<rect x="3" y="4.5" width="18" height="11.5" rx="1.5"/><path d="M8 20h8M12 16v4"/>',
  tv: '<rect x="2.5" y="5" width="19" height="12.5" rx="1.5"/><path d="M8 21h8M12 17.5V21"/>',
  chip: '<rect x="6.5" y="6.5" width="11" height="11" rx="2"/><path d="M9.5 2.5v4M14.5 2.5v4M9.5 17.5v4M14.5 17.5v4M2.5 9.5h4M2.5 14.5h4M17.5 9.5h4M17.5 14.5h4"/>',
  unknown: '<circle cx="12" cy="12" r="9"/><path d="M9.6 9.4a2.5 2.5 0 114 2.1c-.9.6-1.6 1.2-1.6 2.4M12 17v.01"/>',
  dots: '<circle cx="12" cy="5.5" r="1.3" fill="currentColor" stroke="none"/><circle cx="12" cy="12" r="1.3" fill="currentColor" stroke="none"/><circle cx="12" cy="18.5" r="1.3" fill="currentColor" stroke="none"/>',
  plug: '<path d="M9 3v5M15 3v5M6.5 8h11v3.5a5.5 5.5 0 01-11 0zM12 17v4"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
  lock: '<rect x="5" y="10.5" width="14" height="10" rx="2"/><path d="M8 10.5V7.5a4 4 0 018 0v3"/>',
  pin: '<path d="M12 21s-6.5-5.6-6.5-11a6.5 6.5 0 0113 0c0 5.4-6.5 11-6.5 11z"/><circle cx="12" cy="10" r="2.3"/>',
  arrowUp: '<path d="M12 19V5M6 11l6-6 6 6"/>',
  arrowDown: '<path d="M12 5v14M6 13l6 6 6-6"/>',
  list: '<path d="M8.5 6h12M8.5 12h12M8.5 18h12M4 6h.01M4 12h.01M4 18h.01"/>',
  wrench: '<path d="M14.7 6.3a4 4 0 005 5L21 13l-8 8-3-3 8-8-1.3-1.3a4 4 0 01-5-5L14.7 6.3z" transform="translate(-3 -1)"/>',
};

export function Icon({ name, size = 18, class: cls = '' }) {
  return html`<svg
    class=${`icon ${cls}`}
    width=${size}
    height=${size}
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    stroke-width="1.8"
    stroke-linecap="round"
    stroke-linejoin="round"
    aria-hidden="true"
    dangerouslySetInnerHTML=${{ __html: P[name] || '' }}
  ></svg>`;
}

export function Logo({ size = 30 }) {
  return html`<span class="logo" style=${{ width: `${size}px`, height: `${size}px` }}>
    <svg width=${size * 0.62} height=${size * 0.62} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round" aria-hidden="true">
      <path d="M12 3l7.5 3v5.5c0 4.6-3.2 8.3-7.5 9.5-4.3-1.2-7.5-4.9-7.5-9.5V6z" />
      <circle cx="12" cy="11.5" r="2.2" fill="currentColor" stroke="none" />
    </svg>
  </span>`;
}

const KIND_ICON = { phone: 'phone', computer: 'computer', tv: 'tv', device: 'chip', unknown: 'unknown' };
export const KindIcon = ({ kind, size = 18 }) => html`<${Icon} name=${KIND_ICON[kind] || 'unknown'} size=${size} />`;

export const StatusDot = ({ status }) => html`<span class=${`dot dot-${status}`} title=${status}></span>`;

/* ---------------------------------------------------------------- basics */

export function Button({ variant = 'secondary', size, icon, loading, children, class: cls = '', type = 'button', ...rest }) {
  return html`<button
    ...${rest}
    type=${type}
    class=${`btn btn-${variant} ${size ? `btn-${size}` : ''} ${cls}`}
    disabled=${rest.disabled || loading}
  >
    ${loading ? html`<span class="spin"></span>` : icon ? html`<${Icon} name=${icon} size=${16} />` : null}
    ${children !== undefined && children !== null && children !== '' ? html`<span>${children}</span>` : null}
  </button>`;
}

export function IconButton({ icon, label, size = 18, class: cls = '', ...rest }) {
  return html`<button type="button" class=${`icon-btn ${cls}`} aria-label=${label} title=${label} ...${rest}>
    <${Icon} name=${icon} size=${size} />
  </button>`;
}

export const Badge = ({ tone = '', icon, children, title }) =>
  html`<span class=${`badge ${tone ? `badge-${tone}` : ''}`} title=${title}>${icon ? html`<${Icon} name=${icon} size=${13} />` : null}${children}</span>`;

export function Toggle({ checked, onChange, disabled, busy, label }) {
  return html`<button
    type="button"
    role="switch"
    aria-checked=${!!checked}
    aria-label=${label}
    title=${label}
    class=${`switch ${checked ? 'on' : ''} ${busy ? 'busy' : ''}`}
    disabled=${disabled || busy}
    onClick=${(e) => {
      e.stopPropagation();
      onChange(!checked);
    }}
  >
    <span class="knob"></span>
  </button>`;
}

export const Spinner = () => html`<div class="spinner"><span class="spin"></span></div>`;

export const Empty = ({ icon = 'info', title, children }) =>
  html`<div class="empty"><${Icon} name=${icon} size=${28} /><h3>${title}</h3>${children ? html`<div>${children}</div>` : null}</div>`;

export function Field({ label, hint, error, children, block = false, class: cls = '' }) {
  const inner = html`<span class="field-label">${label}</span>${children}${hint ? html`<span class="field-hint">${hint}</span>` : null}${error ? html`<span class="field-error">${error}</span>` : null}`;
  return block ? html`<div class=${`field ${cls}`}>${inner}</div>` : html`<label class=${`field ${cls}`}>${inner}</label>`;
}

export function Segmented({ options, value, onChange, label }) {
  return html`<div class="seg" role="radiogroup" aria-label=${label}>
    ${options.map(
      (o) => html`<button type="button" role="radio" aria-checked=${o.value === value} class=${o.value === value ? 'active' : ''} onClick=${() => onChange(o.value)} key=${o.value}>
        ${o.label}${o.count !== undefined ? html`<span class="seg-count">${o.count}</span>` : null}
      </button>`,
    )}
  </div>`;
}

export const SearchInput = ({ value, onInput, placeholder = 'Search' }) =>
  html`<div class="search"><${Icon} name="search" size=${16} /><input class="input" type="search" placeholder=${placeholder} value=${value} onInput=${(e) => onInput(e.target.value)} /></div>`;

/* --------------------------------------------------------------- overlays */

let openOverlays = 0;
function useOverlay(onClose) {
  useEffect(() => {
    openOverlays++;
    document.body.classList.add('noscroll');
    const onKey = (e) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        onClose?.();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => {
      window.removeEventListener('keydown', onKey);
      if (--openOverlays === 0) document.body.classList.remove('noscroll');
    };
  }, [onClose]);
}

export function Modal({ title, onClose, children, footer, size = 'md' }) {
  useOverlay(onClose);
  return html`<div class="overlay" onMouseDown=${(e) => e.target === e.currentTarget && onClose?.()}>
    <div class=${`modal modal-${size}`} role="dialog" aria-modal="true" aria-label=${title}>
      <header class="modal-head">
        <h2>${title}</h2>
        <${IconButton} icon="x" label="Close" onClick=${onClose} />
      </header>
      <div class="modal-body">${children}</div>
      ${footer ? html`<footer class="modal-foot">${footer}</footer>` : null}
    </div>
  </div>`;
}

export function Drawer({ onClose, children, label }) {
  useOverlay(onClose);
  return html`<div class="overlay right" onMouseDown=${(e) => e.target === e.currentTarget && onClose?.()}>
    <aside class="drawer" role="dialog" aria-modal="true" aria-label=${label}>${children}</aside>
  </div>`;
}

export function Toasts() {
  const t = useStore(toasts);
  return html`<div class="toasts" role="status" aria-live="polite">
    ${t.map((x) => html`<div class=${`toast toast-${x.tone}`} key=${x.id}>${x.message}</div>`)}
  </div>`;
}

export function ConfirmHost() {
  const c = useStore(confirmState);
  if (!c) return null;
  const done = (v) => {
    confirmState.set(null);
    c.resolve(v);
  };
  return html`<${Modal}
    title=${c.title}
    size="sm"
    onClose=${() => done(false)}
    footer=${html`<${Button} onClick=${() => done(false)}>Cancel<//><${Button} variant=${c.danger ? 'dangerSolid' : 'primary'} onClick=${() => done(true)}>${c.confirm || 'OK'}<//>`}
  >
    <p class="sub">${c.message}</p>
  <//>`;
}

/* ----------------------------------------------------------- form widgets */

export function ChipsInput({ values, onChange, placeholder, normalize = (s) => s.trim() || null, mono = false }) {
  const [text, setText] = useState('');
  const [err, setErr] = useState('');
  function commit(raw) {
    const parts = String(raw).split(/[\s,;]+/).map((s) => s.trim()).filter(Boolean);
    if (!parts.length) return;
    const bad = [];
    const next = [...values];
    for (const p of parts) {
      const n = normalize(p);
      if (!n) bad.push(p);
      else if (!next.includes(n)) next.push(n);
    }
    onChange(next);
    setText(bad.join(' '));
    setErr(bad.length ? `Not valid: ${bad.join(', ')}` : '');
  }
  return html`<div class="chips-input">
    <div class="chips">
      ${values.map(
        (v) => html`<span class=${`chip ${mono ? 'mono' : ''}`} key=${v}>
          ${v}<button type="button" aria-label=${`Remove ${v}`} onClick=${() => onChange(values.filter((x) => x !== v))}>×</button>
        </span>`,
      )}
      <input
        value=${text}
        placeholder=${values.length ? 'Add more…' : placeholder}
        onInput=${(e) => {
          setText(e.target.value);
          setErr('');
        }}
        onKeyDown=${(e) => {
          if (e.key === 'Enter' || e.key === ',' || e.key === ' ') {
            e.preventDefault();
            commit(text);
          } else if (e.key === 'Backspace' && !text && values.length) {
            onChange(values.slice(0, -1));
          }
        }}
        onBlur=${() => text && commit(text)}
        onPaste=${(e) => {
          const t = e.clipboardData.getData('text');
          if (/[\s,;]/.test(t.trim())) {
            e.preventDefault();
            commit(`${text} ${t}`);
          }
        }}
      />
    </div>
    ${err ? html`<div class="field-error">${err}</div>` : null}
  </div>`;
}

export function DevicePicker({ clients, selected, onChange, filter }) {
  const [q, setQ] = useState('');
  // Devices chosen when the picker opened stay on top; the order doesn't jump while you click.
  const [initial] = useState(() => new Set(selected));
  const list = useMemo(() => {
    const needle = q.trim().toLowerCase();
    const rank = (c) => (initial.has(c.mac) ? 0 : c.name || c.hostname ? 1 : 2);
    return clients
      .filter((c) => !filter || filter(c))
      .filter((c) => !needle || `${clientLabel(c)} ${c.ip} ${c.mac} ${c.hostname}`.toLowerCase().includes(needle))
      .sort((a, b) => rank(a) - rank(b) || clientLabel(a).localeCompare(clientLabel(b), undefined, { numeric: true }));
  }, [clients, q, filter, initial]);
  const toggle = (mac) => onChange(selected.includes(mac) ? selected.filter((m) => m !== mac) : [...selected, mac]);
  return html`<div class="picker">
    <div class="picker-search"><${Icon} name="search" size=${16} /><input placeholder="Search devices" value=${q} onInput=${(e) => setQ(e.target.value)} /></div>
    <div class="picker-list">
      ${list.length
        ? list.map(
            (c) => html`<label class=${`picker-item ${selected.includes(c.mac) ? 'on' : ''}`} key=${c.mac}>
              <input type="checkbox" checked=${selected.includes(c.mac)} onChange=${() => toggle(c.mac)} />
              <${StatusDot} status=${c.status} />
              <span class="picker-name">${clientLabel(c)}</span>
              <span class="mono muted">${c.ip || c.mac}</span>
            </label>`,
          )
        : html`<div class="picker-item muted">No devices match</div>`}
    </div>
    <div class="picker-foot">${selected.length} selected</div>
  </div>`;
}
