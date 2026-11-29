import { html, useState } from '/vendor/preact.js';
import { api, authState } from '../lib.js';
import { Button, Logo } from '../ui.js';

export function LoginView() {
  const [pw, setPw] = useState('');
  const [err, setErr] = useState('');
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    if (!pw) return;
    setBusy(true);
    setErr('');
    try {
      await api('/auth/login', { method: 'POST', body: { password: pw } });
      authState.set('in');
    } catch (x) {
      setErr(x.message);
      setBusy(false);
    }
  }

  return html`<div class="login">
    <form class="login-card" onSubmit=${submit}>
      <${Logo} size=${42} />
      <div>
        <h1>NetPanel</h1>
        <p class="sub" style="margin-top:4px">Sign in once on this device and it stays signed in for a year.</p>
      </div>
      <label class="field">
        <span class="field-label">Password</span>
        <input type="password" autocomplete="current-password" autofocus value=${pw} onInput=${(e) => setPw(e.target.value)} />
      </label>
      ${err ? html`<div class="form-error" role="alert">${err}</div>` : null}
      <${Button} variant="primary" type="submit" loading=${busy} class="w-full">Sign in<//>
    </form>
  </div>`;
}
