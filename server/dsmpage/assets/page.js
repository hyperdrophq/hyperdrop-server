// HyperDrop's page in DSM. Every API call carries DSM's session token as
// X-SYNO-TOKEN, which is how the CGI learns the DSM user behind the request
// (and why another site cannot call it). The token comes from DSM's own
// login.cgi with the session cookie.
'use strict';

const BASE = '/webman/3rdparty/hyperdrop/index.cgi';
const SIGN_IN = 'Sign in to DSM again.';

let token = '';

async function fetchToken() {
  const res = await fetch('/webman/login.cgi', { credentials: 'same-origin', cache: 'no-store' });
  let body = {};
  try { body = await res.json(); } catch (_) { /* not JSON: no session */ }
  token = typeof body.SynoToken === 'string' ? body.SynoToken : '';
  return token;
}

class APIError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

// api(method, path, body) calls BASE + path and answers the decoded JSON,
// or throws an APIError carrying the server's one-sentence error. A 401
// fetches a fresh token and tries once more.
async function api(method, path, body) {
  for (let attempt = 0; attempt < 2; attempt++) {
    if (!token || attempt > 0) {
      await fetchToken().catch(() => { token = ''; });
      if (!token) throw new APIError(401, SIGN_IN);
    }
    const init = { method, credentials: 'same-origin', cache: 'no-store', headers: { 'X-SYNO-TOKEN': token } };
    if (body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(BASE + path, init);
    let data = null;
    try { data = await res.json(); } catch (_) { /* no JSON body */ }
    if (res.status === 401 && attempt === 0) continue;
    if (res.status === 401) throw new APIError(401, SIGN_IN);
    if (!res.ok) {
      const msg = data && typeof data.error === 'string' ? data.error : 'HyperDrop could not answer (' + res.status + ').';
      throw new APIError(res.status, msg);
    }
    return data;
  }
  throw new APIError(401, SIGN_IN);
}

function showError(message) {
  const banner = document.getElementById('banner');
  banner.textContent = message;
  banner.hidden = !message;
}

function selectTab(name) {
  for (const tab of document.querySelectorAll('[role="tab"]')) {
    const on = tab.dataset.panel === name;
    tab.setAttribute('aria-selected', on ? 'true' : 'false');
    tab.tabIndex = on ? 0 : -1;
    document.getElementById('panel-' + tab.dataset.panel).hidden = !on;
  }
}

function setUpTabs() {
  const tabs = Array.from(document.querySelectorAll('[role="tab"]'));
  for (const tab of tabs) {
    tab.addEventListener('click', () => selectTab(tab.dataset.panel));
    tab.addEventListener('keydown', (e) => {
      const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[e.key];
      if (!step) return;
      e.preventDefault();
      const next = tabs[(tabs.indexOf(tab) + step + tabs.length) % tabs.length];
      selectTab(next.dataset.panel);
      next.focus();
    });
  }
}

async function load() {
  const loading = document.getElementById('loading');
  try {
    await api('GET', '/api/state');
    showError('');
  } catch (e) {
    showError(e.message);
  } finally {
    loading.hidden = true;
    const current = document.querySelector('[role="tab"][aria-selected="true"]');
    selectTab(current ? current.dataset.panel : 'settings');
  }
}

document.addEventListener('DOMContentLoaded', () => {
  setUpTabs();
  load();
});
