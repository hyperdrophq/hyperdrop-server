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

// el(tag, className, text) builds an element; text goes in as textContent.
function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function row(...children) {
  const r = el('div', 'row');
  r.append(...children);
  return r;
}

function field(label, value, small) {
  const input = el('input', small ? 'in sm' : 'in');
  input.value = value;
  const id = 'f-' + label.toLowerCase().replace(/[^a-z]+/g, '-');
  input.id = id;
  const k = el('label', 'k', label);
  k.htmlFor = id;
  return { input, row: row(k, input) };
}

// link(text, href) opens only an https address.
function link(text, href) {
  const a = el('a', '', text);
  if (/^https:\/\//.test(href)) a.href = href;
  a.target = '_blank';
  a.rel = 'noopener noreferrer';
  return a;
}

function messageNode(m, proxyInput) {
  const red = m.code !== 'not-reachable' && m.code !== 'address-pending' && m.code !== 'files-missing';
  const box = el('div', 'msg ' + (red ? 'red' : 'amber'));
  box.append(el('span', 'dot ' + (red ? 'bad' : 'warn')), ' ', m.text, ' ');
  if (m.action && m.action.fill !== undefined && m.action.fill !== '') {
    const b = el('button', 'btn', m.action.label);
    b.type = 'button';
    b.addEventListener('click', () => { proxyInput.value = m.action.fill; proxyInput.focus(); });
    box.append(b, ' ');
  } else if (m.action && m.action.url) {
    box.append(link(m.action.label, m.action.url), ' ');
  }
  if (m.link) box.append(link('Help', m.link));
  return box;
}

function addressText(a) {
  if (a.kind === 'free') return a.value + '.hyperdrop.link';
  return a.value;
}

// renderSettings draws the Settings tab from GET /api/state.
function renderSettings(state) {
  const panel = document.getElementById('panel-settings');
  panel.replaceChildren();

  panel.append(el('h4', '', 'Server'));
  const run = row(el('span', 'dot ' + (state.running ? 'ok' : 'bad')), el('b', '', state.running ? 'Running' : 'Stopped'));
  if (state.version) run.append(' version ' + state.version);
  panel.append(run);

  const proxy = field('Proxy address', state.proxy);
  proxy.input.placeholder = 'empty: no proxy';
  for (const m of state.messages) panel.append(messageNode(m, proxy.input));

  panel.append(el('h4', '', 'Address'));
  if (state.address.kind) {
    const kind = state.address.kind === 'free' ? 'Free HyperDrop address' : 'My own domain';
    panel.append(row(el('span', '', kind + ': '), el('b', '', addressText(state.address))));
  } else {
    panel.append(row(el('span', '', 'No address set')));
  }

  panel.append(el('h4', '', 'Ports on this NAS'));
  panel.append(field('HTTPS port', state.httpsPort ? String(state.httpsPort) : '', true).row);
  panel.append(field('HTTP port', state.httpPort ? String(state.httpPort) : '', true).row);

  panel.append(el('h4', '', 'Proxy'));
  panel.append(proxy.row);

  const log = el('pre', 'log', state.log || 'The log is empty.');
  log.hidden = true;
  const open = el('button', 'btn', 'Open log');
  open.type = 'button';
  open.addEventListener('click', () => {
    log.hidden = !log.hidden;
    open.textContent = log.hidden ? 'Open log' : 'Hide log';
  });
  panel.append(row(open), log);
}

async function load() {
  const loading = document.getElementById('loading');
  try {
    renderSettings(await api('GET', '/api/state'));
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
