'use strict';
// Everything shown here goes through text nodes and properties, never markup,
// because names, URLs and reasons can come from an agent.

const $ = (id) => document.getElementById(id);
let params = new URLSearchParams(location.hash.slice(1));
let key = params.get('k') || '';
let admin = '';       // kept in memory only, so closing the tab signs out
let state = null;
let tab = 'home';
let timer = 0;

function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else if (k === 'class') e.className = v;
    else if (k in e && k !== 'list') e[k] = v;
    else e.setAttribute(k, v === true ? '' : v);
  }
  add(e, kids);
  return e;
}
function add(e, kids) {
  for (const k of kids.flat(9)) if (k !== null && k !== undefined && k !== false) e.append(k);
  return e;
}
function show(narrow, ...kids) {
  clearTimeout(timer);
  $('main').className = narrow ? 'narrow' : '';
  $('main').replaceChildren();
  add($('main'), kids);
}
function toast(msg) {
  $('toast').textContent = msg;
  $('toast').classList.add('on');
  setTimeout(() => $('toast').classList.remove('on'), 2600);
}

async function api(method, path, body) {
  let r;
  try {
    r = await fetch('/api/' + path, {
      method, cache: 'no-store',
      headers: { 'Content-Type': 'application/json', 'X-Vault4ai-Token': key, 'X-Vault4ai-Admin': admin },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
  } catch {
    throw Object.assign(new Error('Vault4AI is not running. Start it with: vault4ai ui'), { status: 0 });
  }
  const out = await r.json().catch(() => ({}));
  if (!r.ok) throw Object.assign(new Error(out.error || 'Something went wrong (' + r.status + ').'), { status: r.status });
  return out;
}

// adminApi signs in first when needed, then makes the call.
async function adminApi(method, path, body) {
  if (!admin) await signIn();
  try {
    return await api(method, path, body);
  } catch (e) {
    if (e.status !== 401) throw e;
    admin = '';
    await signIn();
    return api(method, path, body);
  }
}

// form builds a form that shows errors and blocks double submits.
function form(props, submit, ...kids) {
  const err = h('div', { class: 'error', role: 'alert', hidden: true });
  const f = h('form', {
    ...props,
    onsubmit: async (ev) => {
      ev.preventDefault();
      const buttons = [...f.querySelectorAll('button')];
      buttons.forEach((b) => { b.disabled = true; });
      err.hidden = true;
      try {
        await submit(f, ev.submitter);
      } catch (e) {
        err.textContent = e.message;
        err.hidden = false;
        const c = f.querySelector('.code-input');
        if (c) { c.value = ''; c.focus(); }
      } finally {
        buttons.forEach((b) => { b.disabled = false; });
      }
    },
  }, err, ...kids);
  return f;
}
let n = 0;
function field(label, input, hint) {
  if (!input.id) input.id = 'i' + (++n);
  return h('div', { class: 'group' }, h('label', { htmlFor: input.id }, label), input, hint && h('div', { class: 'hint' }, hint));
}
const codeInput = (extra) => h('input', { name: 'code', class: 'code-input', inputMode: 'numeric', autocomplete: 'one-time-code', required: true, maxLength: 7, placeholder: '000000', ...extra });
const passInput = (extra) => h('input', { name: 'pass', type: 'password', autocomplete: 'current-password', required: true, ...extra });
const tag = (level, text) => h('span', { class: 'tag ' + level }, text || levelName(level));
const levelName = (l) => ({ read: 'Read', write: 'Write', full: 'Full', reveal: 'Show secret', deny: 'Blocked' }[l] || l);

function duration(m) {
  if (m % 1440 === 0) return m === 1440 ? '24 hours' : m / 1440 + ' days';
  if (m % 60 === 0) return m === 60 ? '1 hour' : m / 60 + ' hours';
  return m + ' minutes';
}
function select(options, value, onchange, extra) {
  const s = h('select', { ...extra, onchange: onchange && (() => onchange(s.value)) },
    options.map(([v, t]) => h('option', { value: v }, t)));
  s.value = String(value);
  return s;
}
const ttls = [5, 15, 30, 60, 240, 480, 720, 1440, 4320, 10080, 43200, 129600];
function ttlSelect(value, max, onchange, extra) {
  const all = [...new Set([...ttls, value])].filter((t) => t <= max).sort((a, b) => a - b);
  return select(all.map((t) => [t, duration(t)]), value, (v) => onchange && onchange(Number(v)), extra);
}
const time = (t) => new Date(t).toLocaleString([], { weekday: 'short', hour: '2-digit', minute: '2-digit' });

// --- frame ---

function header() {
  const bar = h('div', { class: 'bar' }, h('div', { class: 'brand' }, h('img', { src: 'icon.svg', alt: '' }), 'Vault4AI'));
  if (state && state.initialized && !state.locked) {
    const tabs = [['home', 'Credentials'], ['log', 'Activity'], ['devices', 'Devices'], ['settings', 'Settings']];
    add(bar, [
      h('nav', {}, tabs.map(([id, name]) => h('button', { type: 'button', 'aria-current': tab === id && 'page', onclick: () => go(id) }, name))),
      h('button', { type: 'button', class: 'slim', onclick: async () => { await api('POST', 'lock', {}); admin = ''; start(); } }, 'Lock now')]);
  }
  $('top').replaceChildren(bar);
}

function dropParams(...names) {
  names.forEach((x) => params.delete(x));
  history.replaceState(null, '', '#' + params);
}

function go(id) {
  tab = id;
  dropParams('r', 'new', 'hosts', 'fields', 'why');
  header();
  ({ home, log: activity, devices, settings }[id])().catch(problem);
}
function problem(e) {
  if (e.message === 'cancelled') { tab = 'home'; header(); home().catch(() => {}); return; }
  show(true, h('h1', {}, 'This didn’t work'), h('p', { class: 'error' }, e.message), h('button', { type: 'button', onclick: start }, 'Try again'));
}

async function start() {
  try {
    state = await api('GET', 'state');
    header();
    if (!state.initialized) return setup();
    if (params.get('r')) return await request(params.get('r'));
    if (state.locked) return unlock();
    if (params.get('new')) return await edit(null);
    go(tab);
  } catch (e) { problem(e); }
}
window.addEventListener('hashchange', () => {
  params = new URLSearchParams(location.hash.slice(1));
  key = params.get('k') || key;
  start();
});

// --- setup ---

function setup() {
  show(true,
    h('h1', {}, 'Create your vault'),
    h('p', { class: 'dim' }, 'First choose a passphrase, then connect an authenticator app on your phone.'),
    form({ class: 'panel' }, async (f) => {
      if (f.pass.value !== f.pass2.value) throw new Error('The two passphrases differ.');
      enrol(await api('POST', 'setup/start', { passphrase: f.pass.value }), 'setup/finish', api);
    },
      field('Passphrase', passInput({ autocomplete: 'new-password', minLength: 12, autofocus: true }), 'At least 12 characters. Four or five random words work well. It encrypts the vault and can’t be recovered.'),
      field('Passphrase again', passInput({ name: 'pass2', autocomplete: 'new-password' })),
      h('button', { class: 'main' }, 'Continue')));
}

function enrol(e, path, call) {
  show(true,
    h('h1', {}, 'Scan this with your authenticator app'),
    h('p', { class: 'dim' }, 'Google Authenticator, Microsoft Authenticator, 1Password, Aegis and similar apps all work.'),
    form({ class: 'panel' }, async (f) => {
      const out = await call('POST', path, { code: f.code.value });
      if (out.admin) admin = out.admin;
      recovery(out.recovery_codes);
    },
      h('img', { class: 'qr', src: e.qr, alt: 'QR code for your authenticator app' }),
      h('details', {}, h('summary', {}, 'Can’t scan it?'), h('p', { class: 'small' }, 'Type this key into the app: ', h('code', {}, e.secret))),
      field('Code from the app', codeInput()),
      h('button', { class: 'main' }, 'Confirm')));
}

function recovery(codes) {
  show(true,
    h('h1', {}, 'Save your recovery codes'),
    h('p', {}, 'If you lose your phone, each code replaces a 2FA code once. They are shown only now.'),
    h('div', { class: 'panel' },
      h('div', { class: 'codes' }, codes.map((c) => h('code', {}, c))),
      h('div', { class: 'row' },
        h('button', { type: 'button', onclick: () => copy(codes.join('\n')) }, 'Copy'),
        h('button', { type: 'button', class: 'main', onclick: start }, 'I saved them'))));
}
async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied'); } catch { toast('Copying is blocked here. Select the text instead.'); }
}

// --- unlock and sign in ---

const loginFields = () => [
  field('Passphrase', passInput({ autofocus: true })),
  field('Code from your authenticator app', codeInput({ maxLength: 24 }), 'Or one of your recovery codes.')];

function unlock() {
  show(true,
    h('h1', {}, 'The vault is locked'),
    params.get('new') && h('p', { class: 'dim' }, 'An agent asked you to add a credential. Unlock the vault to see it.'),
    form({ class: 'panel' }, async (f) => {
      admin = (await api('POST', 'login', { passphrase: f.pass.value, code: f.code.value })).admin;
      start();
    }, loginFields(), h('button', { class: 'main' }, 'Unlock')));
}

function signIn() {
  return new Promise((resolve, reject) => {
    const d = h('dialog', { onclose: () => { d.remove(); if (!admin) reject(new Error('cancelled')); } },
      h('h1', {}, 'Confirm it’s you'),
      h('p', { class: 'dim' }, 'Changes need your passphrase and a new code. You stay signed in for 10 minutes.'),
      form({}, async (f) => {
        admin = (await api('POST', 'login', { passphrase: f.pass.value, code: f.code.value })).admin;
        resolve();
        d.close();
      }, loginFields(),
        h('div', { class: 'row end' }, h('button', { type: 'button', onclick: () => d.close() }, 'Cancel'), h('button', { class: 'main' }, 'Continue'))));
    document.body.append(d);
    d.showModal();
  });
}

// --- approving ---

function describe(c) {
  if (c.kind === 'http') return [h('code', {}, c.method + ' ' + c.url)];
  if (c.kind === 'run') return ['Run ', h('code', {}, c.argv.join(' ')), ' in ', h('code', {}, c.cwd)];
  if (c.kind === 'reveal') return ['Get the plain value of ', h('code', {}, c.field || 'every field')];
  return ['Open ' + c.level + ' access'];
}

async function request(id, ticket) {
  const r = await api('GET', 'requests/' + encodeURIComponent(id));
  const c = r.call;
  const done = (title, text) => show(true, h('h1', {}, title), h('p', {}, text),
    h('button', { type: 'button', onclick: () => { dropParams('r'); start(); } }, 'Go to the vault'));
  if (r.status === 'approved') return done('Approved', 'The agent can go on. You can close this tab.');
  if (r.status === 'denied') return done('Denied', 'The agent was told to stop and ask you. You can close this tab.');
  if (r.status === 'expired') return done('This request ran out', 'Ask the agent to try again.');
  if (r.error) return done('This can’t be approved', r.error);

  const locked = state.locked;
  const others = (state.requests || []).filter((x) => x.id !== r.id && !x.error && x.level);
  const each = r.approval === 'each';
  const ttl = !locked && !each && ttlSelect(r.ttl_minutes, r.ttl_minutes, null, { name: 'ttl' });
  const picks = others.map((x) => {
    const box = h('input', { type: 'checkbox', value: x.id });
    return h('li', {}, h('label', { class: 'check grow' }, box, h('span', {}, h('b', {}, x.call.credential), ' ', tag(x.level), ' ', describe(x.call))));
  });

  const f = form({ class: 'panel' }, async (f, by) => {
    if (by && by.value === 'deny') {
      await api('POST', 'deny', { ids: [r.id] });
      return request(r.id);
    }
    if (locked) {
      const out = await api('POST', 'login', { passphrase: f.pass.value, code: f.code.value });
      state = await api('GET', 'state');
      header();
      return request(r.id, out.ticket);
    }
    const ids = [r.id, ...picks.map((p) => p.querySelector('input')).filter((b) => b.checked).map((b) => b.value)];
    await api('POST', 'approve', { ids, ticket, code: ticket ? '' : f.code.value, ttl_minutes: ttl ? Number(ttl.value) : 0 });
    state = await api('GET', 'state');
    header();
    await request(r.id);
  },
    h('div', { class: 'ask' }, describe(c)),
    c.body && h('details', { open: r.level !== 'read' }, h('summary', {}, 'What it sends'), h('pre', {}, c.body)),
    h('dl', {},
      h('dt', {}, 'Its reason'), h('dd', {}, c.reason || 'None given'),
      h('dt', {}, 'Asked by'), h('dd', {}, (c.client || 'unknown') + (r.device ? ' on ' + r.device : '')),
      !locked && [h('dt', {}, 'Approving allows'), h('dd', {}, tag(r.level), ' ',
        c.kind === 'reveal' ? 'The agent will see the secret itself. '
          : each ? '' : { read: 'Reading anything this credential can read. ', write: 'Reading, creating and changing things. ', full: 'Everything, including deleting. ' }[r.level],
        each ? 'This exact request, once.' : 'Until the time below runs out' + (r.max_uses ? ', at most ' + r.max_uses + ' uses' : '') + (r.per_session ? ', for this agent session only.' : '.'))]),
    ttl && field('For how long', ttl),
    !locked && picks.length > 0 && [h('div', { class: 'label' }, 'Also approve with the same code'), h('ul', { class: 'list' }, picks)],
    locked ? [h('p', { class: 'note' }, 'The vault is locked. Unlock it to see what this request needs.'), loginFields()]
      : !ticket && field('Code from your authenticator app', codeInput({ autofocus: true })),
    h('div', { class: 'row' },
      h('button', { class: 'main', value: 'ok' }, locked ? 'Unlock and review' : 'Approve'),
      h('button', { class: 'danger', value: 'deny', formNoValidate: true }, 'Deny')));
  show(true, h('h1', {}, 'An agent wants to use ' + c.credential), f);
}

// --- credentials ---

async function home() {
  let last = '';
  const draw = async () => {
    state = await api('GET', 'state');
    if (state.locked) return start();
    const now = JSON.stringify(state);
    if (now !== last) { last = now; paint(); }
    timer = setTimeout(() => draw().catch(problem), 3000);
  };
  const paint = () => show(false,
    state.requests.length > 0 && [h('h2', {}, 'Waiting for you'), h('ul', { class: 'list' }, state.requests.map((r) =>
      h('li', {}, h('div', { class: 'grow' }, h('span', { class: 'name' }, r.call.credential), ' ', r.level && tag(r.level), h('div', { class: 'small' }, describe(r.call))),
        h('button', { type: 'button', class: 'main slim', onclick: () => { params.set('r', r.id); location.hash = params; } }, 'Review'))))],
    state.grants.length > 0 && [h('h2', {}, 'Open now'), h('ul', { class: 'list' }, state.grants.map((g) =>
      h('li', {}, h('div', { class: 'grow' }, h('span', { class: 'name' }, g.credential), ' ', tag(g.level),
        h('div', { class: 'small dim' }, (g.one_request ? 'One request, ' : '') + 'until ' + time(g.expires) + (g.uses_left >= 0 && !g.one_request ? ', ' + g.uses_left + ' uses left' : '') + ', for ' + (g.client || 'unknown') + (g.device ? ' on ' + g.device : ''))),
        h('button', { type: 'button', class: 'slim danger', onclick: async () => { await api('POST', 'revoke', { id: g.id }); clearTimeout(timer); draw(); } }, 'End')))),
      state.grants.length > 1 && h('button', { type: 'button', class: 'danger', onclick: async () => { await api('POST', 'revoke', {}); clearTimeout(timer); draw(); } }, 'End all')],
    h('div', { class: 'row' }, h('h1', { class: 'grow' }, 'Credentials'),
      !state.remote && h('button', { type: 'button', onclick: () => importer().catch(problem) }, 'Import .env files'),
      h('button', { type: 'button', class: 'main', onclick: () => edit(null).catch(problem) }, 'Add credential')),
    state.credentials.length === 0
      ? h('div', { class: 'panel' }, h('p', {}, 'Nothing here yet.'), h('p', { class: 'dim' }, state.remote ? 'Add one here, or run vault4ai import on a connected machine to move its .env files in.' : 'Import the .env files you have in ~/.config, or add a credential by hand.'))
      : h('ul', { class: 'list' }, state.credentials.map((c) => h('li', {},
        h('div', { class: 'grow' }, h('span', { class: 'name' }, c.name), ' ',
          c.hosts.length === 0 && !c.commands && tag('write', 'Needs a host'), ' ', c.hosts.length > 0 && !c.sign_in_configured && tag('write', 'Needs sign-in'),
          h('div', { class: 'small dim' }, c.description || c.hosts.join(', ') || 'Agents can’t use this until you add a host.'),
          h('div', { class: 'small dim' }, ['read', 'write', 'full', 'reveal'].map((l) => levelName(l) + ': ' + c.access[l].replace('one code opens it for ', 'code, ').replace('a code for every use', 'code every time')).join('  ·  '))),
        h('button', { type: 'button', class: 'slim', onclick: () => edit(c.name).catch(problem) }, 'Edit')))));
  await draw();
}

const approvals = [['timed', 'One code, then open'], ['each', 'A code every time'], ['none', 'No code'], ['off', 'Never']];
const levels = [['read', 'Read'], ['write', 'Write'], ['full', 'Full'], ['deny', 'Block']];

async function edit(name) {
  const set = await adminApi('GET', 'admin/settings');
  const clone = (x) => JSON.parse(JSON.stringify(x));
  let c;
  let suggested = '';
  if (name) c = await adminApi('GET', 'admin/credential?name=' + encodeURIComponent(name));
  else {
    const split = (k) => (params.get(k) || '').split(',').map((s) => s.trim()).filter(Boolean);
    suggested = params.get('new') ? params.get('why') || 'no reason given' : '';
    const fields = split('fields').map((f) => ({ name: f, value: '', secret: true }));
    if (!fields.length) fields.push({ name: 'API_TOKEN', value: '', secret: true });
    c = { name: params.get('new') || '', description: '', fields, hosts: split('hosts'), auth: [{ type: 'bearer', field: fields[0].name }], rules: [], commands: [], policy: clone(set.presets[set.settings.default_preset]) };
  }
  for (const k of ['fields', 'hosts', 'auth', 'rules', 'commands']) c[k] = c[k] || [];
  c.fields.forEach((f) => { f.from = name && f.secret ? f.name : ''; }); // where a kept value comes from
  let hosts = c.hosts.join('\n');

  const input = (o, k, extra) => { const i = h('input', { value: o[k] || '', oninput: () => { o[k] = i.value; }, ...extra }); return i; };
  const drop = (list, x) => h('button', { type: 'button', class: 'slim danger', 'aria-label': 'Remove', onclick: () => { list.splice(list.indexOf(x), 1); paint(); } }, 'Remove');
  const more = (text, list, make) => h('button', { type: 'button', class: 'slim', onclick: () => { list.push(make()); paint(); } }, text);

  const paint = () => {
    const open = [...document.querySelectorAll('details[data-k]')].filter((d) => d.open).map((d) => d.dataset.k);
    const fieldNames = () => c.fields.map((f) => [f.name, f.name || '(unnamed)']);
    const section = (k, title, ...kids) => { const d = h('details', { open: open.includes(k) }, h('summary', {}, title), h('div', {}, ...kids)); d.dataset.k = k; return d; };
    const y = window.scrollY;
    show(false,
      h('h1', {}, name ? 'Edit ' + name : 'Add a credential'),
      suggested && h('p', { class: 'note' }, 'An agent asked for this and filled in the name, hosts and fields. Check that the hosts are really the service you expect. Its reason: ' + suggested),
      form({ class: 'panel' }, async () => {
        const keep = {};
        const fields = c.fields.map((f) => { if (f.from && !f.value) keep[f.name] = f.from; return { name: f.name, value: f.value, secret: f.secret }; });
        const empty = fields.find((f) => !f.value && !keep[f.name]);
        if (empty) throw new Error('Enter a value for ' + (empty.name || 'each field') + '.');
        await adminApi('PUT', 'admin/credential', { ...c, fields, keep, old_name: name || '', hosts: hosts.split(/[\s,]+/).filter(Boolean),
          rules: c.rules.map((r) => ({ path: r.path, level: r.level, methods: String(r.methods || '').toUpperCase().split(/[\s,]+/).filter(Boolean) })) });
        toast('Saved');
        go('home');
      },
        field('Name', input(c, 'name', { required: true, placeholder: 'jira' }), 'Agents use this name.'),
        field('Description', input(c, 'description', { placeholder: 'Optional. Agents see this too.' })),
        h('div', { class: 'label' }, 'Values'),
        c.fields.map((f) => {
          const val = input(f, 'value', { type: f.secret ? 'password' : 'text', autocomplete: 'off', placeholder: f.from ? 'Stored. Type to replace it.' : 'Value', 'aria-label': 'Value' });
          return h('div', { class: 'grid g-field' },
            input(f, 'name', { class: 'mono', placeholder: 'API_TOKEN', required: true, 'aria-label': 'Name of the value', onchange: () => paint() }), val,
            h('label', { class: 'check small' }, h('input', { type: 'checkbox', checked: f.secret, onchange: (e) => { f.secret = e.target.checked; paint(); } }), 'Secret'),
            f.secret ? h('button', { type: 'button', class: 'slim', onclick: async () => {
              try {
                if (f.from && !f.value) f.value = val.value = (await adminApi('POST', 'admin/show', { name, field: f.from })).value;
                val.type = val.type === 'password' ? 'text' : 'password';
              } catch (e) { toast(e.message); }
            } }, 'Show') : h('span'),
            drop(c.fields, f));
        }),
        h('p', {}, more('Add value', c.fields, () => ({ name: '', value: '', secret: true, from: '' }))),
        h('p', { class: 'hint' }, 'Agents can read values that aren’t marked secret, such as a site address.'),
        field('Allowed hosts', h('textarea', { class: 'mono', value: hosts, placeholder: 'api.github.com', oninput: (e) => { hosts = e.target.value; } }), 'One per line. The secret is only ever sent to these. HTTPS is used unless you write http:// in front.'),

        h('div', { class: 'label' }, 'Who may do what'),
        h('div', { class: 'row group' }, h('span', { class: 'small dim' }, 'Start from:'),
          [['standard', 'Standard'], ['readonly', 'Read only'], ['strict', 'Strict'], ['relaxed', 'Relaxed']].map(([p, t]) => h('button', { type: 'button', class: 'slim', onclick: () => { c.policy = clone(set.presets[p]); paint(); } }, t))),
        h('div', { class: 'grid g-access head' }, h('span', {}, 'Level'), h('span', {}, 'Approval'), h('span', {}, 'Open for'), h('span', {}, 'Most uses')),
        [['read', 'Look things up'], ['write', 'Create and change'], ['full', 'Delete, everything'], ['reveal', 'Agent sees the value']].map(([l, what]) => {
          const a = c.policy[l];
          return h('div', { class: 'grid g-access' },
            h('div', {}, tag(l), h('div', { class: 'small dim' }, what)),
            select(approvals.filter(([v]) => l !== 'reveal' || v !== 'none'), a.approval, (v) => { a.approval = v; paint(); }, { 'aria-label': levelName(l) + ' approval' }),
            a.approval === 'timed' ? ttlSelect(a.ttl_minutes || 1440, 129600, (v) => { a.ttl_minutes = v; }, { 'aria-label': levelName(l) + ' time' }) : h('span'),
            a.approval === 'timed' ? h('input', { type: 'number', min: 1, placeholder: 'No limit', value: a.max_uses || '', 'aria-label': levelName(l) + ' uses', oninput: (e) => { a.max_uses = Number(e.target.value) || 0; } }) : h('span'));
        }),
        h('p', {}, h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: c.policy.per_session, onchange: (e) => { c.policy.per_session = e.target.checked; } }), 'An approval only covers the agent session that asked')),

        section('auth', 'How it signs in (' + (c.auth.map((a) => a.type).join(', ') || 'not set') + ')',
          c.auth.map((a) => h('div', { class: 'grid g-auth' },
            select([['bearer', 'Bearer token'], ['basic', 'Username and password'], ['header', 'Custom header'], ['query', 'URL parameter']], a.type, (v) => { a.type = v; paint(); }, { 'aria-label': 'Sign-in type' }),
            a.type === 'basic' ? select([['', 'No username'], ...fieldNames()], a.user_field || '', (v) => { a.user_field = v; }, { 'aria-label': 'Username field' })
              : a.type === 'bearer' ? h('span') : input(a, 'name', { placeholder: a.type === 'header' ? 'X-Api-Key' : 'api_key', 'aria-label': 'Header or parameter name' }),
            select([['', 'Pick a value'], ...fieldNames()], a.field, (v) => { a.field = v; }, { 'aria-label': 'Secret field' }), drop(c.auth, a))),
          more('Add sign-in', c.auth, () => ({ type: 'bearer', field: c.fields[0] ? c.fields[0].name : '' }))),
        section('rules', 'Path rules (' + c.rules.length + ')',
          h('p', { class: 'hint' }, 'Normally GET is read, POST, PUT and PATCH are write, and DELETE is full. A rule changes that for a path, and the first match wins. * stands for one part of a path and ** for any number.'),
          c.rules.map((r) => { if (Array.isArray(r.methods)) r.methods = r.methods.join(', '); return h('div', { class: 'grid g-rule' },
            input(r, 'methods', { placeholder: 'All methods', 'aria-label': 'Methods' }), input(r, 'path', { class: 'mono', placeholder: '/rest/api/*/search/**', required: true, 'aria-label': 'Path' }),
            select(levels, r.level, (v) => { r.level = v; }, { 'aria-label': 'Level' }), drop(c.rules, r)); }),
          more('Add rule', c.rules, () => ({ methods: '', path: '', level: 'deny' }))),
        section('commands', 'Allowed commands (' + c.commands.length + ')',
          h('p', { class: 'hint' }, 'Commands get every value as an environment variable. Only allow programs that don’t run code from the project folder: npm test or make would let an agent read the secret. A final * allows any more arguments.'),
          c.commands.map((r) => h('div', { class: 'grid g-cmd' }, input(r, 'pattern', { class: 'mono', placeholder: 'gh pr list *', required: true, 'aria-label': 'Command' }),
            select(levels.slice(0, 3), r.level, (v) => { r.level = v; }, { 'aria-label': 'Level' }), drop(c.commands, r))),
          more('Add command', c.commands, () => ({ pattern: '', level: 'read' }))),
        h('details', { hidden: true }),
        h('div', { class: 'row' }, h('button', { class: 'main' }, 'Save'), h('button', { type: 'button', onclick: () => go('home') }, 'Cancel'),
          name && h('button', { type: 'button', class: 'danger', onclick: async (e) => {
            if (e.target.dataset.sure) { try { await adminApi('DELETE', 'admin/credential?name=' + encodeURIComponent(name)); toast('Deleted'); go('home'); } catch (x) { toast(x.message); } } else { e.target.dataset.sure = '1'; e.target.textContent = 'Really delete ' + name + '?'; }
          } }, 'Delete'))));
    window.scrollTo(0, y);
  };
  paint();
}

async function importer(root) {
  const out = await adminApi('POST', 'admin/scan', { root: root || '' });
  const boxes = out.found.map((f) => ({ f, box: h('input', { type: 'checkbox', checked: true }) }));
  const where = h('input', { class: 'mono', value: out.root });
  show(false, h('h1', {}, 'Import .env files'),
    h('div', { class: 'row group' }, h('div', { class: 'grow' }, where), h('button', { type: 'button', onclick: () => importer(where.value).catch((e) => toast(e.message)) }, 'Look here')),
    boxes.length === 0 ? h('p', { class: 'panel' }, 'No .env files in the folders here.') : form({}, async () => {
      const items = boxes.filter((b) => b.box.checked).map((b) => ({ path: b.f.path, name: b.f.name }));
      const res = await adminApi('POST', 'admin/import', { items });
      imported(res, items.filter((i) => res.imported.includes(i.name)));
    },
      h('ul', { class: 'list' }, boxes.map(({ f, box }) => h('li', {}, h('label', { class: 'check grow' }, box, h('span', {}, h('b', {}, f.name), h('div', { class: 'small dim mono' }, f.path), h('div', { class: 'small' }, f.fields.join(', '))))))),
      h('button', { class: 'main' }, 'Import')));
}

function imported(res, items) {
  const result = h('div', {});
  show(false, h('h1', {}, res.imported.length + ' imported'),
    (res.skipped || []).map((s) => h('p', { class: 'error' }, 'Skipped ' + s)),
    h('div', { class: 'panel' },
      h('p', {}, 'The original files are still on disk, where any program can read them. Each file is checked against the vault before it is deleted.'),
      result,
      h('div', { class: 'row' },
        items.length > 0 && h('button', { type: 'button', class: 'danger', onclick: async (e) => {
          try {
            const d = await adminApi('POST', 'admin/import/cleanup', { items });
            e.target.remove();
            result.append(h('p', {}, 'Deleted ' + d.deleted.length + ' files.' + (d.kept.length ? ' Kept: ' + d.kept.join(', ') : '')));
          } catch (x) { toast(x.message); }
        } }, 'Delete the ' + items.length + ' originals'),
        h('button', { type: 'button', class: 'main', onclick: () => go('home') }, 'Review the credentials'))),
    h('p', { class: 'dim' }, 'These secrets were stored unencrypted until now, so consider replacing them with new ones.'));
}

// --- other tabs ---

async function activity() {
  const es = (await api('GET', 'audit')).reverse();
  show(false, h('h1', {}, 'Activity'), h('p', { class: 'dim' }, 'Secrets, request bodies and URL parameters are never logged.'),
    es.length === 0 ? h('p', { class: 'panel' }, 'Nothing yet.') : h('div', { class: 'panel scroll' }, h('table', {},
      h('thead', {}, h('tr', {}, ['When', 'Credential', 'What', 'Level', 'Result', 'Who'].map((t) => h('th', {}, t)))),
      h('tbody', {}, es.map((e) => h('tr', {}, h('td', { class: 'nowrap' }, time(e.time)), h('td', {}, e.credential || ''), h('td', { class: 'mono' }, e.target || e.action),
        h('td', {}, e.level ? tag(e.level) : ''), h('td', {}, [e.decision, e.detail].filter(Boolean).join(', ')), h('td', {}, [e.client, e.device].filter(Boolean).join(' on '))))))));
}

async function devices() {
  const out = await adminApi('GET', 'admin/devices');
  if (!out.remote) {
    return show(false, h('h1', {}, 'Devices'), h('div', { class: 'panel' }, h('p', {}, 'This vault only answers programs on this machine.'),
      h('p', { class: 'dim' }, 'To use one vault from several machines, run it on a server or in Docker with ', h('code', {}, 'vault4ai serve'), '. The README shows how.')));
  }
  const link = h('div', {});
  show(false, h('div', { class: 'row' }, h('h1', { class: 'grow' }, 'Devices'),
    h('button', { type: 'button', class: 'main', onclick: async () => {
      try {
        const p = await adminApi('POST', 'admin/devices/pair', {});
        link.replaceChildren(h('div', { class: 'panel' }, h('p', {}, 'Run this on the other machine within 10 minutes. It works once.'), h('pre', {}, p.command),
          h('div', { class: 'row' }, h('button', { type: 'button', onclick: () => copy(p.command) }, 'Copy'), h('button', { type: 'button', onclick: () => devices().catch(problem) }, 'Done'))));
      } catch (e) { toast(e.message); }
    } }, 'Connect a device')), link,
    out.devices.length === 0 ? h('p', { class: 'panel' }, 'No devices are connected yet.') : h('ul', { class: 'list' }, out.devices.map((d) => h('li', {},
      h('div', { class: 'grow' }, h('span', { class: 'name' }, d.name), h('div', { class: 'small dim' }, 'Added ' + new Date(d.created).toLocaleDateString() + ', last seen ' + time(d.last_seen))),
      h('button', { type: 'button', class: 'slim danger', onclick: async () => {
        try {
          const r = await adminApi('DELETE', 'admin/devices?id=' + encodeURIComponent(d.id));
          key = r.token;
          params.set('k', key);
          history.replaceState(null, '', '#' + params);
          toast('Removed. This page has a new address, so update your bookmark.');
          devices().catch(problem);
        } catch (e) { toast(e.message); }
      } }, 'Remove')))));
}

async function settings() {
  const { settings: s, recovery_left: left } = await adminApi('GET', 'admin/settings');
  const num = (k, extra) => h('input', { type: 'number', value: s[k], oninput: (e) => { s[k] = Number(e.target.value); }, ...extra });
  const text = (k, extra) => h('input', { value: s[k], oninput: (e) => { s[k] = e.target.value.trim(); }, ...extra });
  show(false, h('h1', {}, 'Settings'),
    form({ class: 'panel' }, async () => { await adminApi('PUT', 'admin/settings', s); toast('Saved'); },
      field('Lock after this many hours without use', num('auto_lock_hours', { min: 0, max: 720 }), '0 means never. The vault also locks when the machine restarts.'),
      field('Access for new credentials', select([['standard', 'Standard: read and write open for 24 hours, a code for each delete'], ['readonly', 'Read only, open for 24 hours'], ['strict', 'Strict: read for 1 hour, a code for each write, no deletes'], ['relaxed', 'Relaxed: read without a code']], s.default_preset, (v) => { s.default_preset = v; })),
      field('Seconds an agent waits for you before it stops to ask', num('wait_seconds', { min: 0, max: 600 })),
      h('div', { class: 'group' }, h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: s.open_browser, onchange: (e) => { s.open_browser = e.target.checked; } }), 'Open this page when an agent asks for something')),
      field('Proxy for outgoing requests', text('proxy', { placeholder: 'None' }), 'Proxy variables from the environment are ignored, because an agent could set them.'),
      field('PATH for allowed commands', text('run_path', { class: 'mono' })),
      h('button', { class: 'main' }, 'Save')),
    h('h2', {}, 'Passphrase'),
    form({ class: 'panel' }, async (f) => {
      if (f.pass.value !== f.pass2.value) throw new Error('The two passphrases differ.');
      await adminApi('POST', 'admin/passphrase', { passphrase: f.pass.value });
      f.reset();
      toast('Passphrase changed');
    },
      field('New passphrase', passInput({ autocomplete: 'new-password', minLength: 12 }), 'Old backups of the vault file still open with the old one.'),
      field('New passphrase again', passInput({ name: 'pass2', autocomplete: 'new-password' })), h('button', {}, 'Change passphrase')),
    h('h2', {}, 'Authenticator app'),
    h('div', { class: 'panel' }, h('p', {}, 'Got a new phone? This replaces the QR code and all recovery codes. You have ' + left + ' recovery codes left.'),
      h('button', { type: 'button', onclick: async () => { try { enrol(await adminApi('POST', 'admin/2fa/start', {}), 'admin/2fa/finish', adminApi); } catch (e) { toast(e.message); } } }, 'Set up again')));
}

start();
