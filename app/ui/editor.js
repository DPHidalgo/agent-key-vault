// Adding and changing an entry. Only what most entries need is there at first; the rest is one click away.

import { button, call, dialog, fileInput, h, iconButton, iconPicker, labeled, readFile, say, select, toggle, valueInput } from './dom.js';
import { glyph } from './glyphs.js';
import { clientIn, registering } from './signin.js';

const KINDS = [['secret', 'Secret'], ['text', 'Plain text'], ['otp', 'One-time code'], ['file', 'File']];
const PASSWORD_LENGTH = 32;

let services;
export const knownServices = async () => (services ??= await call('services'));
/** The ones where people sign in with the browser. The last one has what's usual in any other. */
let signIns;

const pad = (number) => String(number).padStart(2, '0');
const dateOf = (time) => {
  const date = new Date(time);
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
};
const momentOf = (time) => `${dateOf(time)}T${pad(new Date(time).getHours())}:${pad(new Date(time).getMinutes())}`;

// Lines

/** Lines with a name, a value and a kind. */
export function lineEditor(fields) {
  const lines = h('div', { class: 'lines' });
  const add = (field = {}) => {
    const name = h('input', { class: 'name', placeholder: 'API_KEY', 'aria-label': 'Name', spellcheck: false, autocapitalize: 'off', autocomplete: 'off', value: field.name ?? '' });
    const isFile = field.kind === 'file';
    const value = valueInput(field.kind ?? 'secret', isFile ? '' : (field.value ?? ''), { 'aria-label': 'Value' });
    const file = fileInput(isFile ? field : {}, ({ file: chosen }) => (name.value ||= nameOfFile(chosen)));
    const kind = select(KINDS, field.kind ?? 'secret', null, { 'aria-label': 'Kind', onchange: () => settle() });
    const until = h('input', { type: 'datetime-local', value: field.expires ? momentOf(field.expires) : '' });
    const expiry = h('label', { class: 'until', hidden: !field.expires }, 'Stops working', until);
    const generate = iconButton('dice', 'Make a random one', async () => {
      value.set(await call('random_password', { length: PASSWORD_LENGTH }));
      value.input.classList.add('masked');
    });
    const picture = iconButton('qr', 'Read a picture of its QR code…', () => pickPictures(async (files) => spread(await readPictures(files))));
    const temporary = iconButton('clock', 'It’s temporary', () => {
      expiry.hidden = !expiry.hidden;
      if (expiry.hidden) until.value = '';
      else until.focus();
    });
    const settle = () => {
      value.setKind(kind.value);
      value.input.hidden = kind.value === 'file';
      if (kind.value === 'file') value.show.hidden = true;
      file.input.hidden = kind.value !== 'file';
      generate.hidden = kind.value !== 'secret';
      temporary.hidden = kind.value !== 'secret';
      picture.hidden = kind.value !== 'otp';
    };
    /** The first code goes here and the others in new lines. */
    const spread = ([first, ...others]) => {
      setCode(first);
      others.forEach((code) => add(codeField(code)));
    };
    const setCode = ({ label, link }) => {
      kind.value = 'otp';
      settle();
      value.set(link);
      name.value ||= codeName(label);
    };
    value.input.addEventListener('input', async () => {
      const text = value.input.value.trim();
      if (!text.startsWith('otpauth')) return;
      kind.value = 'otp';
      settle();
      if (!text.startsWith('otpauth-migration:')) return;
      try {
        spread(await call('read_setup', { source: text }));
      } catch (error) {
        say(error);
      }
    });
    const line = h('div', { class: 'line' }, name, value.input, file.input, h('span', { class: 'tools' }, value.show, generate, picture, temporary), kind,
      iconButton('close', 'Remove line', () => line.remove()), expiry);
    line.read = () => ({ name: name.value, kind: kind.value, ...(kind.value === 'file' ? file.read() : { value: value.input.value, expires: until.value ? new Date(until.value).getTime() : 0 }) });
    line.take = file.take;
    line.set = value.set;
    settle();
    lines.append(line);
    return name;
  };
  fields.forEach(add);
  return {
    node: lines,
    add,
    /** A line for each file, and one for its password if it has one. */
    async addFiles(files) {
      for (const file of files) {
        const name = add({ kind: 'file' });
        const line = name.closest('.line');
        try {
          await line.take(file);
        } catch (error) {
          line.remove();
          throw error;
        }
        const hasPassword = [...lines.children].some((other) => other.read().name.toUpperCase().includes('PASS'));
        if (/\.(p12|pfx)$/i.test(file.name) && !hasPassword) add({ name: 'PASSWORD' });
      }
    },
    /** Puts a value in the line with that name, or in a new one. */
    fill(name, value, kind) {
      const line = [...lines.children].find((one) => one.read().name === name);
      if (line) line.set(value);
      else add({ name, value, kind });
    },
    names: () => [...lines.children].map((line) => line.read().name),
    dropEmpty: () => [...lines.children].filter((line) => !line.read().name && !line.read().value).forEach((line) => line.remove()),
    read: () => [...lines.children].map((line) => line.read()),
  };
}

const codeName = (label) => `${(label.split(':')[0] || 'LOGIN').toUpperCase().replace(/[^A-Z0-9]+/g, '_')}_CODE`;
const codeField = ({ label, link }) => ({ name: codeName(label), value: link, kind: 'otp' });

const FILES = { p12: 'CERTIFICATE', pfx: 'CERTIFICATE', cer: 'CERTIFICATE', crt: 'CERTIFICATE', pem: 'CERTIFICATE', p8: 'PRIVATE_KEY', key: 'PRIVATE_KEY', mobileprovision: 'PROFILE', provisionprofile: 'PROFILE', json: 'SERVICE_ACCOUNT' };
const nameOfFile = (file) => FILES[file.split('.').pop().toLowerCase()] ?? 'FILE';

function pickFiles(action, accept = '') {
  const file = h('input', { type: 'file', accept, multiple: true, onchange: () => action([...file.files]).catch(say) });
  file.click();
}
const pickPictures = (action) => pickFiles(action, 'image/*');

async function readPictures(files) {
  const found = [];
  for (const file of files) found.push(...(await call('read_setup', { source: await readFile(file) })));
  return found;
}

function pasteEnv(lines) {
  const text = h('textarea', { rows: 8, required: true, spellcheck: false, class: 'value', placeholder: 'STRIPE_KEY=sk_live_…\nSTRIPE_WEBHOOK_SECRET=whsec_…' });
  dialog('Paste a .env', labeled('Contents', text), 'Add lines', async () => {
    const fields = await call('parse_env', { text: text.value });
    if (!fields.length) throw 'There are no NAME=value lines there.';
    lines.dropEmpty();
    fields.forEach(lines.add);
  });
}

export const hostsBox = (hosts) => h('textarea', { rows: Math.max(1, hosts.length), spellcheck: false, autocapitalize: 'off', placeholder: 'api.example.com', value: hosts.join('\n'), oninput: ({ target }) => (target.rows = Math.min(6, target.value.split('\n').length)) });
export const readHosts = (box) => box.value.split(/[\s,]+/).filter(Boolean);

// Requests kept with the entry

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD'].map((method) => [method, method]);

function requestEditor(request) {
  const method = select(METHODS, request.method || 'GET', null, { 'aria-label': 'Method', onchange: () => (body.hidden = method.value === 'GET') });
  const url = h('input', { required: true, spellcheck: false, placeholder: 'https://api.example.com/me', 'aria-label': 'URL', value: request.url ?? '' });
  const headers = h('textarea', { class: 'value', rows: 2, spellcheck: false, placeholder: 'Authorization: Bearer {{API_KEY}}', 'aria-label': 'Headers', value: Object.entries(request.headers ?? {}).map(([name, value]) => `${name}: ${value}`).join('\n') });
  const body = h('textarea', { class: 'value', rows: 2, spellcheck: false, placeholder: 'Body', 'aria-label': 'Body', value: request.body ?? '', hidden: (request.method || 'GET') === 'GET' });
  return {
    node: h('div', { class: 'request' }, h('div', { class: 'row' }, method, url), headers, body),
    url,
    read: () => ({
      method: method.value, url: url.value.trim(), body: method.value === 'GET' ? '' : body.value,
      headers: Object.fromEntries(headers.value.split('\n').filter((line) => line.includes(':')).map((line) => [line.slice(0, line.indexOf(':')).trim(), line.slice(line.indexOf(':') + 1).trim()])),
    }),
  };
}

const OAUTH = {
  request: {
    method: 'POST', url: '', headers: { Accept: 'application/json', 'Content-Type': 'application/x-www-form-urlencoded' },
    body: 'grant_type=refresh_token&refresh_token={{REFRESH_TOKEN}}&client_id={{CLIENT_ID}}&client_secret={{CLIENT_SECRET}}',
  },
  save: { ACCESS_TOKEN: 'access_token', REFRESH_TOKEN: 'refresh_token' },
  lasts: 'expires_in',
};

// Scopes

const SCOPE_KINDS = [['list', 'A list'], ['readwrite', 'Read and write'], ['crud', 'Read, create, update and delete']];
const SCOPE_COLUMNS = { list: ['Allowed'], readwrite: ['Read', 'Write'], crud: ['Read', 'Create', 'Update', 'Delete'] };

/** A list with ticks, or a table with one column for each kind of access. */
function scopesEditor(scopes) {
  let columns = [...scopes.columns];
  let rows = scopes.rows.map((row) => ({ name: row.name, has: new Set(row.has) }));
  if (!columns.length) {
    columns = [...SCOPE_COLUMNS.readwrite];
    rows = [{ name: '', has: new Set() }];
  }
  const box = h('div', { class: 'scope-editor' });
  const rename = (index, name) => {
    const old = columns[index];
    columns[index] = name;
    rows.forEach(({ has }) => has.delete(old) && has.add(name));
  };
  const draw = () => {
    const isList = columns.length === 1;
    box.replaceChildren(
      h('div', { class: 'scroll' }, h('table', { class: 'scopes' },
        !isList && h('thead', {}, h('tr', {}, h('th', {}), columns.map((column, index) => h('th', {},
          h('input', { value: column, 'aria-label': `Column ${index + 1}`, onchange: ({ target }) => rename(index, target.value.trim() || column) }))))),
        h('tbody', {}, rows.map((row, index) => h('tr', {},
          h('th', {}, h('input', { value: row.name, placeholder: 'Customers', 'aria-label': `Scope ${index + 1}`, oninput: ({ target }) => (row.name = target.value) })),
          columns.map((column) => h('td', {}, h('input', { type: 'checkbox', checked: row.has.has(column), 'aria-label': `${row.name || 'Scope'}: ${column}`, onchange: ({ target }) => (target.checked ? row.has.add(column) : row.has.delete(column)) }))),
          h('td', {}, iconButton('close', 'Remove this scope', () => {
            rows.splice(index, 1);
            draw();
          }))))))),
      h('div', { class: 'row' },
        button([glyph('plus'), 'Scope'], () => {
          rows.push({ name: '', has: new Set() });
          draw();
          box.querySelector('tbody tr:last-child input').focus();
        }, { class: 'quiet' }),
        button([glyph('plus'), 'Kind of access'], () => {
          columns.push(`Access ${columns.length + 1}`);
          draw();
          box.querySelector('thead th:last-child input')?.select();
        }, { class: 'quiet' }),
        columns.length > 1 && button('Remove the last kind', () => {
          const gone = columns.pop();
          rows.forEach(({ has }) => has.delete(gone));
          draw();
        }, { class: 'quiet' }),
        select([['', 'Start from…'], ...SCOPE_KINDS], '', (kind) => {
          if (!kind) return;
          columns = [...SCOPE_COLUMNS[kind]];
          rows.forEach((row) => (row.has = new Set([...row.has].filter((column) => columns.includes(column)))));
          draw();
        }, { 'aria-label': 'Start from' })));
  };
  draw();
  return { node: box, read: () => ({ columns, rows: rows.map(({ name, has }) => ({ name, has: [...has] })) }) };
}

// The optional parts

/** What an entry has when a part isn't there. */
const NOTHING = { instructions: '', docs: [], expires: 0, deleteExpired: false, scopes: { columns: [], rows: [] }, exceptions: [], perDay: 0, test: null, oauth: null, renew: null, sign: null, ssh: false, repos: [] };

const PARTS = {
  instructions: {
    label: 'Instructions', has: (entry) => entry.instructions, make(entry) {
      const text = h('textarea', { rows: 3, value: entry.instructions, placeholder: 'How agents should use it. For example: only read, and use the test account.' });
      return { node: text, focus: text, read: () => ({ instructions: text.value }) };
    },
  },
  docs: {
    label: 'Documentation', has: (entry) => entry.docs.length, make(entry) {
      const text = h('textarea', { rows: Math.max(1, entry.docs.length), spellcheck: false, value: entry.docs.join('\n'), placeholder: 'https://docs.example.com/api' });
      return { node: [text, h('small', {}, 'One link per line. Agents read them before using the entry.')], focus: text, read: () => ({ docs: text.value.split(/\s+/).filter(Boolean) }) };
    },
  },
  expires: {
    label: 'Expiry', has: (entry) => entry.expires, make(entry) {
      const date = h('input', { type: 'date', required: true, 'aria-label': 'Expires on', value: entry.expires ? dateOf(entry.expires) : '' });
      const remove = toggle('Delete it when it expires', entry.deleteExpired, null, 'Otherwise you just get a warning.');
      // The date a certificate says stays as it is, so another certificate can change it.
      const expires = () => (entry.expires && date.value === dateOf(entry.expires) ? entry.expires : new Date(`${date.value}T23:59:59`).getTime());
      return { node: [date, remove.row], focus: date, read: () => ({ expires: expires(), deleteExpired: remove.input.checked }) };
    },
  },
  scopes: {
    label: 'Scopes', has: (entry) => entry.scopes.rows.length, make(entry) {
      const editor = scopesEditor(entry.scopes);
      return { node: [h('small', {}, 'What its service lets this key do. It’s a note, so agents pick the right key.'), editor.node], read: () => ({ scopes: editor.read() }) };
    },
  },
  exceptions: {
    label: 'Rules by address', has: (entry) => entry.exceptions?.length, make(entry) {
      const editor = exceptionsEditor(entry.exceptions?.length ? entry.exceptions : [{ methods: [], path: '', decision: 'always' }]);
      return { node: [h('small', {}, 'For some requests, whatever the permissions say. The first one that fits is the one that counts, and * stands for anything.'), editor.node], read: () => ({ exceptions: editor.read() }) };
    },
  },
  perDay: {
    label: 'Limit per day', has: (entry) => entry.perDay, make(entry) {
      const most = h('input', { type: 'number', min: 1, required: true, 'aria-label': 'Uses per day', value: entry.perDay || 100 });
      return { node: [most, h('small', {}, 'Uses in 24 hours, by all agents together. After those, each one asks you.')], focus: most, read: () => ({ perDay: Math.max(1, Math.round(most.valueAsNumber)) }) };
    },
  },
  test: {
    label: 'How to check it', has: (entry) => entry.test, make(entry) {
      const editor = requestEditor(entry.test ?? {});
      return { node: [h('small', {}, 'A harmless request that only works with a good key. The app also learns from it where the key goes in the requests of your agents. Known services have their own, so they don’t need this.'), editor.node], focus: editor.url, read: () => ({ test: editor.read() }) };
    },
  },
  oauth: {
    label: 'Sign in with the browser', has: (entry) => entry.oauth, make: signInPart,
  },
  renew: {
    label: 'Token renewal', has: (entry) => entry.renew, make(entry, lines) {
      const renew = entry.renew ?? OAUTH;
      const editor = requestEditor(renew.request);
      const save = h('textarea', { class: 'value', rows: 2, required: true, spellcheck: false, value: Object.entries(renew.save).map(([name, path]) => `${name} = ${path}`).join('\n') });
      const lasts = h('input', { spellcheck: false, value: renew.lasts, placeholder: 'expires_in' });
      if (!entry.renew) {
        lines.dropEmpty();
        const known = lines.names();
        for (const name of ['REFRESH_TOKEN', 'CLIENT_ID', 'CLIENT_SECRET', 'ACCESS_TOKEN']) if (!known.includes(name)) lines.add({ name, kind: name === 'CLIENT_ID' ? 'text' : 'secret' });
      }
      return {
        node: [h('small', {}, 'How to get a new token before the old one expires. If you sign in with the browser, the app writes this by itself. Otherwise, it’s what most OAuth services need; put the token URL of yours.'), editor.node,
          labeled('Save from its answer', save, 'One per line: the line of this entry, and where it is in the JSON answer.'),
          labeled('Where the answer says how many seconds it lasts', lasts)],
        focus: editor.url,
        read: () => ({ renew: {
          request: editor.read(), lasts: lasts.value.trim(),
          save: textsOf(save.value),
        } }),
      };
    },
  },
  sign: {
    label: 'Signed tokens', has: (entry) => entry.sign, make(entry, lines) {
      const sign = entry.sign ?? { key: '', header: {}, claims: { iss: '' }, lasts: 0 };
      const key = h('input', { required: true, spellcheck: false, placeholder: 'PRIVATE_KEY', value: sign.key || (lines.names().find((name) => name.includes('PRIVATE')) ?? '') });
      const box = (pairs, placeholder) => h('textarea', { class: 'value', rows: 2, spellcheck: false, placeholder, value: Object.entries(pairs).map(([name, value]) => `${name} = ${written(value)}`).join('\n') });
      const claims = box(sign.claims, 'iss = {{ISSUER_ID}}');
      const header = box(sign.header, 'kid = {{KEY_ID}}');
      const lasts = h('input', { type: 'number', min: 1, max: 60, value: Math.round((sign.lasts || 600) / 60) });
      return {
        node: [h('small', {}, 'For services that want a JWT. The app signs one for each request that has {{jwt}} in it, and the private key never leaves the app. Known services have their own way, so they don’t need this.'),
          labeled('Line with the private key', key), labeled('Claims', claims, 'One per line. The dates are added for you.'), labeled('Header', header, 'One per line. The algorithm is added for you.'),
          labeled('Minutes each one works', lasts)],
        focus: key, read: () => ({ sign: { ...sign, key: key.value.trim(), claims: pairsOf(claims.value), header: pairsOf(header.value), lasts: Math.round((lasts.valueAsNumber || 10) * 60) } }),
      };
    },
  },
  ssh: {
    label: 'Key for Git and SSH', has: (entry) => entry.ssh, make: () => ({
      node: h('small', {}, 'Git and SSH use the private key of this entry. The ones that start with “BEGIN OPENSSH PRIVATE KEY” don’t need this.'), read: () => ({ ssh: true }),
    }),
  },
  repos: {
    label: 'Code for its SSH key', has: (entry) => entry.repos?.length, make(entry, lines) {
      const text = h('textarea', { rows: Math.max(1, entry.repos?.length ?? 0), spellcheck: false, autocapitalize: 'off', value: (entry.repos ?? []).join('\n'), placeholder: 'github.com/owner' });
      return { node: [text, h('small', {}, 'One per line: github.com/owner, or github.com/owner/code. If you have several keys for the same server, Git uses this one for these.'),
        button([glyph('plus'), 'Name and email of its commits'], () => {
          const missing = ['GIT_NAME', 'GIT_EMAIL'].filter((name) => !lines.names().includes(name)).map((name) => lines.add({ name, kind: 'text' }));
          if (missing.length) missing[0].nextElementSibling.focus();
          else say('They’re already in the lines GIT_NAME and GIT_EMAIL.');
        }, { class: 'quiet' })], focus: text, read: () => ({ repos: text.value.split(/\s+/).filter(Boolean) }) };
    },
  },
};

/** Where the person signs in, and what the service has to know first. */
function signInPart(entry, lines, { suggest }) {
  const oauth = entry.oauth ?? {};
  const known = signIns.filter(({ isKnown }) => isKnown);
  const other = signIns.find(({ isKnown }) => !isKnown);
  const named = known.find(({ name }) => name.toLowerCase() === entry.name.trim().toLowerCase())?.name ?? '';
  const service = select([['', 'Choose…'], ...known.map(({ name }) => [name, name]), ['other', 'Another one']], entry.oauth ? oauth.service || 'other' : named, null, { required: true, 'aria-label': 'Service', onchange: () => {
    draw();
    if (chosen()) suggest(chosen().hosts);
  } });
  const chosen = () => known.find(({ name }) => name === service.value);
  const line = (value = '', placeholder = '') => h('input', { spellcheck: false, autocapitalize: 'off', autocomplete: 'off', value, placeholder });
  const list = (value, placeholder) => h('textarea', { class: 'value', rows: Math.max(2, value.length), spellcheck: false, autocapitalize: 'off', value: value.join('\n'), placeholder });
  const place = line('', 'https://mcp.example.com');
  const authorize = line(oauth.authorize, 'https://example.com/oauth/authorize');
  const token = line(oauth.token, 'https://example.com/oauth/token');
  const scopes = list(oauth.scopes ?? [], 'One per line');
  const extra = list(Object.entries(oauth.extra ?? {}).map(([name, value]) => `${name} = ${value}`), 'audience = api.example.com');
  const redirect = line(oauth.redirect);
  let found = { authorize: oauth.authorize, register: oauth.register };
  const register = () => (found.authorize && found.authorize === authorize.value.trim() ? found.register ?? '' : '');
  const look = button('Look it up', async () => {
    found = await call('find_sign_in', { place: place.value.trim() });
    [authorize.value, token.value] = [found.authorize, found.token];
    scopes.value = (found.scopes ?? []).join('\n');
    extra.value = Object.entries(found.extra ?? {}).map(([name, value]) => `${name} = ${value}`).join('\n');
    suggest([new URL(place.value.includes('://') ? place.value.trim() : `https://${place.value.trim()}`).host]);
    draw();
  });
  const own = h('div', { class: 'group' },
    labeled('If it says how to sign in, as MCP servers do', h('div', { class: 'row' }, place, look)),
    labeled('Page where you say yes', authorize), labeled('Address that gives the tokens', token));
  const more = labeled('Anything else its page needs', extra, 'One per line: name = value');
  const app = h('div', { class: 'group' });
  const rest = h('div', { class: 'group' }, own, labeled('Scopes to ask for', scopes, 'If you change them, sign in again.'), more, app,
    labeled('Another redirect address', redirect, 'Only if the service doesn’t take the one of this computer. You’ll paste the address where the browser ends.'));
  const draw = () => {
    const about = chosen();
    rest.hidden = !service.value;
    own.hidden = Boolean(about);
    more.hidden = Boolean(about) && !extra.value;
    const isAlone = !about && Boolean(register());
    app.replaceChildren(...[isAlone ? h('p', { class: 'hint' }, 'It registers the app by itself, so there’s nothing else to fill in.') : registering({ ...(about ?? other), redirect: redirect.value.trim() || (about ?? other).redirect })].flat().filter(Boolean));
    if (!service.value || isAlone) return;
    lines.dropEmpty();
    for (const [name, kind] of [['CLIENT_ID', 'text'], ['CLIENT_SECRET', 'secret']]) if (!lines.names().some((other) => other.endsWith(name))) lines.add({ name, kind });
  };
  for (const box of [authorize, redirect]) box.addEventListener('change', draw);
  draw();
  if (!entry.oauth && chosen()) suggest(chosen().hosts);
  return {
    node: [h('small', {}, 'For services that work with your account instead of a key. You say yes in your browser, and the app keeps the token and renews it.'), service, rest], focus: service,
    read: () => ({ oauth: { ...(service.value === 'other' ? { authorize: authorize.value, token: token.value, register: register() } : { service: service.value }),
      scopes: scopes.value.split(/\s+/).filter(Boolean), extra: textsOf(extra.value), redirect: redirect.value } }),
  };
}

/** Lines of `name = text`. */
const textsOf = (text) => Object.fromEntries(text.split('\n').filter((line) => line.includes('=')).map((line) => [line.slice(0, line.indexOf('=')).trim(), line.slice(line.indexOf('=') + 1).trim()]));

const parsed = (text) => {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
};
/** A text as it is, unless it would be read back as something else. */
const written = (value) => (typeof value === 'string' && typeof parsed(value) === 'string' && parsed(value) === value ? value : JSON.stringify(value));
const pairsOf = (text) => Object.fromEntries(text.split('\n').filter((line) => line.includes('=')).map((line) => [line.slice(0, line.indexOf('=')).trim(), parsed(line.slice(line.indexOf('=') + 1).trim())]).filter(([name, value]) => name && value !== ''));

export const DECISIONS = [['always', 'Allow'], ['ask', 'Ask'], ['never', 'Never']];
function exceptionsEditor(exceptions) {
  const rows = h('div', { class: 'lines' });
  const add = ({ methods = [], path = '', decision = 'always' } = {}) => {
    const chosen = methods.join(', ');
    const options = [['', 'Any'], ...METHODS];
    if (chosen && !options.some(([key]) => key === chosen)) options.push([chosen, chosen]);
    const method = select(options, chosen, null, { 'aria-label': 'Method' });
    const where = h('input', { class: 'path-rule', spellcheck: false, autocapitalize: 'off', placeholder: '/v1/customers/*', 'aria-label': 'Address', value: path });
    const what = select(DECISIONS, decision, null, { 'aria-label': 'What happens' });
    const row = h('div', { class: 'line' }, method, where, what, iconButton('close', 'Remove this rule', () => row.remove()));
    row.read = () => ({ methods: method.value ? method.value.split(', ') : [], path: where.value.trim(), decision: what.value });
    rows.append(row);
    return where;
  };
  exceptions.forEach(add);
  return { node: h('div', { class: 'group' }, rows, h('div', {}, button([glyph('plus'), 'Rule'], () => add().focus(), { class: 'quiet' }))), read: () => [...rows.children].map((row) => row.read()).filter(({ path }) => path) };
}

/** The parts this entry has, and buttons to add the others. `form` is what they need from the rest of the form. */
function optionalParts(whole, lines, form) {
  const open = new Map();
  const list = h('div', { class: 'parts' });
  const more = h('div', { class: 'more' });
  const add = (key, entry = whole, focus = false) => {
    const { label, make } = PARTS[key];
    const part = make(entry, lines, form);
    const node = h('section', { class: 'part' }, h('header', {}, h('h3', {}, label), iconButton('close', `Remove: ${label}`, () => {
      node.remove();
      open.delete(key);
      drawMore();
    })), part.node);
    open.set(key, part);
    list.append(node);
    drawMore();
    if (focus) (part.focus ?? node.querySelector('input, textarea'))?.focus();
  };
  const drawMore = () => more.replaceChildren(...Object.entries(PARTS).filter(([key]) => !open.has(key)).map(([key, { label }]) =>
    button([glyph('plus'), label], () => add(key, { ...whole, ...NOTHING, name: form.name() }, true), { class: 'add' })));
  drawMore();
  Object.keys(PARTS).filter((key) => PARTS[key].has(whole)).forEach((key) => add(key));
  return { nodes: [list, more], add, has: (key) => open.has(key), read: () => Object.assign({}, NOTHING, ...[...open.values()].map((part) => part.read())) };
}

/** Edits an entry, or makes a new one if `entry` is missing. `saved` gets the vault and the entry. */
export async function edit(view, vault, entry, saved) {
  const known = await knownServices();
  signIns ??= await call('sign_in_services');
  const whole = entry ? await call('reveal', { vault: vault.id, entry: entry.id }) : { name: '', description: '', icon: {}, fields: [{}], hosts: [], inBody: false, ...NOTHING };
  const names = h('datalist', { id: 'services' }, known.map(({ name }) => h('option', { value: name })));
  const name = h('input', { class: 'big', required: true, placeholder: 'Name, such as Stripe', 'aria-label': 'Name', value: whole.name, autofocus: true, oninput: () => {
    picker.update();
    recognize();
  } });
  name.setAttribute('list', 'services');
  const picker = iconPicker(whole.icon, () => name.value);
  picker.row.hidden = true;
  const lines = lineEditor(whole.fields);
  const description = h('textarea', { rows: 2, value: whole.description, placeholder: 'What it’s for, so agents find the right one. For example: live payments of the shop.' });
  const hosts = hostsBox(whole.hosts);
  const inBody = toggle('Also allow it in the body', whole.inBody, null, 'Needed by services that take keys in a form or in JSON. Otherwise only in the URL and headers.');
  const vaults = view.vaults.filter((other) => other.isOpen);
  const target = select(vaults.map((other) => [other.id, other.name]), vault.id, null, { 'aria-label': 'Vault', onchange: () => (moves.hidden = !entry || target.value === vault.id) });
  const moves = h('small', { class: 'known', hidden: true }, 'It moves there when you save. Agents can do the same as before with it, and links to it go on working.');
  const about = h('small', { class: 'known', hidden: true });

  let filled = '';
  /** Where a service is, unless there's something there already. */
  const suggest = (places) => {
    if (hosts.value && hosts.value !== filled) return;
    filled = places.join('\n');
    hosts.value = filled;
    hosts.dispatchEvent(new Event('input'));
  };
  const parts = optionalParts(whole, lines, { suggest, name: () => name.value });
  /** Fills in what's known about a service, unless there's something there already. */
  const recognize = () => {
    const service = known.find((one) => one.name.toLowerCase() === name.value.trim().toLowerCase());
    about.hidden = !service || Boolean(entry);
    if (!service || entry) return;
    about.textContent = `${service.name} is a known service, so its addresses, its documentation and how to check it are filled in.`;
    suggest(service.hosts);
    if (!parts.has('docs')) parts.add('docs', { ...whole, ...NOTHING, docs: [service.docs] });
    if (!whole.icon.color) picker.setColor(service.color);
  };

  /** A QR code can also be pasted or dropped anywhere on the form, and so can a certificate. */
  const take = async (items) => {
    const isPicture = (file) => file.type.startsWith('image/');
    const [pictures, files] = [[...items].filter(isPicture), [...items].filter((file) => !isPicture(file))];
    try {
      const codes = pictures.length ? await readPictures(pictures) : [];
      lines.dropEmpty();
      codes.forEach((code) => lines.add(codeField(code)));
      const others = [];
      for (const file of files) {
        const client = await clientIn(file);
        if (client) Object.entries(client).forEach(([name, value]) => lines.fill(name, value, name === 'CLIENT_ID' ? 'text' : 'secret'));
        else others.push(file);
      }
      await lines.addFiles(others);
    } catch (error) {
      say(error);
    }
  };
  /** Its public half is on the page of the entry, once it's saved. */
  const makeKey = async () => {
    const [value] = await call('new_ssh_key', { name: name.value.trim() || 'Agent Key Vault' });
    lines.dropEmpty();
    lines.add({ name: lines.names().includes('SSH_KEY') ? '' : 'SSH_KEY', value });
    say('The new key is in its line. Save the entry to see the public key, which is the one you give to others.');
  };

  const box = dialog(entry ? 'Edit entry' : 'New entry', [
    h('div', { class: 'heading' }, h('button', { type: 'button', class: 'icon-button', title: 'Change the icon', 'aria-label': 'Change the icon', onclick: () => (picker.row.hidden = !picker.row.hidden) }, picker.preview), name, vaults.length > 1 && target),
    names, picker.row, about, moves,
    labeled('Description', description),
    h('fieldset', {}, h('legend', {}, 'Lines'), lines.node, h('div', { class: 'row' },
      button([glyph('plus'), 'Line'], () => lines.add().focus(), { class: 'quiet' }),
      button('Paste a .env…', () => pasteEnv(lines), { class: 'quiet' }),
      button([glyph('qr'), 'Code from a QR…'], () => pickPictures(take), { class: 'quiet', title: 'You can also paste or drop a picture of the QR code' }),
      button([glyph('file'), 'Certificate or file…'], () => pickFiles(take), { class: 'quiet', title: 'You can also drop it here' }),
      button([glyph('key'), 'New SSH key'], makeKey, { class: 'quiet' }))),
    h('div', { class: 'group' }, labeled('Where it can go', hosts, 'One per line, for web requests, Git and SSH. *.example.com covers every subdomain. Other places need the “Use new places” permission.'), inBody.row),
    parts.nodes,
  ], 'Save', async () => {
    const id = await call('save_entry', { vault: entry ? vault.id : target.value, entry: {
      ...whole, ...parts.read(), name: name.value, icon: picker.value, description: description.value, fields: lines.read(), hosts: readHosts(hosts), inBody: inBody.input.checked,
    } });
    if (entry && target.value !== vault.id) await call('organize', { steps: [{ action: 'move', entry: id, to: target.value }] });
    saved?.(target.value, id);
  }, { wide: true });
  box.addEventListener('paste', async (event) => {
    if (event.clipboardData.files.length) {
      event.preventDefault();
      await take(event.clipboardData.files);
    }
  });
  box.addEventListener('dragover', (event) => event.preventDefault());
  box.addEventListener('drop', (event) => {
    event.preventDefault();
    if (event.dataTransfer.files.length) take(event.dataTransfer.files);
  });
}
