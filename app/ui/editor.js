// Adding and changing an entry. Only what most entries need is there at first; the rest is one click away.

import { button, call, dialog, h, iconButton, iconPicker, labeled, readFile, say, select, toggle, valueInput } from './dom.js';
import { glyph } from './glyphs.js';

const KINDS = [['secret', 'Secret'], ['text', 'Plain text'], ['otp', 'One-time code']];
const PASSWORD_LENGTH = 32;

let services;
export const knownServices = async () => (services ??= await call('services'));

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
    const value = valueInput(field.kind ?? 'secret', field.value ?? '', { 'aria-label': 'Value' });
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
    const line = h('div', { class: 'line' }, name, value.input, h('span', { class: 'tools' }, value.show, generate, picture, temporary), kind,
      iconButton('close', 'Remove line', () => line.remove()), expiry);
    line.read = () => ({ name: name.value, value: value.input.value, kind: kind.value, expires: until.value ? new Date(until.value).getTime() : 0 });
    settle();
    lines.append(line);
    return name;
  };
  fields.forEach(add);
  return {
    node: lines,
    add,
    names: () => [...lines.children].map((line) => line.read().name),
    dropEmpty: () => [...lines.children].filter((line) => !line.read().name && !line.read().value).forEach((line) => line.remove()),
    read: () => [...lines.children].map((line) => line.read()),
  };
}

const codeName = (label) => `${(label.split(':')[0] || 'LOGIN').toUpperCase().replace(/[^A-Z0-9]+/g, '_')}_CODE`;
const codeField = ({ label, link }) => ({ name: codeName(label), value: link, kind: 'otp' });

function pickPictures(action) {
  const file = h('input', { type: 'file', accept: 'image/*', multiple: true, onchange: () => action([...file.files]).catch(say) });
  file.click();
}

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
    method: 'POST', url: '', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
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
const NOTHING = { instructions: '', docs: [], expires: 0, deleteExpired: false, scopes: { columns: [], rows: [] }, test: null, renew: null };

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
      return { node: [date, remove.row], focus: date, read: () => ({ expires: new Date(`${date.value}T23:59:59`).getTime(), deleteExpired: remove.input.checked }) };
    },
  },
  scopes: {
    label: 'Scopes', has: (entry) => entry.scopes.rows.length, make(entry) {
      const editor = scopesEditor(entry.scopes);
      return { node: [h('small', {}, 'What its service lets this key do. It’s a note, so agents pick the right key.'), editor.node], read: () => ({ scopes: editor.read() }) };
    },
  },
  test: {
    label: 'How to check it', has: (entry) => entry.test, make(entry) {
      const editor = requestEditor(entry.test ?? {});
      return { node: [h('small', {}, 'A harmless request that only works with a good key. Known services have their own, so they don’t need this.'), editor.node], focus: editor.url, read: () => ({ test: editor.read() }) };
    },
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
        node: [h('small', {}, 'How to get a new token before the old one expires. This is what most OAuth services need; put the token URL of yours.'), editor.node,
          labeled('Save from its answer', save, 'One per line: the line of this entry, and where it is in the JSON answer.'),
          labeled('Where the answer says how many seconds it lasts', lasts)],
        focus: editor.url,
        read: () => ({ renew: {
          request: editor.read(), lasts: lasts.value.trim(),
          save: Object.fromEntries(save.value.split('\n').filter((line) => line.includes('=')).map((line) => line.split('=').map((part) => part.trim()))),
        } }),
      };
    },
  },
};

/** The parts this entry has, and buttons to add the others. */
function optionalParts(whole, lines) {
  const open = new Map();
  const list = h('div', { class: 'parts' });
  const more = h('div', { class: 'more' });
  const add = (key, entry = whole, focus = false) => {
    const { label, make } = PARTS[key];
    const part = make(entry, lines);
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
    button([glyph('plus'), label], () => add(key, { ...whole, ...NOTHING }, true), { class: 'add' })));
  drawMore();
  Object.keys(PARTS).filter((key) => PARTS[key].has(whole)).forEach((key) => add(key));
  return { nodes: [list, more], add, has: (key) => open.has(key), read: () => Object.assign({}, NOTHING, ...[...open.values()].map((part) => part.read())) };
}

/** Edits an entry, or makes a new one if `entry` is missing. `saved` gets the vault and the entry. */
export async function edit(view, vault, entry, saved) {
  const known = await knownServices();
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
  const parts = optionalParts(whole, lines);
  const description = h('textarea', { rows: 2, value: whole.description, placeholder: 'What it’s for, so agents find the right one. For example: live payments of the shop.' });
  const hosts = hostsBox(whole.hosts);
  const inBody = toggle('Also allow it in the body', whole.inBody, null, 'Needed by services that take keys in a form or in JSON. Otherwise only in the URL and headers.');
  const vaults = view.vaults.filter((other) => other.isOpen);
  const target = select(vaults.map((other) => [other.id, other.name]), vault.id, null, { 'aria-label': 'Vault' });
  const about = h('small', { class: 'known', hidden: true });

  let filled = '';
  /** Fills in what's known about a service, unless there's something there already. */
  const recognize = () => {
    const service = known.find((one) => one.name.toLowerCase() === name.value.trim().toLowerCase());
    about.hidden = !service || Boolean(entry);
    if (!service || entry) return;
    about.textContent = `${service.name} is a known service, so its addresses, its documentation and how to check it are filled in.`;
    if (!hosts.value || hosts.value === filled) {
      filled = service.hosts.join('\n');
      hosts.value = filled;
      hosts.dispatchEvent(new Event('input'));
    }
    if (!parts.has('docs')) parts.add('docs', { ...whole, ...NOTHING, docs: [service.docs] });
    if (!whole.icon.color) picker.setColor(service.color);
  };

  /** A QR code can also be pasted or dropped anywhere on the form. */
  const takePictures = async (items) => {
    const pictures = [...items].filter((file) => file.type.startsWith('image/'));
    if (!pictures.length) return false;
    try {
      const codes = await readPictures(pictures);
      lines.dropEmpty();
      codes.forEach((code) => lines.add(codeField(code)));
    } catch (error) {
      say(error);
    }
    return true;
  };

  const box = dialog(entry ? 'Edit entry' : 'New entry', [
    h('div', { class: 'heading' }, h('button', { type: 'button', class: 'icon-button', title: 'Change the icon', 'aria-label': 'Change the icon', onclick: () => (picker.row.hidden = !picker.row.hidden) }, picker.preview), name, !entry && vaults.length > 1 && target),
    names, picker.row, about,
    labeled('Description', description),
    h('fieldset', {}, h('legend', {}, 'Lines'), lines.node, h('div', { class: 'row' },
      button([glyph('plus'), 'Line'], () => lines.add().focus(), { class: 'quiet' }),
      button('Paste a .env…', () => pasteEnv(lines), { class: 'quiet' }),
      button([glyph('qr'), 'One-time code from a picture…'], () => pickPictures(takePictures), { class: 'quiet', title: 'You can also paste or drop a picture of the QR code' }))),
    h('div', { class: 'group' }, labeled('Where web requests can send it', hosts, 'One per line. *.example.com covers every subdomain. Other places need the “Use new places” permission.'), inBody.row),
    parts.nodes,
  ], 'Save', async () => {
    const vaultId = entry ? vault.id : target.value;
    const id = await call('save_entry', { vault: vaultId, entry: {
      ...whole, ...parts.read(), name: name.value, icon: picker.value, description: description.value, fields: lines.read(), hosts: readHosts(hosts), inBody: inBody.input.checked,
    } });
    saved?.(vaultId, id);
  }, { wide: true });
  box.addEventListener('paste', async (event) => {
    if ([...event.clipboardData.files].some((file) => file.type.startsWith('image/'))) {
      event.preventDefault();
      await takePictures(event.clipboardData.files);
    }
  });
  box.addEventListener('dragover', (event) => event.preventDefault());
  box.addEventListener('drop', (event) => {
    event.preventDefault();
    takePictures(event.dataTransfer.files);
  });
}
