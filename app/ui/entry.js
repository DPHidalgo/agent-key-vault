// One entry: looking at it, and changing it.

import { accessSections } from './access.js';
import { ask, button, call, dialog, fold, h, icon, iconPicker, labeled, plural, say, select, toggle, valueInput } from './dom.js';

const KINDS = [['secret', 'Secret'], ['text', 'Plain text'], ['totp', 'One-time code']];
const SHOWN_FOR = 30_000;

export function entryPage(view, vault, entry, go) {
  return [
    h('header', { class: 'title' }, icon(entry.icon, entry.name, 'large'),
      h('div', {}, h('h1', {}, entry.name), h('p', {}, 'In ', button(vault.name, () => go({ name: 'vault', vault: vault.id }), { class: 'link' }), expiry(entry))),
      button('Edit', () => edit(view, vault, entry)),
      button('Delete…', () => ask(`Delete “${entry.name}”?`, 'Agents that use it will stop working. Daily backups of the vault keep it for a while.', 'Delete', async () => {
        await call('delete_entry', { vault: vault.id, entry: entry.id });
        go({ name: 'vault', vault: vault.id });
      }))),
    h('section', {}, entry.fields.length ? h('div', { class: 'fields' }, entry.fields.map((field) => fieldRow(vault, entry, field))) : h('p', { class: 'hint' }, 'Nothing here yet.'),
      entry.notes && h('p', { class: 'notes' }, entry.notes)),
    h('section', {}, h('h2', {}, 'Where web requests can send it'),
      entry.hosts.length ? h('p', { class: 'hosts' }, entry.hosts.map((host) => h('code', {}, host))) : h('p', { class: 'hint' }, 'Nowhere yet. The first time an agent needs a new place, you’ll be asked.')),
    accessSections(`entry-${entry.id}`, entry, vault, view.agents, async (access, agents) => {
      const whole = await call('reveal', { vault: vault.id, entry: entry.id });
      await call('save_entry', { vault: vault.id, entry: { ...whole, access, agents } });
    }),
    h('section', {}, usage(vault, entry), entry.previous.length > 0 && versions(vault, entry)),
  ];
}

export function expiry(entry) {
  if (!entry.expires) return null;
  const days = Math.ceil((new Date(`${entry.expires}T23:59:59`) - Date.now()) / 86_400_000);
  const text = days <= 0 ? 'Expired' : days <= 30 ? `Expires in ${plural(days, 'day')}` : `Expires on ${new Date(`${entry.expires}T12:00`).toLocaleDateString()}`;
  return h('span', { class: days <= 7 ? 'badge warning' : 'badge' }, text);
}

function fieldRow(vault, entry, field) {
  const value = h('span', { class: 'shown' }, field.kind === 'text' ? field.value : field.kind === 'totp' ? 'Changes every 30 seconds' : '••••••••••••');
  const hidden = value.textContent;
  let timer;
  const hide = () => {
    clearTimeout(timer);
    value.textContent = hidden;
    show.textContent = 'Show';
  };
  const show = button('Show', async () => {
    if (show.textContent === 'Hide') return hide();
    const whole = await call('reveal', { vault: vault.id, entry: entry.id });
    value.textContent = whole.fields.find((other) => other.name === field.name)?.value ?? '';
    show.textContent = 'Hide';
    timer = setTimeout(hide, SHOWN_FOR);
  }, { class: 'quiet', hidden: field.kind !== 'secret' });
  const copy = button(field.kind === 'totp' ? 'Copy code' : 'Copy', async () => {
    await call('copy_field', { vault: vault.id, entry: entry.id, field: field.name });
    say('Copied. The clipboard is cleared in 30 seconds.');
  }, { class: 'quiet' });
  return h('div', { class: 'field' }, h('code', {}, field.name), value, show, copy);
}

function usage(vault, entry) {
  const encoded = (text) => text.replace(/[%\s"'#]/g, encodeURIComponent);
  return fold(`usage-${entry.id}`, 'Use it from a script or a .env file', h('p', { class: 'hint' }, 'These links are safe to commit. Run your command with ', h('code', {}, 'akv run --env-file .env -- npm start'), '.'),
    entry.fields.map(({ name }) => {
      const line = `${name}=akv://${encoded(vault.name)}/${encoded(entry.name)}/${name}`;
      return h('div', { class: 'field' }, h('code', { class: 'long' }, line), button('Copy', () => call('copy_text', { text: line }), { class: 'quiet' }));
    }));
}

const versions = (vault, entry) => fold(`versions-${entry.id}`, plural(entry.previous.length, 'earlier version'),
  entry.previous.map((version) => h('div', { class: 'field' },
    h('span', {}, new Date(version.time).toLocaleString()), h('span', { class: 'shown' }, version.fields.map((field) => field.name).join(', ')),
    button('Restore', async () => {
      const whole = await call('reveal', { vault: vault.id, entry: entry.id });
      const { fields } = whole.previous.find((other) => other.time === version.time);
      await call('save_entry', { vault: vault.id, entry: { ...whole, fields } });
      say('Restored. The values you had are now an earlier version.');
    }, { class: 'quiet' }))));

/** Lines with a name, a value and a kind. */
export function lineEditor(fields) {
  const lines = h('div', { class: 'lines' });
  const add = (field = { name: '', value: '', kind: 'secret' }) => {
    const name = h('input', { class: 'name', placeholder: 'API_KEY', 'aria-label': 'Name', spellcheck: false, autocapitalize: 'off', autocomplete: 'off', value: field.name });
    const value = valueInput(field.kind, field.value, { 'aria-label': 'Value' });
    const kind = select(KINDS, field.kind, null, { 'aria-label': 'Kind', onchange: () => value.setKind(kind.value) });
    const line = h('div', { class: 'line' }, name, value.input, value.show, kind,
      h('button', { type: 'button', class: 'quiet', 'aria-label': 'Remove line', onclick: () => line.remove() }, '✕'));
    line.read = () => ({ name: name.value, value: value.input.value, kind: kind.value });
    lines.append(line);
    return name;
  };
  fields.forEach(add);
  return {
    node: lines,
    add,
    dropEmpty: () => [...lines.children].filter((line) => !line.read().name && !line.read().value).forEach((line) => line.remove()),
    read: () => [...lines.children].map((line) => line.read()),
  };
}

export const hostsBox = (hosts) => h('textarea', { rows: Math.max(2, hosts.length), spellcheck: false, autocapitalize: 'off', placeholder: 'api.example.com', value: hosts.join('\n') });
export const readHosts = (box) => box.value.split(/[\s,]+/).filter(Boolean);

/** Edits an entry, or makes a new one if `entry` is missing. */
export async function edit(view, vault, entry, saved) {
  const whole = entry ? await call('reveal', { vault: vault.id, entry: entry.id }) : { name: '', icon: {}, fields: [{ name: '', value: '', kind: 'secret' }], hosts: [], notes: '', expires: '', inBody: false };
  const name = h('input', { required: true, placeholder: 'Stripe', value: whole.name, autofocus: !entry, oninput: () => picker.update() });
  const picker = iconPicker(whole.icon, () => name.value);
  const lines = lineEditor(whole.fields);
  const hosts = hostsBox(whole.hosts);
  const inBody = toggle('Also allow it in the body', whole.inBody, null, 'Needed by services that take keys in a form or in JSON. Otherwise only in the URL and headers.');
  const expires = h('input', { type: 'date', value: whole.expires });
  const notes = h('textarea', { rows: 2, value: whole.notes, placeholder: 'Agents can read this. Say what it’s for or which plan it has.' });
  const vaults = view.vaults.filter((other) => other.isOpen);
  const target = select(vaults.map((other) => [other.id, other.name]), vault.id);

  dialog(entry ? `Edit ${entry.name}` : 'New entry', [
    labeled('Name', name),
    !entry && vaults.length > 1 && labeled('Vault', target),
    picker.row,
    h('fieldset', {}, h('legend', {}, 'Lines'), lines.node, h('div', { class: 'row' },
      h('button', { type: 'button', onclick: () => lines.add().focus() }, 'Add line'),
      h('button', { type: 'button', onclick: () => pasteEnv(lines) }, 'Paste a .env…'))),
    labeled('Where web requests can send it', hosts, 'One per line. *.example.com covers every subdomain. A new place always asks you first.'),
    inBody.row,
    labeled('Expires', expires, 'You’ll get a reminder a week before.'),
    labeled('Notes', notes),
  ], 'Save', async () => {
    const id = await call('save_entry', { vault: entry ? vault.id : target.value, entry: {
      ...whole, name: name.value, icon: picker.value, fields: lines.read(), hosts: readHosts(hosts), inBody: inBody.input.checked, expires: expires.value, notes: notes.value,
    } });
    saved?.(entry ? vault.id : target.value, id);
  }, { wide: true });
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
