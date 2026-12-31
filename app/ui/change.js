// Changing a key step by step: get a new one, check it, save it, find who used the old one and revoke it.

import { button, call, dialog, filler, h, iconButton, plural, say, some } from './dom.js';
import { glyph } from './glyphs.js';

const isKey = ({ kind }) => kind === 'secret' || kind === 'file';
/** The tokens of an entry where the person signs in come from the browser, so nobody has to paste them. */
const keysOf = ({ fields, signIn }) => fields.filter((field) => isKey(field) && !(signIn && /(ACCESS|REFRESH)_TOKEN$/.test(field.name)));
export const canChange = (entry) => keysOf(entry).length > 0;
const link = (url) => button([glyph('link'), url.replace(/^https?:\/\//, '')], () => call('open_link', { url }), { class: 'link with-glyph' });

export function changeKey(vault, entry) {
  const target = { vault: vault.id, entry: entry.id };
  const fields = keysOf(entry);
  const others = fields.filter(({ name }) => !entry.sshFields.includes(name)).map((field, index) => line(field, { autofocus: index === 0 }));
  const ssh = entry.sshFields.length > 0 && sshKey(entry, entry.sshFields.map((name) => fields.find((field) => field.name === name)));
  const lines = [...others, ...(ssh ? ssh.lines : [])];
  let isRefused = false;
  const box = dialog(`Change the key of ${entry.name}`, [
    others.length > 0 && ssh && h('p', { class: 'hint' }, 'Only change what you need. The rest stays as it is.'),
    others.length > 0 && h('ol', { class: 'steps' },
      h('li', {}, h('strong', {}, 'Make a new one'), entry.keysPage ? h('p', {}, link(entry.keysPage)) : h('p', { class: 'hint' }, 'On the site of the service. Don’t revoke the old one yet.')),
      h('li', {}, h('strong', {}, 'Paste it here'), h('p', { class: 'hint' }, others.length > 1 ? 'Leave what doesn’t change empty. The old one keeps working until you revoke it.' : 'The old one keeps working until you revoke it.'), others.map(({ row }) => row))),
    ssh && ssh.steps,
  ], entry.canTest ? 'Check and save' : 'Save', async () => {
    const fields = lines.map(({ name, read }) => ({ name, ...read() })).filter(({ value }) => value.trim());
    if (!fields.length) throw ssh && !others.length ? 'Make the new key first.' : 'Paste the new key first.';
    const changed = await call('change_key', { ...target, fields, anyway: isRefused });
    if (!changed.saved) {
      isRefused = true;
      submit.textContent = 'Save it anyway';
      throw `${changed.tested.detail}. Nothing has changed.`;
    }
    done(entry, changed);
  });
  const submit = box.querySelector('[type=submit]');
  // Another value is another try.
  box.addEventListener('input', () => {
    isRefused = false;
    submit.textContent = entry.canTest ? 'Check and save' : 'Save';
  });
}

function line({ name, kind }, props) {
  const { nodes, read } = filler(kind, { placeholder: 'New value', 'aria-label': name, ...props });
  return { name, read, row: h('div', { class: 'labeled' }, h('code', {}, name), h('div', { class: 'row' }, nodes)) };
}

/** The app makes the new one, so nobody has to see it. Only its public half goes anywhere. */
function sshKey(entry, [key, password]) {
  let made = null;
  const own = line(key, { placeholder: 'Or paste one' });
  const locked = password && line(password, { placeholder: 'Only if the one you paste has a password' });
  const half = h('p', { class: 'hint' }, 'You’ll have it here to copy.');
  const make = h('div', { class: 'row' }, button([glyph('key'), 'Make it here'], async () => {
    const [value, text] = await call('new_ssh_key', { name: entry.name });
    made = key.kind === 'file' ? { kind: 'file', value: btoa(value), file: 'id_ed25519' } : { kind: key.kind, value };
    make.replaceChildren(h('span', { class: 'chip good' }, glyph('check'), 'Made. Only the app has it'));
    own.row.remove();
    locked?.row.remove();
    half.replaceWith(h('div', { class: 'card' }, h('div', { class: 'field' }, h('code', { class: 'long' }, text), iconButton('copy', 'Copy the public key', async () => {
      await call('copy_text', { text });
      say('Copied.');
    }))));
  }));
  return {
    lines: [{ name: key.name, read: () => made ?? own.read() }, locked].filter(Boolean),
    steps: h('ol', { class: 'steps' },
      h('li', {}, h('strong', {}, 'Make a new SSH key'), make, own.row, locked?.row),
      h('li', {}, h('strong', {}, 'Add its public half next to the old one'), half,
        entry.sshPage ? h('p', {}, link(entry.sshPage)) : h('p', { class: 'hint' }, 'In the settings of the service, or in a new line of ~/.ssh/authorized_keys on your server.'),
        h('p', { class: 'hint' }, 'The old one keeps working until you remove it from there.'))),
  };
}

/** What's left to do. The app looks for whoever still has the old key. */
function done({ id, name }, { tested, revoke, pages }) {
  const checked = { works: 'The new key works, and it’s saved.', fails: 'The new key is saved, even if the service refuses it.', unsure: 'The new key is saved. It couldn’t be checked.' }[tested.verdict];
  const places = h('div', { class: 'places' }, h('p', { class: 'searching hint' }, h('span', { class: 'spinner small' }), 'Looking for whoever still has the old one…'));
  dialog(`${name} has a new key`, [
    h('p', { class: 'chip good' }, glyph('check'), checked),
    revoke ? places : h('p', {}, 'The old one no longer works, so there’s nothing else to do.'),
    revoke && h('div', { class: 'group' }, h('h3', {}, 'Then revoke the old one'), h('p', { class: 'hint' }, 'Until you do, whoever has it can use it. There’s a reminder in Suggestions.'),
      pages.map((page) => h('p', {}, link(page))),
      h('div', { class: 'row' }, button('It’s revoked already', async (control) => {
        await call('dismiss', { id: `revoke:${id}` });
        control.replaceWith(h('span', { class: 'hint' }, 'Good. That’s all.'));
      }, { class: 'quiet' }))),
  ], 'Done', () => {}, { cancel: null });
  if (revoke) call('users_of_old', { entry: id }).then((users) => places.replaceChildren(...usersOf(users).filter(Boolean)), (error) => places.replaceChildren(h('p', { class: 'problem' }, String(error))));
}

function usersOf({ places, linked }) {
  const files = [...Map.groupBy(places, ({ path }) => path).values()].map(([first]) => first);
  const move = (path) => async (control) => {
    await call('clean_env', { path, vault: null });
    control.replaceWith(h('span', { class: 'chip good' }, glyph('check'), 'Has a link'));
  };
  return [
    files.length ? h('h3', {}, `${plural(files.length, 'file still has', 'files still have')} the old one`) : h('p', {}, 'No file on this computer has the old one.'),
    files.length > 0 && h('div', { class: 'card' }, some('old', files.map(({ path, short, place }) => h('div', { class: 'setting file' }, h('span', {}, short),
      place === 'env' ? button('Put a link', move(path)) : button('Show', () => call('show_file', { path })))))),
    linked.length > 0 && h('p', { class: 'hint' }, `These have a link, so they already use the new one: ${linked.join(', ')}.`),
  ];
}
