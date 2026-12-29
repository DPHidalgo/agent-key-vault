// Changing a key step by step: get a new one, check it, save it, find who used the old one and revoke it.

import { button, call, dialog, h, plural, some, valueInput } from './dom.js';
import { glyph } from './glyphs.js';

export const canChange = (entry) => entry.fields.some(({ kind }) => kind === 'secret');

export function changeKey(vault, entry) {
  const target = { vault: vault.id, entry: entry.id };
  const lines = entry.fields.filter(({ kind }) => kind === 'secret').map(({ name }, index) => {
    const value = valueInput('secret', '', { placeholder: 'New value', autofocus: index === 0, 'aria-label': name });
    return { name, value, row: h('div', { class: 'labeled' }, h('code', {}, name), h('div', { class: 'row' }, value.input, value.show)) };
  });
  let isRefused = false;
  const box = dialog(`Change the key of ${entry.name}`, [
    h('ol', { class: 'steps' },
      h('li', {}, h('strong', {}, 'Make a new one'), entry.keysPage ? h('p', {}, button([glyph('link'), entry.keysPage.replace(/^https?:\/\//, '')], () => call('open_link', { url: entry.keysPage }), { class: 'link with-glyph' }))
        : h('p', { class: 'hint' }, 'On the site of the service. Don’t revoke the old one yet.')),
      h('li', {}, h('strong', {}, 'Paste it here'), h('p', { class: 'hint' }, lines.length > 1 ? 'Leave what doesn’t change empty. The old one keeps working until you revoke it.' : 'The old one keeps working until you revoke it.'), lines.map(({ row }) => row))),
  ], entry.canTest ? 'Check and save' : 'Save', async () => {
    const fields = lines.map(({ name, value }) => ({ name, value: value.input.value, kind: 'secret', expires: 0 })).filter(({ value }) => value.trim());
    if (!fields.length) throw 'Paste the new key first.';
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

/** What's left to do. The app looks for whoever still has the old key. */
function done({ id, name }, { tested, revoke, url }) {
  const checked = { works: 'The new key works, and it’s saved.', fails: 'The new key is saved, even if the service refuses it.', unsure: 'The new key is saved. It couldn’t be checked.' }[tested.verdict];
  const places = h('div', { class: 'places' }, h('p', { class: 'searching hint' }, h('span', { class: 'spinner small' }), 'Looking for whoever still has the old one…'));
  dialog(`${name} has a new key`, [
    h('p', { class: 'chip good' }, glyph('check'), checked),
    revoke ? places : h('p', {}, 'The old one no longer works, so there’s nothing else to do.'),
    revoke && h('div', { class: 'group' }, h('h3', {}, 'Then revoke the old one'), h('p', { class: 'hint' }, 'Until you do, whoever has it can use it. There’s a reminder in Suggestions.'),
      h('div', { class: 'row' }, url && button([glyph('link'), 'Open its page'], () => call('open_link', { url })), button('It’s revoked already', async (control) => {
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
