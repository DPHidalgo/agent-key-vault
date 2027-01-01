// A vault: which one it is, where it's kept, how it opens and what agents can do with it.

import { above, accessEditor, saveVaultAccess } from './access.js';
import { ask, button, call, dialog, fromNow, h, icon, iconButton, iconPicker, labeled, menuButton, newPassword, passwordInput, plural, say, select, setting, some, toggle } from './dom.js';
import { edit } from './editor.js';
import { glyph } from './glyphs.js';
import { rescue } from './sheet.js';

const OTHER = 'other';
const DELETE = 'delete';
export const COMES_BACK = 'You can put it back for 30 days, on the page of its vault.';

export function vaultPage(view, vault, go) {
  const problem = vault.problem && h('p', { class: 'banner' }, vault.problem);
  const show = vault.paths[0] && ['folder', 'Show its file', () => call('show_file', { path: vault.paths[0] })];
  const header = (...buttons) => h('header', { class: 'title' }, icon(vault.icon, vault.name, 'large'),
    h('div', {}, h('h1', {}, vault.name), h('p', {}, vault.isOpen ? `Vault with ${plural(vault.entries.length, 'entry', 'entries')}` : 'Locked vault')), buttons);
  if (!vault.isOpen) return [header(show && menuButton('More', [show])), problem, h('section', { class: 'narrow' }, unlockForm(vault))];
  const newEntry = () => edit(view, vault, null, (id, entry) => go({ name: 'vault', vault: id, entry }));
  const remove = () => ask(`Delete “${vault.name}”?`, 'This deletes the file on every synced device. One last encrypted copy stays on this computer.', 'Delete vault', async () => {
    say(`Deleted. The last copy is at ${await call('delete_vault', { vault: vault.id })}`);
    go({ name: 'all' });
  });
  return [
    header(button([glyph('plus'), 'New entry'], newEntry, { class: 'primary' }), menuButton('More', [
      ['edit', 'Name and icon…', () => rename(vault)],
      vault.entries.length > 0 && ['all', 'Move or delete several…', () => tidyUp(view, vault)],
      show,
      ['folder', 'Move to another folder…', () => move(view, vault)],
      ['key', 'Change its password…', () => changePassword(vault)],
      !vault.isLinked && ['lock', 'Lock it now', () => call('lock_vault', { vault: vault.id })],
      ['trash', 'Delete vault…', remove, true],
    ])),
    problem,
    h('section', {}, h('h2', {}, 'What agents can do with its entries'),
      accessEditor(`vault-${vault.id}`, vault, above(view.settings), 'Same as Settings', view.agents, saveVaultAccess(vault))),
    h('section', {}, h('div', { class: 'card' },
      toggle('The main password opens it', vault.isLinked, (link) => call('link_vault', { vault: vault.id, link }), 'Otherwise you type its own password each time you start the app.').row,
      vault.paths.map((path) => setting('Encrypted file', path, null)))),
    vault.trash.length > 0 && deleted(vault),
  ];
}

const deleted = ({ id: vault, trash }) => h('section', {}, h('h2', {}, 'Deleted in the last 30 days'),
  h('div', { class: 'card' }, some(`trash-${vault}`, trash.map(({ id: entry, name, icon: image, time }) => h('div', { class: 'setting' }, icon(image, name), h('span', {}, name, h('small', {}, `Deleted ${fromNow(time)}`)),
    button('Put back', async () => say(`“${await call('restore_entry', { vault, entry })}” is back.`)),
    iconButton('trash', `Delete “${name}” for good…`, () => ask(`Delete “${name}” for good?`, 'After this, it’s only in the backups of the last few days.', 'Delete for good', () => call('forget_entry', { vault, entry }))))))));

/** The ones that are ticked go to another vault, or away. */
function tidyUp(view, vault) {
  const others = view.vaults.filter(({ id, isOpen }) => isOpen && id !== vault.id);
  const boxes = vault.entries.map((entry) => ({ entry, input: h('input', { type: 'checkbox' }) }));
  const what = select([...others.map(({ id, name }) => [id, `Move them to ${name}`]), [DELETE, 'Delete them']], others[0]?.id ?? DELETE, null, { onchange: () => explain() });
  const hint = h('p', { class: 'hint' });
  const box = dialog(`Tidy up ${vault.name}`, [
    h('div', { class: 'card pick' }, boxes.map(({ entry, input }) => h('label', { class: 'found' }, input, icon(entry.icon, entry.name), h('span', { class: 'what' }, entry.name)))),
    labeled('With the ones you choose', what), hint,
  ], 'Move', async () => {
    const chosen = boxes.filter(({ input }) => input.checked).map(({ entry }) => entry.id);
    if (!chosen.length) throw 'Choose at least one entry.';
    await call('organize', { steps: chosen.map((entry) => (what.value === DELETE ? { action: 'delete', entry } : { action: 'move', entry, to: what.value })) });
  });
  const submit = box.querySelector('[type=submit]');
  const explain = () => {
    const isDelete = what.value === DELETE;
    submit.textContent = isDelete ? 'Delete' : 'Move';
    submit.className = isDelete ? 'danger' : 'primary';
    hint.textContent = isDelete ? 'Agents that use them will stop working. You can put them back for 30 days, on this page.' : 'Agents can do the same as before with them, and links to them go on working.';
  };
  explain();
}

/** `others` go next to the button. */
export function unlockForm(vault, autofocus = true, ...others) {
  const password = passwordInput(`Password of ${vault.name}`, { autofocus });
  const link = toggle('The main password opens it from now on', true);
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Unlock');
  return h('form', { class: 'unlock', onsubmit: async (event) => {
    event.preventDefault();
    submit.disabled = true;
    try {
      await call('unlock_vault', { vault: vault.id, password: password.value, link: link.input.checked });
    } catch (error) {
      say(error);
    } finally {
      submit.disabled = false;
    }
  } }, password.row, link.row, h('div', { class: 'row' }, submit, others),
    vault.canRescue && button('I forgot its password…', () => rescue(vault), { class: 'link forgot' }));
}

function rename(vault) {
  const name = h('input', { required: true, value: vault.name, oninput: () => picker.update() });
  const picker = iconPicker(vault.icon, () => name.value);
  dialog('Edit vault', [labeled('Name', name), picker.row], 'Save', () =>
    call('update_vault', { vault: vault.id, name: name.value, icon: picker.value, access: vault.access, agents: vault.agents }));
}

function changePassword(vault) {
  const password = newPassword('New password');
  dialog(`Password of ${vault.name}`, password.rows, 'Change', () => call('change_vault_password', { vault: vault.id, new: password.read() }));
}

function move(view, vault) {
  const folder = folderPicker(view);
  dialog(`Move ${vault.name}`, folder.row, 'Move', async () => call('move_vault', { vault: vault.id, folder: folder.read() }));
}

/** Synced folders found on this computer, or any other. */
export function folderPicker(view) {
  let other;
  const options = () => [...view.suggestedFolders.map(({ name, path }) => [path, name]), ...(other ? [[other, other]] : []), [OTHER, 'Another folder…']];
  const hint = h('small', {});
  const update = () => (hint.textContent = list.value);
  const list = h('select', { onchange: async () => {
    if (list.value === OTHER) {
      const picked = await call('pick_folder');
      other = picked ?? other;
      fill(picked ?? view.suggestedFolders[0].path);
    }
    update();
  } });
  const fill = (value) => {
    list.replaceChildren(...options().map(([key, label]) => h('option', { value: key }, label)));
    list.value = value;
  };
  fill(view.suggestedFolders[0].path);
  update();
  return { row: h('label', { class: 'labeled' }, h('span', {}, 'Keep it in'), list, hint), read: () => list.value };
}

export function newVault(view, go) {
  const name = h('input', { required: true, placeholder: 'Work', autofocus: true, oninput: () => picker.update() });
  const picker = iconPicker({}, () => name.value);
  const folder = folderPicker(view);
  const password = newPassword('Its own password');
  const link = toggle('The main password opens it too', true, null, 'Its own password is what you need to open it on another computer.');
  dialog('New vault', [labeled('Name', name), picker.row, folder.row, password.rows, link.row], 'Create', async () => {
    const id = await call('create_vault', { name: name.value, icon: picker.value, password: password.read(), folder: folder.read(), link: link.input.checked });
    go({ name: 'vault', vault: id });
  });
}

/** Looks for vaults in a folder, for example one synced from another computer. */
export async function openExisting(view) {
  const known = view.suggestedFolders.filter(({ path }) => !view.folders.includes(path));
  const choice = select([...known.map(({ name, path }) => [path, name]), [OTHER, 'Another folder…']], known[0]?.path ?? OTHER);
  dialog('Open an existing vault', [
    labeled('Look in', choice), h('p', { class: 'hint' }, 'Every .akv file in that folder appears in the list. Open each one with its own password.'),
  ], 'Look', async () => {
    const folder = choice.value === OTHER ? await call('pick_folder') : choice.value;
    if (!folder) throw 'cancelled';
    await call('add_folder', { folder });
    const { vaults } = await call('view');
    say(vaults.some((vault) => vault.paths.some((path) => path.startsWith(folder))) ? 'Found. Unlock it in the list.' : 'There are no vaults there yet. They’ll appear when they sync.');
  });
}
