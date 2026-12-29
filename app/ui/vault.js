// A vault: which one it is, where it's kept, how it opens and what agents can do with it.

import { accessSections, saveVaultAccess } from './access.js';
import { edit } from './entry.js';
import { ask, button, call, dialog, h, icon, iconPicker, labeled, newPassword, passwordInput, plural, say, select, toggle } from './dom.js';

const OTHER = 'other';

export function vaultPage(view, vault, go) {
  const header = (...buttons) => h('header', { class: 'title' }, icon(vault.icon, vault.name, 'large'),
    h('div', {}, h('h1', {}, vault.name), h('p', {}, vault.isOpen ? `Vault with ${plural(vault.entries.length, 'entry', 'entries')}` : 'Locked vault')), buttons);
  const problem = vault.problem && h('p', { class: 'banner' }, vault.problem);
  if (!vault.isOpen) return [header(), problem, h('section', {}, unlockForm(vault)), place(vault)];
  const openEditor = (id, entry) => go({ name: 'entry', vault: id, entry });
  return [
    header(button('New entry', () => edit(view, vault, null, openEditor), { class: 'primary' }), button('Edit…', () => rename(vault))),
    problem,
    accessSections(`vault-${vault.id}`, vault, null, view.agents, saveVaultAccess(vault)),
    h('section', {}, h('h2', {}, 'Password'),
      toggle('The main password opens it', vault.isLinked, (link) => call('link_vault', { vault: vault.id, link }), 'Otherwise you type its own password each time you start the app.').row,
      h('div', { class: 'row' }, button('Change its password…', () => changePassword(vault)), !vault.isLinked && button('Lock now', () => call('lock_vault', { vault: vault.id })))),
    place(vault, view),
    h('section', {}, button('Delete vault…', () => ask(`Delete “${vault.name}”?`, `This deletes the file on every synced device. One last encrypted copy stays on this computer.`, 'Delete vault', async () => {
      say(`Deleted. The last copy is at ${await call('delete_vault', { vault: vault.id })}`);
      go({ name: 'home' });
    }), { class: 'danger' })),
  ];
}

const place = (vault, view) => h('section', {}, h('h2', {}, 'File'), vault.paths.map((path) => h('p', { class: 'path' }, path)),
  h('div', { class: 'row' }, vault.paths[0] && button('Show in folder', () => call('show_file', { path: vault.paths[0] })), view && button('Move…', () => move(view, vault))));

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
  } }, password.row, link.row, h('div', { class: 'row' }, submit, others));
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
