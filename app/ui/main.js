import { activityPage } from './activity.js';
import { edit, entryPage, expiry } from './entry.js';
import { ask, button, call, h, icon, labeled, newPassword, place, plural, say, toggle } from './dom.js';
import { mainUnlockForm, requestList } from './requests.js';
import { settingsPage } from './settings.js';
import { folderPicker, newVault, openExisting, vaultPage } from './vault.js';

const isRequestsWindow = location.hash === '#requests';
let view;
let page = { name: 'home' };
let search = '';
/** Goes up when something in Activity may be different. */
let activityCount = 0;

const sidebar = h('nav', { 'aria-label': 'Vaults' });
const pane = h('main', {});

function go(next) {
  page = next;
  return refresh();
}

async function refresh() {
  view = await call('view');
  draw();
}

function draw() {
  if (isRequestsWindow) {
    document.body.className = 'small';
    return place(document.body, ['requests', view.requests.map(({ id }) => id)], () => h('main', {}, view.requests.length ? requestList(view) : h('p', { class: 'hint' }, 'Nothing is waiting.')));
  }
  document.body.className = view.phase;
  if (view.phase === 'new') return place(document.body, ['new', view.suggestedFolders], welcome);
  if (view.phase === 'locked') return place(document.body, ['locked'], locked);
  place(document.body, ['open'], () => [sidebar, pane]);
  settlePage();
  place(sidebar, ['sidebar', view.vaults.map(({ id, name, icon, isOpen, entries }) => [id, name, icon, isOpen, entries.map((entry) => [entry.id, entry.name, entry.icon, entry.expires, entry.hosts])]), view.requests.length, view.paused, page, search], drawSidebar);
  const { requests, ...rest } = view;
  if (page.name === 'activity') place(pane, ['activity', activityCount], () => activityPage(() => { activityCount += 1; draw(); }));
  else if (page.name === 'requests') place(pane, ['requests', requests.map(({ id }) => id)], () => [h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Requests'))), requestList(view)]);
  else place(pane, [page, rest], () => pages[page.name]());
}

/** Moves somewhere sensible if what was open is gone. */
function settlePage() {
  const vault = view.vaults.find(({ id }) => id === page.vault);
  if (page.name === 'requests' && !view.requests.length) page = { name: 'home' };
  if (page.name === 'entry' && !vault?.entries.some(({ id }) => id === page.entry)) page = vault ? { name: 'vault', vault: vault.id } : { name: 'home' };
  if (page.name === 'vault' && !vault) page = { name: 'home' };
  if (page.name === 'home' && view.vaults.length) page = { name: 'vault', vault: view.vaults[0].id };
}

const pages = {
  home: () => h('section', { class: 'empty' }, h('h1', {}, 'No vaults yet'), h('p', {}, 'Create one, or open the ones you already have in a synced folder.'),
    h('div', { class: 'row' }, button('New vault…', () => newVault(view, go), { class: 'primary' }), button('Open an existing one…', () => openExisting(view)))),
  vault: () => vaultPage(view, view.vaults.find(({ id }) => id === page.vault), go),
  entry: () => {
    const vault = view.vaults.find(({ id }) => id === page.vault);
    return entryPage(view, vault, vault.entries.find(({ id }) => id === page.entry), go);
  },
  settings: () => settingsPage(view),
};

function drawSidebar() {
  const item = (target, ...content) => h('button', { type: 'button', class: 'item', id: `go-${target.entry ?? target.vault ?? target.name}`,
    'aria-current': target.name === page.name && target.vault === page.vault && target.entry === page.entry ? 'page' : undefined, onclick: () => go(target) }, content);
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const matches = (entry, vault) => words.every((word) => [entry.name, vault.name, ...entry.hosts].join(' ').toLowerCase().includes(word));
  return [
    h('input', { type: 'search', id: 'search', placeholder: 'Search', 'aria-label': 'Search entries', value: search, oninput: (event) => {
      search = event.target.value;
      draw();
    } }),
    view.requests.length > 0 && item({ name: 'requests' }, h('span', { class: 'waiting' }, `${plural(view.requests.length, 'request')} waiting`)),
    h('div', { class: 'vaults' }, view.vaults.map((vault) => h('div', { class: 'vault' },
      h('div', { class: 'vault-name' }, item({ name: 'vault', vault: vault.id }, icon(vault.icon, vault.name), h('span', {}, vault.name), !vault.isOpen && h('span', { class: 'badge' }, 'Locked')),
        vault.isOpen && button('+', () => edit(view, vault, null, (id, entry) => go({ name: 'entry', vault: id, entry })), { class: 'quiet', 'aria-label': `New entry in ${vault.name}`, title: 'New entry' })),
      vault.entries.filter((entry) => matches(entry, vault)).map((entry) =>
        item({ name: 'entry', vault: vault.id, entry: entry.id }, icon(entry.icon, entry.name), h('span', {}, entry.name), expiry(entry)?.classList.contains('warning') && h('span', { class: 'badge warning' }, '!'))))),
    view.vaults.length > 0 && h('div', { class: 'row more' }, button('New vault…', () => newVault(view, go), { class: 'quiet' }), button('Open…', () => openExisting(view), { class: 'quiet' }))),
    h('footer', {},
      toggle(view.paused ? 'Agents are paused' : 'Agents can connect', !view.paused, (on) => call('set_paused', { paused: !on })).row,
      item({ name: 'activity' }, 'Activity'), item({ name: 'settings' }, 'Settings'),
      button('Lock', () => call('lock'), { class: 'item' })),
  ];
}

function welcome() {
  const password = newPassword('Main password');
  const folder = folderPicker(view);
  const name = h('input', { required: true, value: 'Personal' });
  const create = toggle('Create a vault', true, null, 'Turn this off if you already have one in a synced folder.');
  const vault = h('fieldset', {}, labeled('Vault name', name), folder.row, h('p', { class: 'hint' }, 'It starts with the same password. You can add more vaults with their own.'));
  create.input.addEventListener('change', () => {
    vault.hidden = !create.input.checked;
    vault.disabled = vault.hidden;
  });
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Start');
  return h('form', { class: 'gate', onsubmit: async (event) => {
    event.preventDefault();
    submit.disabled = true;
    try {
      const main = password.read();
      if (view.phase === 'new') await call('create_app', { password: main });
      if (create.input.checked) await call('create_vault', { name: name.value, icon: {}, password: main, folder: folder.read(), link: true });
    } catch (error) {
      say(error);
    } finally {
      submit.disabled = false;
    }
  } }, h('h1', {}, 'Agent Key Vault'), h('p', {}, 'Your agents use your keys without seeing them. Choose the password that opens the app. If you forget it, nobody can recover it.'),
    password.rows, create.row, vault, submit);
}

const locked = () => h('div', { class: 'gate' }, h('h1', {}, 'Agent Key Vault'), h('p', {}, 'Unlock it once. Agents can use your keys until you lock it or restart.'), mainUnlockForm(),
  button('I forgot it…', () => ask('Start over on this computer?', 'You’ll choose a new main password. Your vaults stay where they are, and each one still opens with its own password.', 'Start over', () => call('reset')), { class: 'link' }));

addEventListener('keydown', (event) => {
  if (!(event.metaKey || event.ctrlKey) || view?.phase !== 'open' || isRequestsWindow || document.querySelector('dialog')) return;
  const vault = view.vaults.find(({ id, isOpen }) => id === page.vault && isOpen);
  const actions = { f: () => document.querySelector('#search')?.focus(), ',': () => go({ name: 'settings' }), n: () => vault && edit(view, vault, null, (id, entry) => go({ name: 'entry', vault: id, entry })) };
  if (actions[event.key]) {
    event.preventDefault();
    actions[event.key]();
  }
});

let isBusy = false;
let isStale = false;
/** One refresh at a time; anything that happens meanwhile needs just one more. */
async function update() {
  isStale = true;
  if (isBusy) return;
  isBusy = true;
  while (isStale) {
    isStale = false;
    await refresh().catch(say);
  }
  isBusy = false;
}

window.__TAURI__.event.listen('changed', () => {
  activityCount += 1;
  update();
});
update();
