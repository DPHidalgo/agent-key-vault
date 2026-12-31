import { activityPage } from './activity.js';
import { addAgent } from './agents.js';
import { ask, button, call, clock, h, icon, iconButton, labeled, menuButton, nameOf, newPassword, place, plural, say, toggle } from './dom.js';
import { edit } from './editor.js';
import { entryPage, needsAttention, statusOf } from './entry.js';
import { findPage } from './find.js';
import { emblem, glyph } from './glyphs.js';
import { exposed, guardPage } from './guard.js';
import { nightDialog } from './night.js';
import { planDialog } from './plan.js';
import { mainUnlockForm, requestList } from './requests.js';
import { reviewPage } from './review.js';
import { openTab, settingsPage } from './settings.js';
import { rescue } from './sheet.js';
import { suggestionsPage } from './suggestions.js';
import { folderPicker, newVault, openExisting, vaultPage } from './vault.js';

const isRequestsWindow = location.hash === '#requests';
let view;
/** `entry` is the one that's open, in the pages that have a list. */
let page = { name: 'all' };
let search = '';
/** Goes up when something that isn't in the view may be different. */
let version = 0;

const sidebar = h('nav', { 'aria-label': 'Vaults' });
const list = h('aside', { 'aria-label': 'Entries' });
const pane = h('main', {});
/** The window has no title bar on a Mac, so its top edge moves it. */
const handle = () => h('div', { class: 'handle', 'data-tauri-drag-region': '' });

function go(next) {
  page = next;
  return refresh();
}

function goToAgents() {
  openTab('agents');
  version += 1;
  return go({ name: 'settings' });
}

/** Where a notification or the menu of the icon leads. */
async function goFromOutside(name) {
  if (name === 'agents') await goToAgents();
  else if (name === 'night') await refresh();
  else return go({ name });
  if (view.phase === 'open' && !document.querySelector('dialog')) ({ agents: addAgent, night: () => nightDialog(view) })[name]();
}

const redraw = () => {
  version += 1;
  draw();
};

async function refresh() {
  view = await call('view');
  draw();
}

/** What each list has. */
const LISTS = {
  all: ['All entries', 'all', () => true],
  codes: ['One-time codes', 'clock', (entry) => entry.fields.some(({ kind }) => kind === 'otp')],
  attention: ['Needs attention', 'warning', (entry) => needsAttention(entry, view.settings)],
};
const everything = () => view.vaults.flatMap((vault) => vault.entries.map((entry) => ({ vault, entry })));

function listed() {
  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const text = ({ vault, entry }) => [entry.name, entry.description, vault.name, entry.service, ...entry.hosts, ...entry.fields.map(({ name }) => name)].join(' ').toLowerCase();
  const isHere = page.name === 'vault' ? ({ vault }) => vault.id === page.vault : ({ entry }) => LISTS[page.name][2](entry);
  return everything().filter((item) => isHere(item) && words.every((word) => text(item).includes(word)));
}

function draw() {
  const os = view.platform === 'macos' ? ' macos' : '';
  if (isRequestsWindow) {
    document.body.className = 'small';
    return place(document.body, ['requests', view.requests.map(({ id }) => id)], () => h('main', {}, view.requests.length ? requestList(view) : h('p', { class: 'hint' }, 'Nothing is waiting.')));
  }
  if (view.phase !== 'open') {
    document.body.className = `closed${os}`;
    return view.phase === 'new' ? place(document.body, ['new', view.suggestedFolders], welcome) : place(document.body, ['locked', view.canRescue], locked);
  }
  settlePage();
  const hasList = page.name === 'vault' || page.name in LISTS;
  const isEmpty = hasList && !everything().length && page.name !== 'vault';
  document.body.className = `open${hasList && !isEmpty ? ' listed' : ''}${os}`;
  place(document.body, ['open'], () => [sidebar, list, pane]);
  // Each part only looks at what it shows. The rest can change while someone is about to click.
  const { requests, guard, suggestions, night, plans, ...rest } = view;
  const { entry: _, ...where } = page;
  place(sidebar, ['sidebar', rest, night, plans, [requests.length, suggestions.length, exposed(guard)], where], drawSidebar);
  if (hasList) place(list, [`list-${page.name}-${page.vault}`, rest, page, search], drawList);
  const parts = { all: overview, codes: overview, attention: overview, vault: overview,
    find: () => findPage(view, redraw), review: () => reviewPage(view, redraw, go), settings: () => settingsPage(view, redraw, go), activity: () => activityPage(redraw),
    guard: () => guardPage(view, redraw, go), suggestions: () => suggestionsPage(view, go),
    requests: () => [h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Requests'))), requestList(view)] };
  const key = { activity: [version], requests: [requests.map(({ id }) => id)], suggestions: [suggestions],
    guard: [{ ...guard, looking: Boolean(guard.looking) }, rest, version] }[page.name] ?? [rest, version, suggestions.filter(({ kind }) => kind === 'revoke')];
  place(pane, [`${page.name}-${page.vault}-${page.entry}`, ...key], () => [handle(), ...[parts[page.name]()].flat()]);
}

/** Moves somewhere sensible if what was open is gone. */
function settlePage() {
  if (['requests', 'suggestions'].includes(page.name) && !view[page.name].length) page = { name: 'all' };
  // An entry that goes to another vault stays open.
  const home = page.name === 'vault' && page.entry && everything().find(({ entry }) => entry.id === page.entry)?.vault;
  if (home) page = { ...page, vault: home.id };
  if (page.name === 'vault' && !view.vaults.some(({ id }) => id === page.vault)) page = { name: 'all' };
  if (page.name === 'attention' && !everything().some(({ entry }) => LISTS.attention[2](entry))) page = { name: 'all', entry: page.entry };
  if (page.entry && !everything().some(({ entry }) => entry.id === page.entry)) page = { ...page, entry: null };
  // A vault has its own page. The other lists open their first entry.
  if (page.name in LISTS && !page.entry) page = { ...page, entry: listed()[0]?.entry.id ?? null };
}

function overview() {
  const open = everything().find(({ entry }) => entry.id === page.entry);
  if (open) return entryPage({ ...view, page }, open.vault, open.entry, go);
  if (page.name === 'vault') return vaultPage(view, view.vaults.find(({ id }) => id === page.vault), go);
  if (!view.vaults.length) {
    return h('div', { class: 'empty' }, emblem(), h('h1', {}, 'No vaults yet'), h('p', {}, 'Create one, or open the ones you already have in a synced folder.'),
      h('div', { class: 'row' }, button('New vault…', () => newVault(view, go), { class: 'primary' }), button('Open an existing one…', () => openExisting(view))));
  }
  if (everything().length) return h('div', { class: 'empty' }, h('p', { class: 'hint' }, 'Nothing matches.'));
  const step = (drawing, title, text, label, action) => h('div', { class: 'setting' }, h('span', { class: 'tile' }, glyph(drawing)), h('span', {}, title, h('small', {}, text)), button(label, action));
  return h('div', { class: 'empty start' }, h('h1', {}, 'Your vault is ready'),
    h('div', { class: 'card' },
      step('scan', 'Bring in the keys you already have', 'Finds the ones in plain text on this computer, and checks which still work.', 'Find…', () => go({ name: 'find' })),
      step('key', 'Add one by hand', 'An API key, a login, a one-time code or several lines together.', 'New entry…', newEntry),
      step('review', 'Set this computer up', 'Claude Code, Codex, the terminal and Git. All at once, if you want.', 'Set up…', () => go({ name: 'review' }))));
}

function newEntry() {
  const vault = view.vaults.find(({ id, isOpen }) => id === page.vault && isOpen) ?? view.vaults.find(({ isOpen }) => isOpen);
  if (!vault) return say('Unlock or create a vault first.');
  return edit(view, vault, null, (id, entry) => go(page.name === 'vault' ? { name: 'vault', vault: id, entry } : { name: 'all', entry }));
}

function drawSidebar() {
  const item = (target, ...content) => h('button', { type: 'button', class: 'item', id: `go-${target.vault ?? target.name}`,
    'aria-current': target.name === page.name && target.vault === page.vault ? 'page' : undefined, onclick: () => go(target) }, content);
  const leaks = exposed(view.guard);
  const { night } = view;
  const lists = Object.entries(LISTS).map(([name, [label, drawing, isIn]]) => {
    const count = everything().filter(({ entry }) => isIn(entry)).length;
    return (name === 'all' || count > 0) && item({ name }, glyph(drawing), h('span', {}, label), h('span', { class: name === 'attention' ? 'count warn' : 'count' }, count));
  });
  return [
    handle(),
    view.requests.length > 0 && h('div', { class: 'waiting' }, item({ name: 'requests' }, glyph('bell'), h('span', {}, `${plural(view.requests.length, 'request')} waiting`))),
    night && h('button', { type: 'button', class: 'item night', id: 'go-night', onclick: () => nightDialog(view) }, glyph('moon'), h('span', {}, `Until ${clock(night.until)}`), h('span', { class: 'count', title: 'Used, and the most it allows' }, `${night.used} / ${night.choice.most}`)),
    view.plans.map((plan) => h('button', { type: 'button', class: 'item plan', title: `${nameOf(plan.agent)}: ${plan.reason}`, onclick: () => planDialog(plan) }, glyph('review'),
      h('span', {}, `Until ${clock(plan.until)}`), h('span', { class: 'count', title: 'Used, and the most it allows' }, `${plan.used} / ${plan.most}`))),
    view.shares.map(({ host }) => h('button', { type: 'button', class: 'item plan', title: `Agents in ${host} can ask you for what’s in your vault`, onclick: goToAgents }, glyph('globe'), h('span', {}, host.split('@').pop()))),
    view.vaults.length > 0 && lists,
    view.suggestions.length > 0 && item({ name: 'suggestions' }, glyph('bulb'), h('span', {}, 'Suggestions'), h('span', { class: 'count' }, view.suggestions.length)),
    h('div', { class: 'heading' }, h('h2', {}, 'Vaults'), menuButton('Add a vault', [['plus', 'New vault…', () => newVault(view, go)], ['folder', 'Open an existing one…', () => openExisting(view)]])),
    h('div', { class: 'vaults' }, view.vaults.map((vault) => item({ name: 'vault', vault: vault.id }, icon(vault.icon, vault.name), h('span', {}, vault.name),
      vault.isOpen ? h('span', { class: 'count' }, vault.entries.length) : h('span', { class: 'count', title: 'Locked' }, glyph('lock'))))),
    item({ name: 'find' }, glyph('scan'), h('span', {}, 'Find credentials')),
    item({ name: 'review' }, glyph('review'), h('span', {}, 'Review')),
    item({ name: 'guard' }, glyph('guard'), h('span', {}, 'Leak guard'), leaks > 0 && h('span', { class: 'count warn', title: 'Files with keys in plain text' }, leaks.toLocaleString())),
    item({ name: 'activity' }, glyph('pulse'), h('span', {}, 'Activity')),
    item({ name: 'settings' }, glyph('sliders'), h('span', {}, 'Settings')),
    h('footer', {}, toggle(view.paused ? 'Agents paused' : 'Agents on', !view.paused, (on) => call('set_paused', { paused: !on })).row,
      !night && iconButton('moon', 'Night mode…', () => nightDialog(view)),
      iconButton('lock', 'Lock', () => call('lock'))),
  ];
}

function drawList() {
  const items = listed();
  const row = ({ vault, entry }) => {
    const states = statusOf(entry, view.settings);
    const first = states.find(({ short }) => short);
    const good = states.find(({ tone }) => tone === 'good');
    const about = entry.description.split('\n')[0] || entry.hosts[0] || (page.name === 'vault' ? entry.fields.map(({ name }) => name).join(', ') : vault.name);
    return h('button', { type: 'button', class: 'row-entry', id: `entry-${entry.id}`, 'aria-current': entry.id === page.entry ? 'true' : undefined, onclick: () => go({ ...page, entry: entry.id }) },
      icon(entry.icon, entry.name, 'medium'), h('span', {}, h('strong', {}, entry.name), h('small', {}, about)),
      first ? h('span', { class: `mark ${first.tone}` }, first.short) : good && h('span', { class: 'dot', title: good.text }));
  };
  return [
    handle(),
    h('header', {}, h('div', { class: 'search' }, glyph('search'), h('input', { type: 'search', id: 'search', placeholder: 'Search', 'aria-label': 'Search entries', value: search, oninput: ({ target }) => {
      search = target.value;
      draw();
    } })), iconButton('plus', 'New entry', newEntry)),
    h('div', { class: 'rows', onkeydown: moveWithArrows }, items.length ? items.map(row) : h('p', { class: 'hint' }, search ? 'Nothing matches.' : 'Nothing here yet.')),
  ];
}

function moveWithArrows(event) {
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (!step) return;
  event.preventDefault();
  const rows = [...list.querySelectorAll('.row-entry')];
  const next = rows[rows.indexOf(document.activeElement) + step];
  next?.focus();
  next?.click();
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
  return [handle(), h('form', { class: 'gate', onsubmit: async (event) => {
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
  } }, h('header', {}, emblem(), h('h1', {}, 'Agent Key Vault'), h('p', {}, 'Your agents use your credentials without seeing them. Choose the password that opens the app. Nobody can reset it for you, so once you’re in, print a rescue sheet.')),
    password.rows, h('div', { class: 'card' }, create.row), vault, submit)];
}

const locked = () => [handle(), h('div', { class: 'gate' }, h('header', {}, emblem(), h('h1', {}, 'Agent Key Vault'), h('p', {}, 'Unlock it once. Agents can use your credentials until you lock it or restart.')), mainUnlockForm(),
  button('I forgot it…', () => (view.canRescue ? rescue(null, startOver) : startOver()), { class: 'link' }))];

const startOver = () => ask('Start over on this computer?', 'You’ll choose a new main password. Your vaults stay where they are, and each one still opens with its own password.', 'Start over', () => call('reset'));

addEventListener('keydown', (event) => {
  if (!(event.metaKey || event.ctrlKey) || view?.phase !== 'open' || isRequestsWindow || document.querySelector('dialog')) return;
  const focusSearch = () => document.querySelector('#search')?.focus();
  const actions = { f: () => (document.querySelector('#search')?.offsetParent ? focusSearch() : go({ name: 'all' }).then(focusSearch)), ',': () => go({ name: 'settings' }), n: newEntry, l: () => call('lock') };
  if (actions[event.key]) {
    event.preventDefault();
    actions[event.key]();
  }
});
// A picture dropped outside the editor mustn't replace the page.
for (const name of ['dragover', 'drop']) addEventListener(name, (event) => event.preventDefault());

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
  if (page.name === 'activity') version += 1;
  update();
});
window.__TAURI__.event.listen('go', ({ payload }) => goFromOutside(payload));
const first = location.search.slice(1);
if (['requests', 'attention', 'suggestions', 'guard', 'night', 'agents'].includes(first)) goFromOutside(first).catch(say);
else update();
