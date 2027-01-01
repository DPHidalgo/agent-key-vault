// The leak guard: copies of the keys in plain text on this computer, and how to get rid of each one.

import { ask, button, call, fold, fromNow, h, menuButton, plural, say, select, some, toggle } from './dom.js';
import { glyph } from './glyphs.js';

const HOOKS = {
  old: 'It needs git 2.54, and yours is older. Until then, run “akv leaks --staged” before a commit.',
  missing: 'There’s no git on this computer.',
};

/** Which vault gets the keys that are new. */
let target;
/** Whether git checks every commit, once it's known. */
let hook;

/** `[name, [what it has]]` for each different `key`. */
const grouped = (items, key) => [...Map.groupBy(items, key)];
const unique = (items) => [...new Set(items)];
const bytes = (count) => (count < 1e9 ? `${Math.round(count / 1e6)} MB` : `${(count / 1e9).toFixed(1)} GB`);
const far = ({ files, bytes: count }) => `${plural(files, 'file')}, ${bytes(count)}`;

/** Files with something to do. Several keys can be in the same one. */
const filesOf = (leaks) => grouped(leaks, ({ path }) => path).map(([path, list]) => ({
  path, list, short: list[0].short, agent: list[0].agent, canCrossOut: list[0].canCrossOut,
  names: unique(list.map(({ name, is_old: isOld }) => (isOld ? `${name} (the old key)` : name))), count: list.reduce((sum, { count }) => sum + count, 0),
}));

/** How many files need something. */
export const exposed = ({ leaks, loose }) => new Set([...leaks, ...loose].map(({ path }) => path)).size;

export function guardPage(view, redraw, go) {
  const { guard } = view;
  const look = () => call('look_for_leaks');
  const lookIn = async () => {
    const folder = await call('pick_folder');
    if (!folder) return;
    say('Looking…');
    await call('look_in_folder', { folder });
    const { guard: now } = await call('view');
    const count = filesOf(now.leaks.filter(({ path }) => path.startsWith(folder))).length;
    say(count ? `There are copies in ${plural(count, 'file')} there.` : 'There’s nothing in plain text there.');
  };
  const isClean = !exposed(guard);
  const header = h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Leak guard'), h('p', {}, guard.looked ? `Looked everywhere ${fromNow(guard.looked)}` : 'Hasn’t looked everywhere yet')),
    !guard.looking && [button('A folder…', lookIn), button([glyph('scan'), 'Look now'], look, { class: guard.looked ? '' : 'primary' })]);
  return [
    header,
    guard.looking && progress(guard.looking),
    !guard.looking && isClean && h('div', { class: 'calm' }, h('span', { class: 'tile' }, glyph('guard')), h('div', {}, h('strong', {}, guard.looked ? 'None of your keys is in plain text' : 'Are there copies of your keys around?'),
      h('p', { class: 'hint' }, 'It knows your exact keys, so it looks for those in your projects, in what the terminal remembers and in the conversations of your agents. Nothing leaves this computer.'))),
    ...linkable(view),
    copies(guard, 'conversation', 'Conversations of your agents', 'Agents write down what they read. Crossing a key out puts asterisks in its place, and the conversation stays.'),
    copies(guard, 'history', 'What the terminal remembers', 'Commands you typed with a key in them.'),
    otherFiles(guard, view, go),
    linkedFiles(guard),
    options(view, redraw),
    h('p', { class: 'hint' },
      guard.skipped.length > 0 && `Not looked in: ${guard.skipped.join(', ')}. Choose “A folder…” to include them. `,
      guard.ignored > 0 && [`${plural(guard.ignored, 'copy', 'copies')} you don’t mind. `, button('Show them again', () => call('mind_everything'), { class: 'link' })]),
  ];
}

/** Counts by itself, without drawing the page again under the pointer. */
function progress(looking) {
  const text = h('small', {}, far(looking));
  const follow = async () => {
    if (!text.isConnected) return;
    const { guard } = await call('view');
    if (guard.looking) text.textContent = far(guard.looking);
    setTimeout(follow, 700);
  };
  setTimeout(follow, 700);
  return h('div', { class: 'card' }, h('div', { class: 'setting' }, h('span', { class: 'spinner small' }), h('span', {}, 'Looking everywhere…', text), button('Stop', () => call('stop_looking'))));
}

const showFile = (path) => ['folder', 'Show the file', () => call('show_file', { path })];
const ignore = (list) => ['close', 'I don’t mind these', async () => {
  for (const { entry, path } of list) await call('ignore_leak', { entry, path });
}];

/** `title` is what it has, and `about` where. */
const fileRow = (title, about, ...controls) => h('div', { class: 'setting file' }, h('span', {}, title, h('small', {}, about)), controls);

/** What a file calls its keys. A server of one project says its whole folder: `KEY of notion in /Users/sam/code/shop`. */
const keysOf = ({ path, short, names }) => names.map((name) => (short.startsWith('~') ? name.replace(` in ${path.slice(0, 1 - short.length)}`, ' in ~') : name)).join(', ');

/** Files where links can take the place of the keys. Some of those are in the vault already and others would be new. */
function linkable({ guard, vaults }) {
  const leaks = guard.leaks.filter(({ place }) => place === 'env');
  const files = grouped([...guard.loose, ...leaks], ({ path }) => path).map(([path, items]) => ({
    path, short: items[0].short, leaks: items.filter(({ entry }) => entry),
    names: unique(items.flatMap(({ names, field }) => names ?? [field])),
  }));
  const open = vaults.filter(({ isOpen }) => isOpen);
  if (!open.some(({ id }) => id === target)) target = open.toSorted((a, b) => b.entries.length - a.entries.length)[0]?.id;
  const isSettings = ({ path }) => /\.(jsonc?|toml)$/.test(path);
  const [servers, env] = [files.filter(isSettings), files.filter((file) => !isSettings(file))];
  const move = async (file) => {
    const entries = await call('clean_env', { path: file.path, vault: target });
    say(`Done. The keys are in ${entries.join(', ')}, and the file has links.${isSettings(file) ? ' Open your agent again to start its servers with them.' : ''}`);
  };
  const row = (file) => fileRow(file.short, keysOf(file),
    button('Move to the vault', () => move(file)),
    menuButton('More', [showFile(file.path), ['close', 'Leave them there', async () => {
      await call('leave_env', { path: file.path });
      for (const { entry } of file.leaks) await call('ignore_leak', { entry, path: file.path });
    }]]));
  return [
    files.length > 0 && open.length > 1 && h('label', { class: 'row' }, 'New keys go to', select(open.map(({ id, name }) => [id, name]), target, (id) => (target = id))),
    env.length > 0 && h('section', {}, h('h2', {}, '.env files'),
      h('p', { class: 'hint' }, 'The vault keeps the keys and the file gets links in their place. You can undo it. Programs that read the file need akv from then on: ', h('code', {}, 'akv run --env-file .env -- npm start')),
      h('div', { class: 'card' }, some('env', env.map(row)))),
    servers.length > 0 && h('section', {}, h('h2', {}, 'MCP servers of your agents'),
      h('p', { class: 'hint' }, 'Agents start these with a key, and it’s in their settings. The vault can keep it, with a link in its place. From then on akv starts them, and it asks you the first time. You can undo it.'),
      h('div', { class: 'card' }, some('servers', servers.map(row)))),
  ];
}

/** Copies that can be crossed out. */
function copies(guard, place, title, hint) {
  const files = filesOf(guard.leaks.filter((leak) => leak.place === place));
  if (!files.length) return null;
  const crossOut = (list) => {
    const count = list.reduce((sum, file) => sum + file.count, 0);
    ask(`Cross out ${plural(count, 'copy', 'copies')}?`, `In ${list.length === 1 ? list[0].short : plural(list.length, 'file')}. Asterisks take the place of each one, which can’t be undone. The keys in the vault stay as they are.`, 'Cross out', async () => {
      const done = await call('cross_out', { paths: list.map(({ path }) => path) });
      say(`Crossed out ${plural(done, 'copy', 'copies')}.`);
    });
  };
  const able = files.filter(({ canCrossOut }) => canCrossOut);
  const about = ({ short, agent, count }) => [agent, short, count > 1 && `${count} times`].filter(Boolean).join(' · ');
  return h('section', {}, h('div', { class: 'heading' }, h('h2', {}, title), able.length > 1 && button(`Cross out all ${able.length}…`, () => crossOut(able))), h('p', { class: 'hint' }, hint),
    h('div', { class: 'card' }, some(place, files.map((file) => fileRow(file.names.join(', '), about(file),
      file.canCrossOut && button('Cross out…', () => crossOut([file])),
      menuButton('More', [showFile(file.path), ignore(file.list)]))))));
}

function otherFiles(guard, view, go) {
  const files = filesOf(guard.leaks.filter(({ place }) => place === 'file'));
  if (!files.length) return null;
  const page = ({ list: [{ entry }] }) => ['key', 'Open the entry', () => go({ name: 'all', entry })];
  return h('section', {}, h('h2', {}, 'Other files'),
    h('p', { class: 'hint' }, 'Only you know what these need. An MCP server on the web has to keep its key in the file, because the agent itself sends it. If one of them has been shared, change the key: that’s in the menu of its entry.'),
    h('div', { class: 'card' }, some('file', files.map((file) => fileRow(file.names.join(', '), `${file.short}${file.list[0].line ? `, line ${file.list[0].line.toLocaleString()}` : ''}`,
      button('Show', () => call('show_file', { path: file.path })),
      menuButton('More', [file.names.length === 1 && page(file), ignore(file.list)]))))));
}

function linkedFiles({ linked }) {
  if (!linked.length) return null;
  return h('section', {}, fold('linked', plural(linked.length, 'file has links', 'files have links'), h('div', { class: 'card' }, linked.map(({ path, short, names, time }) => fileRow(short, `${keysOf({ path, short, names })} · ${fromNow(time)}`,
    button('Put the keys back…', () => ask('Put the keys back?', `${short} gets the values in plain text again.`, 'Put them back', () => call('undo_clean', { path })), { class: 'quiet' }))))));
}

function options({ settings }, redraw) {
  const save = (changes) => call('set_settings', { settings: { ...settings, ...changes } });
  call('commit_hook').then((state) => {
    if (state === hook) return;
    hook = state;
    redraw();
  }, say);
  const commits = toggle('Stop commits with a key in them', hook === 'on', async (on) => {
    await call('set_commit_hook', { on });
    hook = await call('commit_hook');
  }, HOOKS[hook] ?? 'In every project on this computer. “git commit --no-verify” skips it.');
  commits.input.disabled = hook in HOOKS;
  return h('section', {}, h('h2', {}, 'On its own'), h('div', { class: 'card' },
    toggle('Look everywhere once a day', settings.guard, (guard) => save({ guard }), 'Without hurry, and only at what has changed. You hear about it if there’s something new.').row,
    toggle('Say when a key appears in a file', settings.watch, (watch) => save({ watch }), 'In the .env files of your projects, and in what your agents start their MCP servers with.').row,
    commits.row));
}
