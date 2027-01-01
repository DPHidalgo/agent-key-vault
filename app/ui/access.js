// What agents may do with an entry, a vault or everything, from one click to every detail.

import { button, call, choices, dialog, fold, h, iconButton, isAway, labeled, nameOf, select } from './dom.js';
import { glyph } from './glyphs.js';

/** What each one is called, what it means and, for whoever decides about it in advance, what else needs it. */
const GROUPS = {
  'On the web': {
    fetch: ['Read from the web', 'Web requests that only read. The values stay in the app.'],
    send: ['Change things on the web', 'Web requests that can change something. The values stay in the app.'],
    delete: ['Delete things on the web', 'Web requests that delete something, maybe for good. The values stay in the app.'],
    elsewhere: ['Use new places', 'Send the values to a site that isn’t on the entry’s list.'],
  },
  'With Git and SSH': {
    pull: ['Get code', 'Clone and pull. The key stays in the app.'],
    push: ['Push code', 'Send commits, branches and tags. The key stays in the app.'],
    login: ['Log in to other computers', 'Open a session with SSH, and do anything there. The key stays in the app.'],
    sign: ['Sign as you', 'Put your signature on commits, tags or files. The key stays in the app.'],
  },
  'Everything else': {
    run: ['Run commands', 'The command receives the values. They’re hidden in its output, but a program could still leak them.', 'Logging in to websites needs this too.'],
    code: ['Read one-time codes', 'Only the current code, never its setup.'],
    change: ['Save and describe', 'New values, descriptions and new entries. Earlier values are kept.'],
    see: ['See the values', 'The agent reads them, so they end up in its conversation.'],
  },
};
const GIT = 'With Git and SSH';
export const CAPABILITIES = Object.assign({}, ...Object.values(GROUPS));
/** What each one means for whoever asks. What another computer gets stays there. */
export const explained = (key, { agent, trust }) =>
  trust === 'remote' && ['run', 'see'].includes(key) ? `The values go to ${nameOf(agent)}, and the app can’t tell what happens to them there.` : CAPABILITIES[key][1];

const every = (decision, others) => ({ ...Object.fromEntries(Object.keys(CAPABILITIES).map((key) => [key, decision])), ...others });
const NEEDS_YOU = { elsewhere: 'ask', delete: 'ask', push: 'ask', login: 'ask', sign: 'ask' };
export const PRESETS = {
  ask: every('ask', { see: 'never' }),
  free: every('always', { ...NEEDS_YOU, see: 'never' }),
  all: every('always'),
  off: every('never'),
};
export const PRESET_NAMES = { ask: 'Ask first', free: 'Don’t ask', all: 'No limits', off: 'No access' };
const PRESET_HINTS = {
  ask: 'You approve each use, once or for longer.',
  free: 'Agents use it on their own. Deleting, pushing code, signing as you and new places still ask you, and they never see the values.',
  all: 'Agents can do anything, including reading the values and sending them anywhere.',
  off: 'Agents don’t even know it exists.',
  custom: 'Your own mix.',
};
const DECISIONS = { ask: 'Ask', always: 'Allow', never: 'Never' };
/** What can go without asking in an entry that's handled with care. The app decides the same in `model.rs`. */
const HARMLESS = ['fetch', 'pull', 'code', 'change'];

/** What allowing something to an agent means, which depends on how it can prove who it is. */
const meaning = (name, trust) => ({
  verified: `The app knows the real ${name} by its signature, so this is only for it.`,
  guess: `${name} can’t prove who it is. This starts once you choose its number, each time you open it, and seeing the values always asks you.`,
  remote: `This is for everything that asks from ${nameOf(name)}, while you share your vault with it. Seeing the values always asks you.`,
}[trust] ?? `The app doesn’t know who ${name} is, so this is for any program with that name.`);
const trustOf = (known, agent) => known.find(({ name }) => name === agent)?.trust ?? (isAway(agent) ? 'remote' : 'unknown');

/** The permissions that came later, where nobody has said anything about them. The app decides the same in `policy.rs`. */
export function filled(access) {
  const later = (key, wider, isFree = access.see === 'always') => ({ [key]: access[key] ?? (access[wider] === 'never' ? 'never' : isFree ? 'always' : 'ask') });
  return { ...access, ...later('delete', 'send'), ...later('pull', 'run', access.see === 'always' || access.fetch === 'always'), ...later('push', 'run'), ...later('login', 'run'), ...later('sign', 'run') };
}
const isSame = (a, b) => Object.keys(CAPABILITIES).every((key) => a[key] === b[key]);

/** Which preset it is, `same` if it follows the level above, or `custom`. */
export function presetOf(access) {
  if (!Object.keys(access).length) return 'same';
  return Object.keys(PRESETS).find((key) => isSame(PRESETS[key], filled(access))) ?? 'custom';
}

const { delete: _delete, pull: _pull, push: _push, login: _login, sign: _sign, ...FIRST } = PRESETS.ask;
/** What's been said about a vault, or about an entry in it, where they say nothing. The later permissions may be missing. */
export const above = (settings, vault) => ({ ...FIRST, ...settings.access, ...(vault?.access ?? {}) });

/** What's fine for everyone is only for this computer. The app decides the same in `policy.rs`. */
const forAway = (access) => Object.fromEntries(Object.entries(access).map(([key, decision]) => [key, decision === 'always' ? 'ask' : decision]));

/**
 * `item` has `access` for everyone and `agents` with exceptions. `base` is what applies where it says nothing, and
 * `sameLabel` what to call that. The settings have nothing above them. `save(access, agents)` stores both.
 */
export function accessEditor(id, item, base, sameLabel, known, save, hasGit = true) {
  const { access, agents } = item;
  const effective = { ...base, ...access };
  const current = sameLabel ? presetOf(access) : presetOf(effective);
  const options = [...(sameLabel ? [['same', sameLabel]] : []), ...Object.entries(PRESET_NAMES), ...(current === 'custom' ? [['custom', 'Custom']] : [])];
  const hint = current === 'same' ? `Right now: ${PRESET_NAMES[presetOf(base)]?.toLowerCase() ?? 'a mix of its own'}.` : PRESET_HINTS[current];
  const change = (agent, access) => {
    const { [agent]: _, ...rest } = agents;
    return save(item.access, Object.keys(access).length ? { ...rest, [agent]: access } : rest);
  };
  const columns = [
    { title: 'Everyone', access, base, own: Boolean(sameLabel), set: (next) => save(next, agents) },
    ...Object.entries(agents).map(([agent, access]) => ({ title: agent, access, base: isAway(agent) ? forAway(effective) : effective, own: true, set: (next) => change(agent, next), remove: () => change(agent, {}) })),
  ];
  return [
    choices(id, options, current, (key) => key !== 'custom' && save(key === 'same' ? {} : PRESETS[key], agents)),
    h('p', { class: 'hint' }, hint),
    fold(`${id}-details`, 'Choose each permission, or make exceptions for one agent', [
      matrix(id, columns, hasGit, item.careful ? HARMLESS : Object.keys(CAPABILITIES)),
      Object.keys(agents).map((agent) => [agent, trustOf(known, agent)]).filter(([, trust]) => trust !== 'verified').map(([agent, trust]) => h('p', { class: 'hint' }, meaning(agent, trust))),
      button([glyph('plus'), 'Exception for one agent…'], () => addException(known.filter(({ name }) => !agents[name]), change), { class: 'quiet' }),
    ], columns.length > 1),
  ];
}

/**
 * Permissions down, agents across. The ones for Git only take up room where there's something to use them with. What isn't
 * in `free` goes on asking, whatever was chosen for it.
 */
function matrix(id, columns, hasGit, free) {
  const cell = ({ title, access, base, own, set }, key) => {
    const { [key]: _, ...rest } = access;
    const real = (decision) => (decision === 'always' && !free.includes(key) ? 'ask' : decision);
    const value = real(filled({ ...base, ...access })[key]);
    const options = Object.entries(DECISIONS).filter(([decision]) => real(decision) === decision);
    if (own) options.unshift(['', `Same: ${DECISIONS[real(filled({ ...base, ...rest })[key])].toLowerCase()}`]);
    return select(options, own ? (real(access[key]) ?? '') : value, (decision) => set(decision ? { ...rest, [key]: decision } : rest), { id: `${id}-${title.replace(/\W/g, '')}-${key}`, class: `decision ${value}${own && !access[key] ? ' same' : ''}`, 'aria-label': `${CAPABILITIES[key][0]}, ${title}` });
  };
  const row = ([key, [name, hint, also]]) => h('tr', {}, h('th', { scope: 'row' }, name, h('small', {}, hint, also && ` ${also}`)), columns.map((column) => h('td', {}, cell(column, key))));
  return h('div', { class: 'scroll' }, h('table', { class: 'matrix' },
    h('thead', {}, h('tr', {}, h('th', {}), columns.map(({ title, remove }) =>
      h('th', { scope: 'col' }, h('span', { class: 'column' }, title, remove && iconButton('close', `Remove the exception for ${title}`, remove)))))),
    Object.entries(GROUPS).filter(([group]) => hasGit || group !== GIT).map(([group, keys]) => h('tbody', {},
      h('tr', { class: 'group-name' }, h('th', { scope: 'rowgroup', colSpan: columns.length + 1 }, group)), Object.entries(keys).map(row)))));
}

function addException(known, save) {
  const list = h('datalist', { id: 'agents' }, known.map(({ name }) => h('option', { value: name })));
  const about = h('p', { class: 'hint' });
  const agent = h('input', { required: true, placeholder: 'Claude Code', autofocus: true, oninput: () => {
    const name = agent.value.trim();
    about.textContent = name && meaning(name, trustOf(known, name));
  } });
  agent.setAttribute('list', 'agents');
  const preset = select(Object.entries(PRESET_NAMES), 'free');
  dialog('Exception for one agent', [
    labeled('Agent', agent, 'The name shown in its requests and in Activity.'), list,
    labeled('Access', preset),
    about,
  ], 'Add', () => save(agent.value.trim(), PRESETS[preset.value]));
}

export const saveVaultAccess = (vault) => (access, agents) => call('update_vault', { vault: vault.id, name: vault.name, icon: vault.icon, access, agents });
