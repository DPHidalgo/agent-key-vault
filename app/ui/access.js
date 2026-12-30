// What agents may do with an entry, a vault or everything, from one click to every detail.

import { button, call, choices, dialog, fold, h, iconButton, labeled, select } from './dom.js';
import { glyph } from './glyphs.js';

export const CAPABILITIES = {
  fetch: ['Read from the web', 'Web requests that only read. The values stay in the app.'],
  send: ['Change things on the web', 'Web requests that can change something. The values stay in the app.'],
  elsewhere: ['Use new places', 'Send the values to a site that isn’t on the entry’s list.'],
  run: ['Run commands', 'The command receives the values. They’re hidden in its output, but a program could still leak them.'],
  code: ['Read one-time codes', 'Only the current code, never its setup.'],
  change: ['Save and describe', 'New values, descriptions and new entries. Earlier values are kept.'],
  see: ['See the values', 'The agent reads them, so they end up in its conversation.'],
};
const every = (decision, others) => ({ ...Object.fromEntries(Object.keys(CAPABILITIES).map((key) => [key, decision])), ...others });
export const PRESETS = {
  ask: every('ask', { see: 'never' }),
  free: every('always', { elsewhere: 'ask', see: 'never' }),
  all: every('always'),
  off: every('never'),
};
export const PRESET_NAMES = { ask: 'Ask first', free: 'Don’t ask', all: 'No limits', off: 'No access' };
const PRESET_HINTS = {
  ask: 'You approve each use, once or for longer.',
  free: 'Agents use it on their own. They never see the values, and a new place still asks you.',
  all: 'Agents can do anything, including reading the values and sending them anywhere.',
  off: 'Agents don’t even know it exists.',
  custom: 'Your own mix.',
};
const DECISIONS = { ask: 'Ask', always: 'Allow', never: 'Never' };

/** What allowing something to an agent means, which depends on how it can prove who it is. */
const meaning = (name, trust) => ({
  verified: `The app knows the real ${name} by its signature, so this is only for it.`,
  guess: `${name} can’t prove who it is. This starts once you choose its number, each time you open it, and seeing the values always asks you.`,
}[trust] ?? `The app doesn’t know who ${name} is, so this is for any program with that name.`);
const trustOf = (known, agent) => known.find(({ name }) => name === agent)?.trust ?? 'unknown';

const isSame = (a, b) => Object.keys(CAPABILITIES).every((key) => a[key] === b[key]);

/** Which preset it is, `same` if it follows the level above, or `custom`. */
export function presetOf(access) {
  if (!Object.keys(access).length) return 'same';
  return Object.keys(PRESETS).find((key) => isSame(PRESETS[key], access)) ?? 'custom';
}

/** What applies to a vault, or to an entry in it, where they say nothing. */
export const above = (settings, vault) => ({ ...PRESETS.ask, ...settings.access, ...(vault?.access ?? {}) });

/**
 * `item` has `access` for everyone and `agents` with exceptions. `base` is what applies where it says nothing, and
 * `sameLabel` what to call that. The settings have nothing above them. `save(access, agents)` stores both.
 */
export function accessEditor(id, item, base, sameLabel, known, save) {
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
    ...Object.entries(agents).map(([agent, access]) => ({ title: agent, access, base: effective, own: true, set: (next) => change(agent, next), remove: () => change(agent, {}) })),
  ];
  return [
    choices(id, options, current, (key) => key !== 'custom' && save(key === 'same' ? {} : PRESETS[key], agents)),
    h('p', { class: 'hint' }, hint),
    fold(`${id}-details`, 'Choose each permission, or make exceptions for one agent', [
      matrix(id, columns),
      Object.keys(agents).map((agent) => [agent, trustOf(known, agent)]).filter(([, trust]) => trust !== 'verified').map(([agent, trust]) => h('p', { class: 'hint' }, meaning(agent, trust))),
      button([glyph('plus'), 'Exception for one agent…'], () => addException(known.filter(({ name }) => !agents[name]), change), { class: 'quiet' }),
    ], columns.length > 1),
  ];
}

/** Permissions down, agents across. */
function matrix(id, columns) {
  const cell = ({ title, access, base, own, set }, key) => {
    const value = access[key] ?? base[key];
    const options = Object.entries(DECISIONS);
    if (own) options.unshift(['', `Same: ${DECISIONS[base[key]].toLowerCase()}`]);
    return select(options, own ? (access[key] ?? '') : value, (decision) => {
      const { [key]: _, ...rest } = access;
      return set(decision ? { ...rest, [key]: decision } : rest);
    }, { id: `${id}-${title.replace(/\W/g, '')}-${key}`, class: `decision ${value}${own && !access[key] ? ' same' : ''}`, 'aria-label': `${CAPABILITIES[key][0]}, ${title}` });
  };
  return h('div', { class: 'scroll' }, h('table', { class: 'matrix' },
    h('thead', {}, h('tr', {}, h('th', {}), columns.map(({ title, remove }) =>
      h('th', { scope: 'col' }, h('span', { class: 'column' }, title, remove && iconButton('close', `Remove the exception for ${title}`, remove)))))),
    h('tbody', {}, Object.entries(CAPABILITIES).map(([key, [name, hint]]) =>
      h('tr', {}, h('th', { scope: 'row' }, name, h('small', {}, hint)), columns.map((column) => h('td', {}, cell(column, key))))))));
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
