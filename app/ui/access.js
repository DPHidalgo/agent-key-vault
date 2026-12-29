// What agents may do with an entry or a whole vault, from one click to every detail.

import { button, call, dialog, fold, h, labeled, select } from './dom.js';

export const CAPABILITIES = {
  fetch: ['Read from the web', 'Web requests that only read. The values stay in the app.'],
  send: ['Send to the web', 'Web requests that can change something. The values stay in the app.'],
  run: ['Run commands', 'The command receives the values. They’re hidden in its output, but a program could still leak them.'],
  change: ['Save new values', 'Renew or replace a key. Earlier values are kept.'],
  see: ['See the values', 'The agent reads them, so they end up in its conversation.'],
};
const every = (decision, see = 'never') => ({ fetch: decision, send: decision, run: decision, change: decision, see });
export const PRESETS = { ask: every('ask'), free: every('always'), off: every('never') };
const PRESET_NAMES = { ask: 'Ask me first', free: 'Use without asking', off: 'No access' };
const DECISIONS = { ask: 'Ask', always: 'Always', never: 'Never' };

const isSame = (a, b) => Object.keys(CAPABILITIES).every((key) => a[key] === b[key]);

/** Which preset it is, `same` if it follows the level above, or `custom`. */
function presetOf(access) {
  if (!Object.keys(access).length) return 'same';
  return Object.keys(PRESETS).find((key) => isSame(PRESETS[key], access)) ?? 'custom';
}

/**
 * `above` is what applies where this says nothing, and `sameLabel` what to call that.
 * A vault has nothing above it, so it has no such choice.
 */
function editor(id, access, above, sameLabel, save) {
  const current = sameLabel ? presetOf(access) : presetOf({ ...above, ...access });
  const presets = [...(sameLabel ? [['same', sameLabel]] : []), ...Object.entries(PRESET_NAMES), ...(current === 'custom' ? [['custom', 'Custom']] : [])];
  const choices = h('div', { class: 'choices', role: 'group' }, presets.map(([key, label]) =>
    button(label, () => key !== 'custom' && key !== current && save(key === 'same' ? {} : PRESETS[key]), { id: `${id}-${key}`, 'aria-pressed': String(key === current) })));
  const rows = Object.entries(CAPABILITIES).map(([key, [name, hint]]) => {
    const options = Object.entries(DECISIONS);
    if (sameLabel) options.unshift(['', `Same (${DECISIONS[above[key]].toLowerCase()})`]);
    return h('label', { class: 'capability' }, h('span', {}, name, h('small', {}, hint)),
      select(options, access[key] ?? (sameLabel ? '' : above[key]), (decision) => {
        const { [key]: _, ...rest } = access;
        return save(decision ? { ...rest, [key]: decision } : rest);
      }, { id: `${id}-${key}-choice` }));
  });
  const inherited = { custom: 'Custom', ...PRESET_NAMES }[presetOf(above)];
  return [choices, current === 'same' && h('p', { class: 'hint' }, `Right now: ${inherited.toLowerCase()}.`), fold(id, 'Choose for each kind of use', rows)];
}

/** Both sections: everyone, and exceptions for one agent. `save(access, agents)` stores them. */
export function accessSections(id, item, vault, known, save) {
  const defaults = { ...PRESETS.ask, ...(vault?.access ?? {}) };
  const effective = { ...defaults, ...item.access };
  const { agents } = item;
  const change = (agent, access) => {
    const { [agent]: _, ...rest } = agents;
    return save(item.access, Object.keys(access).length ? { ...rest, [agent]: access } : rest);
  };
  return [
    h('section', {}, h('h2', {}, 'What agents can do'), editor(id, item.access, defaults, vault && 'Same as the vault', (access) => save(access, agents))),
    h('section', {}, h('h2', {}, 'Exceptions'),
      Object.entries(agents).map(([agent, access]) => h('div', { class: 'exception' },
        h('header', {}, h('strong', {}, agent), button('Remove', () => change(agent, {}), { class: 'quiet' })),
        editor(`${id}-${CSS.escape(agent)}`, access, effective, 'As everyone else', (access) => change(agent, access)))),
      button('Add an exception for one agent…', () => addException(known.filter((name) => !agents[name]), change))),
  ];
}

function addException(known, save) {
  const list = h('datalist', { id: 'agents' }, known.map((value) => h('option', { value })));
  const agent = h('input', { required: true, placeholder: 'Claude Code', list: undefined });
  agent.setAttribute('list', 'agents');
  const preset = select(Object.entries(PRESET_NAMES), 'free');
  dialog('Exception for one agent', [
    labeled('Agent', agent, 'The name shown in its requests and in Activity.'), list,
    labeled('Access', preset),
    h('p', { class: 'hint' }, 'The name is a good guess from the program that asks. Any program you run could pretend to be another, so use this for convenience.'),
  ], 'Add', () => save(agent.value.trim(), PRESETS[preset.value]));
}

export const saveVaultAccess = (vault) => (access, agents) => call('update_vault', { vault: vault.id, name: vault.name, icon: vault.icon, access, agents });
