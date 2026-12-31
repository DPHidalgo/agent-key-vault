import { above, accessEditor, filled, PRESETS } from './access.js';
import { otherComputers, yourAgents } from './agents.js';
import { button, call, choices, day, dialog, h, iconButton, menuButton, newPassword, passwordInput, say, select, setting, toggle } from './dom.js';
import { glyph } from './glyphs.js';
import { phoneSettings } from './phone.js';
import { discardSheet, makeSheet, newSheet, showSheet } from './sheet.js';

const MINUTES = { 5: '5 minutes', 15: '15 minutes', 60: '1 hour', 480: '8 hours' };

/** Everything about safety at once. Each one only touches the settings it names. */
const LEVELS = {
  none: {
    name: 'No safeguards', glyph: 'open', hint: 'Agents do anything without asking, even read the values. The vault is still encrypted.',
    settings: { access: PRESETS.all, confirm: false, lockMinutes: null },
  },
  balanced: {
    name: 'Balanced', glyph: 'shield', hint: 'You approve what agents use, once or for good. They never see the values.',
    settings: { access: PRESETS.ask, confirm: false, lockMinutes: null },
  },
  maximum: {
    name: 'Maximum', glyph: 'lock', hint: 'It’s also locked when nobody uses it, and only you can approve, with Touch ID or the main password.',
    settings: { access: { ...PRESETS.ask, elsewhere: 'never' }, confirm: true, lockMinutes: 15 },
  },
};

const levelOf = (settings) => Object.keys(LEVELS).find((key) => {
  const { access, confirm, lockMinutes } = LEVELS[key].settings;
  const now = filled(above(settings));
  return Object.keys(access).every((name) => access[name] === now[name]) && confirm === settings.confirm && lockMinutes === settings.lockMinutes;
});

const TABS = [['security', 'Security'], ['agents', 'Agents'], ['notices', 'Notifications'], ['data', 'Data']];
let tab = 'security';
export const openTab = (name) => {
  tab = name;
};

export function settingsPage(view, redraw, go) {
  return [
    h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Settings'))),
    choices('settings', TABS, tab, (next) => {
      tab = next;
      redraw();
    }),
    tabs[tab](view, go),
  ];
}

const saver = ({ settings }) => (changes) => call('set_settings', { settings: { ...settings, ...changes } });

/** A number that can be empty, which means no limit. `fallback` is used instead if it can't. */
function number(value, action, { fallback = null, ...props } = {}) {
  return h('input', { type: 'number', min: 1, value: value ?? '', placeholder: 'No limit', ...props, onchange: async ({ target }) => {
    try {
      await action(target.value ? Math.max(1, Math.round(target.valueAsNumber)) : fallback);
    } catch (error) {
      target.value = value ?? '';
      if (error !== 'cancelled') say(error);
    }
  } });
}

const seconds = (value, never, action) => {
  const options = [10, 30, 60, 300].map((count) => [String(count), count < 60 ? `${count} seconds` : count === 60 ? '1 minute' : `${count / 60} minutes`]);
  if (value && !options.some(([key]) => key === String(value))) options.unshift([String(value), `${value} seconds`]);
  return select([...options, ['0', never]], String(value), (next) => action(Number(next)));
};

const brakes = (value) => {
  const options = [60, 120, 300].map((count) => [String(count), `Over ${count} uses a minute`]);
  if (value && !options.some(([key]) => key === String(value))) options.unshift([String(value), `Over ${value} uses a minute`]);
  return [...options, ['', 'Never']];
};

const tabs = {
  security(view) {
    const { settings, platform } = view;
    const save = saver(view);
    const current = levelOf(settings);
    const locks = Object.entries(MINUTES);
    if (settings.lockMinutes && !MINUTES[settings.lockMinutes]) locks.unshift([String(settings.lockMinutes), `${settings.lockMinutes} minutes`]);
    return [
      h('div', { class: 'levels', role: 'group', 'aria-label': 'Security level' }, Object.entries(LEVELS).map(([key, { name, glyph: drawing, hint, settings: changes }]) =>
        button([glyph(drawing), h('strong', {}, name), h('small', {}, hint)], () => key !== current && save(changes), { id: `level-${key}`, class: 'level', 'aria-pressed': String(key === current) }))),
      h('p', { class: 'hint' }, `${current ? 'Changing something below makes your own mix.' : 'You have your own mix.'} A vault, an entry or an agent can still have its own rules.`),
      h('div', { class: 'card' },
        toggle(platform === 'macos' ? 'Ask for Touch ID or the Mac’s password' : 'Ask for the main password', settings.confirm, (confirm) => save({ confirm }), 'Before you approve something, see a value or change what agents can do. Agents with free access aren’t interrupted.').row,
        setting('Lock when nobody uses it', 'Agents have to wait for you to unlock it again.', select([['', 'Never'], ...locks], String(settings.lockMinutes ?? ''), (minutes) => save({ lockMinutes: minutes ? Number(minutes) : null }))),
        setting('Stop an agent out of control', 'Also if it suddenly goes through keys it never uses. It waits until you decide.',
          select(brakes(settings.brake), String(settings.brake ?? ''), (most) => save({ brake: most ? Number(most) : null }))),
        toggle('Unlock by itself when the app starts', view.remembers, (on) => call('set_remembers', { on }), 'Keeps the key in this computer’s keychain, so agents keep working after a restart.').row,
        toggle('Open at login', view.opensAtLogin, (on) => call('set_opens_at_login', { on })).row),
      h('div', { class: 'card' },
        setting('Hide a value again after', null, seconds(settings.showSeconds, 'Leave it', (showSeconds) => save({ showSeconds }))),
        setting('Clear the clipboard after', null, seconds(settings.clipboardSeconds, 'Never', (clipboardSeconds) => save({ clipboardSeconds }))),
        setting('Main password', 'Opens the app and the vaults linked to it.', button('Change…', changeMain)),
        h('div', { class: 'setting' }, h('span', {}, 'Rescue sheet', h('small', {}, view.sheet ? `Made on ${day(view.sheet)}. It opens everything if you forget the main password.` : 'One page to print that opens everything if you forget the main password.')),
          view.sheet ? [button('Print…', showSheet), menuButton('More', [['renew', 'Make a new one…', newSheet], ['trash', 'Discard it…', discardSheet, true]])] : button('Make it…', makeSheet))),
    ];
  },

  agents(view, go) {
    const { settings } = view;
    const save = saver(view);
    return [
      yourAgents(view),
      h('section', {}, h('h2', {}, 'What agents can do'), h('p', { class: 'hint' }, 'For every vault and entry that doesn’t say otherwise.'),
        accessEditor('everything', settings, above({}), null, view.agents, (access, agents) => save({ access, agents }))),
      h('section', {}, h('h2', {}, 'Connect your agents'),
        h('div', { class: 'card' }, view.connections.map(({ id, name, command }) => h('div', { class: 'setting' }, h('span', {}, name, h('code', {}, command)),
          iconButton('copy', `Copy the command for ${name}`, () => call('copy_text', { text: command })), id !== 'other' && button('Connect', async () => say(await call('connect_agent', { agent: id }))))),
          setting('akv in the terminal', `For scripts, and for agents without MCP. ${view.platform === 'windows' ? 'It adds the app’s folder to your PATH.' : 'If your terminal doesn’t look in ~/.local/bin, it adds a line to your shell’s settings.'}`, button('Install', async () => say(await call('install_tool')))),
          toggle('Git and SSH use the keys in the vault', settings.ssh, (ssh) => save({ ssh }), 'Only for the servers of the entries with an SSH key. It adds a few lines to your SSH settings, and turning it off takes them away.').row,
          settings.ssh && toggle('Set Git up for each account', settings.git, (git) => save({ git }), 'The https:// addresses of your accounts go through SSH too, and commits there use the GIT_NAME and GIT_EMAIL of the entry. It adds one line to your Git settings.').row,
          setting('Is something not working?', 'Review looks at your agents, the terminal, Git and SSH, and says what’s missing.', button('Look at it', () => go({ name: 'review' }))))),
      otherComputers(view),
    ];
  },

  notices(view) {
    const { settings, platform } = view;
    const save = saver(view);
    const isMac = platform === 'macos';
    const ways = isMac ? [['notification', 'A notice under the icon'], ['quiet', 'Only the icon']] : [['notification', 'A notification'], ['window', 'A notification and a small window'], ['quiet', 'Only the icon']];
    return [
      view.notificationsBlocked && settings.alert !== 'quiet' && h('p', { class: 'banner' }, `Notifications are off, so requests open a small window in the corner instead. Turn them on in your system’s settings.`),
      h('div', { class: 'card' },
        setting('When an agent needs you', 'Nothing takes the keyboard or appears under your pointer.', select(ways, isMac && settings.alert === 'window' ? 'notification' : settings.alert, (alert) => save({ alert }))),
        toggle('Play a sound', settings.sound, (sound) => save({ sound })).row,
        setting('Refuse by itself after', 'In minutes. The agent is told you didn’t answer.', number(settings.requestMinutes, (requestMinutes) => save({ requestMinutes }), { fallback: 15, max: 1440 }))),
      phoneSettings(view, save),
      h('div', { class: 'card' },
        setting('Warn before something expires', 'In days.', number(settings.expiryDays, (expiryDays) => save({ expiryDays }), { fallback: 7, max: 365 })),
        setting('Check that everything still works', 'With a harmless request to each service. You hear about it only when something stops working.',
          select([['', 'Only when asked'], ['1', 'Every day'], ['7', 'Every week'], ['30', 'Every month']], String(settings.testDays ?? ''), (days) => save({ testDays: days ? Number(days) : null }))),
        toggle('Say when there’s a new version', settings.updates, (updates) => save({ updates }), `You have ${view.version}. It asks GitHub once a day, and never installs anything by itself.`).row),
    ];
  },

  data(view, go) {
    const { settings } = view;
    const activity = (changes) => saver(view)({ activity: { ...settings.activity, ...changes } });
    return [
      h('section', {}, h('h2', {}, 'Folders with vaults'),
        h('div', { class: 'card' }, view.folders.map((folder) => h('div', { class: 'setting' }, h('span', {}, h('code', {}, folder)), button('Remove', () => call('remove_folder', { folder }), { class: 'quiet' }))),
          setting('Another folder', 'Every .akv file in it appears in the list. Removing a folder doesn’t delete its files.', button('Add…', async () => {
            const folder = await call('pick_folder');
            if (folder) await call('add_folder', { folder });
          })))),
      h('section', {}, h('h2', {}, 'Activity'),
        h('div', { class: 'card' },
          setting('Keep at most', 'In records. Leave it empty for no limit.', number(settings.activity.records, (records) => activity({ records }))),
          setting('Keep for', 'In days. Leave it empty for no limit.', number(settings.activity.days, (days) => activity({ days }))))),
      h('section', {}, h('h2', {}, 'Credentials in plain text'),
        h('div', { class: 'card' }, setting('Find the ones on this computer', 'In .env files, shell profiles, ~/.ssh and the settings of common tools.', button([glyph('scan'), 'Find…'], () => go({ name: 'find' }))),
          setting('Find copies of the ones in the vault', 'Also in the terminal’s history and the conversations of your agents.', button([glyph('guard'), 'Leak guard'], () => go({ name: 'guard' }))))),
    ];
  },
};

function changeMain() {
  const current = passwordInput('Current main password', { autofocus: true });
  const password = newPassword('New main password');
  dialog('Change the main password', [current.row, password.rows, h('p', { class: 'hint' }, 'Each vault keeps its own password.')], 'Change', () =>
    call('change_main_password', { current: current.value, new: password.read() }));
}
