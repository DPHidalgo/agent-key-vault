import { button, call, dialog, h, labeled, newPassword, passwordInput, say, select, toggle } from './dom.js';

export function settingsPage(view) {
  const { settings, platform } = view;
  const save = (changes) => call('set_settings', { settings: { ...settings, ...changes } });
  const number = (value, action, props) => h('input', { type: 'number', min: 1, value: value ?? '', ...props, onchange: async (event) => {
    try {
      await action(event.target.value ? Math.max(1, Math.round(event.target.valueAsNumber)) : null);
    } catch (error) {
      event.target.value = value ?? '';
      if (error !== 'cancelled') say(error);
    }
  } });
  const activity = (changes) => save({ activity: { ...settings.activity, ...changes } });
  const system = platform === 'macos' ? 'System Settings › Notifications' : 'your system’s settings';

  return [
    h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Settings'))),
    h('section', {}, h('h2', {}, 'When an agent needs you'),
      view.notificationsBlocked && settings.alert !== 'quiet' && h('p', { class: 'banner' }, `Notifications are off, so requests open a small window in the corner instead. Turn them on in ${system}.`),
      labeled('Tell me with', select([['notification', 'A notification'], ['window', 'A notification and a small window'], ['quiet', 'Only the icon']], settings.alert, (alert) => save({ alert })),
        'Nothing takes the keyboard or appears under your pointer.'),
      toggle('Play a sound', settings.sound, (sound) => save({ sound })).row,
      labeled('Refuse by itself after (minutes)', number(settings.requestMinutes, (requestMinutes) => save({ requestMinutes: requestMinutes ?? 15 }), { max: 1440 }))),
    h('section', {}, h('h2', {}, 'Security'),
      toggle(platform === 'macos' ? 'Ask for Touch ID or the Mac’s password' : 'Ask for the main password', settings.confirm, (confirm) => save({ confirm }), 'Before you approve something, see a value or change what agents can do. Agents with free access aren’t interrupted.').row,
      toggle('Unlock by itself when the app starts', view.remembers, (on) => call('set_remembers', { on }), 'Keeps the key in this computer’s keychain, so agents keep working after a restart.').row,
      toggle('Open at login', view.opensAtLogin, (on) => call('set_opens_at_login', { on })).row,
      h('div', { class: 'row' }, button('Change the main password…', changeMain))),
    h('section', {}, h('h2', {}, 'Connect your agents'),
      view.connections.map(({ id, name, command }) => h('div', { class: 'connection' }, h('div', {}, h('strong', {}, name), h('code', { class: 'long' }, command)),
        button('Copy', () => call('copy_text', { text: command }), { class: 'quiet' }), id !== 'other' && button('Connect', async () => say(await call('connect_agent', { agent: id }))))),
      h('div', { class: 'row' }, button('Add akv to the terminal', async () => say(await call('install_tool'))))),
    h('section', {}, h('h2', {}, 'Folders with vaults'),
      view.folders.map((folder) => h('div', { class: 'field' }, h('span', { class: 'shown' }, folder), button('Remove', () => call('remove_folder', { folder }), { class: 'quiet' }))),
      h('div', { class: 'row' }, button('Add a folder…', async () => {
        const folder = await call('pick_folder');
        if (folder) await call('add_folder', { folder });
      })), h('p', { class: 'hint' }, 'Removing a folder doesn’t delete its files.')),
    h('section', {}, h('h2', {}, 'Activity'),
      labeled('Keep at most (records)', number(settings.activity.records, (records) => activity({ records }), { placeholder: 'No limit' })),
      labeled('Keep for (days)', number(settings.activity.days, (days) => activity({ days }), { placeholder: 'No limit' }), 'Leave either one empty for no limit.')),
  ];
}

function changeMain() {
  const current = passwordInput('Current main password', { autofocus: true });
  const password = newPassword('New main password');
  dialog('Change the main password', [current.row, password.rows, h('p', { class: 'hint' }, 'Each vault keeps its own password.')], 'Change', () =>
    call('change_main_password', { current: current.value, new: password.read() }));
}
