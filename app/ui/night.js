// Night mode: until a time, agents use what the person chooses without asking.

import { call, clock, dialog, fromNow, h, icon, plural, say, select, setting, toggle } from './dom.js';

/** The next time a clock says `hour`, such as `08:00`. */
function next(hour) {
  const [hours, minutes] = hour.split(':').map(Number);
  const time = new Date();
  time.setHours(hours, minutes, 0, 0);
  if (time <= Date.now()) time.setDate(time.getDate() + 1);
  return time.getTime();
}

export const nightDialog = (view) => (view.night ? running(view.night) : start(view));

const running = ({ until, used, choice: { most, quiet } }) => dialog('Night mode is on',
  h('p', {}, `Until ${clock(until)}. Agents have used ${used} of ${plural(most, 'use')}.${quiet ? ' Everything else waits in silence.' : ''} Then you’ll have a summary.`), 'Stop it now', () => call('stop_night'), { cancel: 'Leave it on' });

function start({ settings, vaults }) {
  const { hour, most, entries, quiet } = settings.night;
  const about = h('small', {});
  const time = h('input', { type: 'time', required: true, value: hour, oninput: () => update() });
  const update = () => (about.textContent = time.value ? fromNow(next(time.value)) : '');
  update();
  const limit = h('input', { type: 'number', min: 1, max: 100000, required: true, value: most });
  const all = vaults.filter(({ isOpen }) => isOpen).flatMap((vault) => vault.entries).filter(({ careful }) => !careful);
  const boxes = all.map((entry) => ({ id: entry.id, input: h('input', { type: 'checkbox', checked: entries?.includes(entry.id) ?? false }), entry }));
  const list = h('div', { class: 'card pick', hidden: !entries }, boxes.map(({ input, entry }) => h('label', { class: 'found' }, input, icon(entry.icon, entry.name), h('span', { class: 'what' }, entry.name))));
  const which = select([['all', 'All of them'], ['some', 'Only these']], entries ? 'some' : 'all', null, { onchange: () => (list.hidden = which.value === 'all') });
  const silence = toggle('Do not disturb', quiet, null, 'Requests that still need you wait in silence.');
  dialog('Night mode', [
    h('p', { class: 'hint' }, 'Agents work without asking you. Seeing a key, deleting things, sending it somewhere new, whatever you handle with care and what you’ve set to Never stay as they are.'),
    h('div', { class: 'card' }, setting(['Until', about], null, time), setting('At most', 'Uses in total.', limit), silence.row, setting('Entries', null, which)), list,
    h('p', { class: 'hint' }, 'The computer has to stay awake.'),
  ], 'Good night', async () => {
    const chosen = which.value === 'all' ? null : boxes.filter(({ input }) => input.checked).map(({ id }) => id);
    if (chosen && !chosen.length) throw 'Choose at least one entry.';
    const until = next(time.value);
    await call('start_night', { until, choice: { hour: time.value, most: limit.valueAsNumber, entries: chosen, quiet: silence.input.checked } });
    say(`Night mode is on until ${clock(until)}.`);
  });
}
