import { ask, button, call, h, plural } from './dom.js';

const STEP = 200;
let search = '';
let shown = STEP;

export function activityPage(refresh) {
  const rows = h('div', { class: 'records' });
  const count = h('p', {});
  const more = button('Show more', () => {
    shown += STEP;
    return load();
  });
  const load = async () => {
    const [records, total] = await call('activity', { search, limit: shown });
    count.textContent = plural(total, 'record');
    more.hidden = records.length >= total;
    rows.replaceChildren(...records.map((record) => h('div', { class: 'record' },
      h('time', {}, new Date(record.time).toLocaleString([], { dateStyle: 'short', timeStyle: 'medium' })),
      h('div', {}, h('strong', {}, record.agent), ' · ', [record.vault, record.entry].filter(Boolean).join(' / '), h('code', {}, record.action)),
      h('span', { class: 'badge' }, record.outcome))));
    if (!records.length) rows.replaceChildren(h('p', { class: 'hint' }, search ? 'Nothing matches.' : 'Agents haven’t used anything yet.'));
  };
  load();
  return [
    h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Activity'), count),
      h('input', { type: 'search', id: 'activity-search', placeholder: 'Search', 'aria-label': 'Search activity', value: search, oninput: (event) => {
        search = event.target.value;
        shown = STEP;
        load();
      } }),
      button('Clear…', () => ask('Clear the activity?', 'This can’t be undone.', 'Clear', async () => {
        await call('clear_activity');
        refresh();
      }))),
    rows, more,
  ];
}
