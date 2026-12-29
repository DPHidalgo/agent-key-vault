import { ask, button, call, h, plural } from './dom.js';
import { glyph } from './glyphs.js';

const STEP = 200;
let search = '';
let shown = STEP;

const toneOf = (outcome) => (/^(Refused|Failed|No answer|Deleted|Exit [1-9]|[45]\d\d)/.test(outcome) ? 'bad' : '');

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
    let date;
    rows.replaceChildren(...records.flatMap((record) => {
      const time = new Date(record.time);
      const isNewDay = date !== (date = time.toDateString());
      return [
        isNewDay && h('h2', {}, time.toLocaleDateString('en', { weekday: 'long', day: 'numeric', month: 'long' })),
        h('div', { class: 'record' }, h('time', {}, time.toLocaleTimeString([], { timeStyle: 'short' })),
          h('div', {}, h('strong', {}, record.agent), ' ', h('span', {}, [record.vault, record.entry].filter(Boolean).join(' / ')), h('code', {}, record.action)),
          h('span', { class: `badge ${toneOf(record.outcome)}` }, record.outcome)),
      ];
    }).filter(Boolean));
    if (!records.length) rows.replaceChildren(h('p', { class: 'hint' }, search ? 'Nothing matches.' : 'Agents haven’t used anything yet.'));
  };
  load();
  return [
    h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Activity'), count),
      h('div', { class: 'search' }, glyph('search'), h('input', { type: 'search', id: 'activity-search', placeholder: 'Search', 'aria-label': 'Search activity', value: search, oninput: (event) => {
        search = event.target.value;
        shown = STEP;
        load();
      } })),
      button('Clear…', () => ask('Clear the activity?', 'This can’t be undone.', 'Clear', async () => {
        await call('clear_activity');
        refresh();
      }))),
    rows, more,
  ];
}
