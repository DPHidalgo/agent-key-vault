// One entry: what it is, whether it still works and what agents can do with it.

import { above, accessEditor } from './access.js';
import { ask, button, call, day, fold, fromNow, h, icon, iconButton, menuButton, plural, say } from './dom.js';
import { canChange, changeKey } from './change.js';
import { edit } from './editor.js';
import { glyph, ring } from './glyphs.js';

const DAY = 86_400_000;

/** Everything worth a warning or a green light, most important first: `{ tone, glyph, text, short }`. */
export function statusOf(entry, settings) {
  const list = [];
  const { expires, tested } = entry;
  if (expires && expires <= Date.now()) list.push({ tone: 'bad', glyph: 'clock', text: `Expired ${fromNow(expires)}`, short: 'Expired' });
  if (tested?.verdict === 'fails') list.push({ tone: 'bad', glyph: 'warning', text: `${tested.detail} ${fromNow(tested.time)}`, short: 'Doesn’t work' });
  if (expires > Date.now()) {
    const isSoon = expires - Date.now() < settings.expiryDays * DAY;
    list.push({ tone: isSoon ? 'warn' : 'plain', glyph: 'clock', text: `Expires ${isSoon ? fromNow(expires) : `on ${day(expires)}`}`, short: isSoon ? fromNow(expires).replace('in ', '') : '' });
  }
  if (tested?.verdict === 'works') list.push({ tone: 'good', glyph: 'check', text: `${tested.detail}, checked ${fromNow(tested.time)}`, short: '' });
  if (tested?.verdict === 'unsure') list.push({ tone: 'plain', glyph: 'warning', text: tested.detail, short: '' });
  return list;
}
export const needsAttention = (entry, settings) => statusOf(entry, settings).some(({ tone }) => tone === 'bad' || tone === 'warn');

export function entryPage(view, vault, entry, go) {
  const { settings } = view;
  const target = { vault: vault.id, entry: entry.id };
  const whole = () => call('reveal', target);
  const remove = () => ask(`Delete “${entry.name}”?`, 'Agents that use it will stop working. Daily backups of the vault keep it for a while.', 'Delete', async () => {
    await call('delete_entry', target);
    go({ ...view.page, entry: null });
  });
  const isOneRow = entry.scopes.columns.length === 1;
  const old = view.suggestions.find((suggestion) => suggestion.kind === 'revoke' && suggestion.entry === entry.id);
  return [
    h('header', { class: 'title' }, icon(entry.icon, entry.name, 'large'),
      h('div', {}, h('h1', {}, entry.name), h('p', {}, button(vault.name, () => go({ name: 'vault', vault: vault.id }), { class: 'link' }), entry.service && entry.service !== entry.name && ` · ${entry.service}`)),
      entry.canTest && button([glyph('pulse'), 'Check'], async () => {
        const [{ detail }] = await call('test_entries', { entries: [[vault.id, entry.id]] });
        say(`${entry.name}: ${detail}`);
      }, { title: 'Checks that it still works, with a harmless request to its own service' }),
      button([glyph('edit'), 'Edit'], () => edit(view, vault, entry)),
      menuButton('More', [
        canChange(entry) && ['key', 'Change the key…', () => changeKey(vault, entry)],
        entry.renew && ['renew', 'Get a new token now', async () => {
          await call('renew_entry', target);
          say('It has a new token.');
        }],
        ['trash', 'Delete…', remove, true],
      ])),
    h('div', { class: 'chips' }, statusOf(entry, settings).map(({ tone, glyph: name, text }) => h('span', { class: `chip ${tone}` }, glyph(name), text)),
      entry.deleteExpired && entry.expires > 0 && h('span', { class: 'chip plain' }, glyph('trash'), 'Then it’s deleted'),
      entry.renew && h('span', { class: 'chip plain' }, glyph('renew'), 'Renews itself')),
    entry.description && h('p', { class: 'description' }, entry.description),
    old && h('div', { class: 'banner row' }, h('span', {}, `The key it had until ${fromNow(old.since)} may still work.`),
      old.url && button('Revoke it…', () => call('open_link', { url: old.url })), button('It’s revoked', () => call('dismiss', { id: old.id }))),

    entry.fields.length ? h('div', { class: 'card' }, entry.fields.map((field) => fieldRow(view, vault, entry, field)))
      : h('p', { class: 'hint' }, 'Nothing here yet. An agent can ask you for its values, or add them with Edit.'),

    (entry.instructions || entry.docs.length > 0) && h('section', {}, h('h2', {}, 'For agents'),
      entry.instructions && h('p', { class: 'notes' }, entry.instructions),
      entry.docs.map((url) => button([glyph('link'), url.replace(/^https?:\/\//, '')], () => call('open_link', { url }), { class: 'link with-glyph' }))),

    entry.scopes.rows.length > 0 && h('section', {}, h('h2', {}, 'What it gives access to'),
      isOneRow ? h('ul', { class: 'ticks' }, entry.scopes.rows.map((row) => h('li', { class: row.has.length ? 'yes' : 'no' }, glyph(row.has.length ? 'check' : 'close'), row.name)))
        : h('div', { class: 'scroll' }, h('table', { class: 'scopes' }, h('thead', {}, h('tr', {}, h('th', {}), entry.scopes.columns.map((column) => h('th', { scope: 'col' }, column)))),
          h('tbody', {}, entry.scopes.rows.map((row) => h('tr', {}, h('th', { scope: 'row' }, row.name),
            entry.scopes.columns.map((column) => h('td', { class: row.has.includes(column) ? 'yes' : 'no', 'aria-label': row.has.includes(column) ? 'Yes' : 'No' }, row.has.includes(column) ? glyph('check') : '–')))))))),

    h('section', {}, h('h2', {}, 'What agents can do'),
      accessEditor(`entry-${entry.id}`, entry, above(settings, vault), 'Same as vault', view.agents, async (access, agents) => call('save_entry', { vault: vault.id, entry: { ...(await whole()), access, agents } }))),

    h('section', {}, h('h2', {}, 'Where web requests can send it'),
      entry.hosts.length ? h('p', { class: 'hosts' }, entry.hosts.map((host) => h('code', {}, host))) : h('p', { class: 'hint' }, 'Nowhere yet. The first time an agent needs a new place, you’ll be asked.')),

    h('section', { class: 'folds' }, usage(vault, entry), entry.previous.length > 0 && versions(vault, entry, whole)),
  ];
}

function fieldRow(view, vault, entry, field) {
  if (field.kind === 'otp') return codeRow(view, vault, entry, field);
  const { showSeconds } = view.settings;
  const hidden = field.kind === 'text' ? field.value : '••••••••••••';
  const value = h('span', { class: 'shown' }, hidden);
  let timer;
  const hide = () => {
    clearTimeout(timer);
    value.textContent = hidden;
    label('show', 'Show');
  };
  const show = iconButton('show', 'Show', async () => {
    if (show.title === 'Hide') return hide();
    const whole = await call('reveal', { vault: vault.id, entry: entry.id });
    value.textContent = whole.fields.find((other) => other.name === field.name)?.value ?? '';
    label('hide', 'Hide');
    if (showSeconds) timer = setTimeout(hide, showSeconds * 1000);
  }, { class: 'bare', hidden: field.kind !== 'secret' });
  const label = (name, text) => {
    show.replaceChildren(glyph(name));
    show.title = text;
    show.setAttribute('aria-label', text);
  };
  return h('div', { class: 'field' }, h('code', {}, field.name), value,
    field.expires > 0 && h('span', { class: field.expires < Date.now() ? 'badge bad' : 'badge' }, field.expires < Date.now() ? 'Expired' : `Until ${new Date(field.expires).toLocaleString('en', field.expires - Date.now() < DAY ? { timeStyle: 'short' } : { dateStyle: 'medium' })}`),
    show, copyButton(view, vault, entry, field));
}

const copyButton = ({ settings }, vault, entry, field) => iconButton('copy', field.kind === 'otp' ? 'Copy code' : 'Copy', async () => {
  await call('copy_field', { vault: vault.id, entry: entry.id, field: field.name });
  say(settings.clipboardSeconds ? `Copied. The clipboard is cleared in ${settings.clipboardSeconds} seconds.` : 'Copied.');
});

const spaced = (code) => (/^\d{6,}$/.test(code) ? `${code.slice(0, Math.ceil(code.length / 2))} ${code.slice(Math.ceil(code.length / 2))}` : code);

/** Shows the current code and a ring with the time it has left. A code that changes when it's used waits for a click. */
function codeRow(view, vault, entry, field) {
  const isCounter = entry.counters.includes(field.name);
  const digits = h('span', { class: 'code' }, '––– –––');
  const { node, set } = ring();
  const load = async () => {
    const { text, remaining, period } = await call('current_code', { vault: vault.id, entry: entry.id, field: field.name });
    digits.textContent = spaced(text);
    show.hidden = true;
    if (remaining === null) return;
    const end = Date.now() + remaining * 1000;
    node.classList.add('running');
    const tick = () => {
      if (!digits.isConnected) return;
      const left = (end - Date.now()) / 1000;
      set(Math.max(0, left / period));
      if (left > 0) setTimeout(tick, 250);
      else if (document.hidden) setTimeout(tick, 1000);
      else load().catch(() => (digits.textContent = '––– –––'));
    };
    tick();
  };
  const show = button(isCounter ? 'Next code' : 'Show code', async () => {
    await load();
    show.hidden = !isCounter;
  }, { class: 'quiet' });
  // With confirmation on, a code can't show up by itself.
  if (!isCounter && !view.settings.confirm) load().catch(say);
  return h('div', { class: 'field' }, h('code', {}, field.name), h('span', { class: 'shown' }, digits, !isCounter && node), show, copyButton(view, vault, entry, field));
}

function usage(vault, entry) {
  const encoded = (text) => text.replace(/[%\s"'#]/g, encodeURIComponent);
  return fold(`usage-${entry.id}`, 'Use it from a script or a .env file', [
    h('p', { class: 'hint' }, 'These links are safe to commit, and they go on working if you change the key or the name. Run your command with ', h('code', {}, 'akv run --env-file .env -- npm start'), '.'),
    h('div', { class: 'card' }, entry.fields.map(({ name }) => {
      const line = `${name}=akv://${encoded(vault.name)}/${encoded(entry.name)}/${name}`;
      return h('div', { class: 'field' }, h('code', { class: 'long' }, line), iconButton('copy', `Copy the link to ${name}`, () => call('copy_text', { text: line })));
    })),
  ]);
}

const versions = (vault, entry, whole) => fold(`versions-${entry.id}`, plural(entry.previous.length, 'earlier version'), [h('div', { class: 'card' },
  entry.previous.map((version) => h('div', { class: 'field' },
    h('span', { class: 'when' }, new Date(version.time).toLocaleString('en', { dateStyle: 'medium', timeStyle: 'short' })), h('span', { class: 'shown' }, version.fields.map((field) => field.name).join(', ')),
    button('Restore', async () => {
      const now = await whole();
      const { fields } = now.previous.find((other) => other.time === version.time);
      await call('save_entry', { vault: vault.id, entry: { ...now, fields } });
      say('Restored. The values you had are now an earlier version.');
    }, { class: 'quiet' }))))]);
