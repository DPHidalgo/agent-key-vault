// Going over the vaults: what doesn't work, what's repeated, what nobody uses and what lets agents do too much. And over
// this computer, which can lack something that agents need.

import { CAPABILITIES } from './access.js';
import { canChange, changeKey } from './change.js';
import { computer } from './doctor.js';
import { ask, button, call, day, fromNow, h, icon, plural, say, some } from './dom.js';
import { edit } from './editor.js';
import { glyph } from './glyphs.js';
import { openTab } from './settings.js';
import { COMES_BACK } from './vault.js';

/** What it found the last time, so the page doesn't start empty. */
let last;

const PROBLEMS = {
  refused: ['Refused by their service', 'They need a new key. If you don’t use them any more, delete them.'],
  expired: ['Expired, or about to', 'They need a new key. If you don’t use them any more, delete them.'],
  same: ['The same key more than once', 'If one is enough, delete the others. Agents that use those will have to use the one you keep.'],
  loose: ['Agents can do harm without asking', 'Handle with care the ones where a mistake would hurt: agents can still read on their own, and the rest asks you.'],
  nowhere: ['Nobody has said where they go', 'So each request on the web asks you, as if it was a new place. If they’re only for commands, they’re fine like this.'],
  unused: ['Nobody has used them in 90 days', 'If you don’t need them, delete them, and revoke them on the site of their service.'],
  undescribed: ['They don’t say what they’re for', 'Agents choose by the description. You can also ask one of them to write it.'],
  empty: ['There’s nothing in them', 'Fill them in, or delete them.'],
  unchecked: ['Not checked in the last 30 days', 'A harmless request to their own service says if they still work.'],
};

export function reviewPage(view, redraw, go) {
  call('review').then((findings) => {
    if (JSON.stringify(findings) === JSON.stringify(last)) return;
    last = findings;
    redraw();
  }).catch(say);
  const locked = view.vaults.filter(({ isOpen }) => !isOpen).map(({ name }) => name);
  const { isFine, section: here } = computer(view, redraw, go);
  return [
    h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Review'), h('p', {}, 'What could be better, here and in your vaults. Nothing changes by itself.'))),
    !isFine && here,
    last && !last.length && h('div', { class: 'calm' }, h('span', { class: 'tile' }, glyph('review')), h('div', {}, h('strong', {}, 'Your vaults are in order'),
      h('p', { class: 'hint' }, 'Nothing is repeated, expired, forgotten or too free.'))),
    last && [...Map.groupBy(last, ({ problem }) => problem)].map(([problem, findings]) => section(problem, findings, view, go)),
    locked.length > 0 && h('p', { class: 'hint' }, `Not in this review, because ${locked.length === 1 ? 'it’s' : 'they’re'} locked: ${locked.join(', ')}.`),
    isFine && here,
  ];
}

function section(problem, findings, view, go) {
  const [title, hint] = PROBLEMS[problem];
  const known = new Map(view.vaults.flatMap((vault) => vault.entries.map((entry) => [entry.id, { vault, entry }])));
  const cards = findings.map((finding, index) => {
    // Something may have been deleted a moment ago.
    const items = finding.entries.filter(({ id }) => known.has(id)).map((flagged) => ({ ...flagged, ...known.get(flagged.id) }));
    return items.length > 0 && h('div', { class: 'card' }, problem === 'loose' && whatTheyCan(finding, items, view, go),
      some(`review-${problem}-${index}`, items.map((item) => row(problem, item, view, go)), problem === 'same' ? 12 : 5));
  });
  const all = findings.flatMap(({ entries }) => entries).filter(({ id }) => known.has(id)).map(({ id }) => [known.get(id).vault.id, id]);
  return all.length > 0 && h('section', {},
    h('div', { class: 'heading row' }, h('h2', {}, title), problem === 'unchecked' && button([glyph('pulse'), 'Check them'], async () => {
      const results = await call('test_entries', { entries: all });
      const bad = results.filter(({ verdict }) => verdict === 'fails').length;
      say(bad ? `${plural(bad, 'key')} of ${results.length} didn’t work.` : 'None of them was refused.');
    })),
    h('p', { class: 'hint' }, hint), cards);
}

/** What a group of entries has in common, and where that comes from. */
function whatTheyCan({ agent, capabilities }, items, view, go) {
  const says = ({ access, agents }) => capabilities.some((key) => (agent ? agents[agent] : access)?.[key] === 'always');
  const vaults = [...new Set(items.map(({ vault }) => vault))];
  const change = (label, open) => button(label, open, { class: 'quiet' });
  const isShared = !items.some(({ entry }) => says(entry));
  return h('div', { class: 'setting' }, h('span', {}, agent || 'Any agent', h('small', {}, capabilities.map((key) => CAPABILITIES[key][0]).join(' · '))),
    isShared && !vaults.some(says) && change('Change it for everything…', () => {
      openTab('agents');
      return go({ name: 'settings' });
    }),
    isShared && vaults.length === 1 && says(vaults[0]) && change(`Change it in ${vaults[0].name}…`, () => go({ name: 'vault', vault: vaults[0].id })));
}

function row(problem, item, view, go) {
  const { vault, entry, fields = [], time, detail, hosts = [] } = item;
  const target = { vault: vault.id, entry: entry.id };
  const about = {
    refused: () => `${detail}, ${fromNow(time)}`,
    expired: () => [...fields, `${time > Date.now() ? 'Expires' : 'Expired'} on ${day(time)}`].join(' · '),
    same: () => [...fields, time ? `used ${fromNow(time)}` : 'not used yet'].join(' · '),
    unused: () => `Since ${day(time)}`,
    unchecked: () => (time ? `Checked ${fromNow(time)}` : 'Never checked'),
  }[problem]?.();
  const remove = () => button('Delete…', () => ask(`Delete “${entry.name}”?`, `Agents that use it will stop working. ${COMES_BACK}`, 'Delete', () => call('delete_entry', target)), { class: 'danger' });
  const change = () => canChange(entry) && button('Change the key…', () => changeKey(vault, entry));
  const write = (label) => button(label, () => edit(view, vault, entry));
  const add = () => button(`Add ${hosts[0]}`, async () => {
    const whole = await call('reveal', target);
    await call('save_entry', { vault: vault.id, entry: { ...whole, hosts } });
    say(`${entry.name} is for ${hosts.join(', ')}.`);
  }, { title: hosts.join(', ') });
  const fixes = {
    refused: () => [change(), remove()],
    expired: () => [change(), remove()],
    same: remove,
    loose: () => button('Handle with care', () => call('set_careful', { ...target, careful: true })),
    nowhere: () => (hosts.length ? add() : write('Edit…')),
    unused: () => [button('Keep it', () => call('dismiss', { id: `unused:${entry.id}` })), remove()],
    undescribed: () => write('Edit…'),
    empty: () => [write('Edit…'), remove()],
  }[problem]?.();
  return h('div', { class: 'setting' }, icon(entry.icon, entry.name, 'medium'),
    h('span', {}, button(entry.name, () => go({ name: 'all', entry: entry.id }), { class: 'link', title: 'Open it' }), h('small', {}, [view.vaults.length > 1 && vault.name, about].filter(Boolean).join(' · '))), fixes);
}
