// What would save the person clicks or trouble. Nothing happens unless they say so.

import { CAPABILITIES } from './access.js';
import { ask, button, call, clock, fromNow, h, plural, say } from './dom.js';
import { glyph } from './glyphs.js';
import { makeSheet } from './sheet.js';
import { COMES_BACK } from './vault.js';

export function suggestionsPage(view, go) {
  return [
    h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Suggestions'), h('p', {}, 'Nothing happens unless you say so.'))),
    view.suggestions.map((suggestion) => {
      const { drawing, title, text, more, controls } = cards[suggestion.kind](suggestion, view, go);
      return h('article', { class: 'suggestion' }, h('span', { class: drawing === 'stop' ? 'tile bad' : 'tile' }, glyph(drawing)), h('div', {}, h('h2', {}, title), h('p', { class: 'hint' }, text), more), h('menu', {}, controls));
    }),
  ];
}

const dismiss = (label, { id }, done) => button(label, async () => {
  await call('dismiss', { id });
  if (done) say(done);
});

const cards = {
  stopped: ({ agent, reason, since }) => ({
    drawing: 'stop', title: `${agent} is stopped`, text: `${reason} That was ${fromNow(since)}, and it can’t use anything until you say so.`,
    controls: button('Let it go on', () => call('resume', { agent }), { class: 'primary' }),
  }),

  night: ({ report, ...suggestion }) => ({
    drawing: 'moon', title: 'What happened in night mode', text: nightText(report),
    more: [
      report.uses.length > 0 && h('ul', { class: 'uses' }, report.uses.map(({ agent, entry, count, failed }) => h('li', {}, h('span', {}, h('strong', {}, entry), ` ${agent}`),
        failed > 0 && h('span', { class: 'badge bad' }, `${failed} failed`), h('span', { class: 'badge' }, plural(count, 'time'))))),
      report.news.length > 0 && h('p', { class: 'hint' }, `You also missed: ${report.news.join('. ')}.`),
    ],
    controls: dismiss('OK', suggestion),
  }),

  loose: ({ files, ...suggestion }, view, go) => ({
    drawing: 'guard', title: files.length === 1 ? 'A .env file has keys in plain text' : `${files.length} .env files have keys in plain text`,
    text: `In ${files.slice(0, 3).map(({ short }) => short).join(', ')}${files.length > 3 ? ` and ${files.length - 3} more` : ''}. The vault can keep them, with links in their place.`,
    controls: [dismiss('Leave them there', suggestion), button('See them', () => go({ name: 'guard' }), { class: 'primary' })],
  }),

  revoke: ({ entry, name, since, pages, ...suggestion }, { vaults }) => ({
    drawing: 'key', title: `Revoke the old key of ${name}`,
    text: `You changed it ${fromNow(since)}, but whoever has the old one may still use it.${canTest(vaults, entry) ? ' This goes away by itself once the service refuses it.' : ''}`,
    controls: [dismiss('It’s revoked', suggestion), pages.map((url) => button([glyph('link'), 'Open its page'], () => call('open_link', { url }), { class: 'primary', title: url }))],
  }),

  allow: ({ agent, vault, entry, name, capabilities, count, ...suggestion }) => ({
    drawing: 'check', title: `Stop asking about ${name}?`, text: `You’ve allowed ${agent} to use it ${count} times.`,
    more: h('ul', { class: 'ticks' }, capabilities.map((key) => h('li', { class: 'yes' }, glyph('check'), CAPABILITIES[key][0]))),
    controls: [dismiss('Keep asking', suggestion), button('Always allow', async () => {
      await call('always_allow', { agent, vault, entry });
      say(`${agent} can use ${name} without asking. It’s in the permissions of the entry.`);
    }, { class: 'primary' })],
  }),

  careful: ({ vault, entry, name }) => {
    const answer = (careful) => call('set_careful', { vault, entry, careful });
    return {
      drawing: 'guard', title: `Handle ${name} with care?`, text: 'A mistake with it can cost money, and agents can do more than read without asking you. With care, that always asks.',
      controls: [button('Leave it as it is', () => answer(false)), button('Handle with care', () => answer(true), { class: 'primary' })],
    };
  },

  unused: ({ vault, entry, name, since, ...suggestion }, view, go) => ({
    drawing: 'trash', title: `Do you still need ${name}?`, text: `Nobody has used it since ${new Date(since).toLocaleDateString('en', { day: 'numeric', month: 'long' })}.`,
    controls: [dismiss('Keep it', suggestion), button('See it', () => go({ name: 'all', entry })), button('Delete…', () =>
      ask(`Delete “${name}”?`, `If the service still accepts it, revoke it there too. ${COMES_BACK}`, 'Delete', () => call('delete_entry', { vault, entry })), { class: 'danger' })],
  }),

  update: ({ version, url, ...suggestion }, view) => ({
    drawing: 'download', title: `Version ${version} is out`, text: `You have ${view.version}. The installer goes over the app you have, and your vaults stay as they are.`,
    controls: [dismiss('Skip this one', suggestion), button([glyph('link'), 'See what’s new'], () => call('open_link', { url }), { class: 'primary' })],
  }),

  sheet: (suggestion) => ({
    drawing: 'print', title: 'Print a rescue sheet', text: 'It’s the only way back in if you forget the main password: one page with a code, to keep somewhere safe.',
    controls: [dismiss('No, thanks', suggestion), button('Make it…', makeSheet, { class: 'primary' })],
  }),
};

const canTest = (vaults, id) => vaults.some(({ entries }) => entries.some((entry) => entry.id === id && entry.canTest));

function nightText({ started, ended, used, most, full, unanswered }) {
  const parts = [`From ${clock(started)} to ${clock(ended)}, it allowed ${used} of ${plural(most, 'use')}.`];
  if (full) parts.push(`They ran out at ${clock(full)}, so agents had to wait after that.`);
  if (unanswered) parts.push(`${plural(unanswered, 'request')} had no answer.`);
  return parts.join(' ');
}
