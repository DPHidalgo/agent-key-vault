// What an agent needs for a task, asked at once: what to leave in it, for how long, and how to end it.

import { CAPABILITIES } from './access.js';
import { call, clock, dialog, h, icon, nameOf, plural, select } from './dom.js';
import { glyph } from './glyphs.js';

const MOST_USES = 1000;
/** In minutes. */
const TIMES = [15, 30, 60, 120, 240, 480, 720];
const howLong = (minutes) => (minutes % 60 ? plural(minutes, 'minute') : plural(minutes / 60, 'hour'));

/** What it doesn't do, in one line. */
export const PLAN_ENDS = 'It ends by itself. Deleting things and new places still ask you.';

const needed = (needs, chips) => h('ul', { class: 'needs' }, needs.map((need) => h('li', {}, icon(need.icon, need.entryName, 'medium'),
  h('div', {}, h('strong', {}, need.entryName), ' ', h('small', {}, need.outside ? `${need.vaultName}, and its project doesn’t need it` : need.vaultName), h('div', { class: 'chips' }, chips(need))))));

/** Everything the task needs, to take out what the person doesn't like. What they handle with care starts out. */
export function planParts({ needs, minutes, uses }, submit) {
  const all = [];
  const isIn = ({ chip }) => chip.getAttribute('aria-pressed') === 'true';
  const update = () => (submit.disabled = !all.some(isIn));
  const list = needed(needs, ({ entry, capabilities, careful }) => capabilities.map((key) => {
    const chip = h('button', { type: 'button', class: 'choice', 'aria-pressed': String(!careful.includes(key)), title: CAPABILITIES[key][1], onclick: () => {
      chip.setAttribute('aria-pressed', String(!isIn({ chip })));
      update();
    } }, glyph('check'), CAPABILITIES[key][0]);
    all.push({ entry, key, chip });
    return chip;
  }));
  update();
  const times = [...new Set([...TIMES, minutes])].sort((a, b) => a - b);
  const time = select(times.map((count) => [String(count), howLong(count)]), String(minutes), null, { 'aria-label': 'For how long' });
  const most = h('input', { type: 'number', min: 1, max: MOST_USES, required: true, value: uses, 'aria-label': 'How many uses' });
  return {
    list,
    limits: h('p', { class: 'limits' }, 'For ', time, ' and up to ', most, ' uses'),
    care: needs.some(({ careful }) => careful.length) && 'What you handle with care is left out, unless you click it.',
    read() {
      if (!most.checkValidity()) throw `A plan can have between 1 and ${MOST_USES.toLocaleString()} uses.`;
      const chosen = {};
      for (const { entry, key } of all.filter(isIn)) (chosen[entry] ??= []).push(key);
      return { chosen, minutes: Number(time.value), uses: most.valueAsNumber };
    },
  };
}

/** A plan that's on. */
export const planDialog = ({ id, agent, reason, until, used, most, needs }) => dialog(`${nameOf(agent)}’s plan`, [
  reason && h('p', { class: 'notes' }, reason),
  needed(needs, ({ capabilities }) => capabilities.map((key) => h('span', { class: 'chip plain', title: CAPABILITIES[key][1] }, CAPABILITIES[key][0]))),
  h('p', { class: 'hint' }, `It doesn’t ask for these until ${clock(until)}. It has used ${used.toLocaleString()} of ${plural(most, 'use')}.`),
], 'End it now', () => call('end_plan', { plan: id }), { cancel: 'Leave it on' });
