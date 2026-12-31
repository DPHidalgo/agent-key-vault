// What agents are waiting for. Cards stay as they are while others come and go, so nothing typed is lost.

import { CAPABILITIES, explained, PRESETS } from './access.js';
import { lineEditor, hostsBox, readHosts } from './editor.js';
import { agentName, button, call, doubt, filler, h, hostOf, icon, labeled, nameOf, numberButtons, passwordInput, plural, say, select, toggle, whyNumber } from './dom.js';
import { glyph } from './glyphs.js';
import { planParts, PLAN_ENDS } from './plan.js';
import { clientIn, registering, signIn, signingIn } from './signin.js';
import { unlockForm } from './vault.js';

const SETTLES_AFTER = 800;
const LASTS = [['once', 'Just this once'], ['hour', 'For an hour'], ['session', 'Until I lock it'], ['same', 'Always, but only this'], ['always', 'Always']];
/** What “only this” is about, and what can still change. */
const web = ['address', 'What it sends there, or asks for after the address, can be different each time.'];
const code = ['repository'];
const THIS = {
  fetch: web, send: web, delete: web, pull: code, push: code, run: ['command', 'If the command runs a script, the script can change.'],
  login: ['login'], sign: ['kind of signature'], code: ['code'], see: ['value'], change: ['change', 'The value can be different each time.'],
};
/** What it means to log in to a website in the browser of an agent. */
export const IN_BROWSER = 'The app types the values in the page, and the agent isn’t told them. It controls that browser, though, so a bad one could still read them there.';
/** Whoever lets others in, or is a whole computer, always asks to see the values. The app decides the same in `policy.rs`. */
const goesOnAsking = ({ isCareful, outside, trust, capabilities }) => isCareful || outside || (['confirmed', 'remote'].includes(trust) && capabilities.includes('see'));
/** For how long it can be allowed. “Only this” needs something that stays the same. What's handled with care goes on asking, and so does what a project doesn't need. */
export const waysToLast = (options, requests) => options.filter(([key]) =>
  (key !== 'same' || (requests.length > 0 && requests.every(({ same }) => same))) && (key !== 'always' || !requests.some(goesOnAsking)));
export const WITH_CARE = 'You handle this one with care, so it goes on asking.';
/** A project says what it needs in its `akv.json`. */
export const notNeeded = (folder) => ['The project in ', h('strong', {}, folder), ' doesn’t say it needs this one, so it asks there even if you’ve allowed it.'];

const list = h('div', { class: 'requests' });
/** The last thing drawn. */
let latest;
let isAnsweringAll = false;
let settle;
/** Ignores clicks for a moment after something moves, so nobody approves by accident. */
function pause() {
  list.classList.add('settling');
  clearTimeout(settle);
  settle = setTimeout(() => list.classList.remove('settling'), SETTLES_AFTER);
}
document.addEventListener('visibilitychange', pause);

export function requestList(view) {
  latest = view;
  const together = list.querySelector('.together');
  // What it answers can't change while it does.
  if (!isAnsweringAll) together?.remove();
  const ids = new Set(view.requests.map(({ id }) => id));
  const gone = [...list.children].filter((card) => card.dataset.id && !ids.has(card.dataset.id));
  gone.forEach((card) => card.remove());
  const known = new Set([...list.children].map((card) => card.dataset.id));
  const added = view.requests.filter(({ id }) => !known.has(id));
  added.forEach((request) => {
    const node = h('article', { 'aria-label': `Request from ${request.agent}` }, cards[request.kind](request, view));
    node.dataset.id = request.id;
    list.append(node);
  });
  const uses = view.requests.filter(({ kind }) => kind === 'access');
  if (!isAnsweringAll && uses.length > 1) list.prepend(allAtOnce(uses));
  if (gone.length || added.length) pause();
  return list;
}

const refuse = (request, message) => button('Refuse', () => call('answer', { request: request.id, answer: { allow: false, message: message?.value ?? '' } }));
const messageBox = () => h('input', { class: 'message', placeholder: 'Tell the agent something (optional)', 'aria-label': 'Message for the agent', autocomplete: 'off' });

/** One answer for several requests. Each one is on the list, and anything that comes later waits for its own answer. */
function allAtOnce(requests) {
  const agents = [...new Set(requests.map(({ agent }) => agent))];
  const lasts = select(waysToLast(LASTS, requests), 'once', null, { 'aria-label': 'For how long' });
  const answerAll = async (answer) => {
    isAnsweringAll = true;
    try {
      for (const { id } of requests) {
        // Some may be gone by now, because the agent stopped waiting.
        if (latest.requests.some((request) => request.id === id)) await call('answer', { request: id, answer });
      }
    } finally {
      isAnsweringAll = false;
      requestList(latest);
    }
  };
  return h('article', { class: 'together', 'aria-label': 'All of them' },
    h('h2', {}, h('strong', {}, plural(requests.length, 'request')), ' from ', h('strong', {}, agents.join(', '))),
    h('ul', {}, requests.map(({ icon: image, entryName, newHost, outside, capabilities }) => h('li', {}, icon(image, entryName),
      h('span', {}, entryName, h('small', {}, newHost ? ['New place: ', h('strong', {}, newHost)] : [capabilities.map((key) => CAPABILITIES[key][0]).join(', '), outside && h('strong', {}, ', and its project doesn’t need it')]))))),
    h('p', { class: 'hint' }, requests.some(({ newHost }) => newHost) && 'Refuse if you don’t recognize a place. ', 'The details of each one are below.'),
    h('menu', {}, lasts, button('Refuse all', () => answerAll({ allow: false })), button(`Allow all ${requests.length}`, () => answerAll({ allow: true, lasts: lasts.value }), { class: 'primary' })));
}

/** Why the person hears about each one of these, if they do. */
export function whyOnce({ isOnce, used, trust, agent }) {
  if (!isOnce) return null;
  if (used !== null) return `It’s been used ${plural(used, 'time')} in 24 hours. That’s all you allow, so each one asks.`;
  if (trust === 'guess' || trust === 'doubtful') return `${nameOf(agent)} can’t show its number here, so each one asks.`;
  return 'A rule of this entry asks about each one of these.';
}

/** `github.com/owner/code` without the server, which the rest of the card already says. */
export const codeName = (address) => address.slice(address.indexOf('/') + 1);

/** The SSH keys that could be the one for some code. Choosing one is all there is to do, and it's remembered. */
export function keyButtons({ keys, code, owner }, choose) {
  const only = toggle(`Only for ${codeName(code)}`, false, null, `Otherwise, for everything of ${codeName(owner)}.`);
  return [
    h('div', { class: 'keys', role: 'group', 'aria-label': 'Which key' }, keys.map(({ entry, name, vaultName, account, icon: image }) =>
      button([icon(image, name, 'medium'), h('span', {}, h('strong', {}, name), h('small', {}, [account && `Works as ${account}`, vaultName].filter(Boolean).join(' · ')))], () => choose(entry, !only.input.checked)))),
    only.row,
  ];
}

const STEPS = {
  delete: ({ vaultName }) => `From ${vaultName}`,
  move: ({ vaultName, toName }) => `Move from ${vaultName} to ${toName}`,
  rename: ({ toName }) => `Rename to ${toName}`,
};
/** What sharing the vault with a server means, and where that name goes if it isn't the obvious place. */
export const SHARING = [
  'Agents there can ask you for what they need. They see the names of your entries, never the values unless you say so, and ask even for what you allow everyone here.',
  'It goes through SSH, and ends when you stop it in Settings, or whoever started it does. If the key to that server is in your vault, it’s used for this without asking you again.',
];
export const goesTo = ({ address }) => (address === '' ? null : address ? ['Your SSH settings take that name to ', h('strong', {}, address), '.'] : ['The app can’t tell where that name goes.']);

/** What a plan does to each entry, in one line. What deletes goes first, because it matters most. */
export function plannedFor(steps) {
  const entries = new Map();
  for (const action of Object.keys(STEPS)) {
    for (const step of steps.filter((one) => one.action === action)) entries.set(step.entry, [...(entries.get(step.entry) ?? []), step]);
  }
  return [...entries.values()].map((all) => ({ ...all[0], isDeleted: all[0].action === 'delete', text: all.map((step) => STEPS[step.action](step)).join(' · ') }));
}
const WHAT_CHANGES = {
  delete: 'You can put back what’s deleted for 30 days, on the page of its vault.',
  move: 'Agents can do the same as before with what moves.',
  rename: 'Links with the old names go on working.',
};
/** What it means for the person, only about what's in the plan. */
export const planNotes = (steps) => Object.entries(WHAT_CHANGES).filter(([action]) => steps.some((step) => step.action === action)).map(([, text]) => text).join(' ');

const cards = {
  plan(request) {
    const { reason, needs } = request;
    const message = messageBox();
    const submit = button('Allow', () => call('allow_plan', { request: request.id, ...parts.read(), message: message.value }), { class: 'primary' });
    const parts = planParts(request, submit);
    return [
      h('h2', {}, h('span', {}, agentName(request), ' needs ', h('strong', {}, needs.length === 1 ? needs[0].entryName : plural(needs.length, 'entry', 'entries')), ' for a task')),
      doubt(request),
      reason && h('p', { class: 'notes' }, reason),
      parts.list,
      parts.care && h('p', { class: 'hint' }, parts.care),
      parts.limits,
      h('p', { class: 'hint' }, `Take out what you don’t like. ${PLAN_ENDS}`),
      message,
      h('menu', {}, refuse(request, message), submit),
    ];
  },

  organize(request) {
    const { steps } = request;
    const entries = plannedFor(steps);
    const message = messageBox();
    return [
      h('h2', {}, agentName(request), ' wants to tidy up ', h('strong', {}, plural(entries.length, 'entry', 'entries'))),
      doubt(request),
      h('ul', {}, entries.map(({ icon: image, entryName, text, isDeleted }) => h('li', {}, icon(image, entryName),
        h('span', {}, h('strong', {}, entryName), isDeleted && [' ', h('span', { class: 'badge bad' }, 'Delete')], h('small', {}, text))))),
      h('p', { class: 'hint' }, `${planNotes(steps)} You decide about all of it at once.`),
      message,
      h('menu', {}, refuse(request, message), button('Do all of it', () => call('answer', { request: request.id, answer: { allow: true, message: message.value } }), { class: 'primary' })),
    ];
  },

  share(request) {
    const place = goesTo(request);
    const message = messageBox();
    return [
      h('h2', {}, h('span', {}, agentName(request), ' wants to share your vault with ', h('strong', {}, request.host))),
      doubt(request),
      place && h('p', { class: 'banner' }, place),
      SHARING.map((text) => h('p', { class: 'hint' }, text)),
      message,
      h('menu', {}, refuse(request, message), button('Share', () => call('answer', { request: request.id, answer: { allow: true, message: message.value } }), { class: 'primary' })),
    ];
  },

  key(request) {
    return [
      h('h2', {}, h('span', {}, 'Which key is for ', h('strong', {}, codeName(request.code)), '?')),
      h('p', {}, agentName(request), ' wants to use it, and more than one of your keys could be the one.'),
      doubt(request),
      h('pre', {}, request.action),
      request.directory && h('p', { class: 'path' }, request.directory),
      keyButtons(request, (entry, everything) => call('choose_key', { request: request.id, entry, everything })),
      h('p', { class: 'hint' }, 'It’s used now, and the app won’t ask you again. You can change it in the entry.'),
      h('menu', {}, refuse(request)),
    ];
  },

  unlock(request, view) {
    const vault = view.vaults.find(({ id }) => id === request.vault);
    const isFirst = view.requests[0].id === request.id;
    return [
      h('h2', {}, agentName(request), ' needs ', h('strong', {}, vault ? vault.name : 'your keys')),
      h('p', {}, vault ? 'That vault is locked.' : 'The app is locked. Unlock it and the agent carries on.'),
      vault ? unlockForm(vault, isFirst, refuse(request)) : mainUnlockForm(isFirst, refuse(request)),
    ];
  },

  access(request) {
    const { entryName, vaultName, newHost, capabilities, site } = request;
    const message = messageBox();
    const scope = select([['entry', `Only ${entryName}`], ['vault', `Everything in ${vaultName}`]], 'entry', null, { hidden: true, 'aria-label': 'For what' });
    const why = whyOnce(request);
    const [thing, change] = site ? ['website'] : THIS[capabilities[0]] ?? [];
    const only = h('p', { class: 'hint', hidden: true }, 'It won’t ask again to do this: ', h('code', {}, request.same), change && `. ${change}`);
    const lasts = select(waysToLast(LASTS, [request]).map(([key, label]) => [key, key === 'same' ? `Always, but only this ${thing}` : label]), 'once', null, { hidden: Boolean(why), 'aria-label': 'For how long', onchange: () => {
      scope.hidden = request.isCareful || Boolean(request.outside) || ['once', 'same'].includes(lasts.value);
      only.hidden = lasts.value !== 'same';
    } });
    // Something that doesn't exist yet can only be approved once, or together with the rest of the vault.
    if (!request.entry) scope.replaceChildren(h('option', { value: 'vault' }, `Everything in ${vaultName}`));
    return [
      h('h2', {}, icon(request.icon, entryName), h('span', {}, agentName(request), ' wants to use ', h('strong', {}, entryName), ` in ${vaultName}`)),
      doubt(request),
      h('pre', {}, request.action),
      request.directory && h('p', { class: 'path' }, request.directory),
      newHost && h('p', { class: 'banner' }, h('strong', {}, newHost), ' isn’t on the list of this entry. Refuse if you don’t recognize it.'),
      request.outside && h('p', { class: 'banner' }, notNeeded(request.outside)),
      site ? h('p', { class: 'hint' }, IN_BROWSER) : capabilities.map((key) => h('p', { class: 'hint' }, `${CAPABILITIES[key][0]}: ${explained(key, request)}`)),
      why && h('p', { class: 'hint' }, why),
      request.isCareful && !why && h('p', { class: 'hint' }, WITH_CARE),
      request.allowed > 1 && !newHost && h('p', { class: 'hint' }, `You’ve already allowed it ${request.allowed} times.`),
      only,
      message,
      h('menu', {}, lasts, scope, refuse(request, message), button(why ? 'Allow once' : 'Allow', () => call('answer', {
        request: request.id,
        answer: { allow: true, lasts: lasts.value, whole_vault: !scope.hidden && scope.value === 'vault', message: message.value },
      }), { class: 'primary' })),
    ];
  },

  number(request, view) {
    const refused = button('I don’t see any of them', () => call('answer', { request: request.id, answer: { allow: false } }));
    return [
      h('h2', {}, 'Is it really ', h('strong', {}, nameOf(request.agent)), '?'),
      h('p', {}, 'Choose the number it shows you.'),
      numberButtons(request.numbers, (number) => call('answer', { request: request.id, answer: { allow: true, number } })),
      whyNumber(request, view.agents),
      h('p', { class: 'path' }, request.file),
      h('menu', {}, refused),
    ];
  },

  brake(request) {
    const answer = (allow) => () => call('answer', { request: request.id, answer: { allow } });
    return [
      h('h2', {}, agentName(request), ' is stopped'),
      h('p', {}, `${request.reason} Is that right?`),
      h('p', { class: 'hint' }, 'If you let it go on, this doesn’t stop it again for an hour. It still needs the same permissions.'),
      h('menu', {}, button('Let it go on', answer(true)), button('Keep it stopped', answer(false), { class: 'primary' })),
    ];
  },

  credentials(request, view) {
    const { agent, request: wanted, signIn: place } = request;
    const vaults = view.vaults.filter((vault) => vault.isOpen && (!request.vault || vault.id === request.vault));
    const existing = vaults.flatMap((vault) => vault.entries).find((entry) => entry.id === request.entry);
    const title = [h('h2', {}, h('span', {}, agentName(request), place ? ' needs you to sign in to ' : ' needs ', h('strong', {}, existing?.name ?? wanted.entry))), doubt(request), wanted.reason && h('p', { class: 'notes' }, wanted.reason)];
    if (!vaults.length) return [title, h('p', { class: 'banner' }, 'Unlock or create a vault first. This will wait.'), h('menu', {}, button('Open Agent Key Vault', () => call('show_main')), refuse(request))];

    const fields = wanted.fields.map(({ name, kind, hint }) => {
      const { nodes, read, set } = filler(kind, hint ? { placeholder: hint } : {});
      // A label would press the button of a file when it's clicked.
      return { name, read, set, row: h(kind === 'file' ? 'div' : 'label', { class: 'labeled' }, h('span', {}, h('code', {}, name)), h('div', { class: 'row' }, nodes, kind === 'file' && hint && h('small', {}, hint))) };
    });
    const extra = lineEditor([]);
    const target = select(vaults.map(({ id, name }) => [id, name]), vaults[0].id);
    const name = h('input', { required: true, value: existing?.name ?? wanted.entry.split('/').pop() });
    const hosts = hostsBox([...new Set([...(existing?.hosts ?? []), ...wanted.hosts])]);
    const free = toggle(`Let ${agent} use it without asking`, false);
    const message = messageBox();
    const submit = h('button', { type: 'submit', class: 'primary' }, !place ? 'Save and Continue' : fields.length ? 'Save and sign in' : 'Sign in');
    const isNew = place && fields.some((field) => field.name.endsWith('CLIENT_ID'));
    /** The entry, once it's saved. If signing in fails, the next try is for the same one. */
    let saved = existing;
    const form = h('form', { onsubmit: async (event) => {
      event.preventDefault();
      submit.disabled = true;
      try {
        const filled = [...fields.map(({ name, read }) => ({ name, ...read() })), ...extra.read()];
        const about = { name: name.value, hosts: readHosts(hosts), agents: free.input.checked ? { [agent]: PRESETS.free } : {} };
        if (!place) return await fillIn(request, target.value, existing, filled, { ...about, message: message.value });
        const entry = { ...(await filledWith(target.value, saved, filled, about)), oauth: wanted.oauth };
        if (!existing) entry.name = name.value;
        saved = { id: await call('save_entry', { vault: target.value, entry }), name: entry.name };
        target.disabled = true;
        await signIn(target.value, saved, request.id, message.value);
      } catch (error) {
        if (error !== 'cancelled') say(error);
      } finally {
        submit.disabled = false;
      }
    } }, title, place && signingIn(place),
      isNew ? registering({ ...place, apps: wanted.url }) : wanted.url && h('p', {}, button(`Get it at ${hostOf(wanted.url)}`, () => call('open_link', { url: wanted.url }), { class: 'link' })),
      fields.map(({ row }) => row), extra.node,
      !place && h('div', {}, button([glyph('plus'), 'Line'], () => extra.add().focus(), { class: 'quiet' })),
      !existing && h('div', { class: 'row' }, labeled('Save as', name), vaults.length > 1 && labeled('Vault', target)),
      labeled('Where it can go', hosts, 'Suggested by the agent. Leave only places you recognize.'),
      free.row, message, h('menu', {}, refuse(request, message), submit));
    if (isNew) {
      form.addEventListener('drop', async ({ dataTransfer: { files: [file] } }) => {
        if (!file) return;
        const client = await clientIn(file);
        if (!client) say('There’s no ID of an app in that file.');
        else for (const { name, set } of fields) if (client[name]) set(client[name]);
      });
    }
    return form;
  },
};

/** An entry with what the person typed for an agent, next to what it already had. */
async function filledWith(vault, existing, typed, { name, hosts, agents = {} }) {
  const filled = typed.filter(({ value }) => value);
  const entry = existing ? await call('reveal', { vault, entry: existing.id }) : { name, icon: {}, fields: [], agents: {}, docs: [], scopes: { columns: [], rows: [] } };
  const names = new Set(filled.map((field) => field.name.toUpperCase()));
  const fields = [...entry.fields.filter((field) => !names.has(field.name.toUpperCase())), ...filled];
  return { ...entry, fields, hosts, agents: { ...entry.agents, ...agents } };
}

/** Saves what the person typed, and tells the agent. */
export async function fillIn(request, vault, existing, typed, { message = '', ...about }) {
  if (!typed.some(({ value }) => value)) throw 'Fill in at least one line.';
  await call('fill', { request: request.id, vault, message, entry: await filledWith(vault, existing, typed, about) });
}

export function mainUnlockForm(autofocus = true, ...others) {
  const password = passwordInput('Main password', { autofocus });
  const submit = h('button', { type: 'submit', class: 'primary' }, 'Unlock');
  return h('form', { class: 'unlock', onsubmit: async (event) => {
    event.preventDefault();
    submit.disabled = true;
    try {
      await call('unlock', { password: password.value });
    } catch (error) {
      say(error);
      password.input.select();
    } finally {
      submit.disabled = false;
    }
  } }, password.row, h('div', { class: 'row' }, submit, others));
}
