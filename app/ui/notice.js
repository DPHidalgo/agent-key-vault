// On a Mac, what agents wait for hangs from the menu bar icon. Each request can be answered on its own or with the rest,
// and stays in its place until all of them are, so nothing moves under the pointer.

import { CAPABILITIES, explained } from './access.js';
import { agentName, button, call, doubt, filler, h, hostOf, icon, iconButton, nameOf, numberButtons, passwordInput, place, plural, say, toggle, whyNumber } from './dom.js';
import { emblem, glyph } from './glyphs.js';
import { planParts, PLAN_ENDS } from './plan.js';
import { codeName, fillIn, goesTo, IN_BROWSER, keyButtons, notNeeded, plannedFor, planNotes, SHARING, waysToLast, whyOnce, WITH_CARE } from './requests.js';

const SETTLES_AFTER = 800;
const SAYS_SO_FOR = 1300;
const LASTS = [['once', 'Once', 'Allowed once'], ['hour', '1 hour', 'Allowed for 1 hour'], ['same', 'Always this', 'Only this, always'], ['always', 'Always', 'Always allowed']];
const REFUSED = 'Refused';
const STILL_STOPPED = 'Still stopped';
const WRONG = 'Refused: not its number';
/** What each kind of use is called when there's little room, its drawing, and its name where there's no host. */
const USES = {
  fetch: ['Read', 'globe'], send: ['Change', 'globe'], delete: ['Delete', 'trash'], run: ['Command', 'terminal', 'Run a command'], code: ['Code', 'clock', 'Read the current code'], change: ['Edit', 'edit', 'Change the entry'], see: ['Shows it', 'show', 'See the values'], elsewhere: ['New place', 'globe'],
  pull: ['Pull', 'terminal', 'Get code'], push: ['Push', 'terminal', 'Push code'], login: ['Log in', 'terminal', 'Log in with SSH'], sign: ['Sign', 'edit', 'Sign as you'],
};
const DOES = { fetch: 'Read from', send: 'Change something on', delete: 'Delete something on' };

const card = h('section', { class: 'notice', role: 'dialog', 'aria-label': 'Agent Key Vault' });
let view;
/** Something to read that isn't a request. */
let news = [];
/** The requests on the notice, by their ID, with how each one ended. */
const rows = new Map();
/** The one that's open, if there are several. */
let chosen = null;
let lasts = 'once';
/** Whether the notice should be out. It goes away once it's answered, and comes back with the next request. */
let isWanted = true;
let isAnswering = false;
let leaving;

const waiting = () => [...rows.values()].filter(({ outcome }) => !outcome);
const uses = (list) => list.filter(({ request }) => request.kind === 'access');

let settle;
/** Ignores clicks for a moment after something moves, so nobody approves by accident. */
function pause() {
  card.classList.add('settling');
  clearTimeout(settle);
  settle = setTimeout(() => card.classList.remove('settling'), SETTLES_AFTER);
}

function draw() {
  if (!isWanted || isAnswering) return;
  const arrived = view.requests.filter(({ id }) => !rows.has(id));
  const open = waiting();
  if (arrived.length && !open.length) rows.clear();
  // A form that's being filled in stays while others arrive.
  else if (arrived.length && !chosen && open.length === 1 && open[0].request.kind !== 'access') chosen = open[0].request.id;
  for (const request of arrived) rows.set(request.id, { request });
  for (const row of waiting()) if (!view.requests.some(({ id }) => id === row.request.id)) row.outcome = 'Not needed now';

  const left = waiting();
  if (!left.some(({ request }) => request.id === chosen)) chosen = null;
  if (!left.length) return news.length ? show(['news', news], newsCard) : goodbye();
  clearTimeout(leaving);
  leaving = null;
  // Not part of the key, so what's typed stays when more requests arrive.
  card.classList.toggle('several', rows.size > 1 && view.phase === 'open');
  if (view.phase !== 'open') return show(['unlock'], () => unlockCard(left.filter(({ request }) => request.kind === 'unlock')));
  const one = chosen ? rows.get(chosen) : rows.size === 1 && left[0];
  if (one) return show([one.request.id], () => cards[one.request.kind](one));
  return show(['list', [...rows.values()].map(({ request, outcome }) => [request.id, outcome])], listCard, arrived.length > 0);
}

/** Draws it if it's different, and tells the app how much room it needs. */
function show(key, build, hasMoved = false) {
  if (hasMoved || card.dataset.page !== key[0]) pause();
  card.dataset.page = key[0];
  place(card, key, () => {
    queueMicrotask(() => card.querySelector('input, textarea')?.focus({ preventScroll: true }));
    return build();
  });
  fit();
}

function fit() {
  const { width, height } = card.getBoundingClientRect();
  if (isWanted) call('fit_notice', { width: Math.ceil(width), height: Math.ceil(height), hasFields: Boolean(card.querySelector('input, textarea')) });
}

/** Says how it went and leaves. If somebody else took care of it, it just leaves. */
function goodbye() {
  if (leaving) return;
  const said = [...new Set([...rows.values()].filter(({ isMine }) => isMine).map(({ outcome }) => outcome))];
  if (!said.length) return close();
  const isNo = said.length === 1 && [REFUSED, STILL_STOPPED, WRONG].includes(said[0]);
  leaveSaying(said.length === 1 ? said[0] : 'All answered', isNo);
}

function leaveSaying(text, isNo = false) {
  show(['said'], () => [h('span', { class: isNo ? 'no' : '' }, glyph(isNo ? 'close' : 'check')), text]);
  leaving = setTimeout(close, SAYS_SO_FOR);
}

function close() {
  clearTimeout(leaving);
  leaving = null;
  isWanted = false;
  chosen = null;
  lasts = 'once';
  rows.clear();
  return call('close_notice');
}

/** Draws again once `action` is over, with whatever arrived meanwhile. */
async function answer(action) {
  isAnswering = true;
  try {
    await action();
  } finally {
    isAnswering = false;
    await update();
  }
}

const ended = (row, outcome) => Object.assign(row, { outcome, isMine: true });

/** The same answer for each one, unless its agent has stopped waiting. */
const answerEach = (list, reply) => answer(async () => {
  for (const row of list) {
    if (!view.requests.some(({ id }) => id === row.request.id)) continue;
    const [outcome, details] = reply(row.request);
    await call('answer', { request: row.request.id, answer: details });
    ended(row, outcome);
  }
});
const refuse = (list) => answerEach(list, ({ kind }) => [kind === 'brake' ? STILL_STOPPED : REFUSED, { allow: false }]);
const letGoOn = (row) => answerEach([row], () => ['It goes on', { allow: true }]);
const agreeTo = (row) => answerEach([row], () => ['Allowed', { allow: true }]);
const choose = (row, number) => answer(async () => {
  try {
    await call('answer', { request: row.request.id, answer: { allow: true, number } });
    ended(row, 'Confirmed');
  } catch (error) {
    if (!String(error).includes('isn’t the number')) throw error;
    ended(row, WRONG);
  }
});
const allow = (list) => answerEach(list, (request) => {
  // There's nowhere to keep a rule for something that doesn't exist yet.
  const canLast = request.entry && !request.isOnce && waysToLast(LASTS, [request]).some(([name]) => name === lasts);
  const [key, , outcome] = LASTS.find(([name]) => name === (canLast ? lasts : 'once'));
  return [outcome, { allow: true, lasts: key }];
});

// Pieces

const openApp = () => call('go', { page: 'requests' }).then(close);
const goBack = async () => {
  chosen = null;
  draw();
};
const head = (image, title, about) => h('header', {}, iconButton('back', 'All requests', goBack, { class: 'bare back' }), image,
  h('div', {}, h('h2', {}, title), about && h('p', {}, about)), iconButton('expand', 'Open in the app', openApp));
const actions = (no, yes) => h('menu', {}, no, yes);
const badge = (image, name) => icon(image, name, 'large');
const hint = (...text) => h('p', { class: 'hint' }, text);

function duration(requests) {
  const options = waysToLast(LASTS, requests);
  if (!options.some(([key]) => key === lasts)) lasts = 'once';
  const thumb = h('div', { class: 'lasts', role: 'group', 'aria-label': 'For how long' }, options.map(([key, label], index) =>
    h('button', { type: 'button', 'aria-pressed': String(key === lasts), onclick: ({ currentTarget }) => {
      lasts = key;
      thumb.style.setProperty('--at', index);
      for (const other of thumb.children) other.setAttribute('aria-pressed', String(other === currentTarget));
    } }, label)));
  thumb.style.setProperty('--count', options.length);
  thumb.style.setProperty('--at', options.findIndex(([key]) => key === lasts));
  return thumb;
}

/** The host of a link that's only shown if it's certain, because it's what people decide on. */
function splitLink(link) {
  try {
    const { host, protocol } = new URL(link);
    const start = `${protocol}//${host}`;
    return link.startsWith(start) && /^($|[/?#])/.test(link.slice(start.length)) ? { host, rest: link.slice(start.length) || '/' } : null;
  } catch {
    return null;
  }
}

/** What an agent wants to do, in one place and one line. */
function describe(request) {
  const { action, capabilities, newHost, outside, site } = request;
  if (site) return { drawing: 'globe', tag: outside ? 'Not this project' : 'Log in', isRisky: Boolean(outside), title: site, text: action, line: action.split('\n')[0], warning: IN_BROWSER };
  const main = ['see', 'run', 'delete', 'send', 'push', 'login', 'sign', 'pull', 'fetch', 'code', 'change'].find((key) => capabilities.includes(key)) ?? capabilities[0];
  const [short, drawing, name] = USES[main];
  const [, method, link] = /^(\S+) (https?:\/\/\S+)/.exec(action) ?? [];
  const parts = link && main in DOES && splitLink(link);
  return {
    drawing, tag: newHost ? 'New place' : outside ? 'Not this project' : short, isRisky: Boolean(newHost || outside) || ['see', 'delete'].includes(main),
    title: newHost ?? parts?.host ?? name ?? CAPABILITIES[main][0],
    text: parts ? `${method} ${parts.rest}${action.slice(method.length + 1 + link.length)}` : action,
    line: newHost ?? (parts ? `${DOES[main]} ${parts.host}` : action.split('\n')[0]),
    warning: newHost ? null : ['see', 'run'].includes(main) && explained(main, request),
  };
}

const cards = {
  access(row) {
    const { icon: image, entry, entryName, vaultName, newHost, directory, allowed, isCareful, outside } = row.request;
    const { drawing, tag, isRisky, title, text, warning } = describe(row.request);
    const why = whyOnce(row.request);
    return [
      head(badge(image, entryName), [agentName(row.request), ` wants to use ${entryName}`], vaultName),
      doubt(row.request),
      h('div', { class: 'what' }, h('div', {}, glyph(drawing), h('strong', {}, title), h('span', { class: isRisky ? 'tag risky' : 'tag' }, tag)),
        h('pre', {}, text), directory && h('p', { class: 'path' }, `in ${directory}`)),
      newHost && hint(`${entryName} has never been sent there. Allow it only if you recognize it.`),
      outside && hint(notNeeded(outside)),
      warning && hint(warning),
      isCareful && !why && hint(WITH_CARE),
      allowed > 1 && !newHost && hint(`You’ve already allowed it ${allowed} times.`),
      why ? hint(why) : entry && duration([row.request]),
      actions(button('Refuse', () => refuse([row])), button(why ? 'Allow once' : 'Allow', () => allow([row]), { class: 'primary' })),
    ];
  },

  plan(row) {
    const { reason, needs } = row.request;
    const submit = button('Allow', () => answer(async () => {
      await call('allow_plan', { request: row.request.id, ...parts.read(), message: '' });
      ended(row, 'Allowed');
    }), { class: 'primary' });
    const parts = planParts(row.request, submit);
    return [
      head(h('span', { class: 'icon large many' }, glyph('review')), [agentName(row.request), ` needs ${needs.length === 1 ? needs[0].entryName : plural(needs.length, 'entry', 'entries')} for a task`], reason),
      doubt(row.request),
      parts.list,
      parts.care && hint(parts.care),
      parts.limits,
      hint(PLAN_ENDS),
      actions(button('Refuse', () => refuse([row])), submit),
    ];
  },

  organize(row) {
    const { steps } = row.request;
    const entries = plannedFor(steps);
    return [
      head(h('span', { class: 'icon large many' }, glyph('all')), [agentName(row.request), ` wants to tidy up ${plural(entries.length, 'entry', 'entries')}`], 'You decide about all of it at once'),
      doubt(row.request),
      h('ul', { class: 'plan' }, entries.map(({ icon: image, entryName, text, isDeleted }) => h('li', {}, icon(image, entryName, 'medium'),
        h('span', {}, h('strong', {}, entryName, isDeleted && h('span', { class: 'tag risky' }, 'Delete')), h('small', {}, text))))),
      hint(planNotes(steps)),
      actions(button('Refuse', () => refuse([row])), button('Do all of it', () => agreeTo(row), { class: 'primary' })),
    ];
  },

  share: (row) => [
    head(h('span', { class: 'icon large many' }, glyph('globe')), [agentName(row.request), ` wants to share your vault with ${row.request.host}`]),
    doubt(row.request),
    goesTo(row.request) && h('div', { class: 'what' }, h('p', {}, goesTo(row.request))),
    SHARING.map((text) => hint(text)),
    actions(button('Refuse', () => refuse([row])), button('Share', () => agreeTo(row), { class: 'primary' })),
  ],

  key: (row) => [
    head(badge({}, codeName(row.request.code)), `Which key is for ${codeName(row.request.code)}?`, [agentName(row.request), ' wants to use it']),
    doubt(row.request),
    h('div', { class: 'what' }, h('pre', {}, row.request.action), row.request.directory && h('p', { class: 'path' }, `in ${row.request.directory}`)),
    keyButtons(row.request, (entry, everything) => answer(async () => {
      await call('choose_key', { request: row.request.id, entry, everything });
      ended(row, 'Remembered');
    })),
    h('menu', {}, button('Refuse', () => refuse([row]))),
  ],

  number: (row) => [
    head(badge({}, row.request.agent), `Is it really ${nameOf(row.request.agent)}?`, 'Choose the number it shows you'),
    numberButtons(row.request.numbers, (number) => choose(row, number)),
    whyNumber(row.request, view.agents),
    h('p', { class: 'path' }, row.request.file),
    h('menu', {}, button('I don’t see any of them', () => refuse([row]))),
  ],

  brake: (row) => [
    head(h('span', { class: 'icon large stopped' }, glyph('stop')), [agentName(row.request), ' is stopped'], 'It can’t use anything until you say so'),
    h('div', { class: 'what' }, h('p', {}, row.request.reason)),
    actions(button('Let it go on', () => letGoOn(row)), button('Keep it stopped', () => refuse([row]), { class: 'primary' })),
  ],

  unlock: (row) => unlockCard([row], view.vaults.find(({ id }) => id === row.request.vault)),

  credentials(row) {
    const { agent, request: wanted, signIn } = row.request;
    const vaults = view.vaults.filter((vault) => vault.isOpen && (!row.request.vault || vault.id === row.request.vault));
    const existing = vaults.flatMap((vault) => vault.entries).find(({ id }) => id === row.request.entry);
    const name = existing?.name ?? wanted.entry.split('/').pop();
    const top = head(badge(existing?.icon, name), [agentName(row.request), signIn ? ` needs you to sign in to ${name}` : ` needs ${name}`], wanted.reason);
    const later = button('Not now', () => refuse([row]));
    // The browser covers this notice, and there's more to read than what fits in it.
    if (signIn) {
      return [top, doubt(row.request), hint(`You say yes in your browser, at ${signIn.page}. The app keeps what it gets, and ${agent} never sees it.`),
        actions(later, button('See it in the app', openApp, { class: 'primary' }))];
    }
    if (!vaults.length) return [top, hint('It needs an open vault to keep it in.'), actions(later, button('Open the app', openApp, { class: 'primary' }))];

    const vault = vaults.find((item) => item.entries.includes(existing)) ?? vaults[0];
    const hosts = [...new Set([...(existing?.hosts ?? []), ...wanted.hosts])];
    const fields = wanted.fields.map(({ name: field, kind, hint: help }) => {
      const { nodes, read } = filler(kind, help ? { placeholder: help } : {});
      return { name: field, read, row: h(kind === 'file' ? 'section' : 'label', { class: 'fill' }, h('span', {}, field), h('div', {}, nodes)) };
    });
    return h('form', { onsubmit: submitted(async () => {
      await fillIn(row.request, vault.id, existing, fields.map(({ name: field, read }) => ({ name: field, ...read() })), { name, hosts });
      ended(row, 'Saved');
    }) }, top, doubt(row.request), h('div', { class: 'fields' }, fields.map(({ row: line }) => line)),
      hint(`Saved in ${vault.name}. ${agent} never sees it${hosts.length ? `, and it can only be sent to ${hosts.join(', ')}` : ''}. `,
        wanted.url && button(`Get it at ${hostOf(wanted.url)}`, () => call('open_link', { url: wanted.url }), { class: 'link' })),
      actions(later, h('button', { type: 'submit', class: 'primary' }, 'Save')));
  },
};

/** The whole app, or one vault that has its own password. */
function unlockCard(list, vault) {
  const agents = [...new Set(list.map(({ request }) => request.agent))];
  const password = passwordInput(vault ? `Password of ${vault.name}` : 'Main password', { placeholder: vault ? 'Its password' : 'Main password' });
  const link = toggle('The main password opens it from now on', true);
  return h('form', { onsubmit: submitted(async () => {
    if (vault) await call('unlock_vault', { vault: vault.id, password: password.value, link: link.input.checked });
    else await call('unlock', { password: password.value });
    list.forEach((row) => ended(row, 'Unlocked'));
  }) }, head(vault ? badge(vault.icon, vault.name) : emblem(), vault ? `Unlock ${vault.name}` : 'Unlock to continue', agents.length > 0 && `${agents.join(' and ')} ${agents.length > 1 ? 'are' : 'is'} waiting`),
    h('div', { class: 'fields' }, password.input), vault && link.row, actions(button('Not now', () => refuse(list)), h('button', { type: 'submit', class: 'primary' }, 'Unlock')));
}

const submitted = (action) => async (event) => {
  event.preventDefault();
  const form = event.currentTarget;
  const submit = form.querySelector('[type=submit]');
  form.querySelector('.problem')?.remove();
  submit.disabled = true;
  try {
    await answer(action);
  } catch (error) {
    if (error !== 'cancelled') form.querySelector('menu').before(h('p', { class: 'problem', role: 'alert' }, String(error)));
    form.querySelector('input[type=password]')?.select();
  } finally {
    submit.disabled = false;
  }
};

function listCard() {
  const all = [...rows.values()];
  const left = waiting();
  const allowed = uses(left);
  const agents = [...new Set(all.map(({ request }) => request.agent))];
  return [
    head(h('span', { class: 'icon large many' }, left.length), `${plural(left.length, 'request')} from ${agents.length > 2 ? `${agents.length} agents` : agents.join(' and ')}`, left.length > 1 ? 'Answer each one, or all together' : 'The last one'),
    h('ul', {}, all.map((row) => {
      const { request, outcome } = row;
      const vault = view.vaults.find(({ id }) => id === request.vault);
      const { name, image, line, isRisky, tag, drawing, step } = {
        access: () => ({ name: request.entryName, image: request.icon, ...describe(request) }),
        credentials: () => ({ name: request.request.entry.split('/').pop(), ...(request.signIn ? { line: 'Needs you to sign in', drawing: 'open', step: 'Sign in to' } : { line: 'Needs you to fill it in', drawing: 'edit', step: 'Fill in' }) }),
        number: () => ({ name: request.agent, line: 'Choose the number it shows you', drawing: 'show', step: 'Confirm' }),
        key: () => ({ name: codeName(request.code), line: 'Which key is for it?', drawing: 'key', step: 'Choose' }),
        organize: () => ({ name: `Tidy up ${plural(plannedFor(request.steps).length, 'entry', 'entries')}`, image: { symbol: '✦' }, line: `${request.agent} has a plan`, drawing: 'show', step: 'See', isRisky: request.steps.some(({ action }) => action === 'delete'), tag: 'Delete' }),
        share: () => ({ name: `Share with ${request.host}`, image: { symbol: '⇄', color: '#174540' }, line: `${request.agent} wants agents there to ask you`, drawing: 'show', step: 'See' }),
        plan: () => ({ name: `A task with ${plural(request.needs.length, 'entry', 'entries')}`, image: { symbol: '✓', color: '#174540' }, line: request.reason, drawing: 'show', step: 'See' }),
        brake: () => ({ name: request.agent, image: { color: '#ad3527' }, line: `Is stopped. ${request.reason}`, drawing: 'stop', step: 'See' }),
        unlock: () => ({ name: vault?.name ?? 'Agent Key Vault', image: vault?.icon, line: 'Is locked', drawing: 'open', step: 'Unlock' }),
      }[request.kind]();
      const open = async () => {
        chosen = request.id;
        draw();
      };
      const isUse = request.kind === 'access';
      return h('li', { class: outcome ? 'answered' : '' }, icon(image, name, 'medium'),
        h('button', { type: 'button', class: 'about', title: 'See everything', disabled: Boolean(outcome), onclick: open }, h('strong', {}, name, isRisky && h('span', { class: 'tag risky' }, tag)), h('small', {}, line)),
        outcome ? h('span', { class: 'outcome' }, outcome) : [
          request.kind !== 'brake' && iconButton('close', `Refuse ${name}`, () => refuse([row]), { class: 'round' }),
          isUse ? iconButton('check', `Allow ${name}`, () => allow([row]), { class: 'round primary' }) : iconButton(drawing, `${step} ${name}`, open, { class: 'round primary' })]);
    })),
    allowed.some(({ request }) => !request.isOnce) && duration(allowed.map(({ request }) => request)),
    actions(button(left.length > 1 ? 'Refuse all' : 'Refuse', () => refuse(left)),
      allowed.length > 0 && button(allowed.length === 1 ? `Allow ${allowed[0].request.entryName}` : allowed.length === left.length ? `Allow all ${allowed.length}` : `Allow ${allowed.length}`, () => allow(allowed), { class: 'primary' })),
  ];
}

/** Something to read. A key in a file can move to the vault from here. */
function newsCard() {
  const [{ title, text, page, link }] = news;
  const next = async () => {
    news = news.slice(1);
    draw();
  };
  const see = async () => {
    await call('go', { page });
    await next();
  };
  const move = async () => {
    await call('clean_env', { path: link, vault: null });
    news = news.slice(1);
    if (news.length) draw();
    else leaveSaying('Moved to the vault');
  };
  return [
    h('header', {}, emblem(), h('div', {}, h('h2', {}, title), h('p', {}, text)), link && iconButton('close', 'Not now', next)),
    link ? actions(button('See it', see), button('Move to the vault', move, { class: 'primary' })) : actions(button('See it', see), button('OK', next, { class: 'primary' })),
  ];
}

let isBusy = false;
let isStale = false;
/** One refresh at a time; anything that happens meanwhile needs just one more. */
async function update() {
  isStale = true;
  if (isBusy) return;
  isBusy = true;
  while (isStale) {
    isStale = false;
    try {
      news.push(...await call('take_news'));
      view = await call('view');
      draw();
    } catch (error) {
      say(error);
    }
  }
  isBusy = false;
}

document.body.append(card);
// Boxes grow with what's typed in them.
new ResizeObserver(fit).observe(card);
window.__TAURI__.event.listen('changed', () => isWanted && update());
window.__TAURI__.event.listen('notice', () => {
  isWanted = true;
  update();
});
update();
