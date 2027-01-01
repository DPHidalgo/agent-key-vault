// The person's agents: which ones prove who they are, which ones need them to say so, how to add one of their own, and the
// computers where others can ask.

import { button, call, clock, day, dialog, h, icon, iconButton, labeled, nameOf, plural, say, setting, toggle, trustMark } from './dom.js';
import { glyph } from './glyphs.js';

/** The ones on this computer, from the last time it looked. */
let found = [];

export function yourAgents({ connected, settings }) {
  const saveAll = (checkAll) => call('set_settings', { settings: { ...settings, checkAll } });
  const row = ({ name, file, trust, isAdded }) => {
    const sessions = connected.filter(({ agent }) => agent === name);
    const isSigned = trust === 'verified';
    const about = sessions.length === 1 ? `You confirmed it at ${clock(sessions[0].since)}, until it closes`
      : sessions.length ? `You confirmed ${plural(sessions.length, 'open one')}, until they close`
        : !isSigned ? 'Shows you a number each time you open it'
          : settings.checkAll ? 'Known by its signature, and shows you a number too' : 'Known by its signature';
    return h('div', { class: 'setting', title: file }, icon({}, name, 'medium'),
      h('span', {}, name, (isSigned || sessions.length > 0) && trustMark(name, isSigned ? trust : 'confirmed'), h('small', {}, about)),
      sessions.length > 0 && button('Disconnect', () => call('disconnect', { agent: name }), { class: 'quiet' }),
      isAdded && iconButton('trash', `Remove ${name}`, () => call('remove_agent', { name })));
  };
  const other = setting('Another agent', 'One of your own, or one the app doesn’t know.', button('Add…', () => addAgent()));
  const everyone = toggle('Ask the ones with a signature for a number too', settings.checkAll, saveAll,
    'A program can’t pass for them, but it can open the real one and tell it what to do. With this, it needs you to see it first.').row;
  const card = h('div', { class: 'card' });
  const draw = () => card.replaceChildren(...found.map(row), other, everyone);
  draw();
  call('agents').then((agents) => {
    if (JSON.stringify(agents) === JSON.stringify(found)) return;
    found = agents;
    draw();
  }).catch(say);
  return h('section', { class: 'agents' }, h('h2', {}, 'Your agents'),
    h('p', { class: 'hint' }, 'With a signature, the app knows who is asking and there’s nothing to do. The others could be a program that uses their name, so you choose the number you see in their chat.'),
    card);
}

const isToday = (time) => day(time) === day(Date.now());
/** The servers whose agents can ask, for as long as the person wants. */
export const otherComputers = ({ shares, platform }) => platform !== 'windows' && h('section', { class: 'shares' }, h('h2', {}, 'Other computers'),
  h('p', { class: 'hint' }, 'Agents in a server can use your vault too, through SSH, while you share it with them. They ask you for everything, unless you make an exception for that computer.'),
  h('div', { class: 'card' },
    shares.map(({ id, host, address, by, since }) => setting(host, `Shared by ${nameOf(by)} ${isToday(since) ? `at ${clock(since)}` : `on ${day(since)}`}.${address ? ` That name goes to ${address}.` : ''}`, button('Stop', () => call('stop_share', { id })))),
    h('div', { class: 'setting' }, h('span', {}, 'Share it with a server', h('small', {}, 'Run this here, with the name you give to ssh, and leave it open. Or tell your agent to do it.'), h('code', {}, 'akv share SERVER')))));

/** Why the app can or can't trust a program, in words. */
function explain({ name, trust: known }, { trust, signer, isScript }) {
  if (trust === 'verified') return ['You can trust it', `Its signature proves it’s the real ${name}, also after an update. There’s nothing to add.`];
  if (known === 'verified') return ['The app already knows it', `The real ${name} proves who it is when it asks for something. This file doesn’t by itself: it may just open it, or only have its name.`];
  if (known === 'guess') return ['The app already knows it', `${name} can’t prove who it is, so it shows you a number each time you open it.`];
  const reason = isScript ? 'It’s a script, and any program can change what’s in it.'
    : signer ? `${signer} signs it. That says who made it, but nobody has checked that other programs can’t get into it.`
      : 'Nobody signs it, so there’s no way to tell if it’s the real one.';
  return ['The app can’t trust it by itself', `${reason} It’ll show you a number each time you open it, and what you allow it is only for the one you confirm.`];
}

/** The person says which program is an agent of theirs, and the app says how much it can be trusted. */
export function addAgent() {
  let chosen;
  const list = h('div', { class: 'programs', role: 'group', 'aria-label': 'Programs' }, h('span', { class: 'spinner small' }));
  const search = h('input', { type: 'search', placeholder: 'Search what’s open', 'aria-label': 'Search programs', autofocus: true, oninput: () => {
    const words = search.value.toLowerCase();
    for (const item of list.children) item.hidden = !item.textContent.toLowerCase().includes(words);
  } });
  const name = h('input', { required: true, maxLength: 40, spellcheck: false });
  const verdict = h('div', { class: 'verdict', role: 'status' });
  const details = h('div', { class: 'group', hidden: true }, labeled('Name', name, 'What you’ll see in its requests.'), verdict);

  const choose = async (program) => {
    chosen = program;
    for (const item of list.children) item.setAttribute('aria-pressed', String(item.title === program.file));
    const proof = await call('look_at_program', { file: program.file });
    if (chosen !== program) return;
    const isKnown = program.trust !== 'unknown';
    const [title, text] = explain(program, proof);
    name.value = program.name;
    name.disabled = isKnown;
    verdict.className = `verdict ${proof.trust}`;
    verdict.replaceChildren(glyph(proof.trust === 'verified' ? 'guard' : 'warning'), h('div', {}, h('strong', {}, title), h('p', {}, text)));
    details.hidden = false;
    details.scrollIntoView({ block: 'nearest' });
  };
  const item = (program) => button([icon({}, program.name, 'medium'), h('span', {}, h('strong', {}, program.name), h('small', {}, program.file)), program.hasAsked && h('span', { class: 'badge' }, 'Has asked')],
    () => choose(program), { class: 'program', title: program.file, 'aria-pressed': 'false' });
  const pick = async () => {
    const program = await call('pick_program');
    if (!program) return;
    if (![...list.children].some(({ title }) => title === program.file)) list.prepend(item(program));
    await choose(program);
  };

  dialog('Add an agent', [
    h('p', { class: 'hint' }, 'Which program is it? If it isn’t open, choose its file.'),
    h('div', { class: 'row programs-search' }, search, button([glyph('folder'), 'Choose a file…'], pick)),
    list, details,
  ], 'Add', async () => {
    if (!chosen) throw 'Choose the program first.';
    if (chosen.trust === 'unknown') await call('add_agent', { name: name.value, file: chosen.file });
  });
  call('programs').then(async (programs) => {
    list.replaceChildren(...programs.map(item));
    if (!chosen && programs[0]?.hasAsked) await choose(programs[0]);
  }).catch(say);
}
