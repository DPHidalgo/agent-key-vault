// What this computer lacks so that agents, Git and SSH get along with the vault, with a button for each thing.

import { button, call, dialog, fold, h, iconButton, labeled, say } from './dom.js';
import { glyph } from './glyphs.js';

/** What it found the last time, so the page doesn't start empty. */
let last;
let isLooking = false;

/** What one click fixes: what the button says, and what it does. Some have something to tell afterwards. */
const EASY = {
  paused: ['Resume', () => call('set_paused', { paused: false })],
  servers: ['Fix it', ({ target }) => call('repair_servers', { path: target })],
  agent: ['Connect', ({ target }) => call('connect_agent', { agent: target })],
  terminal: ['Install', () => call('install_tool')],
  ssh: ['Turn it on', (_, { settings }) => call('set_settings', { settings: { ...settings, ssh: true } })],
  commits: ['Turn it on', () => call('set_commit_hook', { on: true })],
  login: ['Open at login', () => call('set_opens_at_login', { on: true })],
  git_lock: ['Delete it', () => call('unstick_git')],
};
/** The ones that a new computer needs, which can go together. */
const NEW = ['servers', 'agent', 'terminal', 'ssh', 'commits', 'login'];

/** The rest need the person, or can't be fixed from here. */
const OTHERS = {
  vault: ({ target }, { go }) => button('Open it', () => go({ name: 'vault', vault: target })),
  author: (_, { look }) => button('Set it…', () => setAuthor(look)),
  ssh_only: ({ target }) => button('Show the file', () => call('show_file', { path: target })),
  stranger: ({ fix }) => iconButton('copy', 'Copy the command', () => call('copy_text', { text: fix })),
};
OTHERS.ssh_gone = OTHERS.ssh_only;
OTHERS.ssh_unknown = OTHERS.ssh_only;

/** The core writes for terminals too, where a plain apostrophe is the usual one. */
const nicely = (text) => String(text).replaceAll("'", '’');

/** `redraw` is called if there's something new to say. */
export function computer(view, redraw, go) {
  const look = async () => {
    if (isLooking) return;
    isLooking = true;
    try {
      const checks = await call('doctor');
      if (JSON.stringify(checks) === JSON.stringify(last)) return;
      last = checks;
      redraw();
    } catch (error) {
      say(error);
    } finally {
      isLooking = false;
    }
  };
  look();
  if (!last) return { isFine: true, section: null };

  const wrong = last.filter(({ health }) => health !== 'fine');
  const fine = last.filter(({ health }) => health === 'fine');
  const together = wrong.filter(({ id }) => NEW.includes(id));
  const row = (check) => {
    const { id, health, title, detail, fix } = check;
    const [label, action] = EASY[id] ?? [];
    return h('div', { class: 'setting check' }, h('span', { class: health === 'broken' ? 'tile bad' : 'tile' }, glyph(health === 'broken' ? 'warning' : 'bulb')),
      h('span', {}, nicely(title), h('small', {}, nicely(detail ?? ''), id === 'ssh_only' && ` ${fix}`), id === 'stranger' && h('code', {}, fix)),
      label ? button(label, async () => {
        const said = await action(check, view);
        if (typeof said === 'string') say(said);
        await look();
      }) : OTHERS[id]?.(check, { go, look }));
  };
  const setUp = async () => {
    const problems = [];
    let changed;
    for (const check of together) {
      try {
        const said = await EASY[check.id][1](check, view);
        // It may have added something to a file of the person's.
        if (check.id === 'terminal') changed = said;
      } catch (error) {
        if (error === 'cancelled') break;
        problems.push(`${nicely(check.title)}: ${nicely(error)}`);
      }
    }
    await look();
    if (!problems.length) problems.push('Done. Agents and terminals that are open need a new session to notice.');
    say([...problems, changed].filter(Boolean).join('\n'));
  };
  return { isFine: !wrong.length, section: h('section', { id: 'computer' },
    h('div', { class: 'heading row' }, h('h2', {}, 'This computer'), together.length > 1 && button([glyph('check'), 'Set it all up'], setUp, { class: 'primary' })),
    wrong.length > 0 && h('p', { class: 'hint' }, 'What agents, Git and SSH need to get along with the vault.'),
    wrong.length > 0 && h('div', { class: 'card' }, wrong.map(row)),
    fine.length > 0 && fold('fine', `What’s fine here (${fine.length})`, h('ul', { class: 'ticks' }, fine.map(({ title, detail }) => h('li', { class: 'yes' }, glyph('check'), h('span', {}, nicely(title), detail && h('small', {}, ` ${nicely(detail)}`))))))) };
}

function setAuthor(look) {
  const [name, email] = ['text', 'email'].map((type) => h('input', { type, required: true, autocomplete: 'off' }));
  dialog('Who your commits are from', [
    h('p', { class: 'hint' }, 'For all the code on this computer, unless the code itself or the entry with its SSH key says something else. An entry does it with the text lines GIT_NAME and GIT_EMAIL.'),
    labeled('Name', name), labeled('Email', email, 'Everyone who can see the code can see it. GitHub can give you one that hides yours, in its settings.')], 'Save', async () => {
    await call('set_author', { name: name.value, email: email.value });
    await look();
  });
}
