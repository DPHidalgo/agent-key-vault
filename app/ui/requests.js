// What agents are waiting for. Cards stay as they are while others come and go, so nothing typed is lost.

import { CAPABILITIES, PRESETS } from './access.js';
import { lineEditor, hostsBox, readHosts } from './editor.js';
import { button, call, h, icon, labeled, passwordInput, say, select, toggle, valueInput } from './dom.js';
import { glyph } from './glyphs.js';
import { unlockForm } from './vault.js';

const SETTLES_AFTER = 800;
const LASTS = [['once', 'Just this once'], ['hour', 'For an hour'], ['session', 'Until I lock it'], ['always', 'Always']];

const list = h('div', { class: 'requests' });
let settle;
/** Ignores clicks for a moment after something moves, so nobody approves by accident. */
function pause() {
  list.classList.add('settling');
  clearTimeout(settle);
  settle = setTimeout(() => list.classList.remove('settling'), SETTLES_AFTER);
}
document.addEventListener('visibilitychange', pause);

export function requestList(view) {
  const ids = new Set(view.requests.map(({ id }) => id));
  const gone = [...list.children].filter((card) => !ids.has(card.dataset.id));
  gone.forEach((card) => card.remove());
  const known = new Set([...list.children].map((card) => card.dataset.id));
  const added = view.requests.filter(({ id }) => !known.has(id));
  added.forEach((request) => {
    const node = h('article', { 'aria-label': `Request from ${request.agent}` }, cards[request.kind](request, view));
    node.dataset.id = request.id;
    list.append(node);
  });
  if (gone.length || added.length) pause();
  return list;
}

const refuse = (request, message) => button('Refuse', () => call('answer', { request: request.id, answer: { allow: false, message: message?.value ?? '' } }));
const messageBox = () => h('input', { class: 'message', placeholder: 'Tell the agent something (optional)', 'aria-label': 'Message for the agent', autocomplete: 'off' });

const cards = {
  unlock(request, view) {
    const vault = view.vaults.find(({ id }) => id === request.vault);
    const isFirst = view.requests[0].id === request.id;
    return [
      h('h2', {}, h('strong', {}, request.agent), ' needs ', h('strong', {}, vault ? vault.name : 'your keys')),
      h('p', {}, vault ? 'That vault is locked.' : 'The app is locked. Unlock it and the agent carries on.'),
      vault ? unlockForm(vault, isFirst, refuse(request)) : mainUnlockForm(isFirst, refuse(request)),
    ];
  },

  access(request) {
    const { agent, entryName, vaultName, newHost, capabilities } = request;
    const message = messageBox();
    const scope = select([['entry', `Only ${entryName}`], ['vault', `Everything in ${vaultName}`]], 'entry', null, { hidden: true, 'aria-label': 'For what' });
    const lasts = select(LASTS, 'once', null, { 'aria-label': 'For how long', onchange: () => (scope.hidden = lasts.value === 'once') });
    // Something that doesn't exist yet can only be approved once, or together with the rest of the vault.
    if (!request.entry) scope.replaceChildren(h('option', { value: 'vault' }, `Everything in ${vaultName}`));
    return [
      h('h2', {}, icon(request.icon, entryName), h('span', {}, h('strong', {}, agent), ' wants to use ', h('strong', {}, entryName), ` in ${vaultName}`)),
      h('pre', {}, request.action),
      request.directory && h('p', { class: 'path' }, request.directory),
      newHost && h('p', { class: 'banner' }, h('strong', {}, newHost), ' isn’t on the list of this entry. Refuse if you don’t recognize it.'),
      capabilities.map((key) => h('p', { class: 'hint' }, `${CAPABILITIES[key][0]}: ${CAPABILITIES[key][1]}`)),
      message,
      h('menu', {}, lasts, scope, refuse(request, message), button('Allow', () => call('answer', {
        request: request.id,
        answer: { allow: true, lasts: lasts.value, whole_vault: lasts.value !== 'once' && scope.value === 'vault', message: message.value },
      }), { class: 'primary' })),
    ];
  },

  credentials(request, view) {
    const { agent, request: wanted } = request;
    const vaults = view.vaults.filter((vault) => vault.isOpen && (!request.vault || vault.id === request.vault));
    const existing = vaults.flatMap((vault) => vault.entries).find((entry) => entry.id === request.entry);
    const title = [h('h2', {}, h('strong', {}, agent), ' needs ', h('strong', {}, existing?.name ?? wanted.entry)), wanted.reason && h('p', { class: 'notes' }, wanted.reason)];
    if (!vaults.length) return [title, h('p', { class: 'banner' }, 'Unlock or create a vault first. This will wait.'), h('menu', {}, button('Open Agent Key Vault', () => call('show_main')), refuse(request))];

    const fields = wanted.fields.map(({ name, kind, hint }) => {
      const value = valueInput(kind, '', hint ? { placeholder: hint } : {});
      return { name, kind, value, row: h('label', { class: 'labeled' }, h('span', {}, h('code', {}, name)), h('div', { class: 'row' }, value.input, value.show)) };
    });
    const extra = lineEditor([]);
    const target = select(vaults.map(({ id, name }) => [id, name]), vaults[0].id);
    const name = h('input', { required: true, value: existing?.name ?? wanted.entry.split('/').pop() });
    const hosts = hostsBox([...new Set([...(existing?.hosts ?? []), ...wanted.hosts])]);
    const free = toggle(`Let ${agent} use it without asking`, false);
    const message = messageBox();
    const submit = h('button', { type: 'submit', class: 'primary' }, 'Save and Continue');
    return h('form', { onsubmit: async (event) => {
      event.preventDefault();
      submit.disabled = true;
      try {
        const filled = [...fields.map(({ name, kind, value }) => ({ name, kind, value: value.input.value })), ...extra.read()].filter(({ value }) => value);
        if (!filled.length) throw 'Fill in at least one line.';
        const entry = existing ? await call('reveal', { vault: target.value, entry: existing.id }) : { name: name.value, icon: {}, fields: [], agents: {}, docs: [], scopes: { columns: [], rows: [] } };
        const names = new Set(filled.map(({ name }) => name.toUpperCase()));
        await call('fill', { request: request.id, vault: target.value, message: message.value, entry: {
          ...entry,
          fields: [...entry.fields.filter(({ name }) => !names.has(name.toUpperCase())), ...filled],
          hosts: readHosts(hosts),
          agents: free.input.checked ? { ...entry.agents, [agent]: PRESETS.free } : entry.agents,
        } });
      } catch (error) {
        if (error !== 'cancelled') say(error);
      } finally {
        submit.disabled = false;
      }
    } }, title,
      wanted.url && h('p', {}, button(`Get it at ${hostOf(wanted.url)}`, () => call('open_link', { url: wanted.url }), { class: 'link' })),
      fields.map(({ row }) => row), extra.node,
      h('div', {}, button([glyph('plus'), 'Line'], () => extra.add().focus(), { class: 'quiet' })),
      !existing && h('div', { class: 'row' }, labeled('Save as', name), vaults.length > 1 && labeled('Vault', target)),
      labeled('Where web requests can send it', hosts, 'Suggested by the agent. Leave only places you recognize.'),
      free.row, message, h('menu', {}, refuse(request, message), submit));
  },
};

function hostOf(url) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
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
