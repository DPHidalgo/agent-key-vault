// Signing in to a service with the browser. The app opens its page and waits for the person to say yes there.

import { button, call, dialog, fold, h, hostOf, iconButton, labeled, say } from './dom.js';

const copy = (text, label) => iconButton('copy', label, async () => {
  await call('copy_text', { text });
  say('Copied.');
});

/** Ends when the person is signed in. `request` is the one of the agent that asked for it, and `message` is for it. */
export async function signIn(vault, { id, name }, request = null, message = '') {
  const { url, redirect, comesBack } = await call('start_sign_in', { vault, entry: id, request });
  const finished = call('finish_sign_in', { page: url, vault, entry: id, request, message });
  const open = () => call('open_sign_in');
  const address = h('input', { spellcheck: false, autocomplete: 'off', placeholder: `${redirect}?code=…`, oninput: () => (submit.hidden = !address.value.trim()) });
  const paste = labeled('Paste its whole address here', address, 'It has a code in it, which only works once and only for this app.');
  const box = dialog(`Sign in to ${name}`, [
    h('p', { class: 'searching' }, h('span', { class: 'spinner small' }), 'Say yes on the page that’s open in your browser.'),
    h('div', { class: 'row' }, button('Open it again', open), button('Copy its address', () => call('copy_text', { text: url }).then(() => say('Copied. Open it in any browser of this computer.')))),
    comesBack ? fold('sign-in-address', 'It ended on a page that doesn’t open', paste) : [h('p', { class: 'hint' }, 'The page where it ends can’t tell the app, so you have to.'), paste],
  ], 'Continue', async () => {
    await call('paste_sign_in', { address: address.value });
    await finished;
  });
  const submit = box.querySelector('[type=submit]');
  submit.hidden = true;
  let isOver = false;
  box.addEventListener('close', () => isOver || call('stop_sign_in').catch(say));
  open().catch(say);
  try {
    await finished;
  } finally {
    isOver = true;
    box.close();
  }
  say(`You’re signed in to ${name}.`);
}

/** Where to register an app of one's own, which gives the ID and the secret, and what to say there. */
export const registering = ({ name, apps, tip, redirect }) => [
  h('p', {}, h('strong', {}, `Register an app of your own in ${name || 'the service'}`), '. You only do it once.'),
  apps && h('p', {}, button(`Do it at ${hostOf(apps)}`, () => call('open_link', { url: apps }), { class: 'link' })),
  h('p', { class: 'hint' }, tip || 'It asks for a redirect address. It’s this one:'),
  h('div', { class: 'card' }, h('div', { class: 'field' }, h('code', { class: 'long' }, redirect), copy(redirect, 'Copy the redirect address'))),
];

/** Where the person would sign in, and what for. An agent could make up a place the app doesn't know. */
export const signingIn = ({ isKnown, page, token, scopes, docs }) => [
  !isKnown && h('p', { class: 'banner' }, 'You’d say yes at ', h('strong', {}, page), token !== page && [', and ', h('strong', {}, token), ' would get what it answers'], '. Refuse if you don’t recognize it.'),
  scopes.length > 0 && [
    h('p', { class: 'hint' }, 'It asks for these scopes. ', docs && button('What are they?', () => call('open_link', { url: docs }), { class: 'link' })),
    h('p', { class: 'hosts' }, scopes.map((scope) => h('code', {}, scope))),
  ],
];

/** The ID and the secret in the file that Google gives for an app, if that's what it is. */
export async function clientIn(file) {
  if (!/\.json$/i.test(file.name) || file.size > 20_000) return null;
  try {
    const { installed, web } = JSON.parse(await file.text());
    const { client_id: id, client_secret: secret } = installed ?? web ?? {};
    return id ? { CLIENT_ID: id, ...(secret && { CLIENT_SECRET: secret }) } : null;
  } catch {
    return null;
  }
}
