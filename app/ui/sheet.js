// The rescue sheet: one page to print with the code that opens everything if the main password is forgotten.

import { ask, call, day, dialog, h, labeled, newPassword, plural, say, button } from './dom.js';
import { emblem, glyph } from './glyphs.js';

export const makeSheet = async () => show(await call('make_sheet'));
export const showSheet = async () => show(await call('sheet'));

export const newSheet = () => ask('Make a new rescue sheet?', 'The one you have stops working.', 'Make it', makeSheet);
export const discardSheet = () => ask('Discard the rescue sheet?', 'The code on it stops working, and only the main password opens the vault.', 'Discard it', () => call('cancel_sheet'));

/** The page is only on paper. It's in the document while the dialog is open, because printing takes its time. */
function show({ code, made, vaults }) {
  const page = h('div', { class: 'paper' },
    h('header', {}, emblem(), h('div', {}, h('h1', {}, 'Rescue sheet'), h('p', {}, `Agent Key Vault · ${day(made)}`))),
    h('p', {}, 'This code opens your keys if you forget the main password. Whoever has this page can open them too, so keep it like a passport.'),
    h('pre', { class: 'rescue' }, code),
    h('h2', {}, 'How to use it'),
    h('ol', {}, h('li', {}, 'On this computer, open Agent Key Vault and choose “I forgot it…”. Type the code and choose a new password.'),
      h('li', {}, 'On another one, install it from github.com/DPHidalgo/agent-key-vault, open the folder with your vaults, choose one and then “I forgot its password…”.')),
    vaults.length > 0 && [h('h2', {}, `It opens ${plural(vaults.length, 'vault')}`), h('ul', {}, vaults.map(([name, paths]) => h('li', {}, h('strong', {}, name), paths.map((path) => h('code', {}, path)))))],
    h('p', { class: 'small' }, 'If you make a new sheet, this one stops working.'));
  document.body.append(page);
  const box = dialog('Your rescue sheet', [
    h('p', {}, 'Print it, or copy the code by hand. Don’t keep a picture of it on this computer.'),
    h('pre', { class: 'rescue' }, code),
    h('div', {}, button([glyph('print'), 'Print…'], () => call('print'), { class: 'primary' })),
    h('p', { class: 'hint' }, 'You can see it again in Settings.'),
  ], 'Done', () => {}, { cancel: null });
  box.addEventListener('close', () => page.remove());
}

/** Opens the app, or one vault, with the code on the sheet. `otherwise` is for whoever doesn't have it. */
export function rescue(vault, otherwise) {
  const code = h('input', { required: true, autofocus: true, class: 'code-box', spellcheck: false, autocapitalize: 'characters', autocomplete: 'off', placeholder: 'XXXXX-XXXXX-…' });
  const password = newPassword(vault ? 'New password' : 'New main password');
  const box = dialog(vault ? `Open ${vault.name} with the rescue sheet` : 'Open it with the rescue sheet', [labeled('Code', code, 'Capital letters and dashes don’t matter.'), password.rows,
    otherwise && h('div', {}, button('I don’t have the sheet…', () => {
      box.close();
      otherwise();
    }, { class: 'link forgot' }))], 'Open', async () => {
    const chosen = password.read();
    if (vault) await call('rescue_vault', { vault: vault.id, code: code.value, password: chosen });
    else await call('rescue', { code: code.value, password: chosen });
    say('It’s open. From now on, use the new password.');
  });
}
