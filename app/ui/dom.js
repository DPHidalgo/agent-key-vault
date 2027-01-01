// Small helpers. Text always goes in as text, never as HTML: names and requests come from agents.

import { glyph } from './glyphs.js';

const { invoke } = window.__TAURI__.core;

/** Creates an element. `on…` are listeners; other props are set as properties if the element has them. */
export function h(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  const { value, ...rest } = props;
  for (const [key, item] of Object.entries(rest)) {
    if (item === undefined || item === null) continue;
    if (key.startsWith('on')) node.addEventListener(key.slice(2), item);
    else if (key in node) node[key] = item;
    else if (item !== false) node.setAttribute(key, item);
  }
  node.append(...children.flat(Infinity).filter((child) => child !== null && child !== undefined && child !== false));
  // A select only accepts a value once it has its options.
  if (value !== undefined) node.value = value;
  return node;
}

export const nameOf = (agent) => agent.replace(/ \((unverified|another computer)\)$/, '');
/** Whoever asks from a server. The app decides the same in `peer.rs`. */
export const isAway = (agent) => agent.endsWith(' (another computer)');

const tick = (name, label, title) => h('span', { class: `proven ${name}`, role: 'img', title, 'aria-label': label }, glyph('check'));
/** How sure the app is that an agent is who it says. */
export const trustMark = (name, trust) => ({
  verified: () => tick('', 'verified', `It’s really ${name}: the app checked its signature`),
  confirmed: () => tick('told', 'confirmed by you', `You chose the number of this ${name}. It lasts until it closes`),
  guess: () => h('span', { class: 'doubtful maybe', title: `${name} can’t prove who it is` }, 'unverified'),
  doubtful: () => h('span', { class: 'doubtful', title: `The real ${name} has a signature, and this one doesn’t` }, 'unverified'),
  unknown: () => h('span', { class: 'doubtful maybe', title: 'The app doesn’t know this program' }, 'unknown'),
  remote: () => h('span', { class: 'doubtful maybe', title: `It asks from ${name}, through SSH` }, 'another computer'),
})[trust]();
/** Who a request is from, and if it's known to be really them. */
export const agentName = ({ agent, trust }) => h('strong', { class: 'agent' }, nameOf(agent), trustMark(nameOf(agent), trust));

/** What to say about whoever asks if the app can't tell who they are. */
export function doubt({ agent, trust, file }) {
  const name = nameOf(agent);
  const text = {
    guess: `The app can’t check that it’s really ${name}.`,
    doubtful: `It says it’s ${name}, but it doesn’t have its signature.`,
    unknown: `The app doesn’t know ${name}, and other programs can have that name.`,
    remote: 'The app can’t tell which program is asking there.',
  }[trust];
  return text && [h('p', { class: 'hint' }, `${text} Refuse if you weren’t expecting it. `, trust === 'unknown' && file && button('It’s one of my agents…', () => call('go', { page: 'agents' }), { class: 'link' })),
    file && h('p', { class: 'path' }, file)];
}

/** The numbers an agent could be showing. The app knows which one is right, but not the page. */
export const numberButtons = (numbers, choose) => h('div', { class: 'numbers', role: 'group', 'aria-label': 'The number it shows' }, numbers.map((number) => button(String(number), () => choose(number))));
/** `known` are the agents of the view. */
export function whyNumber({ agent, trust }, known) {
  const name = nameOf(agent);
  const reason = {
    verified: `Its signature is right. You asked for the number too, in case another program opened it.`,
    doubtful: `The real ${name} has a signature and this one doesn’t, so be careful.`,
    guess: known.some((other) => other.name === name && other.trust === 'verified') && `This comes from something that runs inside ${name}, such as its terminal.`,
  }[trust] || `${name} can’t prove who it is, so you confirm it each time you open it.`;
  return h('p', { class: 'hint' }, `${reason} If you don’t see a number in its chat, another program could be ${trust === 'verified' ? 'using it' : 'using its name'}.`);
}

export function hostOf(url) {
  try {
    return new URL(url).host;
  } catch {
    return url;
  }
}

export const plural = (count, word, words = `${word}s`) => `${count.toLocaleString()} ${count === 1 ? word : words}`;

const relative = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
/** “2 hours ago” or “in 3 days”. */
export function fromNow(time) {
  const seconds = (time - Date.now()) / 1000;
  const [unit, size] = [['day', 86400], ['hour', 3600], ['minute', 60]].find(([, size]) => Math.abs(seconds) >= size) ?? [];
  return unit ? relative.format(Math.round(seconds / size), unit) : seconds > 0 ? 'in a moment' : 'just now';
}
export const clock = (time) => new Date(time).toLocaleTimeString([], { timeStyle: 'short' });
export const day = (time) => new Date(time).toLocaleDateString('en', { day: 'numeric', month: 'short', year: 'numeric' });

// Calling the app

/** Runs a command. If the app wants to know it's really them, asks once and tries again. */
export async function call(command, args = {}) {
  try {
    return await invoke(command, args);
  } catch (error) {
    if (error !== 'confirm') throw error;
    await confirmIdentity();
    return invoke(command, args);
  }
}

async function confirmIdentity() {
  try {
    await invoke('confirm', { reason: 'use your keys', password: null });
  } catch (error) {
    if (error !== 'password') throw error;
    await new Promise((resolve, reject) => {
      const password = passwordInput('Main password', { autofocus: true });
      let confirmed = false;
      const box = dialog('Confirm it’s you', password.row, 'Continue', async () => {
        await invoke('confirm', { reason: '', password: password.value });
        confirmed = true;
      });
      box.addEventListener('close', () => (confirmed ? resolve() : reject('cancelled')));
    });
  }
}

const words = (error) => (typeof error === 'string' ? error : (error?.message ?? 'Something went wrong.'));

let hideToast;
export function say(text) {
  document.querySelector('.toast')?.remove();
  document.body.append(h('div', { class: 'toast', role: 'status' }, words(text)));
  clearTimeout(hideToast);
  // Long enough to read it.
  hideToast = setTimeout(() => document.querySelector('.toast')?.remove(), Math.max(5000, words(text).length * 60));
}

const complain = (error) => error !== 'cancelled' && say(error);

/** Runs `action` while the control is off, and shows what went wrong. */
async function perform(control, action) {
  control.disabled = true;
  try {
    await action(control);
  } catch (error) {
    complain(error);
  } finally {
    control.disabled = false;
  }
}

// Controls

export const button = (label, action, props = {}) =>
  h('button', { type: 'button', ...props, onclick: (event) => perform(event.currentTarget, action) }, label);

/** A button with only a drawing. `label` says what it does. */
export const iconButton = (name, label, action, props = {}) => button(glyph(name), action, { class: 'bare', title: label, 'aria-label': label, ...props });

/** A small menu under a button. Items are `[glyph, label, action, isDanger]`. */
export function menuButton(label, items) {
  return iconButton('dots', label, (anchor) => {
    const box = h('div', { class: 'popup', role: 'menu', popover: 'auto', ontoggle: (event) => event.newState === 'closed' && box.remove() },
      items.filter(Boolean).map(([name, text, action, isDanger]) => button([glyph(name), text], () => {
        box.hidePopover();
        return action();
      }, { role: 'menuitem', class: isDanger ? 'danger' : '' })));
    document.body.append(box);
    box.showPopover();
    const { right, bottom } = anchor.getBoundingClientRect();
    box.style.left = `${Math.max(8, right - box.offsetWidth)}px`;
    box.style.top = `${Math.min(innerHeight - box.offsetHeight - 8, bottom + 4)}px`;
    box.querySelector('button').focus();
  });
}

/** A few choices side by side. */
export const choices = (id, options, value, action) => h('div', { class: 'choices', role: 'group' }, options.map(([key, label]) =>
  button(label, () => key !== value && action(key), { id: `${id}-${key}`, 'aria-pressed': String(key === value) })));

/** `action` can fail or take a while. What only changes the page goes in `onchange`. */
export const select = (options, value, action, { onchange, ...props } = {}) =>
  h('select', { ...props, value, onchange: (event) => {
    onchange?.(event);
    if (action) perform(event.target, () => action(event.target.value));
  } },
    options.map(([key, label]) => h('option', { value: key }, label)));

export function toggle(label, checked, action, hint) {
  const input = h('input', { type: 'checkbox', checked, onchange: () => {
    if (action) perform(input, async () => {
      try {
        await action(input.checked);
      } catch (error) {
        input.checked = !input.checked;
        throw error;
      }
    });
  } });
  const row = h('label', { class: 'toggle' }, h('span', {}, label, hint && h('small', {}, hint)), input);
  return { row, input };
}

/** A line in a card of settings: what it is on the left and its control on the right. */
export const setting = (label, hint, control) => h('label', { class: 'setting' }, h('span', {}, label, hint && h('small', {}, hint)), control);

export const labeled = (label, control, hint) => h('label', { class: 'labeled' }, h('span', {}, label), control, hint && h('small', {}, hint));

export function passwordInput(label, props = {}, hint) {
  const input = h('input', { type: 'password', required: true, autocomplete: 'off', ...props });
  return { row: labeled(label, input, hint), get value() { return input.value; }, input };
}

/** Two boxes for a new password, checked against each other. */
export function newPassword(label) {
  const first = passwordInput(label, { minLength: 12, autocomplete: 'new-password' }, 'At least 12 characters. A few random words work well.');
  const second = passwordInput('Type it again', { autocomplete: 'new-password' });
  return {
    rows: [first.row, second.row],
    input: first.input,
    read() {
      if (first.value !== second.value) throw 'The two passwords are different.';
      return first.value;
    },
  };
}

/** A masked box that keeps line breaks, for keys that have several lines. */
export function valueInput(kind, value = '', props = {}) {
  const fit = () => {
    input.rows = Math.min(8, input.value.split('\n').length);
  };
  const input = h('textarea', {
    class: 'value', rows: 1, spellcheck: false, autocomplete: 'off', autocapitalize: 'off', value, oninput: fit, ...props,
    onkeydown: (event) => {
      if (event.key === 'Enter' && !event.shiftKey) {
        event.preventDefault();
        input.form?.requestSubmit();
      }
    },
  });
  const setMasked = (isMasked) => {
    input.classList.toggle('masked', isMasked);
    show.replaceChildren(glyph(isMasked ? 'show' : 'hide'));
    show.title = isMasked ? 'Show' : 'Hide';
    show.setAttribute('aria-label', show.title);
  };
  const show = h('button', { type: 'button', class: 'bare', onclick: () => setMasked(!input.classList.contains('masked')) });
  const setKind = (kind) => {
    setMasked(kind !== 'text');
    show.hidden = kind === 'text';
    if (!props.placeholder) input.placeholder = kind === 'otp' ? 'Setup key or otpauth:// link' : 'Value';
  };
  const set = (value) => {
    input.value = value;
    fit();
  };
  setKind(kind);
  fit();
  return { input, show, setKind, set };
}

const LARGEST_FILE = 512 * 1024;

/** A button that takes a file, such as a certificate. `read()` gives its name and what's inside, in base64. */
export function fileInput({ file = '', value = '', certificate } = {}, onchange) {
  let chosen = { file, value, certificate };
  const label = h('span', { class: 'file-name' });
  const picker = h('input', { type: 'file', hidden: true, onchange: () => picker.files[0] && take(picker.files[0]).catch(say) });
  const draw = () => (label.textContent = chosen.file || (chosen.value ? 'A file' : ''));
  const take = async (from) => {
    if (from.size > LARGEST_FILE) throw `${from.name} is larger than ${LARGEST_FILE / 1024} KB.`;
    const contents = (await readFile(from)).split(',')[1];
    if (!contents) throw `${from.name} is empty.`;
    // The certificate it had stays until the app reads the new one, to know if the expiry date was the old one's.
    chosen = { ...chosen, file: from.name, value: contents };
    draw();
    onchange?.(chosen);
  };
  draw();
  return { input: h('div', { class: 'file-box' }, h('button', { type: 'button', onclick: () => picker.click() }, 'Choose file…'), label, picker), take, read: () => chosen };
}

/** The box where a person fills in a line of that kind. */
export function filler(kind, props) {
  if (kind === 'file') {
    const { input, read } = fileInput();
    return { nodes: input, read: () => ({ kind, value: read().value, file: read().file }) };
  }
  const { input, show, set } = valueInput(kind, '', props);
  return { nodes: [input, show], set, read: () => ({ kind, value: input.value }) };
}

/** Without `cancel` it only has one button, for something that's already done. */
export function dialog(title, body, label, action, { danger = false, wide = false, cancel = 'Cancel' } = {}) {
  const problem = h('p', { class: 'problem', role: 'alert', hidden: true });
  const submit = h('button', { type: 'submit', class: danger ? 'danger' : 'primary' }, label);
  let edited = false;
  const box = h('dialog', {
    class: wide ? 'wide' : '',
    'aria-label': title,
    oninput: () => (edited = true),
    // Escape mustn't throw away a long form.
    oncancel: (event) => wide && edited && event.preventDefault(),
    onclose: () => box.remove(),
  }, h('form', { onsubmit: async (event) => {
    event.preventDefault();
    submit.disabled = true;
    problem.hidden = true;
    try {
      await action();
      box.close();
    } catch (error) {
      if (error !== 'cancelled') {
        problem.textContent = words(error);
        problem.hidden = false;
        problem.scrollIntoView({ block: 'nearest' });
      }
    } finally {
      submit.disabled = false;
    }
  } }, h('div', { class: 'body' }, h('h2', {}, title), body, problem), h('menu', {}, cancel && h('button', { type: 'button', onclick: () => box.close() }, cancel), submit)));
  document.body.append(box);
  box.showModal();
  return box;
}

export const ask = (title, text, label, action) => dialog(title, h('p', {}, text), label, action, { danger: true });

// Things that survive a redraw

const folds = new Map();
export function fold(id, title, children, isOpen = false) {
  return h('details', { open: folds.get(id) ?? isOpen, ontoggle: (event) => event.target.open !== (folds.get(id) ?? isOpen) && folds.set(id, event.target.open) },
    h('summary', {}, title), children);
}

const whole = new Set();
/** The first ones of a long list, until the person wants them all. */
export function some(id, rows, most = 12) {
  if (whole.has(id) || rows.length <= most + 2) return rows;
  const more = button(`Show ${(rows.length - most).toLocaleString()} more`, () => {
    whole.add(id);
    more.replaceWith(...rows.slice(most));
  }, { class: 'quiet' });
  return [...rows.slice(0, most), more];
}

const drawn = new WeakMap();
/** Redraws only if `key` is different, so nothing jumps or loses focus without a reason. */
export function place(container, key, draw) {
  const text = JSON.stringify(key);
  if (drawn.get(container) === text) return;
  const isSamePage = JSON.parse(drawn.get(container) ?? '[]')[0] === key[0];
  drawn.set(container, text);
  const [focused, scrolled] = [document.activeElement?.id, container.scrollTop];
  container.replaceChildren(...[draw()].flat(Infinity).filter(Boolean));
  if (focused && !container.contains(document.activeElement)) container.querySelector(`#${CSS.escape(focused)}`)?.focus();
  container.scrollTop = isSamePage ? scrolled : 0;
}

// Icons

export const COLORS = ['#174540', '#2f6f4f', '#2d5d8a', '#5b4a9c', '#9c3f6e', '#b0483a', '#a8661f', '#5d6664'];

export function icon({ symbol, color, image } = {}, name = '', size = 'small') {
  const node = h('span', { class: `icon ${size}`, 'aria-hidden': 'true' });
  if (image) {
    node.append(h('img', { src: image, alt: '' }));
    return node;
  }
  const sum = [...name].reduce((total, letter) => total + letter.codePointAt(0), 0);
  node.style.background = color || COLORS[sum % COLORS.length];
  node.append(symbol || [...name.trim()][0]?.toUpperCase() || '?');
  return node;
}

/** The file as a `data:` URL. */
export const readFile = (file) => new Promise((resolve, reject) => {
  const reader = new FileReader();
  reader.onload = () => resolve(reader.result);
  reader.onerror = () => reject('Couldn’t read that file.');
  reader.readAsDataURL(file);
});

/** Turns any picture into a small square PNG. */
async function shrink(file) {
  const picture = new Image();
  picture.src = await readFile(file);
  await picture.decode().catch(() => Promise.reject('That file isn’t a picture.'));
  const canvas = h('canvas', { width: 96, height: 96 });
  const side = Math.min(picture.naturalWidth, picture.naturalHeight) || 96;
  const [x, y] = [(picture.naturalWidth - side) / 2, (picture.naturalHeight - side) / 2];
  const context = canvas.getContext('2d');
  context.imageSmoothingQuality = 'high';
  context.drawImage(picture, x, y, side, side, 0, 0, 96, 96);
  return canvas.toDataURL('image/png');
}

/** Lets the person choose an emoji, a color or a picture. `nameOf` gives the letter used without an emoji. */
export function iconPicker(start, nameOf) {
  let chosen = { ...start };
  const preview = h('div', { class: 'preview' });
  const update = () => preview.replaceChildren(icon(chosen, nameOf(), 'large'));
  const setColor = (color) => {
    chosen = { ...chosen, color };
    update();
  };
  const symbol = h('input', { class: 'symbol', maxLength: 12, placeholder: 'Emoji', 'aria-label': 'Emoji or letter', value: start.symbol ?? '', oninput: () => {
    chosen = { ...chosen, symbol: symbol.value.trim(), image: undefined };
    update();
  } });
  const colors = COLORS.map((color, index) => {
    const swatch = h('button', { type: 'button', class: 'swatch', 'aria-label': `Color ${index + 1}`, onclick: () => {
      chosen = { ...chosen, color, image: undefined };
      update();
    } });
    swatch.style.background = color;
    return swatch;
  });
  const file = h('input', { type: 'file', accept: 'image/*', hidden: true, onchange: async () => {
    try {
      if (file.files[0]) chosen = { ...chosen, image: await shrink(file.files[0]) };
      update();
    } catch (error) {
      say(error);
    }
  } });
  update();
  return {
    row: h('div', { class: 'icon-picker' }, preview, symbol, colors, h('button', { type: 'button', class: 'quiet', onclick: () => file.click() }, 'Picture…'), file),
    preview, update, setColor,
    get value() { return chosen; },
  };
}
