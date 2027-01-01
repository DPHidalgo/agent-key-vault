// Answering from the phone, through a Telegram bot of the person's own.

import { ask, button, call, dialog, h, passwordInput, say, select, setting } from './dom.js';
import { shape } from './glyphs.js';

const BOTFATHER = 'https://t.me/BotFather';
const WAITS = [['0', 'At once'], ['20', 'After 20 seconds'], ['60', 'After a minute'], ['300', 'After 5 minutes']];

export function phoneSettings({ phone, settings, platform }, save) {
  if (!phone) {
    return h('div', { class: 'card' }, setting('Answer from your phone', 'When nobody answers here, a Telegram bot of your own asks you there. The values never leave this computer.', button('Connect…', connect)));
  }
  const { bot, name, trouble } = phone;
  const waits = WAITS.some(([key]) => key === String(settings.phoneSeconds)) ? WAITS : [[String(settings.phoneSeconds), `After ${settings.phoneSeconds} seconds`], ...WAITS];
  const disconnect = () => ask(`Disconnect @${bot}?`, 'Nobody can answer from the phone any more. If you don’t need the bot for anything else, you can delete it in BotFather too.', 'Disconnect', () => call('forget_phone'));
  return [
    trouble && h('p', { class: 'banner' }, `Your phone isn’t getting what agents ask. ${trouble}`),
    h('div', { class: 'card' },
      setting('Answer from your phone', `${name} gets what agents ask here, from @${bot} in Telegram.`, button('Disconnect…', disconnect)),
      setting('Ask there', 'If nobody has answered here. Not while night mode keeps things quiet.', select(waits, String(settings.phoneSeconds), (phoneSeconds) => save({ phoneSeconds: Number(phoneSeconds) })))),
    settings.confirm && h('p', { class: 'hint' }, `You want ${platform === 'macos' ? 'Touch ID' : 'the main password'} before you approve anything, and that’s only here. From the phone you can only refuse.`),
  ];
}

/** First the person makes a bot, and then they write to it, so it knows who they are. */
function connect() {
  const token = passwordInput('Paste its token here', { autofocus: true, placeholder: '123456789:AAF-x7…' }, 'Nowhere else: whoever has it could change what its messages say.');
  dialog('Answer from your phone', [
    h('p', {}, 'You need Telegram, and a bot that’s only for this. It’s free, and takes a minute.'),
    h('ol', { class: 'steps' },
      h('li', {}, h('p', {}, 'In Telegram, open the chat with ', button('@BotFather', () => call('open_link', { url: BOTFATHER }), { class: 'link' }), ' and send it ', h('code', {}, '/newbot'), '.')),
      h('li', {}, h('p', {}, 'Choose any name for it. It answers with a token.'), token.row)),
    h('p', { class: 'hint' }, 'You can say yes there to what’s simple. New places, deleting things and anything else that deserves a proper look wait for you here.'),
    h('p', { class: 'hint' }, 'Telegram can read those messages: who asks, for which entry and what for. They never have the values in your vault.'),
  ], 'Next', async () => {
    const page = await call('start_phone', { token: token.value });
    pair(page).catch((error) => error !== 'cancelled' && say(error));
  });
}

const drawing = ({ side, squares }) => shape('svg', { class: 'qr', viewBox: `-4 -4 ${side + 8} ${side + 8}`, role: 'img', 'aria-label': 'QR code' }, shape('path', { d: squares }));

async function pair(page) {
  const finished = call('finish_phone', { code: page.code });
  const box = dialog(`Say hello to @${page.bot}`, [
    h('p', {}, 'Scan this with your phone, and press ', h('strong', {}, 'Start'), ' in the chat that opens.'),
    drawing(page),
    h('p', {}, 'Or look for ', h('strong', {}, `@${page.bot}`), ' in Telegram and send it ', h('code', { class: 'pairing' }, page.code), '.'),
    h('p', { class: 'searching' }, h('span', { class: 'spinner small' }), 'Waiting for you there…'),
  ], 'Next', () => finished);
  box.querySelector('[type=submit]').hidden = true;
  let isOver = false;
  box.addEventListener('close', () => isOver || call('stop_linking').catch(say));
  let name;
  try {
    name = await finished;
  } finally {
    isOver = true;
    box.close();
  }
  say(`Connected. ${name} can answer from the phone now.`);
}
