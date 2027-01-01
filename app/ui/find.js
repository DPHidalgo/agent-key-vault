// Bringing in the credentials that programs left in plain text on this computer.

import { button, call, h, icon, plural, say, select } from './dom.js';
import { knownServices } from './editor.js';
import { glyph } from './glyphs.js';

const TONES = { works: ['good', 'check', 'Works'], fails: ['bad', 'close', 'Refused'], unsure: ['plain', 'clock', 'Not checked'] };

/** What the last search found, kept while the app is open. `chosen` are positions in `outcomes`. */
let search = null;
let chosen = new Set();
let isLooking = false;
let services = [];

export function findPage(view, redraw) {
  const vaults = view.vaults.filter((vault) => vault.isOpen);
  const look = async (folder = null) => {
    isLooking = true;
    redraw();
    try {
      [search, services] = [await call('find_credentials', { folder }), await knownServices()];
      chosen = new Set(search.outcomes.flatMap(({ verdict, saved }, index) => (verdict === 'works' && !saved ? [index] : [])));
    } finally {
      isLooking = false;
      redraw();
    }
  };
  const lookInFolder = async () => {
    const folder = await call('pick_folder');
    if (folder) await look(folder);
  };
  const header = h('header', { class: 'title' }, h('div', {}, h('h1', {}, 'Find credentials'), search && !isLooking && h('p', {}, summary(search.outcomes))),
    search && !isLooking && [button('A folder…', lookInFolder), button([glyph('scan'), 'Search again'], () => look())]);
  if (isLooking) return [header, h('div', { class: 'empty' }, h('span', { class: 'spinner' }), h('p', {}, 'Looking, and asking each service whether its keys still work…'))];
  if (!search) {
    return [h('div', { class: 'empty' }, h('span', { class: 'tile' }, glyph('scan')), h('h1', {}, 'Bring in the keys you already have'),
      h('p', {}, 'Finds the ones that are in plain text on this computer: .env files, shell profiles, ~/.config, ~/.ssh and the settings of common tools. Each one is only sent to its own service, to see if it still works. You choose what to save, and your files don’t change.'),
      h('div', { class: 'row' }, button([glyph('scan'), 'Search this computer'], () => look(), { class: 'primary' }), button('Only a folder…', lookInFolder)))];
  }

  const target = select(vaults.map(({ id, name }) => [id, name]), vaults[0]?.id, null, { 'aria-label': 'Vault' });
  const save = button('', async () => {
    const count = chosen.size;
    search.outcomes = await call('save_found', { vault: target.value, chosen: [...chosen] });
    chosen = new Set();
    say(`Saved ${plural(count, 'entry', 'entries')}. The files still have them in plain text: the leak guard can put links in the .env ones.`);
    redraw();
  }, { class: 'primary' });
  const update = () => {
    save.textContent = chosen.size ? `Save ${plural(chosen.size, 'entry', 'entries')}` : 'Choose what to save';
    save.disabled = !chosen.size || !vaults.length;
  };
  update();
  const row = ({ name, verdict, detail, fields, sources, saved }, index) => {
    const [tone, drawing, label] = TONES[verdict];
    return h('label', { class: 'found' },
      h('input', { type: 'checkbox', checked: chosen.has(index), disabled: Boolean(saved), 'aria-label': `Save ${name}`, onchange: ({ target }) => {
        if (target.checked) chosen.add(index);
        else chosen.delete(index);
        update();
      } }),
      icon({ color: services.find((service) => service.name === name)?.color }, name, 'medium'), h('span', { class: 'what' }, h('strong', {}, name), ' ', h('code', {}, fields.join(', ')), h('small', {}, sources.join(', '))),
      saved ? h('span', { class: 'chip plain' }, glyph('lock'), 'Saved') : h('span', { class: `chip ${tone}`, title: detail }, glyph(drawing), label));
  };
  return [
    header,
    search.ranOutOfTime && h('p', { class: 'banner' }, 'There were too many files, so it stopped early. Search the folder with your projects instead.'),
    search.outcomes.length ? h('div', { class: 'card' }, search.outcomes.map(row)) : h('p', { class: 'hint' }, 'There’s nothing in plain text there.'),
    search.skipped.length > 0 && h('p', { class: 'hint' }, `Not searched: ${search.skipped.join(', ')}. Choose “A folder…” to include them.`),
    search.outcomes.length > 0 && h('footer', { class: 'bar' }, h('span', { class: 'hint' }, 'Your files don’t change. Later, the leak guard can put links in the .env ones.'), vaults.length > 1 && target, save),
  ];
}

function summary(outcomes) {
  const count = (verdict) => outcomes.filter((outcome) => outcome.verdict === verdict).length;
  return `${plural(count('works'), 'one works', 'work')}, ${count('fails')} refused, ${count('unsure')} that can’t be checked`.replace('1 one works', '1 works');
}
