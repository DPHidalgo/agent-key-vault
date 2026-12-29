// Run by `cargo xtask test-app` inside the real main window. PORT is replaced.
(async () => {
  const { invoke } = window.__TAURI__.core;
  const log = (text) => invoke('test_log', { text });
  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const until = async (what, find) => {
    for (let turn = 0; turn < 200; turn += 1) {
      const found = find();
      if (found) return found;
      await pause(50);
    }
    throw new Error(`waited for ${what}. The page says: ${document.body.innerText.slice(0, 600)}`);
  };
  const expect = (is, what) => {
    if (!is) throw new Error(`${what}. The page says: ${document.body.innerText.slice(0, 600)}`);
  };
  const buttons = (scope = document) => [...scope.querySelectorAll('button')];
  const button = (label, scope) => until(`“${label}”`, () => buttons(scope).find((item) => item.textContent.trim() === label && !item.disabled));
  const press = async (label, scope) => (await button(label, scope)).click();
  const type = (input, text) => {
    input.value = text;
    input.dispatchEvent(new Event('input', { bubbles: true }));
    input.dispatchEvent(new Event('change', { bubbles: true }));
  };
  const box = () => until('a dialog', () => document.querySelector('dialog[open]'));
  const closed = () => until('the dialog to close', () => !document.querySelector('dialog'));
  const text = () => document.body.innerText;
  const labeled = (label, scope = document) => [...scope.querySelectorAll('label')].find((item) => item.querySelector('span')?.textContent.startsWith(label));

  const MAIN = 'correct horse battery';
  const OWN = 'another long password';
  const SECRET = 'sk-test-4f9a8b7c6d5e';

  try {
    // First start
    await until('the welcome screen', () => document.querySelector('.gate'));
    const [first, second] = document.querySelectorAll('.gate input[type=password]');
    type(first, MAIN);
    type(second, `${MAIN}!`);
    document.querySelector('.gate').requestSubmit();
    await until('a complaint about the passwords', () => text().includes('The two passwords are different.'));
    type(second, MAIN);
    document.querySelector('.gate').requestSubmit();
    await until('the first vault', () => document.querySelector('main h1')?.textContent === 'Personal');
    await log('ok   The first start creates the vault');

    // An entry with several lines
    await press('New entry');
    let form = await box();
    type(labeled('Name', form).querySelector('input'), 'Echo');
    await press('Paste a .env…', form);
    await until('the .env box', () => document.querySelectorAll('dialog[open]').length === 2);
    const paste = [...document.querySelectorAll('dialog[open]')][1];
    type(paste.querySelector('textarea'), `export API_KEY="${SECRET}"\nSECOND=another-secret-value`);
    await press('Add lines', paste);
    await until('both lines', () => form.querySelectorAll('.line').length === 2);
    type(labeled('Where web requests', form).querySelector('textarea'), 'localhost:PORT');
    await press('Save', form);
    await closed();
    await until('the entry', () => document.querySelector('main h1')?.textContent === 'Echo');
    expect(!text().includes(SECRET), 'The value is hidden');
    await press('Show');
    await until('the value', () => text().includes(SECRET));
    await press('Hide');
    expect(!text().includes(SECRET), 'The value is hidden again');
    await log('ok   An entry is created from a .env, hidden until asked');

    // An agent asks
    await log('READY');
    (await until('the request', () => document.querySelector('#go-requests'))).click();
    let card = await until('the request card', () => document.querySelector('article'));
    expect(card.innerText.includes('GET http://localhost:PORT/first'), 'The card shows the exact request');
    expect(getComputedStyle(await button('Allow', card)).pointerEvents === 'none', 'Clicks are ignored at first');
    await until('the buttons', () => getComputedStyle(buttons(card).find((item) => item.textContent === 'Allow')).pointerEvents !== 'none');
    type(labeled('', card) ?? card.querySelector('select'), 'always');
    card.querySelector('select').value = 'always';
    await press('Allow', card);
    await until('the card to go', () => !document.querySelector('article'));
    await log('ok   A request is approved from its card');

    // An agent asks for credentials
    (await until('the second request', () => document.querySelector('#go-requests'))).click();
    card = await until('the form', () => document.querySelector('article form'));
    expect(card.innerText.includes('For the weekly report'), 'The form says why');
    const [token, account] = card.querySelectorAll('textarea.value');
    type(token, 'filled-in-secret');
    type(account, 'account-7');
    card.requestSubmit();
    await until('the form to go', () => !document.querySelector('article'));
    await until('the new entry', () => buttons().some((item) => item.textContent.includes('Weekly')));
    await log('ok   A credentials form is filled in');

    // Access
    buttons().find((item) => item.classList.contains('item') && item.textContent.includes('Echo')).click();
    await until('the entry again', () => document.querySelector('main h1')?.textContent === 'Echo');
    expect(document.querySelector('.exception'), '“Always” left an exception for that agent');
    await press('No access', document.querySelector('.choices'));
    await until('the choice to be saved', () => document.querySelector('.choices [aria-pressed=true]')?.textContent === 'No access');
    await press('Same as the vault', document.querySelector('.choices'));
    await until('the choice to be undone', () => document.querySelector('.choices [aria-pressed=true]')?.textContent === 'Same as the vault');
    await log('ok   Access changes with one click');

    // A second vault with its own password
    await press('New vault…');
    form = await box();
    type(labeled('Name', form).querySelector('input'), 'Client');
    const own = form.querySelectorAll('input[type=password]');
    type(own[0], OWN);
    type(own[1], OWN);
    form.querySelector('input[type=checkbox]').click();
    await press('Create', form);
    await closed();
    await until('the second vault', () => document.querySelector('main h1')?.textContent === 'Client');

    // Activity
    document.querySelector('#go-activity').click();
    await until('the records', () => text().includes('/first'));
    expect(!text().includes(SECRET), 'Activity has no secrets');
    await log('ok   Activity shows what happened');

    // Settings
    document.querySelector('#go-settings').click();
    await until('the settings', () => labeled('Keep at most'));
    type(labeled('Keep at most').querySelector('input'), '50');
    await pause(300);
    type(labeled('Keep for').querySelector('input'), '');
    await pause(300);
    const { settings } = await invoke('view');
    expect(settings.activity.records === 50 && settings.activity.days === null, `Limits are saved: ${JSON.stringify(settings)}`);
    await log('ok   Activity limits are saved');

    // Locking
    await press('Lock');
    await until('the locked screen', () => document.querySelector('.gate input[type=password]'));
    type(document.querySelector('.gate input'), 'not the password');
    document.querySelector('.gate form').requestSubmit();
    await until('a complaint', () => document.querySelector('.toast'));
    type(document.querySelector('.gate input'), MAIN);
    document.querySelector('.gate form').requestSubmit();
    await until('the vaults', () => document.querySelector('nav'));
    const client = await until('the locked vault', () => buttons().find((item) => item.textContent.includes('Client') && item.textContent.includes('Locked')));
    client.click();
    const unlock = await until('its password box', () => document.querySelector('main form.unlock'));
    type(unlock.querySelector('input[type=password]'), OWN);
    unlock.requestSubmit();
    await until('the vault to open', () => [...document.querySelectorAll('main button')].some((item) => item.textContent === 'New entry'));
    await log('ok   The main password opens its vaults, and the other one needs its own');
    await log('DONE');
  } catch (error) {
    await log(`FAIL ${error.message ?? error}`);
  }
})();
