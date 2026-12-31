// Run by `cargo xtask test-app` inside the real main window. PORT and FOLDER are replaced.
(async () => {
  const { invoke } = window.__TAURI__.core;
  const log = (text) => invoke('test_log', { text });
  const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
  const until = async (what, find, seconds = 10) => {
    // By the clock, because a window that nobody sees takes much longer for each turn.
    for (const end = Date.now() + seconds * 1000; ;) {
      const found = find();
      if (found) return found;
      if (Date.now() > end) break;
      await pause(50);
    }
    throw new Error(`waited for ${what}. The page says: ${text().slice(0, 600).replace(/\s+/g, ' ')}`);
  };
  const expect = (is, what) => {
    if (!is) throw new Error(`${what}. The page says: ${text().slice(0, 600).replace(/\s+/g, ' ')}`);
  };
  const buttons = (scope = document) => [...scope.querySelectorAll('button')];
  const button = (label, scope) => until(`“${label}”`, () => buttons(scope).find((item) => [item.textContent.trim(), item.getAttribute('aria-label')].includes(label) && !item.disabled));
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
  const NEW_SECRET = 'sk-test-the-next-one-81c3';
  const FORGOTTEN = 'chosen after forgetting it';
  /** otpauth://totp/Shop:me?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Shop */
  const QR = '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';
  /** Someone called Test Certificate, until 2126. It has no key. */
  const CERTIFICATE = '-----BEGIN CERTIFICATE-----\nMIIBazCCARKgAwIBAgIUP+EZ78k3joUwor8c7mBYZj5LX7AwCgYIKoZIzj0EAwIwGzEZMBcGA1UEAwwQVGVzdCBDZXJ0aWZpY2F0ZTAgFw0yNjEyMzAxMDMyMjdaGA8yMTI2MTIwNjEwMzIyN1owGzEZMBcGA1UEAwwQVGVzdCBDZXJ0aWZpY2F0ZTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABKoy/g2ul6GVq64rW+4g1vribE1wYhZ9CXUKg0g7yC0k7RqtYooDdau+Ogul0rtFvhwOjWgnpPZNzFikEeyW4Z2jMjAwMB0GA1UdDgQWBBSuO6Nq5FPaCO6OZgZ4zMLHJKnlHDAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0cAMEQCIHYJgpt3MVpr+YO07mhdUtr0W1yUWfBqDb45cAqizQdqAiBiTN4nJzxIOMLTTjJfOYQpqlygwYp77SOVVzenujMiuw==\n-----END CERTIFICATE-----\n';
  const title = (name) => until(`“${name}” to open`, () => document.querySelector('main h1')?.textContent === name);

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
    await title('Your vault is ready');
    expect(innerWidth > 800 && innerHeight > 500, `The window has room: ${innerWidth} × ${innerHeight}`);
    await log('ok   The first start creates the vault');

    // An entry with several lines
    await press('New entry…');
    let form = await box();
    type(form.querySelector('input.big'), 'Echo');
    type(labeled('Description', form).querySelector('textarea'), 'Repeats what it hears');
    await press('Paste a .env…', form);
    await until('the .env box', () => document.querySelectorAll('dialog[open]').length === 2);
    const paste = [...document.querySelectorAll('dialog[open]')][1];
    type(paste.querySelector('textarea'), `export API_KEY="${SECRET}"\nSECOND=another-secret-value`);
    await press('Add lines', paste);
    await until('both lines', () => form.querySelectorAll('.line').length === 2);
    type(labeled('Where it can go', form).querySelector('textarea'), 'localhost:PORT');
    await press('Save', form);
    await closed();
    await title('Echo');
    expect(text().includes('Repeats what it hears'), 'The description is there');
    expect(!text().includes(SECRET), 'The value is hidden');
    await press('Show');
    await until('the value', () => text().includes(SECRET));
    await press('Hide');
    expect(!text().includes(SECRET), 'The value is hidden again');
    await log('ok   An entry is created from a .env, hidden until asked');

    // An agent asks
    await log('READY');
    const firstOne = await until('the request', () => document.querySelector('#go-requests'));
    // Looked at when it appears, because a window that nobody sees can take longer than that to look again.
    const atFirst = new Promise((resolve) => new MutationObserver((_, watcher) => {
      const allow = document.querySelector('article .primary');
      if (!allow) return;
      watcher.disconnect();
      resolve(getComputedStyle(allow).pointerEvents);
    }).observe(document.body, { childList: true, subtree: true }));
    firstOne.click();
    let card = await until('the request card', () => document.querySelector('article'));
    expect(card.innerText.includes('GET http://localhost:PORT/first'), 'The card shows the exact request');
    expect(await atFirst === 'none', 'Clicks are ignored at first');
    await until('the buttons', () => getComputedStyle(buttons(card).find((item) => item.textContent === 'Allow')).pointerEvents !== 'none');
    expect(!card.innerText.includes('It won’t ask again'), 'It only says so when it’s true');
    type(card.querySelector('select'), 'same');
    expect(card.innerText.includes('It won’t ask again to do this: GET http://localhost:PORT/first'), 'It says what won’t ask again');
    expect(card.querySelectorAll('select')[1].hidden, 'There’s no way to do it for the whole vault');
    await press('Allow', card);
    await until('the card to go', () => !document.querySelector('article'));
    // That one goes through from then on, and anything else needs another yes.
    (await until('another request', () => document.querySelector('#go-requests'))).click();
    card = await until('its card', () => [...document.querySelectorAll('article')].find((item) => item.innerText.includes('/second')));
    await until('the buttons', () => getComputedStyle(buttons(card).find((item) => item.textContent === 'Allow')).pointerEvents !== 'none');
    type(card.querySelector('select'), 'always');
    expect(!card.querySelectorAll('select')[1].hidden, 'It can be for the whole vault');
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
    await until('the new entry', () => buttons().some((item) => item.classList.contains('row-entry') && item.textContent.includes('Weekly')));
    await log('ok   A credentials form is filled in');

    // Several at once
    (await until('both requests', () => document.querySelector('#go-requests')?.textContent.includes('2 requests') && document.querySelector('#go-requests'))).click();
    card = await until('the card for all of them', () => document.querySelector('article.together'));
    expect(['Echo', 'Weekly', 'one.example.com', 'two.example.com'].every((part) => card.innerText.includes(part)), 'It says what each one is');
    await until('the buttons', () => getComputedStyle(buttons(card).find((item) => item.textContent === 'Allow all 2')).pointerEvents !== 'none');
    await press('Allow all 2', card);
    await until('the cards to go', () => !document.querySelector('article'));
    await log('ok   Several requests are approved together');

    // Everything a task needs, in one card
    (await until('the plan', () => document.querySelector('#go-requests'))).click();
    card = await until('its card', () => [...document.querySelectorAll('article')].find((item) => item.innerText.includes('for a task')));
    expect(['2 entries', 'The report of the week'].every((part) => card.innerText.includes(part)) && !card.innerText.includes('Read from the web'), 'It only has what isn’t allowed yet');
    const chips = [...card.querySelectorAll('.choice')];
    expect(chips.length === 2 && chips.every((chip) => chip.textContent === 'Run commands'), 'It says what it needs from each one');
    await until('the buttons', () => getComputedStyle(buttons(card).find((item) => item.textContent === 'Allow')).pointerEvents !== 'none');
    chips.forEach((chip) => chip.click());
    expect(buttons(card).find((item) => item.textContent === 'Allow').disabled, 'Something has to be left in it');
    chips[0].click();
    expect(card.querySelector('select').value === '30' && card.querySelector('input[type=number]').value === '5', 'It starts with what the agent said');
    await press('Allow', card);
    await until('the card to go', () => !document.querySelector('article'));
    (await until('its first use', () => [...document.querySelectorAll('.item.plan')].find((item) => item.textContent.includes('1 / 5')))).click();
    form = await box();
    expect(form.innerText.includes('The report of the week') && form.innerText.includes('Echo') && !form.innerText.includes('Weekly'), 'It says what’s in it');
    await press('End it now', form);
    await closed();
    await until('it to go', () => !document.querySelector('.item.plan'));
    await log('ok   A whole task is approved from one card');

    // An agent asks the person to sign in. Whoever started this is the browser and the service.
    await log('SIGN IN');
    (await until('the request to sign in', () => document.querySelector('#go-requests'))).click();
    card = await until('its card', () => [...document.querySelectorAll('article')].find((item) => item.innerText.includes('needs you to sign in to Music')));
    expect(['You’d say yes at localhost:PORT', 'For the playlist', 'http://localhost:25858/callback'].every((part) => card.innerText.includes(part)), 'It says where, what for and what to register');
    expect(card.querySelector('.hosts').innerText.trim() === 'read', 'It says which scopes');
    labeled('Let ', card).querySelector('input').click();
    card.querySelector('form').requestSubmit();
    await until('the app to miss the ID', () => document.querySelector('.toast')?.textContent.includes('Fill in CLIENT_ID first'));
    type(card.querySelector('textarea.value'), 'app-7');
    card.querySelector('form').requestSubmit();
    expect((await box()).innerText.includes('Say yes on the page that’s open in your browser'), 'It waits for the person');
    await closed();
    await until('the card to go', () => !document.querySelector('article'));
    const signedIn = (await invoke('view')).vaults[0].entries.filter(({ name }) => name === 'Music');
    expect(signedIn.length === 1 && signedIn[0].isSignedIn && signedIn[0].renews && !JSON.stringify(signedIn).includes('signed-in-token'), `There’s one entry with the tokens, and the window isn’t given them: ${JSON.stringify(signedIn)}`);
    // By hand, for a service that the app knows
    await press('New entry');
    form = await box();
    type(form.querySelector('input.big'), 'Spotify');
    await press('Sign in with the browser', form);
    const goes = () => labeled('Where it can go', form).querySelector('textarea').value;
    expect(goes() === 'api.spotify.com' && form.innerText.includes('http://127.0.0.1:25858/callback'), 'It knows the service by its name');
    type(form.querySelector('[aria-label=Service]'), 'Google');
    expect(goes() === '*.googleapis.com' && form.innerText.includes('Desktop app'), 'It says how each one is');
    const ofGoogle = new DataTransfer();
    ofGoogle.items.add(new File(['{"installed": {"client_id": "app-8", "client_secret": "made-up-secret-of-the-app"}}'], 'client_secret_8.json'));
    form.dispatchEvent(new DragEvent('drop', { dataTransfer: ofGoogle, bubbles: true, cancelable: true }));
    await until('what Google’s file says', () => [...form.querySelectorAll('.line')].map((line) => line.read()).some(({ name, value }) => name === 'CLIENT_ID' && value === 'app-8'));
    await press('Save', form);
    await closed();
    await title('Spotify');
    expect(text().includes('Agents can’t use it until you sign in.') && document.querySelector('.chip.warn')?.textContent === 'You’re not signed in', 'It says what’s missing');
    await press('Sign in…');
    await press('Cancel', await box());
    await closed();
    await button('Sign in…');
    expect(!document.querySelector('.toast')?.textContent.includes('cancelled'), 'Nobody has to hear that they cancelled it');
    const byHand = (await invoke('view')).vaults[0].entries.find(({ name }) => name === 'Spotify');
    for (const command of ['delete_entry', 'forget_entry']) await invoke(command, { vault: (await invoke('view')).vaults[0].id, entry: byHand.id });
    await log('ok   The person signs in with the browser');

    // One by one, in the notice of a Mac. It's another page, so a script of its own uses it.
    if ((await invoke('view')).platform === 'macos') {
      await log('ONE BY ONE');
      await until('both requests', () => document.querySelector('#go-requests')?.textContent.includes('2 requests'));
      const inNotice = (action) => invoke('test_in_notice', { script: `(async () => {
        const log = (text) => window.__TAURI__.core.invoke('test_log', { text });
        const find = async (what) => {
          for (let turn = 0; turn < 200; turn += 1) {
            const found = document.querySelector(what);
            if (found && !found.disabled) return found;
            await new Promise((resolve) => setTimeout(resolve, 50));
          }
          throw new Error('the notice has no ' + what + '. It says: ' + document.body.innerText);
        };
        try { ${action} } catch (error) { log('FAIL ' + error.message); }
      })()` });
      await inNotice(`
        (await find('[aria-label="Allow Echo"]')).click();
        await find('.answered');
        if (!document.querySelector('.answered').innerText.includes('Allowed once')) throw new Error('it doesn’t say how it went');
        (await find('[aria-label="Refuse Weekly"]')).click();
        await find('[data-page=said]');
        await log('ok   Each request is answered on its own in the notice');`);
      await until('nothing waiting', () => !document.querySelector('#go-requests'));
    }

    // Access
    (await until('the entry in the list', () => [...document.querySelectorAll('.row-entry')].find((item) => item.textContent.includes('Echo')))).click();
    await title('Echo');
    expect(document.querySelectorAll('.matrix thead th').length === 3, '“Always” left an exception for that agent');
    const chosen = (label) => until(`“${label}” to be chosen`, () => document.querySelector('main .choices [aria-pressed=true]')?.textContent === label);
    await press('No access', document.querySelector('main .choices'));
    await chosen('No access');
    await press('Same as vault', document.querySelector('main .choices'));
    await chosen('Same as vault');
    await press('Ask again: GET http://localhost:PORT/first', document.querySelector('.rules.only'));
    await until('it to go', () => !document.querySelector('.rules.only'));
    await log('ok   Access changes with one click');

    // With care
    await press('New entry');
    form = await box();
    type(form.querySelector('input.big'), 'Mercury');
    type(form.querySelector('.line .value'), 'a-made-up-token');
    type(form.querySelector('.line .name'), 'TOKEN');
    await press('Save', form);
    await closed();
    await title('Mercury');
    const care = () => labeled('Handle with care').querySelector('input');
    const running = () => document.querySelector('.matrix select[id$="-run"]');
    const [bank, mercury] = await invoke('view').then(({ vaults: [vault] }) => [vault.id, vault.entries.find(({ name }) => name === 'Mercury').id]);
    expect(care().checked, 'What moves money is handled with care from the start');
    await press('No limits', document.querySelector('main .choices'));
    await chosen('No limits');
    expect(running().value === 'ask' && ![...running().options].some(({ value }) => value === 'always'), 'Commands go on asking');
    expect(document.querySelector('.matrix select[id$="-fetch"]').value === 'always', 'Reading doesn’t');
    care().click();
    await until('commands to be allowed', () => !care().checked && running().value === 'always');
    // As if it was there before the app could tell.
    await invoke('save_entry', { vault: bank, entry: { ...(await invoke('reveal', { vault: bank, entry: mercury })), careful: null } });
    document.querySelector('#go-suggestions').click();
    await press('Handle with care', await until('the suggestion', () => [...document.querySelectorAll('.suggestion')].find((item) => item.textContent.includes('Handle Mercury with care?'))));
    await until('it to go', () => !text().includes('Handle Mercury with care?'));
    expect((await invoke('view')).vaults[0].entries.find(({ id }) => id === mercury).careful === true, 'It’s handled with care now');
    await invoke('delete_entry', { vault: bank, entry: mercury });
    document.querySelector('#go-all').click();
    (await until('the entry in the list', () => [...document.querySelectorAll('.row-entry')].find((item) => item.textContent.includes('Echo')))).click();
    await title('Echo');
    await log('ok   What moves money goes on asking');

    // Everything else about an entry
    await press('Edit');
    form = await box();
    const picture = new File([Uint8Array.from(atob(QR), (letter) => letter.charCodeAt(0))], 'code.png', { type: 'image/png' });
    const dropped = new DataTransfer();
    dropped.items.add(picture);
    form.dispatchEvent(new DragEvent('drop', { dataTransfer: dropped, bubbles: true, cancelable: true }));
    await until('the line of the code', () => [...form.querySelectorAll('.line .name')].some((input) => input.value === 'SHOP_CODE'));
    await press('Scopes', form);
    type(form.querySelector('.scope-editor tbody input'), 'Customers');
    form.querySelector('.scope-editor input[type=checkbox]').click();
    await press('Expiry', form);
    const soon = new Date(Date.now() + 2 * 864e5);
    form.querySelector('input[type=date]').valueAsDate = soon;
    await press('How to check it', form);
    type(form.querySelector('.request input'), 'http://localhost:PORT/check?key={{API_KEY}}');
    await press('Save', form);
    await closed();
    const code = await until('the current code', () => /\d{3} \d{3}/.exec(document.querySelector('.code')?.textContent)?.[0]);
    expect(document.querySelector('.scopes tbody .yes'), 'The scopes are there');
    expect(document.querySelector('.chip.warn')?.textContent.includes('Expires'), 'It warns that it expires soon');
    await press('Check');
    await until('the result of the check', () => document.querySelector('.chip.good')?.textContent.includes('Works'));
    const { vaults: [{ entries }] } = await invoke('view');
    expect(!JSON.stringify(entries).includes('GEZDGNBV') && !JSON.stringify(entries).includes(SECRET), 'The window isn’t given values it doesn’t show');
    await log(`ok   A code is read from its picture (${code.length} characters), and scopes, expiry and a check are saved`);

    // A key for Git, a certificate and rules
    await press('New entry');
    form = await box();
    type(form.querySelector('input.big'), 'Shop key');
    await press('New SSH key', form);
    await until('the key', () => form.querySelector('.line textarea')?.value.includes('PRIVATE KEY'));
    const kind = form.querySelector('.line select');
    type(kind, 'file');
    expect(!form.querySelector('.line .file-box').hidden && form.querySelector('.line textarea').hidden, 'A line changes with its kind');
    type(kind, 'secret');
    const certificate = new DataTransfer();
    certificate.items.add(new File([CERTIFICATE], 'shop.pem'));
    form.dispatchEvent(new DragEvent('drop', { dataTransfer: certificate, bubbles: true, cancelable: true }));
    await until('the certificate', () => form.querySelectorAll('.line').length === 2 && form.querySelector('.file-box:not([hidden]) .file-name')?.textContent === 'shop.pem');
    // There's nothing there, and it takes no time to know it.
    type(labeled('Where it can go', form).querySelector('textarea'), 'git.localhost:1');
    await press('Rules by address', form);
    type(form.querySelector('.path-rule'), '/v1/*');
    await press('Limit per day', form);
    await press('Code for its SSH key', form);
    type(form.querySelector('[placeholder="github.com/owner"]'), 'git.localhost:1/acme');
    await press('Name and email of its commits', form);
    const author = [...form.querySelectorAll('fieldset .line')].slice(2);
    expect(author.map((line) => line.read().name).join() === 'GIT_NAME,GIT_EMAIL', 'It has lines for who its commits are from');
    type(author[1].querySelector('.name').nextElementSibling, 'me@acme.example');
    await press('Save', form);
    await closed();
    await title('Shop key');
    expect(/ssh-ed25519 \S+ Shop key/.test(text()), 'Its public key is there');
    expect(text().includes('Test Certificate, until') && document.querySelector('.chip')?.textContent.includes('2126'), 'It knows whose certificate it is, and until when');
    expect(text().includes('Any /v1/*') && text().includes('After 100 uses in 24 hours'), 'The rules are there');
    expect([...document.querySelectorAll('.matrix th')].some((item) => item.textContent.startsWith('Push code')), 'It has the permissions for Git');
    expect(!JSON.stringify(await invoke('view')).includes('PRIVATE KEY'), 'The window isn’t given the private key');
    await press('Turn it on');
    await until('it to be on', () => !document.querySelector('main .banner'));
    await log('GIT');
    await until('the end of that', () => document.querySelector('#go-requests'), 30);
    await invoke('answer', { request: (await invoke('view')).requests[0].id, answer: { allow: false } });
    await invoke('set_settings', { settings: { ...(await invoke('view')).settings, ssh: false } });
    await log('ok   A key for Git, a certificate and rules are saved');

    // The next one is made in the app too
    const publicHalf = (where) => where.textContent.match(/ssh-ed25519 \S+/)[0];
    const before = publicHalf(document.querySelector('main'));
    await press('More', document.querySelector('main'));
    await press('Change the key…');
    form = await box();
    await press('Make it here', form);
    await until('its public half', () => /ssh-ed25519 \S+ Shop key/.test(form.textContent));
    const next = publicHalf(form);
    expect(next !== before && !form.innerHTML.includes('PRIVATE KEY'), 'It’s another one, and only its public half is there');
    await press('Check and save', form);
    await until('the new key', () => document.querySelector('dialog[open] h2')?.textContent === 'Shop key has a new key', 30);
    await press('Done', await box());
    await closed();
    await until('the page to have it', () => publicHalf(document.querySelector('main')) === next);
    await invoke('dismiss', { id: (await invoke('view')).suggestions.find(({ kind }) => kind === 'revoke').id });
    await log('ok   An SSH key is made in the app and takes the place of the old one');

    // Which key is for some code. Only SSH can make the app ask, so this one is made up.
    const { requestList } = await import('./requests.js');
    const possible = (name, account) => ({ vault: 'v', vaultName: 'Personal', entry: name, name, icon: {}, account });
    card = requestList({ requests: [{
      id: 'made-up', kind: 'key', agent: 'Codex', trust: 'verified', file: '', code: 'github.com/acme/app', owner: 'github.com/acme',
      action: 'Get code from acme/app.git\nat github.com', directory: null, keys: [possible('Me', 'me'), possible('Work', '')],
    }] });
    document.body.append(card);
    expect(['Which key is for acme/app?', 'Works as me', 'Get code from', 'Otherwise, for everything of acme.'].every((part) => card.innerText.includes(part)), 'It says what it’s for');
    await until('the keys', () => getComputedStyle(card.querySelector('.keys button')).pointerEvents !== 'none');
    card.querySelectorAll('.keys button')[1].click();
    await until('the app to miss that request', () => document.querySelector('.toast')?.textContent.includes('already'));
    requestList({ requests: [] });
    card.remove();
    await log('ok   The person chooses which key is for some code');

    for (const command of ['delete_entry', 'forget_entry']) await invoke(command, { vault: (await invoke('view')).vaults[0].id, entry: signedIn[0].id });

    // Credentials in plain text
    document.querySelector('#go-find').click();
    await button('Search this computer');
    const found = await invoke('find_credentials', { folder: 'FOLDER' });
    expect(found.outcomes.map(({ fields }) => fields.join()).toSorted().join() === 'ECHO_TOKEN,SESSION_SECRET', `It finds what’s in a .env and what an MCP server has: ${JSON.stringify(found)}`);
    expect(!JSON.stringify(found).includes('left-in-plain-text'), 'The window doesn’t get the value');
    const added = await invoke('save_found', { vault: (await invoke('view')).vaults[0].id, chosen: [0, 1] });
    expect(added.every(({ saved }) => saved.startsWith('Personal/')), `They’re saved: ${JSON.stringify(added)}`);
    await log('ok   Credentials in plain text are found and saved');

    // The leak guard
    await invoke('look_in_folder', { folder: 'FOLDER' });
    document.querySelector('#go-guard').click();
    await until('the files with a key', () => text().includes('SESSION_SECRET') && text().includes('ECHO_TOKEN'));
    expect(!text().includes('left-in-plain-text'), 'The page has no values');
    await press('Move to the vault');
    await until('one file to have links', () => text().includes('1 file has links'));
    await press('Move to the vault');
    await until('the other one to have them', () => text().includes('2 files have links'));
    expect(!document.querySelector('#go-guard .count'), 'There’s nothing left to do');
    await log('ok   A .env and the settings of an agent get links instead of their keys');

    // A new key
    document.querySelector('#go-all').click();
    (await until('the entry in the list', () => [...document.querySelectorAll('.row-entry')].find((item) => item.textContent.includes('Echo')))).click();
    await title('Echo');
    await press('More', document.querySelector('main'));
    await press('Change the key…');
    form = await box();
    type(form.querySelector('textarea'), NEW_SECRET);
    await press('Check and save', form);
    await until('the new key', () => document.querySelector('dialog[open] h2')?.textContent === 'Echo has a new key');
    expect(text().includes('The new key works'), 'It was checked first');
    await until('whoever has the old one', () => text().includes('No file on this computer has the old one'));
    await press('Done', await box());
    await closed();
    document.querySelector('#go-suggestions').click();
    const suggestion = (words) => until(`the suggestion “${words}”`, () => [...document.querySelectorAll('.suggestion')].find((item) => item.textContent.includes(words)));
    const gone = (words) => until(`“${words}” to go`, () => ![...document.querySelectorAll('.suggestion')].some((item) => item.textContent.includes(words)));
    await press('It’s revoked', await suggestion('Revoke the old key of Echo'));
    await gone('Revoke the old key');
    await log('ok   A key is changed, and there’s a reminder to revoke the old one');

    // The rescue sheet
    await press('Make it…', await suggestion('Print a rescue sheet'));
    form = await box();
    const rescueCode = form.querySelector('.rescue').textContent;
    expect(/^[0-9A-Z]{5}(-[0-9A-Z]{5}){4}$/.test(rescueCode), 'The code has five groups');
    expect(getComputedStyle(document.querySelector('.paper')).display === 'none', 'The page to print isn’t on screen');
    await press('Done', form);
    await closed();
    expect(!document.querySelector('.paper'), 'It’s gone with the dialog');

    // A second vault with its own password
    await press('Add a vault');
    await press('New vault…');
    form = await box();
    type(labeled('Name', form).querySelector('input'), 'Client');
    const own = form.querySelectorAll('input[type=password]');
    type(own[0], OWN);
    type(own[1], OWN);
    form.querySelector('input[type=checkbox]').click();
    await press('Create', form);
    await closed();
    await title('Client');

    // Entries go there and back, and what's deleted waits
    const vaultNamed = async (name) => (await invoke('view')).vaults.find((vault) => vault.name === name);
    const [personal, clientVault] = [(await vaultNamed('Personal')).id, (await vaultNamed('Client')).id];
    const open = async (vault, name) => {
      document.querySelector(`#go-${vault}`).click();
      (await until(`“${name}” in the list`, () => [...document.querySelectorAll('.row-entry')].find((item) => item.textContent.includes(name)))).click();
      await title(name);
    };
    const inVault = async (vault) => (await vaultNamed(vault)).entries.map(({ name }) => name);
    await open(personal, 'Shop key');
    await press('Edit');
    form = await box();
    expect(labeled('Description', form) && form.querySelector('.known:not([hidden])') === null, 'It says nothing until the vault is another');
    type(form.querySelector('[aria-label=Vault]'), clientVault);
    expect(form.innerText.includes('Agents can do the same as before with it'), 'It says what happens');
    await press('Save', form);
    await closed();
    await until('its page to be in the other vault', () => document.querySelector('main .title .link')?.textContent === 'Client' && document.querySelector(`#go-${clientVault}`).getAttribute('aria-current') === 'page');
    expect(text().includes('Any /v1/*') && (await inVault('Client')).join() === 'Shop key', 'It has everything it had');
    document.querySelector(`#go-${clientVault}`).click();
    await title('Client');
    const tidyUp = async (what, label) => {
      await press('More', document.querySelector('main'));
      await press('Move or delete several…');
      form = await box();
      type(form.querySelector('select'), what);
      form.querySelector('.pick input').click();
      await press(label, form);
      await closed();
    };
    await tidyUp(personal, 'Move');
    await until('it to be back', () => document.querySelector(`#go-${clientVault} .count`).textContent === '0');
    await open(personal, 'Weekly');
    await press('More', document.querySelector('main'));
    await press('Delete…');
    form = await box();
    expect(form.innerText.includes('You can put it back for 30 days'), 'It says it can come back');
    await press('Delete', form);
    await closed();
    document.querySelector(`#go-${personal}`).click();
    await title('Personal');
    const waiting = () => [...document.querySelectorAll('main section')].find((item) => item.textContent.startsWith('Deleted in the last 30 days'));
    expect(!(await inVault('Personal')).includes('Weekly') && (await until('what was deleted', waiting)).textContent.includes('Weekly'), 'It waits there');
    expect(!JSON.stringify((await vaultNamed('Personal')).trash).includes('filled-in-secret'), 'The window isn’t given its values');
    await press('Put back', [...waiting().querySelectorAll('.setting')].find((item) => item.textContent.includes('Weekly')));
    await until('it to be back', () => !waiting()?.textContent.includes('Weekly'));
    expect((await inVault('Personal')).includes('Weekly'), 'It’s back');
    await press('Delete “Mercury” for good…');
    await press('Delete for good', await box());
    await closed();
    await until('nothing to put back', () => !waiting());

    // Something that the project doesn't need. Nobody is waiting for these, so they're made up.
    card = requestList({ requests: [{ id: 'elsewhere', kind: 'access', agent: 'Codex', trust: 'verified', file: '', vault: personal, vaultName: 'Personal', entry: 'bank', entryName: 'Bank', icon: {},
      capabilities: ['run'], action: 'pay', directory: null, newHost: null, allowed: 0, isOnce: false, same: 'pay', used: null, isCareful: false, outside: '/code/shop' }] });
    document.body.append(card);
    expect(card.innerText.includes('The project in /code/shop doesn’t say it needs this one'), 'It says where it’s from');
    expect([...card.querySelector('select').options].map(({ value }) => value).join() === 'once,hour,session,same', 'It can’t be for good');
    requestList({ requests: [] });
    card.remove();

    // An agent that wants to log in to a website, in its browser.
    card = requestList({ requests: [{ id: 'site', kind: 'access', agent: 'Codex', trust: 'verified', file: '', vault: personal, vaultName: 'Personal', entry: 'shop', entryName: 'Shop', icon: {},
      capabilities: ['run'], action: 'Log in to shop.example.com in its browser', directory: null, newHost: null, allowed: 0, isOnce: false, same: 'Log in to shop.example.com in its browser', used: null, isCareful: false, outside: null, site: 'shop.example.com' }] });
    document.body.append(card);
    expect(card.innerText.includes('the agent isn’t told them') && !card.innerText.includes('The command receives'), 'It says what logging in means');
    expect([...card.querySelector('select').options].some(({ text }) => text === 'Always, but only this website'), 'It can be only for that website');
    requestList({ requests: [] });
    card.remove();

    // The plan of an agent.
    const planned = (action, entryName, to) => ({ action, vault: personal, vaultName: 'Personal', entry: entryName, entryName, icon: {}, to, toName: to });
    card = requestList({ requests: [{ id: 'a-plan', kind: 'organize', agent: 'Codex', trust: 'verified', file: '',
      steps: [planned('rename', 'key1', 'Stripe test'), planned('move', 'key1', 'Client'), planned('rename', 'Other', 'Another'), planned('delete', 'Old', '')] }] });
    document.body.append(card);
    expect([...card.querySelectorAll('li')].map((item) => item.innerText.replace(/\s+/g, ' ')).join() === 'O Old Delete From Personal,K key1 Move from Personal to Client · Rename to Stripe test,O Other Rename to Another', `One line for each entry: ${card.innerText}`);
    expect(['wants to tidy up 3 entries', 'can put back what’s deleted', 'about all of it at once'].every((part) => card.innerText.includes(part)), 'It says what it means');
    requestList({ requests: [] });
    card.remove();
    await log('ok   Entries move to another vault, and what’s deleted can come back');

    // Going over the vaults
    for (const name of ['Resend', 'Resend again']) {
      await invoke('save_entry', { vault: personal, entry: { name, access: { run: 'always' }, fields: [{ name: 'API_KEY', value: 're_4f9a8b7c6d5e4f3a2b1c', kind: 'secret' }] } });
    }
    document.querySelector('#go-review').click();
    await title('Review');
    // This computer goes first, because an agent of it can't start akv.
    const lacks = (start) => [...document.querySelectorAll('#computer .setting')].find((item) => item.innerText.trim().startsWith(start));
    const isFine = (words) => [...document.querySelectorAll('#computer .ticks li')].some((item) => item.textContent.includes(words));
    const LOST = 'Codex can’t start akv';
    await until('what’s wrong with this computer', () => lacks(LOST));
    expect(document.querySelector('main section').id === 'computer' && lacks(LOST).innerText.includes('/gone/akv, which isn’t there any more'), 'It says why');
    await press('Fix it', lacks(LOST));
    await until('Codex to be right', () => !lacks(LOST) && isFine('Codex is connected'));
    if ((await invoke('view')).platform !== 'windows') {
      const OFF = 'Git and SSH don’t use the keys in the vault';
      expect(lacks(OFF) && lacks('akv isn’t in the terminal'), 'There are several things to do');
      await press('Set it all up');
      await until('all of it to be right', () => !lacks(OFF) && isFine('Git and SSH use the keys in the vault') && isFine('akv works in the terminal'));
      expect(!buttons().some((item) => item.textContent === 'Set it all up'), 'There’s nothing left to do together');
      await until('it to say so', () => document.querySelector('.toast')?.textContent.startsWith('Done.'));
      expect(lacks('This computer has never been to git.localhost:1').innerText.includes('ssh -p 1 git.localhost'), 'It says how to meet a server');
      await invoke('set_settings', { settings: { ...(await invoke('view')).settings, ssh: false } });
    }
    await press('Set it…', lacks('Git doesn’t know who your commits are from'));
    const whose = await box();
    type(labeled('Name', whose).querySelector('input'), 'Ana');
    type(labeled('Email', whose).querySelector('input'), 'ana@example.com');
    await press('Save', whose);
    await closed();
    await until('Git to know it', () => isFine('Commits are from Ana <ana@example.com>'));
    await log('ok   The app says what this computer lacks, and fixes it');
    const part = (start) => [...document.querySelectorAll('main section')].find((item) => item.textContent.startsWith(start));
    const about = (start, name) => [...(part(start)?.querySelectorAll('.setting') ?? [])].find((item) => item.querySelector('.link')?.textContent === name);
    const [SAME, NOWHERE, LOOSE] = ['The same key more than once', 'Nobody has said where they go', 'Agents can do harm without asking'];
    await until('both of them', () => about(SAME, 'Resend') && about(SAME, 'Resend again')?.textContent.includes('API_KEY · not used yet'));
    expect(!text().includes('re_4f9a'), 'It says nothing about the values');
    await press('Add api.resend.com', about(NOWHERE, 'Resend'));
    await until('it to be right', () => !about(NOWHERE, 'Resend') && about(NOWHERE, 'Resend again'));
    expect(part(LOOSE).textContent.includes('Any agentRun commands'), `It says what they can do: ${part(LOOSE).textContent}`);
    await press('Handle with care', about(LOOSE, 'Resend'));
    await until('it to ask again', () => !about(LOOSE, 'Resend') && about(LOOSE, 'Resend again'));
    await press('Delete…', about(SAME, 'Resend again'));
    await press('Delete', await box());
    await closed();
    await until('only one of them', () => !part(SAME) && !text().includes('Resend again'));
    await press('Resend', part('They don’t say what they’re for'));
    await title('Resend');
    const [kept] = (await vaultNamed('Personal')).entries.filter(({ name }) => name === 'Resend');
    expect(kept.careful === true && kept.hosts.join() === 'api.resend.com', `Both changes are there: ${JSON.stringify(kept)}`);
    await invoke('delete_entry', { vault: personal, entry: kept.id });
    await log('ok   A review says what could be better, and each thing has its button');

    // Activity
    document.querySelector('#go-activity').click();
    await until('the records', () => text().includes('/first'));
    expect(!text().includes(SECRET), 'Activity has no secrets');
    await log('ok   Activity shows what happened');

    // Settings
    document.querySelector('#go-settings').click();
    await press('Data');
    await until('the limits', () => labeled('Keep at most'));
    type(labeled('Keep at most').querySelector('input'), '50');
    await pause(300);
    type(labeled('Keep for').querySelector('input'), '');
    await pause(300);
    let { settings } = await invoke('view');
    expect(settings.activity.records === 50 && settings.activity.days === null, `Limits are saved: ${JSON.stringify(settings)}`);
    await press('Security');
    const level = async (key) => {
      (await until(`the level ${key}`, () => document.querySelector(`#level-${key}`))).click();
      await until(`the level ${key} to be chosen`, () => document.querySelector(`#level-${key}[aria-pressed=true]`));
      return (await invoke('view')).settings;
    };
    settings = await level('none');
    expect(settings.access.see === 'always' && !settings.confirm, 'No safeguards allows everything');
    settings = await level('balanced');
    expect(settings.access.see === 'never' && settings.access.fetch === 'ask', 'Balanced asks');
    expect(settings.activity.records === 50, 'Other settings stay');
    await log('ok   Limits and security levels are saved');

    // The brake
    await invoke('set_settings', { settings: { ...settings, brake: 10 } });
    await log('TOO MUCH');
    // On Windows, each of the requests before that can take more than a second.
    (await until('the brake', () => document.querySelector('#go-requests'), 60)).click();
    card = await until('its card', () => document.querySelector('article'));
    expect(card.innerText.includes('is stopped') && card.innerText.includes('times in a minute'), 'It says why');
    await until('the buttons', () => getComputedStyle(buttons(card).find((item) => item.textContent === 'Let it go on')).pointerEvents !== 'none');
    await press('Let it go on', card);
    await until('the card to go', () => !document.querySelector('article'));
    await log('ok   An agent in a loop is stopped, and can go on');

    // Agents that can't prove who they are
    await log('WHO');
    const asked = await until('the number', () => document.querySelector('#go-requests')?.textContent.includes('2 requests') && document.querySelector('#go-requests'));
    asked.click();
    card = await until('its card', () => document.querySelector('article:has(.numbers)'));
    expect(card.innerText.includes('Is it really Gemini?') && card.innerText.includes('can’t prove who it is'), 'It says why it asks');
    const { requests } = await invoke('view');
    const { id: reader, request: { reason: number } } = requests.find(({ kind }) => kind === 'credentials');
    expect(!('right' in requests.find(({ kind }) => kind === 'number')), 'The page isn’t told which one it is');
    await invoke('answer', { request: reader, answer: { allow: false } });
    await until('the buttons', () => getComputedStyle(card.querySelector('.numbers button')).pointerEvents !== 'none');
    await press(number, card);
    // The agent may have asked again by then, so there can be another card.
    await until('the numbers to go', () => !document.querySelector('.numbers'));
    (await until('what it wants', () => document.querySelector('#go-requests'))).click();
    card = await until('its card', () => document.querySelector('article:has(pre)'));
    expect(card.innerText.includes('Gemini') && card.querySelector('.proven.told'), 'It’s confirmed, and not by its signature');
    await until('the buttons', () => getComputedStyle(buttons(card).find((item) => item.textContent === 'Allow')).pointerEvents !== 'none');
    await press('Allow', card);
    await until('the card to go', () => !document.querySelector('article'));
    await log('ok   An agent that can’t prove who it is shows a number');
    // It only gets it when it asks again.
    for (let turn = 0, used = false; !used; turn += 1) {
      expect(turn < 100, 'It never used what it was allowed');
      await pause(200);
      const [records] = await invoke('activity', { search: 'git', limit: 50 });
      used = records.some(({ agent: name, outcome }) => name === 'Gemini' && /^(Allowed|Exit)/.test(outcome));
    }

    document.querySelector('#go-settings').click();
    await press('Agents');
    const agent = (name) => [...document.querySelectorAll('.agents .setting')].find((item) => item.innerText.startsWith(name) || item.innerText.includes(`\n${name}`));
    await press('Disconnect', await until('Gemini', () => agent('Gemini')));
    await until('Gemini to be disconnected', () => !agent('Gemini')?.innerText.includes('You confirmed it'));
    await press('Add…', document.querySelector('.agents'));
    form = await box();
    const program = await until('the one that has asked', () => [...form.querySelectorAll('.program')].find((item) => item.textContent.includes('Has asked')));
    program.click();
    await until('what the app thinks of it', () => form.querySelector('.verdict.guess'));
    type(labeled('Name', form).querySelector('input'), 'My helper');
    await press('Add', form);
    await closed();
    await press('Remove My helper', await until('the new agent', () => agent('My helper')));
    await until('it to go', () => !agent('My helper'));
    await log('ok   A program is added as an agent, and removed');

    // A server whose agents can ask
    if ((await invoke('view')).platform !== 'windows') {
      await log('SHARE');
      (await until('the request', () => document.querySelector('#go-requests'))).click();
      card = await until('its card', () => document.querySelector('article'));
      expect(card.innerText.includes('wants to share your vault with me@build.example.com') && !card.querySelector('.banner'), 'It says with whom');
      await until('the buttons', () => getComputedStyle(buttons(card).find((item) => item.textContent === 'Share')).pointerEvents !== 'none');
      await press('Share', card);
      const server = () => document.querySelector('nav .item[title*="build.example.com"]');
      (await until('the server', server)).click();
      const shared = await until('where it can be stopped', () => document.querySelector('.shares .card'));
      expect(shared.innerText.includes('me@build.example.com') && shared.innerText.includes('Shared by'), `It says who opened it: ${shared.innerText}`);
      await press('Stop', shared);
      await until('it to go', () => !server());
      await log('ok   A server is let in, and can be stopped');
    }

    // A phone that answers when nobody is here
    document.querySelector('#go-settings').click();
    await press('Notifications');
    await press('Connect…');
    form = await box();
    type(form.querySelector('input'), 'TELEGRAM_BOT');
    await press('Next', form);
    const pairing = await until('the code', () => document.querySelector('dialog .pairing')?.textContent);
    expect(document.querySelector('dialog .qr path').getAttribute('d'), 'There’s a QR code');
    await log(`PHONE ${pairing}`);
    await until('the phone', () => text().includes('Ana gets what agents ask here, from @test_keys_bot'));
    type(labeled('Ask there').querySelector('select'), '0');
    while ((await invoke('view')).settings.phoneSeconds !== 0) await pause(50);
    await log('CONNECTED');
    await until('a request', () => document.querySelector('#go-requests'));
    await until('its answer', () => !document.querySelector('#go-requests'));
    await press('Disconnect…');
    await press('Disconnect', await box());
    await closed();
    await button('Connect…');
    await log('ok   A phone gets connected, and the person disconnects it');

    // Night mode
    await press('Night mode…');
    await press('Good night', await box());
    await closed();
    await until('the night', () => document.querySelector('#go-night'));
    await log('NIGHT');
    (await until('a use at night', () => document.querySelector('#go-night')?.textContent.includes('1 / 200') && document.querySelector('#go-night'))).click();
    await press('Stop it now', await box());
    await closed();
    document.querySelector('#go-suggestions').click();
    const report = await suggestion('What happened in night mode');
    expect(report.innerText.includes('Weekly') && report.innerText.includes('1 of 200'), 'There’s a summary');
    await press('OK', report);
    await until('the summary to go', () => !text().includes('What happened in night mode'));
    await log('ok   Night mode allows what it covers and leaves a summary');

    // Locking
    await press('Lock');
    await until('the locked screen', () => document.querySelector('.gate input[type=password]'));
    type(document.querySelector('.gate input'), 'not the password');
    document.querySelector('.gate form').requestSubmit();
    await until('a complaint', () => document.querySelector('.toast'));
    await press('I forgot it…');
    form = await box();
    type(form.querySelector('.code-box'), rescueCode.toLowerCase().replaceAll('-', ' '));
    form.querySelectorAll('input[type=password]').forEach((input) => type(input, FORGOTTEN));
    await press('Open', form);
    await until('the vaults', () => document.querySelector('nav'));
    await press('Lock');
    await until('the locked screen', () => document.querySelector('.gate input[type=password]'));
    type(document.querySelector('.gate input'), FORGOTTEN);
    document.querySelector('.gate form').requestSubmit();
    await until('the vaults', () => document.querySelector('nav'));
    await log('ok   The rescue sheet opens it, with a new password');
    const client = await until('the locked vault', () => document.querySelector('.count[title=Locked]')?.closest('button'));
    expect(client.textContent.includes('Client'), 'Only the other vault is locked');
    client.click();
    const unlock = await until('its password box', () => document.querySelector('main form.unlock'));
    type(unlock.querySelector('input[type=password]'), OWN);
    unlock.requestSubmit();
    await until('the vault to open', () => [...document.querySelectorAll('main .title button')].some((item) => item.textContent === 'New entry'));
    await log('ok   The main password opens its vaults, and the other one needs its own');
    await log('DONE');
  } catch (error) {
    await log(`FAIL ${error.message ?? error}`);
  }
})();
