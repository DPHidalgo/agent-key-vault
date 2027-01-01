// What the app does in a login page. It runs in a world of its own that the scripts of the page can't reach, and nothing
// it returns is a value of the vault.
function inPage(step, { origin, values = {}, digits = 0, spots = [] }) {
  // The page may have gone somewhere else since the app looked.
  if (self.origin !== origin) return { isGone: true };
  /** The fields that have been filled in, with what each one asked for. */
  const given = (self.given ??= new Map());

  /** Also what's in the components of the page, which keep their fields apart. */
  const inside = (root) => [...root.querySelectorAll('*')].flatMap((e) => (e.shadowRoot ? [e, ...inside(e.shadowRoot)] : [e]));
  const all = inside(document);
  // Some pages have fields that nobody sees, to catch programs that fill in everything.
  const isVisible = (e) => {
    const { width, height, right, bottom } = e.getBoundingClientRect();
    return width > 1 && height > 1 && right + scrollX > 0 && bottom + scrollY > 0 && e.checkVisibility({ checkVisibilityCSS: true });
  };

  const said = (...texts) => texts.filter(Boolean).join(' ').toLowerCase();
  const isHinted = (e, ...hints) => said(e.getAttribute('autocomplete')).split(/\s+/).some((hint) => hints.includes(hint));
  const about = (e) => said(e.name, e.id, e.placeholder, e.getAttribute('aria-label'), ...[...(e.labels ?? [])].map(({ textContent }) => textContent));
  const label = (button) => said(button.innerText || button.value || button.getAttribute('aria-label')).replace(/[^\p{L}\p{N}\s-]/gu, '').trim();
  const isButton = (e) => e.matches('button, input[type=submit], input[type=image], input[type=button], [role=button], a[href="#"], a[href^="javascript:"], a:not([href])');
  const aboutForm = (form) => (form ? said(...['id', 'name', 'class', 'action', 'aria-label'].map((name) => form.getAttribute(name)), ...all.filter((e) => e.form === form && isButton(e)).map(label)) : '');

  const LOGIN = /log.?[io]n|sign.?[io]n|auth|sso|identif|session|entrar|acced|acces|inici|sesi[oó]n|conne[cx]|anmeld|einlogg|inlogg|logga/;
  const SIGN_UP = /sign.?up|regist|creat|join|subscri|newsletter|crear|\balta\b|suscri|bolet|inscri/;
  const isForNew = (form) => SIGN_UP.test(aboutForm(form)) && !LOGIN.test(aboutForm(form));

  const fields = all.filter((e) => e instanceof HTMLInputElement && !e.disabled && isVisible(e));
  const texts = fields.filter((e) => ['text', 'email', 'tel', 'number'].includes(e.type) && !e.readOnly && !/search|buscar/.test(about(e)));
  const isCode = (e) => isHinted(e, 'one-time-code') || (/one.?time|otp|2fa|mfa|two.?(factor|step)|verif|authenticat|passcode|c[oó]digo|code|token/.test(about(e))
    // Codes for other things, or that come in a message.
    && !/promo|coupon|cup[oó]n|discount|descuento|gift|zip|post|country|area|refer|invit|cvc|cvv|card|mail|sms|phone|tel[eé]fono/.test(about(e)));
  const isUser = (e) => e.type === 'email' || isHinted(e, 'username', 'email', 'webauthn') || /user|mail|log.?in|account|phone|usuario|correo|cuenta|tel[eé]fono|identif|benutzer|konto|utilis|compte|utente|\b(id|dni|nif)\b/.test(about(e));

  const passwords = fields.filter((e) => e.type === 'password' && !isHinted(e, 'one-time-code'));
  // With two in the same form, it's to sign up or to change it.
  const known = passwords.filter((e) => !isHinted(e, 'new-password') && passwords.filter(({ form }) => form === e.form).length === 1);
  const password = known.find((e) => isHinted(e, 'current-password')) ?? known.find((e) => !isForNew(e.form));

  const names = texts.filter((e) => !isCode(e));
  const before = password && names.filter((e) => e.form === password.form && all.indexOf(e) < all.indexOf(password));
  // On its own it could be for anything, such as a newsletter or a new account.
  const page = said(location.hostname, location.pathname, document.title);
  const isFirstStep = (e) => isUser(e) && !isForNew(e.form) && !passwords.some(({ form }) => form === e.form)
    && (isHinted(e, 'username', 'webauthn') || LOGIN.test(aboutForm(e.form)) || LOGIN.test(page) || /account/.test(page));
  const user = password ? (before.findLast(isUser) ?? before.at(-1)) : names.find(isFirstStep);

  // Some pages have a box for each digit.
  const boxes = texts.filter((e) => e.maxLength === 1);
  const code = digits && boxes.length === digits ? boxes : [...texts, ...fields.filter((e) => e.type === 'password')].filter(isCode).slice(0, 1);
  const parts = { user: [user].filter(Boolean), password: [password].filter(Boolean), code };

  /** Like someone who types it: pages listen to these. */
  const type = (e, value) => {
    const tell = (Kind, name, more) => e.dispatchEvent(new Kind(name, { bubbles: true, composed: true, ...more }));
    e.focus();
    tell(KeyboardEvent, 'keydown');
    e.value = value;
    tell(InputEvent, 'input', { inputType: 'insertText' });
    tell(KeyboardEvent, 'keyup');
    tell(Event, 'change');
  };

  const steps = {
    look: () => ({
      asks: Object.keys(parts).filter((part) => parts[part].some((e) => given.get(e) !== part || !e.value)),
      left: [...new Set([...given].filter(([e]) => e.isConnected && e.value && isVisible(e)).map(([, part]) => part))],
      isReady: document.readyState === 'complete',
      isGoing: Boolean(self.isGoing),
      isFront: document.visibilityState === 'visible',
    }),

    fill() {
      // Some pages go on by themselves after the last digit, and pressing the button would send it twice.
      if (self.isSent === undefined) {
        addEventListener('submit', () => (self.isSent = true), true);
        self.navigation?.addEventListener('navigate', ({ destination }) => (self.isSent = self.isGoing = !destination.sameDocument));
      }
      self.isSent = self.isGoing = false;
      const done = Object.keys(parts).filter((part) => parts[part].length && values[part]?.length);
      for (const part of done) {
        let value = values[part];
        if (part === 'user') {
          const isMail = user.type === 'email' || isHinted(user, 'email') || /mail|correo/.test(about(user));
          value = value.find((name) => name.includes('@') === isMail) ?? value[0];
        }
        parts[part].forEach((e, index) => {
          type(e, parts[part].length > 1 ? value[index] : value);
          given.set(e, part);
        });
      }
      return { done };
    },

    /** Where the agent says. Nothing goes in if one of the places isn't there. */
    place() {
      const places = spots.map(({ selector }) => all.find((e) => e instanceof HTMLInputElement && e.matches(selector)));
      const missing = places.findIndex((e) => !e);
      if (missing >= 0) return { missing };
      places.forEach((e, index) => {
        type(e, spots[index].value);
        given.set(e, 'spot');
      });
      return { done: [] };
    },

    /** Presses the button that goes on, or says that only Enter can do it. */
    press() {
      const GO = /^((log|sign) ?[io]n( to .+| securely| now)?|continue( with (e-?mail|password))?|next|submit|verify|confirm|enter|ok|go|entrar|inici(ar|a) sesi[oó]n|acceder|continuar|siguiente|verificar|confirmar|enviar|aceptar|connexion|se connecter|suivant|continuer|v[eé]rifier|valider|anmelden|einloggen|weiter|best[aä]tigen|accedi|entra|avanti|continua|verifica|conferma|avan[cç]ar|seguinte|pr[oó]ximo|inloggen|aanmelden|volgende|doorgaan|logga in|n[aä]sta|zaloguj( si[eę])?|dalej)$/;
      const field = [...given.keys()].findLast((e) => e.isConnected && isVisible(e));
      if (!field || self.isSent) return { isPressed: true };
      const buttons = all.filter((e) => isButton(e) && isVisible(e));
      const own = field.form ? buttons.filter((e) => e.form === field.form && ['submit', 'image'].includes(e.type)) : [];
      let button = own.find((e) => GO.test(label(e))) ?? own.find((e) => all.indexOf(e) > all.indexOf(field)) ?? own[0];
      // Without a form, the closest one that says so.
      for (let around = field; around && !button; around = around.parentElement ?? around.getRootNode().host) {
        const near = around === field ? [] : inside(around);
        button = buttons.find((e) => near.includes(e) && GO.test(label(e)));
      }
      if (button && (button.disabled || button.getAttribute('aria-disabled') === 'true')) return { isOff: true };
      if (button) button.click();
      else field.focus();
      return { isPressed: Boolean(button) };
    },

    /** Whoever controls the browser can read what stays in a field. */
    clear() {
      for (const [e, part] of given) if (part !== 'user' && e.isConnected && e.value) type(e, '');
      return {};
    },
  };
  return steps[step]();
}
