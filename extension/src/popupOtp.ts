// "Add 2FA" in the popup's list of logins: the user has the tab's QR code
// read, or pastes the setup key (or `otpauth://` address) a site shows, and
// says which login of the site it goes to.
//
// The tab is photographed only when the user chooses to scan, only the part
// of it that shows, and with the `activeTab` permission that opening the
// popup on it gives. The picture is read here and dropped.

import { setupIn } from './qr';
import { addOtp, type LoginOffer } from './shared/client';
import { button, field, h } from './shared/dom';
import { ext } from './shared/ext';
import { loginName, setupProblem, t } from './shared/i18n';
import { likelyLogin, MAX_SETUP, NEW_LOGIN, readSetup, type Setup } from './shared/otpauth';

/** Longest username the app takes from a browser. */
const MAX_USERNAME = 256;
/** A picture larger than this either way is made smaller before it is read. */
const MAX_SIDE = 3840;

/** The 2FA setup in the QR code the tab shows. */
export async function scanTab(): Promise<Setup | null> {
  const picture = new Image();
  picture.src = await ext.tabs.captureVisibleTab({ format: 'png' });
  await picture.decode();
  const scale = Math.min(1, MAX_SIDE / Math.max(picture.naturalWidth, picture.naturalHeight));
  const canvas = document.createElement('canvas');
  canvas.width = Math.round(picture.naturalWidth * scale);
  canvas.height = Math.round(picture.naturalHeight * scale);
  const context = canvas.getContext('2d', { willReadFrequently: true });
  if (!context) return null;
  context.drawImage(picture, 0, 0, canvas.width, canvas.height);
  return setupIn(context.getImageData(0, 0, canvas.width, canvas.height));
}

export interface OtpForm {
  node: HTMLElement;
  /** Puts focus where the user starts. */
  focus: () => void;
}

/**
 * The form that adds 2FA to one of `logins`, those of `origin`'s site.
 * `onSaved` gets the login it went to and whether it was there already;
 * `onCancel` closes the form.
 */
export function otpForm(
  origin: string,
  logins: LoginOffer[],
  onSaved: (entryId: string, kept: boolean) => void,
  onCancel: () => void,
): OtpForm {
  /** Read from a QR code: used as long as the key's field says nothing else. */
  let scanned: Setup | null = null;

  const scan = button(t('scanQr'), () => void read());
  scan.classList.add('wide');
  const found = h('p', { className: 'found', role: 'status' });
  const key = field(
    t('setupKey'),
    h('input', {
      type: 'text',
      autocomplete: 'off',
      autocapitalize: 'off',
      spellcheck: 'false',
      maxlength: String(MAX_SETUP),
    }),
    t('setupKeyHint'),
  );
  const to = field(
    t('setupTo'),
    h(
      'select',
      {},
      // Shown until the user, or what is scanned or pasted, tells which.
      h('option', { value: '', disabled: '', hidden: '' }, t('chooseLogin')),
      ...logins.map((login) =>
        h(
          'option',
          { value: login.id },
          login.otp ? t('has2fa', { title: loginName(login) }) : loginName(login),
        ),
      ),
      h('option', { value: NEW_LOGIN }, t('newLogin')),
    ),
  );
  const username = field(
    t('usernameField'),
    h('input', {
      type: 'text',
      autocomplete: 'off',
      spellcheck: 'false',
      maxlength: String(MAX_USERNAME),
    }),
  );
  const problem = h('p', { className: 'problem', role: 'alert' });
  const save = h('button', { type: 'submit', className: 'btn primary' }, t('save'));
  const actions = h(
    'div',
    { className: 'edit-actions' },
    h('span', { className: 'spacer' }),
    button(t('cancel'), onCancel),
    save,
  );
  const form = h(
    'form',
    { className: 'login-edit otp-form', 'aria-labelledby': 'add-2fa-title' },
    h('h3', { id: 'add-2fa-title', className: 'form-title' }, t('add2fa')),
    scan,
    found,
    key.box,
    to.box,
    username.box,
    problem,
    actions,
  );

  /** Whether the user chose the login themselves: a scan doesn't change it then. */
  let choseLogin = false;
  /** Whether the username is one the user typed: it isn't changed then either. */
  let typedUsername = false;
  const showUsername = () => {
    username.box.hidden = to.input.value !== NEW_LOGIN;
  };
  /**
   * Chooses the login `account` most likely is, none if nothing tells which,
   * and names a new one so: also after another, whose name it would keep.
   */
  const suggest = (account: string) => {
    if (!typedUsername) username.input.value = account;
    if (!choseLogin) to.input.value = likelyLogin(logins, account) ?? '';
    showUsername();
  };
  suggest('');
  to.input.addEventListener('change', () => {
    choseLogin = true;
    problem.textContent = '';
    showUsername();
  });
  username.input.addEventListener('input', () => {
    typedUsername = username.input.value !== '';
  });
  key.input.addEventListener('input', () => {
    problem.textContent = '';
    key.input.removeAttribute('aria-invalid');
    if (!key.input.value.trim()) return;
    scanned = null;
    found.textContent = '';
    const typed = readSetup(key.input.value);
    if (typed) suggest(typed.account);
  });

  const busy = (on: boolean) => {
    for (const control of form.querySelectorAll<HTMLButtonElement | HTMLInputElement>(
      'button, input, select',
    )) {
      control.disabled = on;
    }
    form.setAttribute('aria-busy', String(on));
  };

  const read = async () => {
    problem.textContent = '';
    found.textContent = '';
    scanned = null;
    key.box.hidden = false;
    busy(true);
    const setup = await scanTab().catch(() => null);
    busy(false);
    if (!setup) {
      problem.textContent = t('qrNone');
      scan.focus();
      return;
    }
    scanned = setup;
    // The key was read: asking for it too would only confuse.
    key.input.value = '';
    key.input.removeAttribute('aria-invalid');
    key.box.hidden = true;
    const name = [setup.issuer, setup.account].filter(Boolean).join(', ');
    found.textContent = t('qrFound', { name: name || t('code') });
    suggest(setup.account);
    (to.input.value ? save : to.input).focus();
  };

  const submit = async (replace: boolean) => {
    const setup = key.input.value.trim() ? readSetup(key.input.value) : scanned;
    if (!setup) {
      problem.textContent = t('badKey');
      key.input.setAttribute('aria-invalid', 'true');
      key.input.focus();
      return;
    }
    const target = to.input.value;
    if (!target) {
      problem.textContent = t('setupChoose');
      to.input.focus();
      return;
    }
    problem.textContent = '';
    busy(true);
    const result = await addOtp(origin, {
      otp: setup.otp,
      ...(target === NEW_LOGIN ? { username: username.input.value.trim() } : { entryId: target }),
      replace,
    });
    busy(false);
    if (!result.ok) {
      problem.textContent = t(setupProblem(result.problem));
      save.focus();
    } else if (result.value.status === 'exists') {
      askReplace(target);
    } else {
      onSaved(result.value.entryId, result.value.status === 'kept');
    }
  };

  /** The login has another secret: asks before it is replaced. */
  const askReplace = (target: string) => {
    const login = logins.find(({ id }) => id === target);
    const question = h(
      'p',
      { id: 'replace-2fa', className: 'confirm-text' },
      t('setupReplaceText', { login: login ? loginName(login) : t('newLogin') }),
    );
    const back = () => {
      box.replaceWith(form);
      save.focus();
    };
    const keep = button(t('cancel'), back);
    const replace = button(
      t('replace'),
      () => {
        back();
        void submit(true);
      },
      'primary',
    );
    const box = h(
      'div',
      {
        className: 'login-edit',
        role: 'alertdialog',
        'aria-modal': 'false',
        'aria-labelledby': 'replace-2fa-title',
        'aria-describedby': question.id,
      },
      h('h3', { id: 'replace-2fa-title', className: 'form-title' }, t('setupReplaceTitle')),
      question,
      h('div', { className: 'edit-actions' }, h('span', { className: 'spacer' }), keep, replace),
    );
    box.addEventListener('keydown', (event) => {
      if (event.key !== 'Escape') return;
      event.preventDefault();
      back();
    });
    form.replaceWith(box);
    // The safe choice has focus: Enter keeps the old one.
    keep.focus();
  };

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    void submit(false);
  });
  form.addEventListener('keydown', (event) => {
    if (event.key !== 'Escape') return;
    event.preventDefault();
    onCancel();
  });
  return { node: form, focus: () => scan.focus() };
}
