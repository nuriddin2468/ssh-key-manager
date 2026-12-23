// The popup's list of the logins saved for the tab's site, where the user
// changes a login's username or password, or moves it to the vault's
// recycle bin. The site is the tab's origin as the browser reports it
// (`activeTab`), never what the page says; the app checks each change
// against it too, so a login of another site can't be touched from here.
//
// A new password replaces the saved one only if the user typed one: the
// field starts empty. The app keeps the old version in the entry's history,
// and a removed login stays in the recycle bin, where the app restores it;
// the popup asks before it removes one all the same.
//
// A login with 2FA has its code under it (popupCode.ts); "Add 2FA" under
// the list saves another (popupOtp.ts).

import { type CodeLine, codeLine } from './popupCode';
import { otpForm } from './popupOtp';
import { changeLogin, type LoginOffer, request } from './shared/client';
import { button, field, h } from './shared/dom';
import { ext } from './shared/ext';
import { changeProblem, loginName, t } from './shared/i18n';
import type { FromPage } from './shared/messages';

/** Longest username the app takes from a browser. */
const MAX_USERNAME = 256;
/** Codes looked up as the popup opens, one after another; more wait for their button. */
const MAX_CODES = 10;

/** The web origin of the tab the popup was opened on, or `null` for any other page. */
export async function tabOrigin(): Promise<string | null> {
  try {
    const [tab] = await ext.tabs.query({ active: true, currentWindow: true });
    if (!tab?.url) return null;
    const url = new URL(tab.url);
    if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
    return url.origin;
  } catch {
    return null;
  }
}

const SVG = 'http://www.w3.org/2000/svg';
const EYE = [
  'M2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 19.88 0 1 1 0 0 1 0 .7 10.75 10.75 0 0 1-19.88 0',
  'M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6',
];
const EYE_OFF = [
  'M10.73 5.08A10.43 10.43 0 0 1 12 5c4.4 0 8.3 2.7 9.94 6.65a1 1 0 0 1 0 .7 10.75 10.75 0 0 1-1.44 2.49',
  'M14.08 14.16a3 3 0 0 1-4.24-4.24',
  'M17.48 17.5A10.75 10.75 0 0 1 2.06 12.35a1 1 0 0 1 0-.7 10.75 10.75 0 0 1 4.45-5.14',
  'm2 2 20 20',
];

function icon(paths: string[]): SVGSVGElement {
  const svg = document.createElementNS(SVG, 'svg');
  for (const [name, value] of Object.entries({
    viewBox: '0 0 24 24',
    fill: 'none',
    stroke: 'currentColor',
    'stroke-width': '2',
    'stroke-linecap': 'round',
    'stroke-linejoin': 'round',
    'aria-hidden': 'true',
  })) {
    svg.setAttribute(name, value);
  }
  for (const d of paths) {
    const path = document.createElementNS(SVG, 'path');
    path.setAttribute('d', d);
    svg.append(path);
  }
  return svg;
}

/** Looks the codes up one after another: each request starts the app's native messaging host. */
async function startAll(codes: CodeLine[]): Promise<void> {
  for (const [at, code] of codes.entries()) {
    if (at < MAX_CODES) await code.start();
    else code.offer();
  }
}

/**
 * The section listing the logins of `origin`'s site. `onChanged` runs after
 * a change, so the rest of the extension stops offering what it had cached.
 */
export function siteLogins(origin: string): HTMLElement {
  const site = new URL(origin).host;
  const list = h('ul', { className: 'login-list', 'aria-labelledby': 'logins-title' });
  // What happened last, said once and kept until the next change.
  const status = h('p', { className: 'logins-status success', role: 'status' });
  // "Add 2FA", or its form.
  const adding = h('div', { className: 'add-2fa' });
  const section = h(
    'section',
    { className: 'setting logins', 'aria-labelledby': 'logins-title' },
    h('h2', { id: 'logins-title', tabindex: '-1' }, t('siteLogins', { site })),
    list,
    status,
    adding,
  );

  const say = (text: string, tone: 'success' | 'problem' = 'success') => {
    status.className = `logins-status ${tone}`;
    status.textContent = text;
  };

  /** The login changed in the app meanwhile: show the list as it is now, and say why. */
  const gone = async () => {
    say(t('changeNotFound'), 'problem');
    await load('');
  };

  const changed = (otp?: FromPage['otp']) => {
    const message: FromPage = { kind: 'loginsChanged', origin, ...(otp ? { otp } : {}) };
    void (ext.runtime.sendMessage(message) as Promise<unknown>).catch(() => undefined);
  };

  /** Puts "Add 2FA" under the list; its form takes its place. */
  const offerAdding = (logins: LoginOffer[]) => {
    const add = button(
      t('add2fa'),
      () => {
        status.textContent = '';
        const form = otpForm(
          origin,
          logins,
          (entryId, kept) => {
            void ext.tabs
              .query({ active: true, currentWindow: true })
              .catch(() => [])
              .then(([tab]) =>
                changed(tab?.id === undefined ? undefined : { tabId: tab.id, entryId }),
              );
            say(t(kept ? 'setupKept' : 'setupSaved'));
            void load(entryId, true);
          },
          () => offerAdding(logins).focus(),
        );
        adding.replaceChildren(form.node);
        form.focus();
        adding.scrollIntoView?.({ block: 'nearest' });
      },
      'ghost',
    );
    add.classList.add('small', 'outdent');
    adding.replaceChildren(add);
    return add;
  };

  /**
   * Loads the list again; then focuses the row of `focusId` (its 2FA code's
   * button, if `onCode`: the site asks for one next), or the heading.
   */
  const load = async (focusId?: string, onCode = false) => {
    const reply = await request<{ logins: LoginOffer[] }>({ logins: { origin } });
    list.replaceChildren();
    adding.replaceChildren();
    if (!reply.ok) {
      list.append(h('li', { className: 'empty' }, t('siteLoginsFailed')));
      return;
    }
    if (reply.value.logins.length === 0) {
      list.append(h('li', { className: 'empty' }, t('siteLoginsNone')));
    }
    const codes: CodeLine[] = [];
    for (const login of reply.value.logins) {
      const code = login.otp ? codeLine(origin, login) : null;
      if (code) codes.push(code);
      list.append(row(login, code));
    }
    // An app from before codes doesn't say which logins have 2FA, nor can it save one.
    if (reply.value.logins.some((login) => login.otp === undefined)) {
      list.append(h('li', { className: 'empty' }, t('codesOutdatedApp')));
    } else {
      offerAdding(reply.value.logins);
    }
    const added = onCode ? reply.value.logins.findIndex(({ id }) => id === focusId) : -1;
    if (added >= 0) {
      const code = list.children[added]?.querySelector<HTMLElement>('.login-code');
      await startAll(codes);
      code?.querySelector('button')?.focus();
      code?.scrollIntoView?.({ block: 'nearest' });
      return;
    }
    void startAll(codes);
    if (focusId !== undefined) {
      const edit = list.querySelector<HTMLButtonElement>(`[data-id="${CSS.escape(focusId)}"]`);
      (edit ?? section.querySelector<HTMLElement>('h2'))?.focus();
    }
  };

  /**
   * One login: its username, which tells two logins for the site apart, over
   * its title (else the title over a word that there's no username), and Edit;
   * under them its 2FA code, if it has one.
   */
  const row = (login: LoginOffer, code: CodeLine | null): HTMLElement => {
    const item = h('li', { className: 'login' });
    const show = () => {
      const edit = h(
        'button',
        {
          type: 'button',
          className: 'btn ghost small',
          'data-id': login.id,
          'aria-label': t('editLogin', { login: loginName(login) }),
        },
        t('edit'),
      );
      edit.addEventListener('click', () => {
        status.textContent = '';
        editor(login, item, () => {
          // Its countdown stopped while the form was in its place.
          void code?.start();
          return show();
        });
      });
      item.replaceChildren(
        h(
          'div',
          { className: 'login-text' },
          h('span', { className: 'login-main' }, login.username || login.title),
          h(
            'span',
            { className: login.username ? 'login-sub' : 'login-sub none' },
            login.username ? login.title : t('noUsername'),
          ),
        ),
        edit,
        ...(code ? [code.node] : []),
      );
      return edit;
    };
    show();
    return item;
  };

  /** Turns `item` into a form that edits `login`; `back` shows the row again. */
  const editor = (login: LoginOffer, item: HTMLElement, back: () => HTMLButtonElement) => {
    const username = h('input', {
      type: 'text',
      autocomplete: 'off',
      spellcheck: 'false',
      maxlength: String(MAX_USERNAME),
    });
    username.value = login.username;
    const password = h('input', { type: 'password', autocomplete: 'new-password' });
    // One name, "Show password"; whether it shows is the pressed state.
    const reveal = h('button', {
      type: 'button',
      className: 'reveal',
      'aria-pressed': 'false',
      'aria-label': t('showPassword'),
      title: t('showPassword'),
    });
    const setRevealed = (shown: boolean) => {
      password.type = shown ? 'text' : 'password';
      reveal.setAttribute('aria-pressed', String(shown));
      reveal.title = shown ? t('hidePassword') : t('showPassword');
      reveal.replaceChildren(icon(shown ? EYE_OFF : EYE));
    };
    setRevealed(false);
    reveal.addEventListener('click', () => setRevealed(password.type === 'password'));
    const user = field(t('usernameField'), username);
    const pass = field(t('newPassword'), password, t('newPasswordHint'), reveal);
    const problem = h('p', { className: 'problem', role: 'alert' });
    const cancel = button(t('cancel'), () => back().focus());
    const save = h('button', { type: 'submit', className: 'btn primary' }, t('save'));
    const remove = button(t('moveToBin'), () => confirmRemove(), 'danger');
    const form = h(
      'form',
      { className: 'login-edit', 'aria-label': t('editLogin', { login: loginName(login) }) },
      user.box,
      pass.box,
      problem,
      h('div', { className: 'edit-actions' }, h('span', { className: 'spacer' }), cancel, save),
      // Apart from Save, so it isn't hit by mistake.
      h('div', { className: 'remove-row' }, remove),
    );

    const busy = (on: boolean) => {
      for (const control of form.querySelectorAll<HTMLButtonElement | HTMLInputElement>(
        'button, input',
      )) {
        control.disabled = on;
      }
      form.setAttribute('aria-busy', String(on));
    };

    form.addEventListener('submit', (event) => {
      event.preventDefault();
      void (async () => {
        const newName = username.value.trim();
        const edit: { entryId: string; username?: string; password?: string } = {
          entryId: login.id,
        };
        if (newName !== login.username) edit.username = newName;
        if (password.value) edit.password = password.value;
        if (edit.username === undefined && edit.password === undefined) {
          back().focus();
          return;
        }
        busy(true);
        const result = await changeLogin(origin, { edit });
        password.value = '';
        if (!result.ok && result.problem === 'notFound') {
          await gone();
          return;
        }
        if (!result.ok) {
          busy(false);
          problem.textContent = t(changeProblem(result.problem));
          save.focus();
          return;
        }
        changed();
        say(t('loginChanged'));
        await load(login.id);
      })();
    });
    form.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        back().focus();
      }
    });

    /** Asks before the login goes to the recycle bin. */
    const confirmRemove = () => {
      const question = h(
        'p',
        { id: `remove-${login.id}`, className: 'confirm-text' },
        t('moveToBinConfirm', { login: loginName(login) }),
      );
      const removeProblem = h('p', { className: 'problem', role: 'alert' });
      const keep = button(t('keepLogin'), () => back().focus());
      const confirm = button(t('moveToBin'), () => void removeIt(), 'danger');
      confirm.classList.add('solid');
      const box = h(
        'div',
        {
          className: 'login-edit',
          role: 'alertdialog',
          'aria-modal': 'false',
          'aria-describedby': question.id,
          'aria-label': t('moveToBin'),
        },
        question,
        removeProblem,
        h('div', { className: 'edit-actions' }, h('span', { className: 'spacer' }), keep, confirm),
      );
      box.addEventListener('keydown', (event) => {
        if (event.key === 'Escape') {
          event.preventDefault();
          back().focus();
        }
      });
      const removeIt = async () => {
        keep.disabled = true;
        confirm.disabled = true;
        const result = await changeLogin(origin, { remove: { entryId: login.id } });
        if (!result.ok && result.problem === 'notFound') {
          await gone();
          return;
        }
        if (!result.ok) {
          keep.disabled = false;
          confirm.disabled = false;
          removeProblem.textContent = t(changeProblem(result.problem));
          keep.focus();
          return;
        }
        changed();
        say(t('movedToBin'));
        await load('');
      };
      item.replaceChildren(box);
      // The safe choice has focus: Enter keeps the login.
      keep.focus();
    };

    item.replaceChildren(form);
    username.focus();
  };

  void load();
  return section;
}
