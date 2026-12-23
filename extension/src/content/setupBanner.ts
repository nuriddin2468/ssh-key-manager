import type { LoginOffer } from '../shared/client';
import { loginName, t } from '../shared/i18n';
import { NEW_LOGIN } from '../shared/otpauth';
import {
  actionButton,
  bannerParts,
  bannerPlace,
  drawText,
  element,
  type MenuState,
  Surface,
  say,
  stateLines,
} from './surfaces';

export interface SetupOffer {
  /** The page's host, to name it. */
  site: string;
  /** What the page calls the account, for a new login; may be empty. */
  account: string;
  /** The site's logins; `null` while the app can't give them, for the reason in `state`. */
  logins: LoginOffer[] | null;
  state?: Extract<MenuState, 'locked' | 'notRunning'>;
  /** The login chosen to begin with, `NEW_LOGIN`, or `null` when nothing tells which. */
  chosen: string | null;
}

/** What came of Save. */
export type SetupResult =
  /** Saved, or already there (`kept`). `fill`: the page has a field for the first code. */
  | { done: 'saved' | 'kept'; fill: boolean }
  /** The login has another 2FA secret: ask before replacing it. */
  | { done: 'exists' }
  /** The app can't save now: show this in place of the list. */
  | { done: 'show'; offer: SetupOffer }
  | { done: 'failed'; message: string };

export interface SetupHandlers {
  onSave: (chosen: string, replace: boolean) => Promise<SetupResult>;
  /** Unlock or Open: the vault is to be opened in the app. */
  onUnlock: () => void;
  /** Resolves with why the code wasn't filled, or `null` once it was. */
  onFill: (say: (message: string) => void) => Promise<string | null>;
  onDismiss: () => void;
}

/** How long the banner stays once the 2FA was saved, for the user to finish on the site. */
const DONE_FOR = 30_000;

/**
 * "Save 2FA for example.com?", at the top right of the page, when the page
 * shows a link or a key to set it up with. The user chooses the login it
 * goes to, or a new one. Replacing one a login has already is asked
 * separately. Once saved, it offers to fill the first code, since the site
 * asks for one to finish.
 *
 * As in the menu, what comes from the vault is drawn, and the list is as
 * tall with one login as with many, or locked: the page can measure the
 * element the banner lives on. The key itself isn't shown.
 */
export class SetupBanner extends Surface {
  private timer: ReturnType<typeof setTimeout> | undefined;
  /** The line that says how it went, in what is shown now. */
  private status: HTMLElement | null = null;

  constructor(private readonly handlers: SetupHandlers) {
    super();
  }

  /** Says it waits no more for the vault to open, and why. */
  stopWaiting(message: string): void {
    if (this.status) say(this.status, message, 'problem');
  }

  show(offer: SetupOffer): void {
    const title = t('setupTitle', { site: offer.site });
    const later = this.dismissButton(t('notNow'));
    if (!offer.logins) {
      const state = offer.state ?? 'locked';
      const { lines, action } = stateLines(state);
      const box = element('div', 'body state choices');
      box.append(...lines);
      const unlock = actionButton(action, 'btn primary');
      const status = this.render(title, box, [later, unlock]);
      this.onChoice(unlock, async () => {
        say(status, t('unlockWaiting'), 'info');
        this.handlers.onUnlock();
      });
      return;
    }
    let chosen = offer.chosen;
    const list = this.choices(offer.logins, offer.account, chosen, (id) => {
      chosen = id;
      say(status, '', 'info');
    });
    const save = actionButton(t('save'), 'btn primary');
    const status = this.render(title, list, [later, save]);
    this.onChoice(save, async () => {
      if (chosen === null) {
        say(status, t('setupChoose'), 'problem');
        return;
      }
      const login = offer.logins?.find(({ id }) => id === chosen);
      this.came(await this.handlers.onSave(chosen, false), status, chosen, login, offer);
    });
  }

  /** Shows what came of Save, unless the banner was closed or shows something else by now. */
  private came(
    result: SetupResult,
    status: HTMLElement,
    chosen: string,
    login: LoginOffer | undefined,
    offer: SetupOffer,
  ): void {
    if (this.status !== status || !this.shown) return;
    if (result.done === 'failed') say(status, result.message, 'problem');
    else if (result.done === 'show') this.show(result.offer);
    else if (result.done === 'exists') this.askReplace(chosen, login, offer);
    else this.showSaved(result.done === 'kept', result.fill);
  }

  private askReplace(chosen: string, login: LoginOffer | undefined, offer: SetupOffer): void {
    const name = login ? loginName(login) : t('newLogin');
    const text = drawText(element('p', 'detail choices'), t('setupReplaceText', { login: name }));
    const cancel = actionButton(t('cancel'));
    const replace = actionButton(t('replace'), 'btn primary');
    const status = this.render(t('setupReplaceTitle'), text, [cancel, replace]);
    // The safe choice has focus: Enter keeps the old one.
    cancel.focus();
    cancel.addEventListener('click', (event) => {
      if (event.isTrusted) this.show({ ...offer, chosen });
    });
    this.onChoice(replace, async () => {
      this.came(await this.handlers.onSave(chosen, true), status, chosen, login, offer);
    });
  }

  /** Says it is saved, or was there already (`kept`), and offers the first code if the page has a field for it. */
  showSaved(kept: boolean, canFill: boolean): void {
    const next = element('p', 'detail', t('setupNext'));
    const fill = actionButton(t('fillCode'), 'btn primary');
    const title = t(kept ? 'setupKept' : 'setupSaved');
    const status = this.render(title, next, canFill ? [fill] : [], next.textContent ?? '');
    this.timer = setTimeout(() => this.hide(), DONE_FOR);
    this.onChoice(fill, async () => {
      clearTimeout(this.timer);
      const why = await this.handlers.onFill((message) => {
        if (this.status === status) say(status, message, 'info');
      });
      if (this.status !== status) return;
      if (why === null) this.hide();
      else say(status, why, 'problem');
    });
  }

  /**
   * The banner with `middle` between its title and `actions`, in place of
   * what it showed. Shown first, it doesn't take focus; if it had focus,
   * focus stays in it. Returns its status line.
   */
  private render(
    title: string,
    middle: HTMLElement,
    actions: HTMLButtonElement[],
    more = '',
  ): HTMLElement {
    clearTimeout(this.timer);
    const hadFocus = this.root.activeElement !== null;
    const parts = bannerParts(this.root, title);
    parts.panel.insertBefore(middle, parts.status);
    parts.actions.append(...actions);
    if (actions.length === 0) parts.actions.remove();
    this.root.append(parts.panel);
    this.status = parts.status;
    parts.close.addEventListener('click', (event) => this.dismiss(event));
    parts.panel.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') this.dismiss(event);
      // The page's keyboard shortcuts don't take what is pressed here.
      event.stopPropagation();
    });
    setTimeout(() => {
      drawText(parts.announce, more ? `${title}. ${more}` : title);
    }, 50);
    this.place(bannerPlace(), document.activeElement);
    this.settling.restart();
    if (hadFocus) (actions.at(-1) ?? parts.close).focus();
    return parts.status;
  }

  /** The logins to choose from and a new one, as a radio group. */
  private choices(
    logins: LoginOffer[],
    account: string,
    chosen: string | null,
    onChange: (id: string) => void,
  ): HTMLElement {
    const list = element('div', 'list choices');
    list.setAttribute('role', 'radiogroup');
    list.setAttribute('aria-label', t('setupTo'));
    const option = (id: string, main: string, sub: string, none = false) => {
      const button = element('button', 'item choice');
      button.type = 'button';
      button.dataset.id = id;
      button.setAttribute('role', 'radio');
      const lines = element('span', 'lines');
      lines.append(
        drawText(element('span', 'main'), main),
        drawText(element('span', none ? 'sub none' : 'sub'), sub),
      );
      button.append(element('span', 'dot'), lines);
      return button;
    };
    const options = logins.map((login) =>
      option(
        login.id,
        login.username || login.title,
        login.otp
          ? t('has2fa', { title: login.title })
          : login.username
            ? login.title
            : t('noUsername'),
        !login.username && !login.otp,
      ),
    );
    options.push(option(NEW_LOGIN, t('newLogin'), account || t('noUsername'), !account));
    const choose = (at: number, focus: boolean) => {
      options.forEach((button, index) => {
        button.setAttribute('aria-checked', String(index === at));
        // One stop for Tab: the chosen one, or the first while none is.
        button.tabIndex = index === Math.max(at, 0) ? 0 : -1;
      });
      if (focus) options[at]?.focus();
    };
    choose(
      options.findIndex((button) => button.dataset.id === chosen),
      false,
    );
    const pick = (at: number, focus: boolean) => {
      choose(at, focus);
      onChange(options[at]?.dataset.id ?? NEW_LOGIN);
    };
    options.forEach((button, at) => {
      button.addEventListener('click', (event) => {
        if (this.accepts(event, button)) pick(at, false);
      });
      button.addEventListener('keydown', (event) => {
        if (!event.isTrusted) return;
        const step = { ArrowDown: 1, ArrowRight: 1, ArrowUp: -1, ArrowLeft: -1 }[event.key];
        if (!step) return;
        event.preventDefault();
        pick((at + step + options.length) % options.length, true);
      });
    });
    list.append(...options);
    // The chosen one is in view, however long the list.
    setTimeout(() => {
      list.querySelector('[aria-checked="true"]')?.scrollIntoView?.({ block: 'nearest' });
    }, 0);
    return list;
  }

  /** Runs `then` for a click of the user's own on `button`, one at a time. */
  private onChoice(button: HTMLButtonElement, then: () => Promise<void>): void {
    button.addEventListener('click', async (event) => {
      if (!this.accepts(event, button) || button.hasAttribute('aria-busy')) return;
      button.setAttribute('aria-busy', 'true');
      await then();
      button.removeAttribute('aria-busy');
    });
  }

  private dismissButton(label: string): HTMLButtonElement {
    const button = actionButton(label);
    button.addEventListener('click', (event) => this.dismiss(event));
    return button;
  }

  private dismiss(event: Event): void {
    if (!event.isTrusted) return;
    this.hide();
    this.handlers.onDismiss();
  }

  override hide(): void {
    clearTimeout(this.timer);
    this.status = null;
    super.hide();
  }
}
