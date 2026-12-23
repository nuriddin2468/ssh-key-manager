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
  /** Tells this setup from another: a login chosen for one isn't kept for the next. Not shown. */
  key: string;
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
  /** The page shows the key no more: ask before saving it. */
  | { done: 'gone' }
  /** The app can't save now, or the page shows something else: show this instead, and why. */
  | { done: 'show'; offer: SetupOffer; message?: string }
  | { done: 'failed'; message: string };

/** What the user decided, and said yes to when asked about it. */
export interface Confirmed {
  /** The login: they chose it, and didn't only leave the one suggested. */
  login: boolean;
  /** To replace the 2FA the login has. */
  replace: boolean;
  /** To save a key the page no longer shows. */
  gone: boolean;
}

/** One press of Save: what was offered, and what the user chose and confirmed. */
interface Attempt {
  offer: SetupOffer;
  chosen: string;
  confirmed: Confirmed;
}

export interface SetupHandlers {
  onSave: (chosen: string, confirmed: Confirmed) => Promise<SetupResult>;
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
 * separately, and so is saving a key the page no longer shows. Once saved,
 * it offers to fill the first code, since the site asks for one to finish.
 *
 * As in the menu, what comes from the vault is drawn, and the list is as
 * tall with one login as with many, or locked: the page can measure the
 * element the banner lives on. The key itself isn't shown.
 */
export class SetupBanner extends Surface {
  private timer: ReturnType<typeof setTimeout> | undefined;
  /** The line that says how it went, in what is shown now. */
  private status: HTMLElement | null = null;
  /** What it was last shown for, and the login the user chose for that. */
  private key = '';
  private picked: string | null = null;
  /** Shows the list, and Save wasn't pressed in it. */
  private listed = false;

  constructor(private readonly handlers: SetupHandlers) {
    super();
  }

  /** Says it waits no more for the vault to open, and why. */
  stopWaiting(message: string): void {
    if (this.status) say(this.status, message, 'problem');
  }

  /** Whether it can be drawn anew without taking a choice of the user's away. */
  get choosing(): boolean {
    return this.shown && this.listed && (this.picked === null || this.picked === NEW_LOGIN);
  }

  /** Offers to save. The login the user chose for the same setup stays chosen. */
  show(offer: SetupOffer, message = ''): void {
    if (offer.key !== this.key) this.picked = null;
    this.key = offer.key;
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
    const there = [NEW_LOGIN, ...offer.logins.map(({ id }) => id)];
    if (this.picked !== null && !there.includes(this.picked)) this.picked = null;
    const suggested = this.picked ?? offer.chosen;
    const list = this.choices(offer.logins, offer.account, suggested, (id) => {
      this.picked = id;
      say(status, '', 'info');
    });
    const save = actionButton(t('save'), 'btn primary');
    const status = this.render(title, list, [later, save]);
    this.listed = true;
    if (message) say(status, message, 'info');
    this.onChoice(save, async () => {
      const chosen = this.picked ?? suggested;
      if (chosen === null) {
        say(status, t('setupChoose'), 'problem');
        return;
      }
      this.listed = false;
      const confirmed = { login: this.picked !== null, replace: false, gone: false };
      await this.save({ offer, chosen, confirmed }, status);
    });
  }

  /** Saves, and shows what came of it, unless the banner was closed or shows something else by then. */
  private async save(attempt: Attempt, status: HTMLElement): Promise<void> {
    const { offer, chosen, confirmed } = attempt;
    const result = await this.handlers.onSave(chosen, confirmed);
    if (this.status !== status || !this.shown) return;
    if (result.done === 'failed') say(status, result.message, 'problem');
    else if (result.done === 'show') this.show(result.offer, result.message);
    else if (result.done === 'gone') {
      const again = { ...attempt, confirmed: { ...confirmed, gone: true } };
      this.ask(t('setupGoneTitle'), t('setupGoneText'), t('save'), again);
    } else if (result.done === 'exists') {
      const login = offer.logins?.find(({ id }) => id === chosen);
      const text = t('setupReplaceText', { login: login ? loginName(login) : t('newLogin') });
      const again = { ...attempt, confirmed: { ...confirmed, replace: true } };
      this.ask(t('setupReplaceTitle'), text, t('replace'), again);
    } else this.showSaved(result.done === 'kept', result.fill);
  }

  /** Asks before `attempt`, which `action` makes; Cancel goes back to the list. */
  private ask(title: string, text: string, action: string, attempt: Attempt): void {
    const detail = drawText(element('p', 'detail choices'), text);
    const cancel = actionButton(t('cancel'));
    const yes = actionButton(action, 'btn primary');
    const status = this.render(title, detail, [cancel, yes]);
    // The safe choice has focus: Enter changes nothing.
    cancel.focus();
    cancel.addEventListener('click', (event) => {
      if (event.isTrusted) this.show(attempt.offer);
    });
    this.onChoice(yes, () => this.save(attempt, status));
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
    this.listed = false;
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
