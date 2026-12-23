// The content script, in every http(s) frame. It notices login fields,
// offers the saved logins for this frame's site in a menu, fills the one the
// user picks (with a real click or key press), and passes a sent login form
// to the background so the top frame can offer to save it.
//
// The menu stays out of the way of a login already there: it doesn't open by
// itself on a form whose password field holds something (typed, or filled by
// the page or the browser), only on Down Arrow. Logins for the username the
// user typed come first. The username sent with the first step of a two-step
// login goes to the background too, to name the password sent next.
//
// A password-change form passes on its new password, flagged as such
// (content/fields.ts tells such forms apart), so the banner offers to update
// the saved login with it.
//
// When the user sends a form with a login filled from the menu, and the
// site's sign-in form comes back empty moments later (the page reloaded or
// redrew it), the top frame says the saved password may be out of date,
// once per login per tab: the background keeps track (background.ts).
//
// A locked vault is offered for unlocking on a login form's fields, and on
// the username field of a two-step sign-in's first step, but not on any other
// email field (content/fields.ts tells them apart). Once the user chose
// Unlock and the vault opened in the app (within `UNLOCK_WAIT`), the menu
// shows the logins on that field, if the user is still on it and typed
// nothing meanwhile: right away, or when they come back to the page. Moving
// to another field or typing stops the wait, and the background's asking.
//
// On a page's field for a 2FA code (content/codeFields.ts), the menu lists the
// site's logins that have 2FA, the one last filled in this tab first, and
// fills the code of the one the user picks. The code is asked for only then,
// and goes into the field alone: the menu never shows it.
//
// Nothing is filled on its own: a page can't make the extension fill a
// field without the user choosing a login in the menu. Events a page script
// makes up (`isTrusted` false) open nothing, move nothing into the menu and
// send no login to the background. Some a page script causes are marked as
// trusted all the same, so more is asked of them:
// - focus: `focus()` and `autofocus` open no menu. The menu opens when the
//   user clicks a field, moves to it with Tab, or presses Down Arrow in it.
// - sending: `requestSubmit()` sends a form with a trusted `submit` event.
//   A login goes to the background only with a password the user put in
//   themselves (content/typing.ts), and only when the user sent it: with
//   Enter, a click, or a `submit` right after their own key press or click.

import {
  type CodeFields,
  codeFieldsFor,
  fillCode,
  findCodeFields,
  takesCode,
} from './content/codeFields';
import {
  fill,
  holdsValue,
  isPassword,
  isSignInStep,
  isVisible,
  type LoginFields,
  loginFieldsFor,
  onScreen,
  scopeOf,
  signInFormAgain,
  typedIn,
  usernameStep,
  usernameStepIn,
} from './content/fields';
import { forUsername } from './content/logins';
import { findSetup } from './content/setup';
import { SetupBanner, type SetupOffer } from './content/setupBanner';
import { SetupQr } from './content/setupQr';
import {
  LoginMenu,
  type MenuState,
  SaveBanner,
  type SaveOffer,
  SignInBanner,
} from './content/surfaces';
import { Typing } from './content/typing';
import { waitForUnlock } from './content/unlockWait';
import type { Problem } from './shared/client';
import { ext } from './shared/ext';
import { changeProblem, codeProblem, type Key, saveProblem, setupProblem, t } from './shared/i18n';
import {
  type AddOtpReply,
  type CodeReply,
  type FillReply,
  type LoginsReply,
  type PendingSaveReply,
  type ReadQrReply,
  type RemoveReply,
  type SaveReply,
  type SetupLoginsReply,
  type SignInCheckReply,
  type ToBackground,
  type ToContent,
  UNLOCK_WAIT,
} from './shared/messages';
import { likelyLogin, NEW_LOGIN, type Setup } from './shared/otpauth';

const MARK = '__sshkmAutofill';
/** A fill that takes longer than this is waiting for the user in the app. */
const CONFIRM_NOTICE_AFTER = 400;
/** How long the menu says why nothing was filled. */
const NOTICE_FOR = 4000;
/**
 * How soon after the user's own click on a field, or Tab key press, focus
 * coming to it opens the menu; and how soon after their own key press or
 * click a sent form counts as sent by them. Either follows within the same
 * moment, as the browser handles the press.
 */
const USER_WITHIN = 1000;
/**
 * When to look whether the sign-in form came back after a sign-in was sent:
 * after the page loaded, and after the form was sent on a page that stays.
 * Past the last, the background no longer asks (it allows 20 seconds).
 */
const SIGN_IN_LOOKS_ON_LOAD = [700, 2500, 6000];
const SIGN_IN_LOOKS_AFTER_SEND = [1500, 4000, 9000];

/** What the banner says once a login was saved, by how. */
const SAVED: Record<'save' | 'update' | 'kept', Key> = {
  save: 'saved',
  update: 'updated',
  kept: 'alreadySaved',
};

/** What the menu says when the app filled nothing. */
/** What the menu shows in place of the logins when the app can't give them. */
const MENU_STATE: Partial<Record<Problem, MenuState>> = {
  locked: 'locked',
  notRunning: 'notRunning',
  // Not `unknownClient`: removed, or another vault open? The next look at
  // the field asks the background, which tells.
  revoked: 'disconnected',
};

const NOT_FILLED: Partial<Record<Problem, Key>> = {
  denied: 'fillDenied',
  expired: 'fillExpired',
  busy: 'fillBusy',
  tooMany: 'fillTooMany',
  outdatedApp: 'updateApp',
};

/**
 * When to look for a 2FA setup, after the page loads and after each click or
 * Enter of the user's: that is what brings one up, sooner or later.
 */
const SETUP_LOOKS = [400, 1500, 4000];

function send<T>(message: ToBackground): Promise<T | null> {
  return (ext.runtime.sendMessage(message) as Promise<T | null>).catch(() => null);
}

function start(): void {
  /** The field the menu is for, and what goes there: a login, or a 2FA code. */
  let active: { input: HTMLInputElement; into: LoginFields | CodeFields } | null = null;
  /** Bumped when the user types: a menu asked for before then stays closed. */
  let keystrokes = 0;
  let lastCapture = { at: 0, key: '' };
  /** The username of a two-step login's first step last passed on. */
  let lastUsername = '';
  const typing = new Typing();
  /** When the user last pressed a key or a pointer button, outside the menu and the banner. */
  let pressedAt = Number.NEGATIVE_INFINITY;
  /** The field the user last pressed a pointer button on, before it has focus. */
  let pointed: { input: HTMLInputElement; at: number } | null = null;
  /** When the user last pressed Tab, outside the menu and the banner. */
  let tabbedAt = Number.NEGATIVE_INFINITY;
  /** The password field the menu last filled, and what it put there, until the user sends it. */
  let filledPassword: { input: HTMLInputElement; value: string } | null = null;
  /**
   * The field the user chose Unlock on in the menu, while the app asks for
   * the master password: when, whether the vault opened since, and how to
   * stop waiting (`waitForUnlock`).
   */
  let unlocking: {
    input: HTMLInputElement;
    at: number;
    unlocked: boolean;
    stop: () => void;
  } | null = null;
  /** The login the "couldn't sign in?" banner names, and the password field it is about. */
  let failed: { entryId: string; field: HTMLInputElement } | null = null;
  /**
   * How to stop a banner's wait for the vault to open, after the user chose
   * Save or Remove in it while it was locked. One banner shows at a time.
   */
  let bannerWait: (() => void) | null = null;

  /**
   * Whether focus came to `target` by the user's own click on it, or Tab key
   * press. Each press counts for the one focus change that follows it.
   */
  function focusedByUser(target: EventTarget | null): boolean {
    const now = performance.now();
    const clicked = pointed !== null && pointed.input === target && now - pointed.at < USER_WITHIN;
    const tabbed = now - tabbedAt < USER_WITHIN;
    pointed = null;
    tabbedAt = Number.NEGATIVE_INFINITY;
    return clicked || tabbed;
  }

  const menu = new LoginMenu({
    onPick: (login) => void pick(login.id),
    onAction: (state) => {
      const input = active?.input;
      menu.hide();
      if (state === 'disconnected') {
        // The page that connects this browser again, in a tab of its own.
        void send({ kind: 'connect' });
        return;
      }
      if (state === 'otherVault') {
        // The app's window, where the user opens the vault this browser is connected to.
        void send({ kind: 'showApp' });
        return;
      }
      // Locked, or the app isn't running: the background opens the vault.
      if (!input) {
        void send({ kind: 'unlock' });
        return;
      }
      // Back to the field, as after Escape: its logins show there once the
      // vault opened.
      input.focus();
      unlock(input);
    },
    onLeave: () => {
      const input = active?.input;
      menu.hide();
      input?.focus();
    },
  });

  const banner = new SaveBanner({
    onSave: async (offer: SaveOffer, username?: string) => {
      const reply = await send<SaveReply>({ kind: 'save', id: offer.id, username });
      if (reply && 'ask' in reply) {
        stopBannerWait();
        return { ok: false, message: '', ask: reply.ask };
      }
      if (reply?.ok) {
        stopBannerWait();
        // A new login the app put into the project holding the site's others says so.
        if (reply.mode === 'save' && reply.project) {
          return { ok: true, message: t('savedIn', { project: reply.project }), fromVault: true };
        }
        return { ok: true, message: t(SAVED[reply.mode]) };
      }
      // Locked, or the app isn't running: saved once the vault is open
      // (the app started, and the user unlocked it), while the login still waits.
      const problem = reply?.problem;
      const opening = problem === 'locked' || problem === 'notRunning';
      const left = opening ? (reply?.left ?? 0) : 0;
      if (opening && left > 0) {
        const until = Date.now() + left;
        const waits = waitInBanner((unlocked, timeUp) => {
          if (unlocked) return banner.resume();
          // By the clock alone, a timer can end a moment before `until`.
          const gone = timeUp || Date.now() >= until;
          banner.stopWaiting(t(saveProblem(gone ? 'expired' : problem)), gone);
        }, left);
        if (waits) return { ok: false, message: t('unlockWaiting'), waiting: true };
      }
      stopBannerWait();
      // Gone: its minutes passed, or another login was typed since.
      const gone = opening || problem === 'expired';
      return { ok: false, message: t(saveProblem(gone ? 'expired' : problem)), gone };
    },
    onDismiss: (offer) => {
      stopBannerWait();
      void send({ kind: 'dismissSave', id: offer.id });
      lookForSetup();
    },
  });

  const signIn = new SignInBanner({
    onUpdate: () => {
      if (failed?.field.isConnected) failed.field.focus();
    },
    onRemove: async () => {
      if (!failed) return { ok: false, message: t('changeFailed') };
      const reply = await send<RemoveReply>({ kind: 'removeLogin', entryId: failed.entryId });
      if (reply?.ok) {
        stopBannerWait();
        return { ok: true, message: t('movedToBin') };
      }
      // Locked: Remove is ready again once the user unlocked the vault. It
      // doesn't remove by itself.
      if (
        reply?.problem === 'locked' &&
        waitInBanner((unlocked) => {
          if (unlocked) signIn.ready(t('removeReady'));
          else signIn.stopWaiting(t('changeLocked'));
        })
      ) {
        return { ok: false, message: t('unlockWaiting'), waiting: true };
      }
      stopBannerWait();
      return { ok: false, message: t(changeProblem(reply?.problem)) };
    },
    onDismiss: () => {
      stopBannerWait();
      lookForSetup();
    },
  });

  /** What the page sets 2FA up with, while the banner about it is shown. */
  let setup: Setup | null = null;
  /** The login the 2FA was saved to: its code can be filled. */
  let setupSavedTo: string | null = null;
  /** Keys the user answered about on this page: not asked about again. */
  const answeredSetups = new Set<string>();
  let setupLooks: ReturnType<typeof setTimeout>[] = [];
  /** Which looks count: one that takes a while may finish after these were called off. */
  let setupRound = 0;
  const setupQr = new SetupQr((picture) => send<ReadQrReply>({ kind: 'readQr', ...picture }));
  const setupHere = () => findSetup(() => setupQr.find());

  const setupBanner = new SetupBanner({
    onSave: async (chosen, { login, replace, gone }) => {
      let saving = setup;
      if (!saving) return { done: 'failed', message: t('changeFailed') };
      if (!gone) {
        // The page may have moved on, or made a new key, since the last look.
        const now = await setupHere();
        // Closed, or about another one meanwhile: then this isn't what the user sees.
        if (setup?.key !== saving.key) return { done: 'failed', message: t('changeFailed') };
        const other = now?.key !== saving.key;
        if (!now || (other && answeredSetups.has(now.key))) return { done: 'gone' };
        if (other || saysMore(now, saving)) {
          setup = now;
          saving = now;
          // Only now it says whose the key is: the login suggested may be another's.
          const offer = other || !login ? await offerNow() : null;
          if (!offer && (other || !login)) return { done: 'failed', message: t('changeFailed') };
          if (offer && (other || offer.chosen !== chosen)) {
            return { done: 'show', offer, message: t('setupChanged') };
          }
        }
      }
      const reply = await send<AddOtpReply>({
        kind: 'addOtp',
        otp: saving.otp,
        ...(chosen === NEW_LOGIN ? { username: saving.account } : { entryId: chosen }),
        replace,
      });
      if (!reply?.ok) {
        const problem = reply?.problem;
        if (problem === 'locked' || problem === 'notRunning') {
          return { done: 'show', offer: setupOffer(saving, { state: problem }) };
        }
        return { done: 'failed', message: t(setupProblem(problem)) };
      }
      if (reply.added.status === 'exists') return { done: 'exists' };
      answeredSetups.add(saving.key);
      setupSavedTo = reply.added.entryId;
      return { done: reply.added.status, fill: findCodeFields() !== null };
    },
    onUnlock: () => {
      const waits = waitInBanner((unlocked) => {
        if (unlocked) void showSetup();
        else setupBanner.stopWaiting(t('changeLocked'));
      });
      if (!waits) setupBanner.stopWaiting(t('changeFailed'));
    },
    onFill: async (say) => {
      const fields = findCodeFields();
      if (!setupSavedTo || !fields) return t('setupNext');
      const slow = setTimeout(() => say(t('fillConfirm')), CONFIRM_NOTICE_AFTER);
      const reply = await send<CodeReply>({ kind: 'code', entryId: setupSavedTo });
      clearTimeout(slow);
      if (!reply?.ok) return t(codeProblem(reply?.problem));
      if (!takesCode(fields, reply.code)) return t('codeDoesntFit');
      // After the banner went: the field gets the focus.
      setTimeout(() => void fillCode(fields, reply.code), 0);
      return null;
    },
    onDismiss: () => {
      stopBannerWait();
      if (setup) answeredSetups.add(setup.key);
      setup = null;
    },
  });

  /** Whether `found` tells more of the same key than `known`: an address says whose it is. */
  function saysMore(found: Setup, known: Setup): boolean {
    return found.otp !== found.key && found.otp !== known.otp;
  }

  /** What the banner offers for `found`, by the background's `reply`. */
  function setupOffer(found: Setup, reply: SetupLoginsReply | { state: 'notRunning' }): SetupOffer {
    const { key, account } = found;
    const offer = { key, site: location.host, account, logins: null, chosen: null };
    if (reply.state !== 'ready') {
      return { ...offer, state: reply.state === 'notRunning' ? 'notRunning' : 'locked' };
    }
    const { logins } = reply;
    const chosen = likelyLogin(logins, account, reply.last ? logins[0]?.id : undefined);
    return { ...offer, logins, chosen };
  }

  /** What to offer for `setup` now; `null` if nothing, or if it was changed for another meanwhile. */
  async function offerNow(): Promise<SetupOffer | null> {
    const key = setup?.key;
    const reply = await send<SetupLoginsReply>({ kind: 'setupLogins' });
    // By its key: a look meanwhile may have found out more about the same one.
    if (!setup || setup.key !== key) return null;
    const states = ['ready', 'locked', 'notRunning'];
    if (!reply || !states.includes(reply.state)) {
      setup = null;
      setupBanner.hide();
      return null;
    }
    return setupOffer(setup, reply);
  }

  /**
   * Shows the banner for `setup`, or again: with the logins once the vault
   * opened, or, with more known about it (`more`), while the user is choosing.
   */
  async function showSetup(more = false): Promise<void> {
    const offer = await offerNow();
    if (!offer || (more && !setupBanner.choosing)) return;
    if (banner.shown || signIn.shown) {
      // Asked about again once that one is answered.
      setup = null;
      return;
    }
    setupSavedTo = null;
    setupBanner.show(offer);
  }

  /** The page shows `found`: offers to save it, unless the user answered about it already. */
  function noteSetup(found: Setup): void {
    if (answeredSetups.has(found.key)) return;
    if (found.key === setup?.key) {
      if (!saysMore(found, setup)) return;
      setup = found;
      if (setupBanner.choosing) void showSetup(true);
      return;
    }
    stopBannerWait();
    // What is shown is about another key.
    setupBanner.hide();
    setup = found;
    void showSetup();
  }

  /**
   * The popup saved the 2FA this page sets up: offers its first code, if the
   * page has a field for one, and asks no more about what the page shows.
   */
  function offerFirstCode(entryId: string): void {
    void setupHere().then((found) => found && answeredSetups.add(found.key));
    stopSetupLooks();
    stopBannerWait();
    setup = null;
    setupBanner.hide();
    if (banner.shown || signIn.shown || !findCodeFields()) return;
    setupSavedTo = entryId;
    setupBanner.showSaved(false, true);
  }

  /**
   * Looks, a few times from now, whether the page shows a link, a QR code or
   * a key to set 2FA up with, and offers to save it. Only in the top frame, whose
   * address the user sees, and not over the other banners.
   */
  function lookForSetup(): void {
    if (window !== window.top) return;
    stopSetupLooks();
    const round = setupRound;
    setupLooks = SETUP_LOOKS.map((delay) =>
      setTimeout(async () => {
        if (banner.shown || signIn.shown) return;
        const found = await setupHere();
        if (round !== setupRound || banner.shown || signIn.shown) return;
        if (found) noteSetup(found);
      }, delay),
    );
  }

  function stopSetupLooks(): void {
    for (const look of setupLooks) clearTimeout(look);
    setupRound += 1;
  }

  /**
   * Has the app ask the user to unlock the vault, and waits for it to open,
   * for a banner, at most `within` milliseconds: `then` gets whether it did,
   * and whether that time ended the wait. False if the background can't be
   * reached.
   */
  function waitInBanner(
    then: (unlocked: boolean, timeUp: boolean) => void,
    within?: number,
  ): boolean {
    stopBannerWait();
    const stop = waitForUnlock((unlocked, timeUp) => {
      bannerWait = null;
      then(unlocked, timeUp);
    }, within);
    bannerWait = stop;
    return stop !== null;
  }

  function inBanner(target: EventTarget | null): boolean {
    return [banner, signIn, setupBanner].some((shown) => shown.contains(target));
  }

  function stopBannerWait(): void {
    const stop = bannerWait;
    bannerWait = null;
    stop?.();
  }

  /**
   * Shows the logins for `input`'s form, or those with 2FA for a field that
   * takes a code. Unless the user asked with Down Arrow (`asked`), not over
   * a password or a code already there: the user, the page or the browser
   * filled it.
   */
  async function offer(input: HTMLInputElement, asked = false): Promise<void> {
    const into = fieldsFor(input);
    const held = into && ('inputs' in into ? into.inputs : [into.password]).some(holdsValue);
    if (!into || (!asked && held)) {
      menu.hide();
      return;
    }
    active = { input, into };
    const forCode = 'inputs' in into;
    const typedBefore = keystrokes;
    const reply = await send<LoginsReply>({ kind: forCode ? 'codeLogins' : 'logins' });
    if (document.activeElement !== input || active?.input !== input || keystrokes !== typedBefore)
      return;
    // A field the page focused without scrolling to it is out of sight.
    if (!isVisible(input) || !onScreen(input)) {
      menu.hide();
      return;
    }
    // The vault is open: nothing more to wait for on this field.
    if (reply?.state === 'ready' && unlocking?.input === input) stopUnlocking();
    if (reply?.state === 'ready' && reply.logins.length > 0) {
      if (forCode) menu.showCodes(input, reply.logins);
      else menu.showLogins(input, forUsername(reply.logins, into.username?.value ?? ''));
    } else if (
      (reply?.state === 'locked' ||
        reply?.state === 'notRunning' ||
        reply?.state === 'disconnected' ||
        reply?.state === 'otherVault') &&
      (forCode ? into.sure : into.password || isSignInStep(input))
    )
      menu.showState(input, reply.state);
    else if (reply?.state === 'outdatedApp' && forCode && into.sure)
      showNotice(input, t('codesOutdatedApp'));
    else menu.hide();
  }

  /**
   * Asks the app to unlock the vault, and waits for it to open: the user
   * chose Unlock in the menu on `input` (a real click or key press, as the
   * menu checks). The background answers once the vault opened, or
   * `UNLOCK_WAIT` passed.
   */
  function unlock(input: HTMLInputElement): void {
    stopUnlocking();
    const asked: NonNullable<typeof unlocking> = {
      input,
      at: performance.now(),
      unlocked: false,
      stop: () => undefined,
    };
    // A wait that stopped answers nothing.
    const stop = waitForUnlock((unlocked) => {
      if (!unlocked) {
        unlocking = null;
        return;
      }
      asked.unlocked = true;
      reopen();
    });
    if (!stop) return;
    asked.stop = stop;
    unlocking = asked;
  }

  /** Stops waiting for the vault to open, and tells the background so. */
  function stopUnlocking(): void {
    const asked = unlocking;
    unlocking = null;
    asked?.stop();
  }

  /**
   * Shows the logins on the field the user chose Unlock on, once the vault
   * opened: if focus is still there and it's within `UNLOCK_WAIT` (typing
   * or moving to another field stopped the wait). While the window is
   * behind the app's, when the user comes back to it (`focusin` on the
   * field). Once.
   */
  function reopen(): void {
    const asked = unlocking;
    if (!asked?.unlocked) return;
    if (performance.now() - asked.at > UNLOCK_WAIT || document.activeElement !== asked.input) {
      stopUnlocking();
      return;
    }
    if (!document.hasFocus()) return;
    stopUnlocking();
    void offer(asked.input);
  }

  async function pick(entryId: string): Promise<void> {
    const current = active;
    if (!current) return;
    const { input, into } = current;
    if ('inputs' in into) {
      const reply = await answered(input, send<CodeReply>({ kind: 'code', entryId }));
      if (!reply) return;
      if (!takesCode(into, reply.code)) {
        showNotice(input, t('codeDoesntFit'));
        return;
      }
      menu.hide();
      await fillCode(into, reply.code);
      return;
    }
    const reply = await answered(input, send<FillReply>({ kind: 'fill', entryId }));
    if (!reply) return;
    const { username, password } = into;
    if (username && reply.username) fill(username, reply.username);
    if (password) {
      fill(password, reply.password);
      typing.filled(password);
      filledPassword = { input: password, value: password.value };
      void send({ kind: 'filled', entryId });
    }
    menu.hide();
    (password ?? username)?.focus();
  }

  /**
   * The app's answer to a pick on `input`, if it is a yes. It asks the user
   * before a login first fills a page: the menu says where to answer, and
   * why nothing was filled.
   */
  async function answered<R extends { ok: true } | { ok: false; problem: Problem }>(
    input: HTMLInputElement,
    asking: Promise<R | null>,
  ): Promise<Extract<R, { ok: true }> | null> {
    const slow = setTimeout(
      () => menu.showNotice(input, t('fillConfirm'), 'waiting'),
      CONFIRM_NOTICE_AFTER,
    );
    const reply = await asking;
    clearTimeout(slow);
    if (reply?.ok) return reply as Extract<R, { ok: true }>;
    const problem = (reply as { problem?: Problem } | null)?.problem;
    const why = problem && NOT_FILLED[problem];
    const state = problem && MENU_STATE[problem];
    if (state) menu.showState(input, state);
    else if (why) showNotice(input, t(why));
    else menu.hide();
    return null;
  }

  let notices = 0;

  /** Says why nothing was filled, for a few seconds. */
  function showNotice(input: HTMLInputElement, text: string): void {
    menu.showNotice(input, text, 'problem');
    const notice = ++notices;
    setTimeout(() => {
      if (notice === notices && menu.showsNotice) menu.hide();
    }, NOTICE_FOR);
  }

  /**
   * Notes that the user sent `scope` with the password the menu filled, as
   * it was filled: if the sign-in form comes back, it may be out of date.
   */
  function noteSent(scope: ParentNode): void {
    const filled = filledPassword;
    const password = filled?.input;
    if (!password?.isConnected || !scope.contains(password)) return;
    // What the menu put there, still: not typed over, nor changed by the page.
    if (!password.value || password.value !== filled?.value) return;
    filledPassword = null;
    void send({ kind: 'signInSent' }).then(() => lookForFailedSignIn(SIGN_IN_LOOKS_AFTER_SEND));
  }

  /**
   * Looks, at each of `delays`, whether a sign-in sent moments ago with a
   * filled login came back as an empty sign-in form; says so once if it did.
   * Only in the top frame, and not over the save banner.
   */
  function lookForFailedSignIn(delays: number[]): void {
    if (window !== window.top) return;
    let done = false;
    for (const delay of delays) {
      setTimeout(async () => {
        if (done || signIn.shown || banner.shown) return;
        const login = await send<SignInCheckReply>({ kind: 'signInCheck' });
        if (!login) {
          done = true;
          return;
        }
        if (done || signIn.shown || banner.shown || setupBanner.shown) return;
        const field = signInFormAgain(document, login.username);
        if (!field) return;
        done = true;
        failed = { entryId: login.entryId, field };
        signIn.show(login);
        void send({ kind: 'signInWarned', entryId: login.entryId });
      }, delay);
    }
  }

  function capture(scope: ParentNode): void {
    noteSent(scope);
    const typed = typedIn(scope, (input) => typing.byUser(input));
    if (!typed) return;
    // A click on the button and the submit event that follows are one login.
    const key = `${typed.username}\n${typed.password.length}`;
    if (key === lastCapture.key && Date.now() - lastCapture.at < 2000) return;
    lastCapture = { at: Date.now(), key };
    void send({ kind: 'capture', ...typed });
  }

  /** Passes on the username of a two-step login's first step, sent by the user. */
  function captureUsername(username: string): void {
    if (!username || username === lastUsername) return;
    lastUsername = username;
    void send({ kind: 'username', username });
  }

  async function offerSave(): Promise<void> {
    if (window !== window.top) return;
    const pending = await send<PendingSaveReply>({ kind: 'pendingSave' });
    if (pending) {
      // Another login to save, or the banners change places: what they waited for goes.
      stopBannerWait();
      signIn.hide();
      // Asked about again once this one is answered.
      setupBanner.hide();
      setup = null;
      banner.show(pending);
    }
  }

  document.addEventListener(
    'focusin',
    (event) => {
      if (!event.isTrusted) return;
      const target = event.target;
      if (menu.contains(target) || inBanner(target)) return;
      // Moved on from the field the user chose Unlock on: stop waiting.
      if (unlocking && target !== unlocking.input) stopUnlocking();
      // A page's own `focus()` is trusted too: it opens nothing.
      if (focusedByUser(target) && target instanceof HTMLInputElement) void offer(target);
      // Back from the app's unlock window, on the field the user unlocked from.
      else if (unlocking?.unlocked && target === unlocking.input) reopen();
      else menu.hide();
    },
    true,
  );

  // Back to the window from the app's: where focus coming back to the field
  // sends no `focusin`.
  window.addEventListener('focus', (event) => {
    // `focus` doesn't bubble: only the window's own comes here.
    if (event.isTrusted) setTimeout(reopen, 0);
  });

  document.addEventListener(
    'focusout',
    (event) => {
      if (event.target === active?.input && !menu.contains(event.relatedTarget)) {
        // Let a click on the menu land first.
        setTimeout(() => {
          if (!menu.contains(document.activeElement) && document.activeElement !== active?.input) {
            menu.hide();
          }
        }, 150);
      }
    },
    true,
  );

  document.addEventListener(
    'pointerdown',
    (event) => {
      if (!event.isTrusted) return;
      const target = event.target;
      if (menu.contains(target)) return;
      if (!inBanner(target)) pressedAt = performance.now();
      if (target instanceof HTMLInputElement) {
        // A click into the field that already has focus opens the menu again.
        if (target === document.activeElement) {
          if (!menu.shown) void offer(target);
          return;
        }
        // Focus comes next, as the browser handles the press.
        pointed = { input: target, at: performance.now() };
      }
      menu.hide();
    },
    true,
  );

  document.addEventListener(
    'keydown',
    (event) => {
      const target = event.target;
      if (!event.isTrusted) return;
      typing.observe(event);
      if (menu.contains(target) || inBanner(target)) return;
      pressedAt = performance.now();
      if (event.key === 'Tab') tabbedAt = pressedAt;
      if (!(target instanceof HTMLInputElement)) return;
      if (menu.shown && target === active?.input) {
        if (event.key === 'ArrowDown') {
          event.preventDefault();
          menu.focusFirst();
        } else if (event.key === 'Escape') {
          menu.hide();
        }
      } else if (
        event.key === 'ArrowDown' &&
        !event.shiftKey &&
        !event.ctrlKey &&
        !event.metaKey &&
        target === document.activeElement
      ) {
        // The keyboard's way to the menu of a field the page focused, or of
        // a login already filled in.
        void offer(target, true);
      }
      if (event.key === 'Enter') {
        lookForSetup();
        if (isPassword(target)) capture(scopeOf(target));
        else captureUsername(usernameStep(target));
      }
    },
    true,
  );

  // What the user puts into fields, for `typing`.
  for (const type of ['paste', 'drop', 'compositionstart', 'compositionend']) {
    document.addEventListener(
      type,
      (event) => {
        if (event.isTrusted) typing.observe(event);
      },
      true,
    );
  }

  /** The last field outside a form the user typed into; its "Next" button may be beside it. */
  let typedUsername: HTMLInputElement | null = null;

  document.addEventListener(
    'input',
    (event) => {
      if (!event.isTrusted) return;
      typing.observe(event);
      keystrokes += 1;
      // Typed: the logins don't open on their own any more.
      stopUnlocking();
      const target = event.target;
      if (target instanceof HTMLInputElement && !target.form && !isPassword(target))
        typedUsername = target;
      if (event.target === active?.input) menu.hide();
    },
    true,
  );

  document.addEventListener(
    'submit',
    (event) => {
      // `requestSubmit()` sends a trusted `submit` too: count one only right
      // after the user's own key press or click.
      if (!event.isTrusted || !(event.target instanceof HTMLFormElement)) return;
      if (performance.now() - pressedAt < USER_WITHIN) {
        capture(event.target);
        captureUsername(usernameStepIn(event.target));
      }
    },
    true,
  );

  // Many sign-in pages send the form with script on a button click.
  document.addEventListener(
    'click',
    (event) => {
      if (!event.isTrusted || !(event.target instanceof Element)) return;
      if (!menu.contains(event.target) && !inBanner(event.target)) lookForSetup();
      const button = event.target.closest('button, input[type=submit], [role=button]');
      if (!button) return;
      const scope =
        button instanceof HTMLButtonElement || button instanceof HTMLInputElement
          ? (button.form ?? null)
          : null;
      const password = (scope ?? document).querySelector<HTMLInputElement>('input[type=password]');
      if (password?.value) capture(scope ?? scopeOf(password));
      else if (scope) captureUsername(usernameStepIn(scope));
      else if (typedUsername?.isConnected && near(typedUsername, button))
        captureUsername(usernameStep(typedUsername));
    },
    true,
  );

  ext.runtime.onMessage.addListener((message, sender) => {
    if (sender.id !== ext.runtime.id) return undefined;
    const told = message as ToContent | null;
    if (told?.kind === 'offerSave') void offerSave();
    if (told?.kind === 'otpSaved') offerFirstCode(told.entryId);
    return undefined;
  });

  void offerSave();
  lookForFailedSignIn(SIGN_IN_LOOKS_ON_LOAD);
  lookForSetup();
}

/**
 * What goes into `input`: a 2FA code, or a login. A field that only may be
 * for a code, and is one of a login form's, is the login's.
 */
function fieldsFor(input: HTMLInputElement): LoginFields | CodeFields | null {
  const code = codeFieldsFor(input);
  if (code?.sure) return code;
  return loginFieldsFor(input) ?? code;
}

/** Whether `button` is close to `field`: within the few boxes around it. */
function near(field: HTMLInputElement, button: Element): boolean {
  let node: HTMLElement | null = field.parentElement;
  for (let depth = 0; node && depth < 4; depth += 1) {
    if (node.contains(button)) return true;
    node = node.parentElement;
  }
  return false;
}

/**
 * Whether this document's origin is opaque: a sandboxed frame, whose URL
 * may be a site's though its content isn't that site's to vouch for. The
 * background refuses such frames by the origin the browser reports; this
 * covers a browser that reports none.
 */
function opaqueOrigin(): boolean {
  if (self.origin === 'null') return true;
  try {
    // Throws in a sandboxed document without `allow-same-origin`.
    void document.cookie;
    return false;
  } catch {
    return true;
  }
}

if (/^https?:$/.test(location.protocol) && !opaqueOrigin() && !(MARK in window)) {
  Object.defineProperty(window, MARK, { value: true });
  start();
}
