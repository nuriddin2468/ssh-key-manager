// The background script: the only part of the extension that talks to the
// app for pages. It answers the content scripts, naming each page by the
// origin the browser gives for the sending frame, never by what the page or
// the content script says.
//
// A login typed into a form waits here (in `storage.session`, memory only)
// until the user answers the banner or closes the tab. It is offered for at
// most three minutes, only on pages of the site it was typed on, and dropped
// once they are up (by a timer while the background runs, else as soon as it
// runs again) or once the tab shows another site; its password never goes
// back to a page.
//
// These records are each one object for all tabs, so every change to one
// waits for the one before (`serially`): two tabs saving at once would
// otherwise undo each other, and could bring back a saved password.
//
// The username sent with the first step of a two-step login waits here too,
// for five minutes, to name a password sent next in the same tab on the same
// site without one.
//
// The login last filled in a tab waits here as well (no password), for ten
// minutes. A password-change form without a username field names its login
// by it, or by the site's only saved login. And if the user sent it and the
// tab shows the same site's sign-in form again within moments, the page asks
// whether to say the saved password may be out of date: once per login per
// tab. A page that asks for a 2FA code next lists that login first.
//
// When the user chooses an action that needs the vault open (Unlock or Open
// in a page's menu, Save or Move to recycle bin in a banner), the page
// connects (`UNLOCK_PORT`). The background starts the app if it isn't
// running (its window then asks for the master password), or has the app
// ask for it in a window of its own. It then asks the app every moment or so
// whether the vault is open, while a page waits: each for two minutes at
// most from when it asked, until it goes or stops waiting. It tells the pages
// when the vault opened, so they can go on.

import { setupInPicture } from './qr';
import {
  addOtp,
  type CheckResult,
  changeLogin,
  codeFor,
  hello,
  LAUNCH_WAIT,
  type LoginOffer,
  launchApp,
  type NewOtp,
  type Problem,
  type Result,
  request,
  sameSite,
  showApp,
  unlockVault,
  wasDisconnected,
  whyUnknown,
} from './shared/client';
import { ext } from './shared/ext';
import {
  type AddOtpReply,
  type CodeReply,
  type FillReply,
  type FromPage,
  type LoginsReply,
  type PendingSaveReply,
  type ReadQrReply,
  type RemoveReply,
  type SaveReply,
  type SetupLoginsReply,
  type SignInCheckReply,
  type ToBackground,
  type ToContent,
  UNLOCK_PORT,
  UNLOCK_WAIT,
  type UnlockReply,
} from './shared/messages';
import { MAX_SETUP, readSetup } from './shared/otpauth';
import { applyWanted } from './shared/suggestions';

const LOGINS_TTL = 10_000;
const PENDING_TTL = 3 * 60_000;
const USERNAME_TTL = 5 * 60_000;
/** How long the login filled in a tab names a password-change form's login. */
const FILLED_TTL = 10 * 60_000;
/** How soon after a sign-in was sent the sign-in form showing again counts as it failing. */
const SIGN_IN_FAILED_WITHIN = 20_000;
const MAX_FIELD = 4096;
/** Longest username taken from the banner or a two-step login's first step. */
const MAX_USERNAME = 256;
/** Longest project name the app sends back (it keeps them to 64 characters). */
const MAX_PROJECT_NAME = 256;

/** What the app answers a saved or updated login with. */
interface SavedResult {
  entryId: string;
  /** The project a new login went into: the one holding the site's other logins. */
  project?: string;
}
/** How often the background asks the app whether the vault opened, after the user asked to unlock it. */
const UNLOCK_POLL = 1500;

interface Pending {
  id: string;
  tabId: number;
  /** Where it was typed: it is saved for this origin, and offered on pages of its site. */
  origin: string;
  username: string;
  /**
   * The username came from the vault, not from the user (a password-change
   * form without one): the banner shows no field with it.
   */
  usernameFromVault?: boolean;
  password: string;
  mode: 'save' | 'update';
  entryId?: string;
  title?: string;
  /** The app wasn't running when it was typed: a password to set, kept for that. */
  appOff?: boolean;
  at: number;
}

/** The username of a two-step login's first step, per tab. */
interface Step {
  origin: string;
  username: string;
  at: number;
}

/** The login last filled in a tab, per tab. */
interface Filled {
  origin: string;
  entryId: string;
  title: string;
  username: string;
  at: number;
  /** When the user sent the form with it. */
  sentAt?: number;
  /** Logins the "couldn't sign in?" banner was shown for in this tab. */
  warned: string[];
}

const logins = new Map<string, { at: number; reply: LoginsReply }>();

/**
 * The sending frame's web origin, or `null` for anything else. An opaque
 * origin (`null`: a sandboxed frame, a `data:` page) gets nothing, even when
 * the frame's URL is a site's. Only for a browser that doesn't report
 * origins (older Firefox) is the frame named by its URL; the content script
 * doesn't start in an opaque frame, so none asks that way.
 */
function originOf(sender: WebExt.MessageSender): string | null {
  let origin = sender.origin;
  if (origin === undefined) {
    if (!sender.url) return null;
    try {
      const url = new URL(sender.url);
      if (url.protocol !== 'https:' && url.protocol !== 'http:') return null;
      origin = url.origin;
    } catch {
      return null;
    }
  }
  return /^https?:\/\/[^/]+$/.test(origin) ? origin : null;
}

/**
 * At most `burst` at once, then one per `interval` milliseconds, per tab.
 * The content script sends only logins the user put in and sent themselves
 * (content/typing.ts); this holds back anything else in the tab that sends
 * logins over and over, to learn from the banner whether a password is the
 * saved one.
 */
class RateLimit {
  private readonly tabs = new Map<number, { tokens: number; at: number }>();

  constructor(
    private readonly burst: number,
    private readonly interval: number,
  ) {}

  take(tabId: number, now = Date.now()): boolean {
    const last = this.tabs.get(tabId);
    const tokens = last
      ? Math.min(this.burst, last.tokens + (now - last.at) / this.interval)
      : this.burst;
    const allowed = tokens >= 1;
    this.tabs.set(tabId, { tokens: allowed ? tokens - 1 : tokens, at: now });
    return allowed;
  }

  forget(tabId: number): void {
    this.tabs.delete(tabId);
  }
}

const captures = new RateLimit(3, 1000);
/**
 * What a page can have the app or the browser do (start the app, open its
 * unlock window, open the connect page): a few at a time per tab, whatever
 * the content script let through.
 */
const appAsks = new RateLimit(3, 5000);
/** Pictures a tab can have read for a QR code: each takes about a hundredth of a second. */
const pictures = new RateLimit(12, 500);

function isString(value: unknown, max = MAX_FIELD): value is string {
  return typeof value === 'string' && value.length <= max;
}

async function loginsFor(origin: string): Promise<LoginsReply> {
  const cached = logins.get(origin);
  if (cached && Date.now() - cached.at < LOGINS_TTL) return cached.reply;
  const result = await request<{ logins: LoginOffer[] }>({ logins: { origin } });
  let reply: LoginsReply;
  if (result.ok) reply = { state: 'ready', logins: result.value.logins };
  else if (result.problem === 'locked') reply = { state: 'locked' };
  else if (result.problem === 'notRunning') reply = { state: 'notRunning' };
  else if (result.problem === 'unknownClient') reply = await unknownClient();
  else if (await disconnectedByApp(result.problem)) reply = { state: 'disconnected' };
  else reply = { state: 'off' };
  if (reply.state === 'ready') logins.set(origin, { at: Date.now(), reply });
  else logins.delete(origin);
  return reply;
}

/**
 * Whether the app disconnected this browser: it saw a copy of the old keys,
 * now or before. Not after the user disconnected it here, nor for one never
 * connected: those stay quiet.
 */
async function disconnectedByApp(problem: Problem): Promise<boolean> {
  if (problem === 'revoked') return true;
  return problem === 'unpaired' && (await wasDisconnected());
}

/**
 * The app doesn't know this browser. Another vault is open: the menu says
 * so (connecting again would leave the first vault's connection behind).
 * Removed in that very vault: disconnected. When that can't be told (an
 * older app, a pairing from before it named its vault), nothing.
 */
async function unknownClient(): Promise<LoginsReply> {
  switch (await whyUnknown()) {
    case 'otherVault':
      return { state: 'otherVault' };
    case 'removed':
      return { state: 'disconnected' };
    default:
      return { state: 'off' };
  }
}

/** The pages waiting for the vault to open, each with when it stops. */
const waiting = new Map<WebExt.Port, number>();
/** Whether the background is asking the app about the vault, for every page that waits. */
let watching = false;
/** Until when "not running" means the app the background started is on its way. */
let startingUntil = 0;

/**
 * Gets the vault opened for a page that waits: starts the app if it isn't
 * running (its own window asks for the master password), or has it ask in
 * its small unlock window (or bring its window forward, without a vault).
 */
async function bringUp(): Promise<void> {
  // Once for every page: another may be starting it already.
  if (Date.now() < startingUntil) return;
  // Set before asking: a first answer can be slow while the app's host
  // starts, and the watch must not take "not running" for the last word.
  startingUntil = Date.now() + LAUNCH_WAIT;
  const state = await hello();
  if (state.ok) {
    startingUntil = 0;
    if (state.value !== 'unlocked') await unlockVault();
    return;
  }
  if (state.problem !== 'notRunning' || !(await launchApp()).ok) startingUntil = 0;
}

/** Tells a waiting page whether the vault opened, and lets it go. */
function answer(port: WebExt.Port, unlocked: boolean): void {
  waiting.delete(port);
  const reply: UnlockReply = { unlocked };
  try {
    port.postMessage(reply);
    port.disconnect();
  } catch {
    // The page went meanwhile.
  }
}

/**
 * Asks the app (`hello`, which needs no pairing) every `UNLOCK_POLL` whether
 * the vault opened, while a page waits: one watch for all of them. A page
 * waits `UNLOCK_WAIT` from when it connected. All are told at once if the app
 * can't be asked or has no vault.
 */
async function watchUnlock(): Promise<void> {
  if (watching) return;
  watching = true;
  try {
    while (waiting.size > 0) {
      await new Promise((resolve) => setTimeout(resolve, UNLOCK_POLL));
      const now = Date.now();
      for (const [port, until] of waiting) if (now >= until) answer(port, false);
      if (waiting.size === 0) break;
      const state = await hello();
      if (state.ok && state.value === 'locked') continue;
      if (!state.ok && state.problem === 'notRunning' && Date.now() < startingUntil) continue;
      const unlocked = state.ok && state.value === 'unlocked';
      for (const port of [...waiting.keys()]) answer(port, unlocked);
    }
  } finally {
    watching = false;
  }
}

/** The change last queued for each session record. */
const queued = new Map<string, Promise<unknown>>();

/** Runs `work` once the changes queued before it for `record` are done. */
function serially<T>(record: string, work: () => Promise<T>): Promise<T> {
  const run = (queued.get(record) ?? Promise.resolve()).then(work, work);
  queued.set(
    record,
    run.then(
      () => undefined,
      () => undefined,
    ),
  );
  return run;
}

/** Reads a session record and changes it, one change after another, then stores it. */
function edit<V, T>(record: string, change: (all: Record<string, V>) => T): Promise<T> {
  return serially(record, async () => {
    const stored = await ext.storage.session.get(record);
    const all = (stored[record] ?? {}) as Record<string, V>;
    const result = change(all);
    await ext.storage.session.set({ [record]: all });
    return result;
  });
}

/** The logins kept for the banner, less those whose three minutes are up. */
async function readPending(): Promise<Record<string, Pending>> {
  const stored = await ext.storage.session.get('pending');
  const all = (stored.pending ?? {}) as Record<string, Pending>;
  dropExpired(all);
  return all;
}

function dropExpired(all: Record<string, Pending>, now = Date.now()): void {
  for (const [tab, pending] of Object.entries(all)) {
    if (now - pending.at > PENDING_TTL) delete all[tab];
  }
}

let expiry: ReturnType<typeof setTimeout> | undefined;

/**
 * Changes the kept logins (`edit`), dropping those whose time is up, and sets
 * a timer for the next to go. The timer lasts as long as the background:
 * once the browser stops it, `sweep` runs as it starts again.
 */
function editPending<T>(change: (all: Record<string, Pending>) => T): Promise<T> {
  return edit<Pending, T>('pending', (all) => {
    dropExpired(all);
    const result = change(all);
    clearTimeout(expiry);
    const next = Math.min(...Object.values(all).map((pending) => pending.at + PENDING_TTL));
    if (Number.isFinite(next)) expiry = setTimeout(sweep, Math.max(0, next - Date.now()) + 100);
    return result;
  });
}

function sweep(): void {
  void editPending(() => undefined).catch(() => undefined);
}

async function dropPending(tabId: number, id?: string): Promise<void> {
  await editPending((all) => {
    const pending = all[tabId];
    if (pending && (id === undefined || pending.id === id)) delete all[tabId];
  });
}

async function loadSteps(): Promise<Record<string, Step>> {
  const stored = await ext.storage.session.get('steps');
  return (stored.steps ?? {}) as Record<string, Step>;
}

async function rememberUsername(tabId: number, origin: string, username: string): Promise<void> {
  await edit<Step, void>('steps', (all) => {
    all[tabId] = { origin, username, at: Date.now() };
  });
}

async function forgetUsername(tabId: number): Promise<void> {
  await edit<Step, void>('steps', (all) => {
    delete all[tabId];
  });
}

async function loadFilled(): Promise<Record<string, Filled>> {
  const stored = await ext.storage.session.get('filled');
  return (stored.filled ?? {}) as Record<string, Filled>;
}

/** Remembers the login filled in a tab, named by the vault's list for the page. */
async function rememberFilled(tabId: number, origin: string, entryId: string): Promise<void> {
  const list = await loginsFor(origin);
  const login = list.state === 'ready' ? list.logins.find((l) => l.id === entryId) : undefined;
  if (!login) return;
  await edit<Filled, void>('filled', (all) => {
    const warned = all[tabId]?.warned ?? [];
    all[tabId] = {
      origin,
      entryId,
      title: login.title,
      username: login.username,
      at: Date.now(),
      warned,
    };
  });
}

/**
 * The logins with 2FA for the page at `origin`, the one last filled in this
 * tab first: a page that asks for a code comes after the one with the
 * password. The list is this origin's own, so the order says nothing about
 * another site's logins. An app from before codes doesn't say which logins
 * have 2FA: it needs an update.
 */
async function codeLogins(tabId: number, origin: string): Promise<LoginsReply> {
  const reply = await setupLogins(tabId, origin);
  if (reply.state !== 'ready') return reply;
  return { state: 'ready', logins: reply.logins.filter((login) => login.otp) };
}

/** The popup saved 2FA to a login of the page in this tab: its code comes first there, and is offered. */
async function otpSaved(tabId: number, origin: string, entryId: string): Promise<void> {
  await rememberFilled(tabId, origin, entryId);
  const saved: ToContent = { kind: 'otpSaved', entryId };
  await ext.tabs.sendMessage(tabId, saved, { frameId: 0 }).catch(() => undefined);
}

/** The logins of the page at `origin`, the one last filled in this tab first. */
async function setupLogins(tabId: number, origin: string): Promise<SetupLoginsReply> {
  const reply = await loginsFor(origin);
  if (reply.state !== 'ready') return reply;
  if (reply.logins.some((login) => login.otp === undefined)) return { state: 'outdatedApp' };
  const filled = (await loadFilled())[tabId];
  const last = filled && Date.now() - filled.at <= FILLED_TTL ? filled.entryId : null;
  const first = reply.logins.filter((login) => login.id === last);
  return {
    state: 'ready',
    logins: [...first, ...reply.logins.filter((login) => login.id !== last)],
    last: first.length > 0,
  };
}

/**
 * Saves the 2FA the user chose to save in the banner. It comes from a page,
 * so it is read again here, as strictly as there. The login it went to is
 * then the first its code is offered for: the site asks for one next.
 */
async function saveOtp(tabId: number, origin: string, message: NewOtp): Promise<AddOtpReply> {
  const { otp, entryId, username, replace } = message;
  const setup = isString(otp, MAX_SETUP) ? readSetup(otp) : null;
  const sound =
    (entryId === undefined || isString(entryId, 64)) &&
    (username === undefined || isString(username, MAX_USERNAME));
  if (!setup || !sound) return { ok: false, problem: 'invalid' };
  const result = await addOtp(origin, {
    otp: setup.otp,
    ...(entryId === undefined ? { username: username ?? '' } : { entryId }),
    replace: replace === true,
  });
  if (!result.ok) return { ok: false, problem: result.problem };
  logins.delete(origin);
  const added = result.value;
  if (added.status !== 'exists') await rememberFilled(tabId, origin, added.entryId);
  return { ok: true, added };
}

async function signInSent(tabId: number, origin: string): Promise<void> {
  await edit<Filled, void>('filled', (all) => {
    const filled = all[tabId];
    if (!filled || filled.origin !== origin || Date.now() - filled.at > FILLED_TTL) return;
    filled.sentAt = Date.now();
  });
}

/**
 * The login whose sign-in on this very origin was sent moments ago, unless
 * the banner was shown for it in this tab. The page then looks whether its
 * sign-in form is back.
 */
async function signInCheck(tabId: number, origin: string): Promise<SignInCheckReply> {
  const filled = (await loadFilled())[tabId];
  if (!filled?.sentAt || filled.origin !== origin) return null;
  if (Date.now() - filled.sentAt > SIGN_IN_FAILED_WITHIN) return null;
  if (filled.warned.includes(filled.entryId)) return null;
  return { entryId: filled.entryId, title: filled.title, username: filled.username };
}

async function signInWarned(tabId: number, entryId: string): Promise<void> {
  await edit<Filled, void>('filled', (all) => {
    const filled = all[tabId];
    if (!filled || filled.entryId !== entryId) return;
    filled.sentAt = undefined;
    if (!filled.warned.includes(entryId)) filled.warned.push(entryId);
  });
}

/** Moves the login the "couldn't sign in?" banner named in this tab to the recycle bin. */
async function removeWarned(tabId: number, origin: string, entryId: string): Promise<RemoveReply> {
  const filled = (await loadFilled())[tabId];
  // Only the login the banner was shown for, on its own page.
  if (!filled || filled.origin !== origin || !filled.warned.includes(entryId)) {
    return { ok: false, problem: 'expired' };
  }
  const result = await changeLogin(origin, { remove: { entryId } });
  logins.delete(origin);
  return result.ok ? { ok: true } : { ok: false, problem: result.problem };
}

/**
 * The username of a password-change form that names none: that of the login
 * filled in this tab lately on this origin, else that of the site's only
 * saved login. Empty if neither.
 */
async function changedUsername(tabId: number, origin: string): Promise<string> {
  const filled = (await loadFilled())[tabId];
  if (filled && filled.origin === origin && Date.now() - filled.at <= FILLED_TTL) {
    return filled.username;
  }
  const list = await loginsFor(origin);
  if (list.state === 'ready' && list.logins.length === 1) return list.logins[0]?.username ?? '';
  return '';
}

/** The username sent just before in this tab, on the same site as `origin`; empty if none. */
async function usernameBefore(tabId: number, origin: string): Promise<string> {
  const step = (await loadSteps())[tabId];
  if (!step || Date.now() - step.at > USERNAME_TTL) return '';
  const same = step.origin === origin || (await sameSite(step.origin, origin).catch(() => false));
  return same ? step.username : '';
}

/**
 * Keeps a typed login for the banner, if the vault doesn't have it as typed.
 * One sent without a username takes the one the tab sent just before on the
 * same site, if any: the first step of a two-step login.
 */
async function capture(
  tabId: number,
  origin: string,
  typed: string,
  password: string,
  change = false,
  fresh = false,
) {
  if (!password) return;
  let username = typed || (await usernameBefore(tabId, origin));
  let usernameFromVault = false;
  if (!username && change) {
    username = await changedUsername(tabId, origin);
    usernameFromVault = username !== '';
  }
  const check = await request<CheckResult>({ check: { origin, username, password } });
  // Kept for the banner while the vault is locked; while the app isn't
  // running, only a password to set, which would be lost: one to sign in
  // with is most likely saved already.
  const appOff = !check.ok && check.problem === 'notRunning';
  if (!check.ok && check.problem !== 'locked' && !(appOff && fresh)) return;
  if (check.ok && check.value.status === 'saved') {
    await dropPending(tabId);
    return;
  }
  const update = check.ok && check.value.status === 'update' ? check.value : null;
  await editPending((all) => {
    all[tabId] = {
      id: crypto.randomUUID(),
      tabId,
      origin,
      username,
      usernameFromVault,
      password,
      mode: update ? 'update' : 'save',
      entryId: update?.entryId,
      title: update?.title,
      ...(appOff ? { appOff } : {}),
      at: Date.now(),
    };
  });
  const offer: ToContent = { kind: 'offerSave' };
  await ext.tabs.sendMessage(tabId, offer, { frameId: 0 }).catch(() => undefined);
}

/**
 * Whether a login typed on `typedOn` belongs to the site of the page at
 * `origin`. The app knows the Public Suffix List, so it tells what a site
 * is; unless it says they are the same, they count as different.
 */
async function sameSiteAs(typedOn: string, origin: string): Promise<boolean> {
  return typedOn === origin || (await sameSite(typedOn, origin).catch(() => false));
}

/**
 * The save offer for the tab's top page at `origin`. One typed on another
 * site (a sign-in that sent the tab on, or a sign-in frame) names only that
 * site: its username and the saved login's title are not this page's
 * business. Nor is a username the vault supplied, here or elsewhere: the
 * banner names the login by its title then.
 */
async function pendingFor(tabId: number, origin: string): Promise<PendingSaveReply> {
  const pending = (await readPending())[tabId];
  if (!pending) return null;
  const site = new URL(pending.origin).host;
  // Save starts the app first: it wasn't running when the login was typed,
  // and still isn't (once it is, Save goes on as any other).
  const appOff = pending.appOff && !(await hello()).ok ? { appOff: true } : {};
  if (!(await sameSiteAs(pending.origin, origin))) {
    return { id: pending.id, site, username: '', mode: pending.mode, elsewhere: true, ...appOff };
  }
  if (pending.usernameFromVault) {
    return {
      id: pending.id,
      site,
      username: '',
      mode: pending.mode,
      title: pending.title,
      fromVault: true,
      ...appOff,
    };
  }
  return {
    id: pending.id,
    site,
    username: pending.username,
    mode: pending.mode,
    title: pending.title,
    ...appOff,
  };
}

/** An app that can't read a request (`invalid`) is too old for it: it needs an update. */
function saveProblem(problem: Problem): Problem {
  return problem === 'invalid' ? 'outdatedApp' : problem;
}

/**
 * Saves or updates the waiting login for the origin it was typed on,
 * checking again first: the vault may have changed, and the user may have
 * changed the username in the banner (`typed`; none for a banner without
 * the field). Only a page of that site has the field, so a username from
 * any other page counts for nothing. The field starts empty when the vault
 * named the login: left so, it keeps the vault's username.
 *
 * A saved login's password is changed only when the banner named that
 * login ("Update password for …?") and the user chose Update. Otherwise the
 * banner asks about it first: the vault may have been locked when the login
 * was typed, so it couldn't be checked then, or the user typed another
 * username in the banner.
 */
async function save(tabId: number, page: string, id: string, typed?: string): Promise<SaveReply> {
  const pending = (await readPending())[tabId];
  if (!pending || pending.id !== id) return { ok: false, problem: 'expired' };
  // Saved for the origin it was typed on, whichever page the banner is on.
  const { origin, password } = pending;
  const fromField =
    typed !== undefined &&
    !(pending.usernameFromVault && typed === '') &&
    (await sameSiteAs(origin, page));
  const username = fromField ? typed : pending.username;
  const check = await request<CheckResult>({ check: { origin, username, password } });
  if (!check.ok) {
    // The banner waits for the vault to open, or for the app to start, while the login waits.
    if (check.problem !== 'locked' && check.problem !== 'notRunning') {
      return { ok: false, problem: saveProblem(check.problem) };
    }
    return {
      ok: false,
      problem: check.problem,
      left: Math.max(0, pending.at + PENDING_TTL - Date.now()),
    };
  }
  const found = check.value;
  // Only an update offer names a login (`entryId`).
  if (found.status === 'update' && pending.entryId !== found.entryId) {
    const kept = await editPending((all) => {
      const now = all[tabId];
      if (!now || now.id !== id) return false;
      all[tabId] = {
        ...now,
        mode: 'update',
        entryId: found.entryId,
        title: found.title,
        ...(fromField ? { username, usernameFromVault: false } : {}),
      };
      return true;
    });
    if (!kept) return { ok: false, problem: 'expired' };
    const ask = await pendingFor(tabId, page);
    return ask ? { ok: false, ask } : { ok: false, problem: 'expired' };
  }
  let done: Result<SavedResult | null> = { ok: true, value: null };
  let mode: 'save' | 'update' | 'kept' = 'kept';
  if (found.status === 'new') {
    mode = 'save';
    done = await request<SavedResult>({ save: { origin, username, password } });
  } else if (found.status === 'update') {
    mode = 'update';
    done = await request<SavedResult>({ update: { origin, entryId: found.entryId, password } });
  }
  if (!done.ok) return { ok: false, problem: saveProblem(done.problem) };
  await dropPending(tabId, id);
  await forgetUsername(tabId);
  logins.delete(origin);
  // The project's name is the vault's business: only a page of the site it
  // was typed on hears it, as with the login's username and title.
  const project = done.value?.project;
  return isString(project, MAX_PROJECT_NAME) && (await sameSiteAs(origin, page))
    ? { ok: true, mode, project }
    : { ok: true, mode };
}

async function handle(
  message: ToBackground,
  origin: string,
  tabId: number,
  frameId: number,
): Promise<unknown> {
  switch (message.kind) {
    case 'logins':
      return loginsFor(origin);
    case 'fill': {
      if (!isString(message.entryId, 64)) return { ok: false, problem: 'invalid' };
      const result = await request<{ username: string; password: string }>({
        fill: { origin, entryId: message.entryId },
      });
      const reply: FillReply = result.ok
        ? { ok: true, username: result.value.username, password: result.value.password }
        : { ok: false, problem: result.problem };
      return reply;
    }
    case 'codeLogins':
      return codeLogins(tabId, origin);
    case 'code': {
      if (!isString(message.entryId, 64)) return { ok: false, problem: 'invalid' };
      const result = await codeFor(origin, message.entryId, true);
      const reply: CodeReply = result.ok
        ? { ok: true, code: result.value.code }
        : { ok: false, problem: result.problem };
      return reply;
    }
    case 'readQr': {
      if (frameId !== 0 || !pictures.take(tabId)) return null;
      const reply: ReadQrReply = { otp: (await setupInPicture(message))?.otp ?? null };
      return reply;
    }
    case 'setupLogins':
      return frameId === 0 ? setupLogins(tabId, origin) : { state: 'off' };
    case 'addOtp':
      return frameId === 0 ? saveOtp(tabId, origin, message) : { ok: false, problem: 'invalid' };
    case 'unlock':
      logins.delete(origin);
      if (appAsks.take(tabId)) await bringUp();
      return null;
    case 'connect':
      if (appAsks.take(tabId)) await ext.tabs.create({ url: ext.runtime.getURL('connect.html') });
      return null;
    case 'showApp':
      if (appAsks.take(tabId)) await showApp();
      return null;
    case 'capture':
      if (isString(message.username) && isString(message.password) && captures.take(tabId)) {
        const change = message.change === true;
        const fresh = change || message.fresh === true;
        await capture(tabId, origin, message.username.trim(), message.password, change, fresh);
      }
      return null;
    case 'filled':
      if (isString(message.entryId, 64)) await rememberFilled(tabId, origin, message.entryId);
      return null;
    case 'signInSent':
      await signInSent(tabId, origin);
      return null;
    case 'signInCheck':
      return frameId === 0 ? signInCheck(tabId, origin) : null;
    case 'signInWarned':
      if (isString(message.entryId, 64) && frameId === 0) {
        await signInWarned(tabId, message.entryId);
      }
      return null;
    case 'removeLogin':
      if (!isString(message.entryId, 64) || frameId !== 0) return { ok: false, problem: 'invalid' };
      return removeWarned(tabId, origin, message.entryId);
    case 'username':
      if (isString(message.username, MAX_USERNAME) && message.username.trim()) {
        await rememberUsername(tabId, origin, message.username.trim());
      }
      return null;
    case 'pendingSave':
      return frameId === 0 ? pendingFor(tabId, origin) : null;
    // The banner is the top frame's.
    case 'save': {
      if (!isString(message.id, 64) || frameId !== 0) return null;
      const typed = isString(message.username, MAX_USERNAME) ? message.username.trim() : undefined;
      return save(tabId, origin, message.id, typed);
    }
    case 'dismissSave':
      if (isString(message.id, 64) && frameId === 0) await dropPending(tabId, message.id);
      return null;
    default:
      return null;
  }
}

/** Whether `sender` is one of the extension's own pages, such as the popup. */
function fromOwnPage(sender: WebExt.MessageSender): boolean {
  return (
    sender.id === ext.runtime.id &&
    sender.tab === undefined &&
    typeof sender.url === 'string' &&
    sender.url.startsWith(ext.runtime.getURL(''))
  );
}

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (fromOwnPage(sender)) {
    const page = message as Partial<FromPage> | null;
    if (page?.kind === 'loginsChanged' && typeof page.origin === 'string') {
      logins.delete(page.origin);
      const { tabId, entryId } = page.otp ?? {};
      if (typeof tabId === 'number' && isString(entryId, 64)) {
        void otpSaved(tabId, page.origin, entryId);
      }
    }
    return false;
  }
  const origin = originOf(sender);
  const tabId = sender.tab?.id;
  if (sender.id !== ext.runtime.id || origin === null || tabId === undefined) return false;
  if (typeof message !== 'object' || message === null || !('kind' in message)) return false;
  handle(message as ToBackground, origin, tabId, sender.frameId ?? 0).then(sendResponse, () =>
    sendResponse(null),
  );
  return true;
});

// The user chose Unlock in a page's menu: ask the app, and answer the page
// once the vault opened (`watchUnlock`).
ext.runtime.onConnect.addListener((port) => {
  const sender = port.sender;
  const origin = sender ? originOf(sender) : null;
  if (
    port.name !== UNLOCK_PORT ||
    sender?.id !== ext.runtime.id ||
    sender.tab?.id === undefined ||
    origin === null ||
    !appAsks.take(sender.tab.id)
  ) {
    port.disconnect();
    return;
  }
  waiting.set(port, Date.now() + UNLOCK_WAIT);
  // The page's "still waiting" (`UNLOCK_KEEP_AWAKE`): its arrival is what
  // keeps the background running.
  port.onMessage.addListener(() => undefined);
  port.onDisconnect.addListener(() => waiting.delete(port));
  logins.delete(origin);
  void bringUp();
  void watchUnlock();
});

// The popup may have closed while the browser asked for the permission.
ext.permissions.onAdded.addListener((added) => {
  if (added.permissions?.includes('privacy')) void applyWanted();
});

ext.tabs.onRemoved.addListener((tabId) => {
  captures.forget(tabId);
  appAsks.forget(tabId);
  pictures.forget(tabId);
  void dropPending(tabId);
  void forgetUsername(tabId);
  void edit<Filled, void>('filled', (all) => {
    delete all[tabId];
  });
});

// Logins whose time ran out while the browser had the background stopped.
sweep();
