// Messages from the content scripts to the background script, and back.
// The background takes the page's origin from the browser (the sender),
// never from the message.

import type { SaveOffer } from '../content/surfaces';
import type { AddedOtp, LoginOffer, NewOtp, Problem } from './client';

/** The most pixels a side of a picture may have. */
export const MAX_PICTURE = 512;

/** A picture from a page, small and grey. */
export interface Picture {
  width: number;
  height: number;
  /** A byte for each pixel, row by row, in base64. */
  grey: string;
}

export type ToBackground =
  /** The logins for the sending frame's page. */
  | { kind: 'logins' }
  /** The username and password of a login the user picked. */
  | { kind: 'fill'; entryId: string }
  /** The logins with 2FA for the sending frame's page, the one last filled in the tab first. */
  | { kind: 'codeLogins' }
  /** The 2FA code of a login the user picked. */
  | { kind: 'code'; entryId: string }
  /** Read the QR code in a picture the top page shows: a 2FA setup, or nothing. */
  | ({ kind: 'readQr' } & Picture)
  /** The logins 2FA the top page shows can be saved to, the one last filled in the tab first. */
  | { kind: 'setupLogins' }
  /** Save the 2FA the user chose to in the banner. */
  | ({ kind: 'addOtp' } & NewOtp)
  /** Bring the app forward to unlock the vault. */
  | { kind: 'unlock' }
  /** Open the page that connects this browser to the app again. */
  | { kind: 'connect' }
  /** Bring the app's window forward: another vault is open there. */
  | { kind: 'showApp' }
  /**
   * A login form was sent with these values. `change`: a password-change
   * form, whose `password` is the new one. `fresh`: a password to set (a
   * sign-up or a change), kept even while the app isn't running.
   */
  | {
      kind: 'capture';
      username: string;
      password: string;
      change?: boolean;
      fresh?: boolean;
    }
  /** The login the user picked was filled into the page's password field. */
  | { kind: 'filled'; entryId: string }
  /** The user sent the form with the password filled from the vault. */
  | { kind: 'signInSent' }
  /** Did a sign-in with a filled login just fail on this page? */
  | { kind: 'signInCheck' }
  /** The "couldn't sign in?" banner is shown for this login: not again in this tab. */
  | { kind: 'signInWarned'; entryId: string }
  /** Move the login the banner names to the vault's recycle bin. */
  | { kind: 'removeLogin'; entryId: string }
  /** The first step of a two-step login was sent with this username. */
  | { kind: 'username'; username: string }
  /** The save offer waiting for this tab, if any. */
  | { kind: 'pendingSave' }
  /** Save it, with the username in the banner's field if it has one. */
  | { kind: 'save'; id: string; username?: string }
  | { kind: 'dismissSave'; id: string };

/**
 * From the extension's own pages (the popup): the logins of `origin` changed.
 * `otp`: one got its 2FA, set up on the page in this tab, which asks for the
 * first code next.
 */
export type FromPage = {
  kind: 'loginsChanged';
  origin: string;
  otp?: { tabId: number; entryId: string };
};

/** From the background to a tab's top frame. */
export type ToContent =
  | { kind: 'offerSave' }
  /** The popup saved the 2FA the page sets up to this login: offer its first code. */
  | { kind: 'otpSaved'; entryId: string };

export type LoginsReply =
  | { state: 'ready'; logins: LoginOffer[] }
  | { state: 'locked' }
  /** Paired, but the app isn't running: the menu offers to open it. */
  | { state: 'notRunning' }
  /**
   * This browser was connected, and the app disconnected it: removed in its
   * list of browsers, or it saw a copy of the old keys.
   */
  | { state: 'disconnected' }
  /**
   * Another vault is open than the one this browser was connected to: the
   * menu says so, and offers the app, not to connect again (which would
   * leave the first vault's connection behind).
   */
  | { state: 'otherVault' }
  /** To `codeLogins`: the app is from before it made codes for the browser. */
  | { state: 'outdatedApp' }
  /** Never connected, or disconnected here, app not reachable, or anything else: show nothing. */
  | { state: 'off' };

/**
 * The port a page opens when the user chose an action that needs the vault
 * open (Unlock or Open in its menu, Save or Move to recycle bin in a
 * banner): the background starts the app if it isn't running, or asks it to
 * unlock the vault, then answers `UnlockReply` once the vault opened, or
 * `UNLOCK_WAIT` after the page connected. The page disconnects when it stops
 * waiting; so does a page that goes.
 */
export const UNLOCK_PORT = 'unlock';

/** How long after the user asked to unlock the vault a page waits for it to open. */
export const UNLOCK_WAIT = 2 * 60_000;

/**
 * How often a waiting page says on its port that it still waits. Firefox
 * ends a background that had no event for 30 seconds, its ports with it;
 * a message from a page is one, in Chrome too.
 */
export const UNLOCK_KEEP_AWAKE = 10_000;

/** Whether the vault opened after the user asked to unlock it, within `UNLOCK_WAIT`. */
export type UnlockReply = { unlocked: boolean };

export type FillReply =
  | { ok: true; username: string; password: string }
  | { ok: false; problem: Problem };

export type CodeReply = { ok: true; code: string } | { ok: false; problem: Problem };

/** What the QR code in a picture sets 2FA up with, an `otpauth://` address; `null` if it has none. */
export interface ReadQrReply {
  otp: string | null;
}

/** `last`: the first of the logins is the one last filled in the tab. */
export type SetupLoginsReply = LoginsReply & { last?: boolean };

export type AddOtpReply = { ok: true; added: AddedOtp } | { ok: false; problem: Problem };

export type SaveReply =
  /**
   * Saved, the saved login's password updated, or already saved as it was
   * typed (`kept`). `project`: the project a new login went into, the one
   * holding the site's other logins (an older app doesn't say).
   */
  | { ok: true; mode: 'save' | 'update' | 'kept'; project?: string }
  /**
   * Not saved: the vault has a login with this username and another
   * password, which the banner didn't name. The banner asks about that one
   * now, as `ask` says: Save doesn't overwrite a login the user wasn't shown.
   */
  | { ok: false; ask: SaveOffer }
  /**
   * Not saved. When the vault is locked, `left` says how long the login
   * still waits here to be saved (the three minutes from when it was typed).
   */
  | { ok: false; problem: Problem; left?: number };

export type PendingSaveReply = SaveOffer | null;

/** A sign-in with a login filled from the vault that seems to have failed. */
export interface FailedSignIn {
  entryId: string;
  title: string;
  username: string;
}

export type SignInCheckReply = FailedSignIn | null;

export type RemoveReply = { ok: true } | { ok: false; problem: Problem };
