// Reading what a site gives to set 2FA up with: an `otpauth://` address (in
// a link or a QR code), or the bare base32 key it shows for typing in.
//
// It comes from a page, so nothing of it is taken as it is: only a TOTP
// address the app can make codes from passes, and what goes on to the app is
// written anew from the few parts it needs.

export interface Setup {
  /** For the app: an `otpauth://` address, or the bare key in capitals. */
  otp: string;
  /** The key alone, to tell two of them apart. */
  key: string;
  /** Who the codes are for, as the address says; empty if it doesn't. */
  issuer: string;
  account: string;
}

/** The longest text that is looked at. */
export const MAX_SETUP = 2048;
/** Base32 characters of a key: 80 bits, the least sites use, to the most that make sense. */
const MIN_KEY = 16;
const MAX_KEY = 256;
const MAX_ISSUER = 100;
/** The longest username the app takes from a browser. */
const MAX_ACCOUNT = 256;
/** What the app makes codes for (`parse_totp` in the vault). */
const MIN_DIGITS = 6;
const MAX_DIGITS = 10;
const MAX_PERIOD = 300;
const ALGORITHMS = ['SHA1', 'SHA256', 'SHA512'];

/** A base32 key without the spaces, dashes and padding it may be shown with; `null` if it isn't one. */
export function readKey(text: string): string | null {
  if (text.length > MAX_SETUP) return null;
  const key = text.replace(/[\s-]/g, '').replace(/=+$/, '').toUpperCase();
  if (key.length < MIN_KEY || key.length > MAX_KEY) return null;
  return /^[A-Z2-7]+$/.test(key) ? key : null;
}

/** `text` on one line, without control characters, and only so much of it. */
function plain(text: string, most: number): string {
  // biome-ignore lint/suspicious/noControlCharactersInRegex: they are what goes.
  const line = text.replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ').trim();
  return [...line].slice(0, most).join('').trim();
}

/** A whole number a parameter gives, `usual` if the address doesn't have it; `null` if out of range. */
function numberOf(
  parameters: URLSearchParams,
  name: string,
  usual: number,
  least: number,
  most: number,
): number | null {
  const value = parameters.get(name);
  if (value === null) return usual;
  if (!/^\d{1,3}$/.test(value)) return null;
  const number = Number(value);
  return number >= least && number <= most ? number : null;
}

function readAddress(text: string): Setup | null {
  let url: URL;
  let label: string;
  try {
    url = new URL(text);
    label = decodeURIComponent(url.pathname.replace(/^\/+/, ''));
  } catch {
    return null;
  }
  // Codes by time only: the app makes no others (`hotp`).
  if (url.protocol !== 'otpauth:' || url.host.toLowerCase() !== 'totp') return null;
  const parameters = url.searchParams;
  // Said twice, it isn't clear which one the site means.
  for (const name of ['secret', 'issuer', 'algorithm', 'digits', 'period']) {
    if (parameters.getAll(name).length > 1) return null;
  }
  const key = readKey(parameters.get('secret') ?? '');
  const digits = numberOf(parameters, 'digits', 6, MIN_DIGITS, MAX_DIGITS);
  const period = numberOf(parameters, 'period', 30, 1, MAX_PERIOD);
  const algorithm = (parameters.get('algorithm') || 'SHA1').toUpperCase().replace('-', '');
  if (!key || digits === null || period === null || !ALGORITHMS.includes(algorithm)) return null;

  const colon = label.indexOf(':');
  const issuer = plain(parameters.get('issuer') || label.slice(0, Math.max(colon, 0)), MAX_ISSUER);
  const account = plain(label.slice(colon + 1), MAX_ACCOUNT);
  const name = encodeURIComponent([issuer, account].filter(Boolean).join(':') || '2FA');
  const issued = issuer ? `&issuer=${encodeURIComponent(issuer)}` : '';
  const otp = `otpauth://totp/${name}?secret=${key}&period=${period}&digits=${digits}&algorithm=${algorithm}${issued}`;
  return otp.length > MAX_SETUP ? null : { otp, key, issuer, account };
}

/** The place of a login that isn't there yet, among those to save 2FA to. */
export const NEW_LOGIN = 'new';

/**
 * The login of a site that 2FA for `account` most likely goes to: the one
 * the account names, else the one just filled (`last`), else the only one;
 * a new one if the site has none. `null` when nothing tells which.
 */
export function likelyLogin(
  logins: { id: string; username: string }[],
  account: string,
  last?: string,
): string | null {
  if (logins.length === 0) return NEW_LOGIN;
  const name = account.toLowerCase();
  const named = logins.filter(({ username }) => name && username.toLowerCase() === name);
  if (named.length === 1) return named[0]?.id ?? null;
  return last ?? (logins.length === 1 ? (logins[0]?.id ?? null) : null);
}

/** What `text` sets 2FA up with, an address or a bare key; `null` if nothing the app can use. */
export function readSetup(text: string): Setup | null {
  if (text.length > MAX_SETUP) return null;
  const trimmed = text.trim();
  if (/^otpauth:/i.test(trimmed)) return readAddress(trimmed);
  const key = readKey(trimmed);
  return key ? { otp: key, key, issuer: '', account: '' } : null;
}
