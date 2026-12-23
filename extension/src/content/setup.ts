// Finding what a page gives to set 2FA up with: a link to an `otpauth://`
// address, a QR code with one (setupQr.ts), or the setup key it shows for
// typing in by hand.
//
// A key is told from other text by its shape (base32 with at least one digit,
// in one piece or in groups, in one case) and by what stands around it: words
// about signing in with two factors. A page with several is showing something
// else, such as recovery codes. Only what people can see counts.
//
// The page's text is read here, in the page, only so much of it, and kept
// nowhere but in the one key found.

import { MAX_SETUP, readKey, readSetup, type Setup } from '../shared/otpauth';
import { isVisible } from './fields';

/** Pieces of text looked at in one go, and the longest that may hold a key. */
const MAX_TEXTS = 6000;
const MAX_TEXT = 400;
/** Links and fields looked at. */
const MAX_ELEMENTS = 200;
/** How far up a key in pieces (a group in each element) may have its whole. */
const WHOLE_DEPTH = 3;
/** Groups in a key at most. */
const MAX_PIECES = 32;
/** How far up, and in how much text, the words about 2FA may be. */
const NEAR_DEPTH = 7;
const NEAR_TEXT = 4000;

/** A key in one piece, or in groups of four (the last may be shorter), in one case. */
const KEY =
  /(?<![\w+/=.@-])(?:[A-Z2-7]{16,128}|[a-z2-7]{16,128}|(?:[A-Z2-7]{4}[ \u00a0-]){3,31}[A-Z2-7]{1,4}|(?:[a-z2-7]{4}[ \u00a0-]){3,31}[a-z2-7]{1,4})={0,6}(?![\w+/=@-])/g;
/** A piece of one: a group in an element of its own. */
const PIECE = /^[A-Z2-7]{2,8}$|^[a-z2-7]{2,8}$/;
/** What a page says around a key for an authenticator app. */
const TWO_FACTOR =
  /authenticat(?:or|ion app)|\b(?:2fa|mfa|totp|otp)\b|(?:two|2|multi)[- ]?(?:factor|step)|one[- ]time (?:code|pass)|qr[- ]?code|аутентификатор|двухфактор|двухэтап|одноразов|qr[- ]?код|autentifikator|ikki (?:bosqich|faktor)|qr[- ]?kod/i;
/** And around a QR code for one. */
const SCAN = /\bscan\b|сканир|skaner/i;
/** Words for keys that aren't for an app: codes to keep for later. */
const OTHER = /recovery|backup code|резервн|восстановлен|zaxira|tiklash/i;

/** The keys within `text`, except what might be words. */
function keysIn(text: string): string[] {
  const keys: string[] = [];
  for (const [found] of text.matchAll(KEY)) {
    const key = readKey(found.replace(/\u00a0/g, ' '));
    // Without a digit it may be words: few keys have none.
    if (key && /[2-7]/.test(key)) keys.push(key);
  }
  return keys;
}

/** The text in `element`, without that of scripts and styles; `null` if there is much of it. */
function textIn(element: Element): string | null {
  const texts = element.ownerDocument.createTreeWalker(element, NodeFilter.SHOW_TEXT);
  let text = '';
  for (let seen = 0; texts.nextNode(); seen += 1) {
    const { data, parentElement } = texts.currentNode as Text;
    if (!parentElement?.matches('script, style, noscript, template')) text += data;
    if (text.length > NEAR_TEXT || seen > NEAR_TEXT) return null;
  }
  return text;
}

/**
 * The text around `element` says it is about 2FA, and not about recovery
 * codes. A `picture` of a QR code tells itself what it is for: words about
 * scanning one do too, and recovery codes near it don't matter.
 */
export function isAbout2fa(element: Element, picture = false): boolean {
  let node: Element | null = element;
  for (let depth = 0; node && depth < NEAR_DEPTH; depth += 1) {
    const text = textIn(node);
    if (text === null) return false;
    if (!picture && OTHER.test(text)) return false;
    if (TWO_FACTOR.test(text) || (picture && SCAN.test(text))) return true;
    node = node.parentElement;
  }
  return false;
}

/** The whole of a key whose groups are elements of their own, around `piece`. */
function wholeOf(piece: Element): { element: Element; text: string } | null {
  let node = piece.parentElement;
  for (let depth = 0; node && depth < WHOLE_DEPTH; depth += 1) {
    // Of a box with more in it, not even the rest is looked at.
    if (node.childNodes.length > MAX_PIECES * 2) return null;
    const pieces = piecesIn(node);
    if (!pieces) return null;
    if (pieces.length >= 4) return { element: node, text: pieces.join('') };
    node = node.parentElement;
  }
  return null;
}

/** The texts of a box's children, if each is a piece of a key and nothing else. */
function piecesIn(box: Element): string[] | null {
  const pieces: string[] = [];
  for (const child of box.childNodes) {
    // A box of boxes isn't a group; its text may be the whole page's.
    if (child.childNodes.length > 1) return null;
    const text = child.textContent?.trim();
    if (!text) continue;
    if (!PIECE.test(text) || pieces.length === MAX_PIECES) return null;
    pieces.push(text);
  }
  return pieces;
}

function linkedSetup(doc: Document): Setup | null {
  const links = [...doc.querySelectorAll<HTMLAnchorElement>('a[href^="otpauth:" i]')]
    .slice(0, MAX_ELEMENTS)
    .filter(isVisible)
    .map((link) => link.getAttribute('href') ?? '')
    .map((href) => (href.length <= MAX_SETUP ? readSetup(href) : null))
    .filter((setup) => setup !== null);
  return only(links);
}

/** The one setup of `all`, however often the page shows it; `null` for several. */
function only(all: Setup[]): Setup | null {
  const [first] = all;
  return first && all.every(({ key }) => key === first.key) ? first : null;
}

function shownKey(doc: Document): Setup | null {
  if (!doc.body) return null;
  const found: Setup[] = [];
  const note = (element: Element, text: string) => {
    const keys = keysIn(text);
    if (keys.length === 0 || !(element instanceof HTMLElement)) return;
    if (!isVisible(element) || !isAbout2fa(element)) return;
    for (const key of keys) found.push({ otp: key, key, issuer: '', account: '' });
  };
  const walker = doc.createTreeWalker(doc.body, NodeFilter.SHOW_TEXT);
  const wholes = new Set<Element>();
  for (let at = 0; at < MAX_TEXTS && walker.nextNode(); at += 1) {
    const node = walker.currentNode as Text;
    const element = node.parentElement;
    if (!element || node.length < 2 || node.length > MAX_TEXT) continue;
    if (element.matches('script, style, noscript, textarea')) continue;
    const text = node.data.trim();
    if (!PIECE.test(text)) {
      note(element, text);
      continue;
    }
    const whole = wholeOf(element);
    if (!whole || wholes.has(whole.element)) continue;
    wholes.add(whole.element);
    note(whole.element, whole.text);
  }
  // A key to copy is often in a field that can't be changed.
  const fields = doc.querySelectorAll<HTMLInputElement>(
    'input[readonly], input[disabled], textarea[readonly]',
  );
  for (const field of [...fields].slice(0, MAX_ELEMENTS)) {
    if (field.value.length <= MAX_TEXT) note(field, field.value.trim());
  }
  return only(found);
}

/**
 * What the page sets 2FA up with, if it shows one such thing. `qr` finds it
 * in a QR code: that says more than a bare key (whose it is, how long the
 * codes are), so it goes first.
 */
export async function findSetup(
  qr: () => Promise<Setup | null>,
  doc: Document = document,
): Promise<Setup | null> {
  return linkedSetup(doc) ?? (await qr()) ?? shownKey(doc);
}
