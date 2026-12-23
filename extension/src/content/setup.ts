// Finding what a page gives to set 2FA up with: a link to an `otpauth://`
// address, a QR code with one (setupQr.ts), or the setup key it shows for
// typing in by hand.
//
// A key is told from other text by its shape (base32 with at least one digit,
// in one piece or in groups, in one case) and by what stands around it: words
// about setting an authenticator app up, or about a setup key. In doubt it is
// none: the user can still paste it in the popup. A page with several is
// showing something else, such as recovery codes. Only what people can see
// counts.
//
// The page's text is read here, in the page, only so much of it, and kept
// nowhere but in the one key found.

import { MAX_SETUP, readKey, readSetup, type Setup } from '../shared/otpauth';
import { isVisible } from './fields';
import { describe, textIn } from './words';

/** What one way to give a setup has on the page: one, `several` different ones, or none. */
export type Found = Setup | 'several' | null;

/** Pieces of text looked at in one go, and the longest that may hold a key. */
const MAX_TEXTS = 6000;
const MAX_TEXT = 400;
/** Links and fields looked at. */
const MAX_ELEMENTS = 200;
/** How far up a key in pieces (a group in each element) may have its whole. */
const WHOLE_DEPTH = 3;
/** Groups in a key at most. */
const MAX_PIECES = 32;
/** How far up, and in how much text, the words about setting 2FA up may be. */
const NEAR_DEPTH = 7;
const NEAR_TEXT = 800;
/** How close before a key that looks like a name or a password its words are. */
const CLOSE_TEXT = 80;

/** A key in one piece, or in groups of four (the last may be shorter), in one case. */
const KEY =
  /(?<![\w+/=.@-])(?:[A-Z2-7]{16,128}|[a-z2-7]{16,128}|(?:[A-Z2-7]{4}[ \u00a0-]){3,31}[A-Z2-7]{1,4}|(?:[a-z2-7]{4}[ \u00a0-]){3,31}[a-z2-7]{1,4})={0,6}(?![\w+/=@-])/g;
/** A piece of one: a group in an element of its own. */
const PIECE = /^[A-Z2-7]{2,8}$|^[a-z2-7]{2,8}$/;
/** What a page says when an authenticator app is being set up. */
const APP_SETUP =
  /authenticat(?:or|ion app)|\bqr\b|\bscan|barcode|аутентификатор|сканир|штрих-?код|autentifikator|skaner/i;
/** What it calls the key to type in there. */
const SETUP_KEY =
  /(?:set[- ]?up|secret|manual entry) (?:key|code)|(?:2fa|mfa|totp|otp|(?:two|2)[- ]factor|authenticator) (?:key|secret)|(?:enter|type|copy|paste|add) (?:in )?(?:the|this) (?:key|secret)|manually|(?:can(?:['’]?t|not)|unable to) scan|(?:секретн\S*|этот|следующий) (?:ключ|код)|ключ\S* (?:настройки|установки|2fa|totp)|(?:введите|вставьте|скопируйте) ключ|вручную|(?:maxfiy|sozlash|ushbu|quyidagi) kalit|kalitni (?:\S+ )?(?:kiriting|nusxalang)|maxfiy kod/i;
/** Words for other keys and codes: those to keep for later, and those for programs. */
const OTHER =
  /recovery|(?:backup|emergency|scratch|single[- ]use) code|(?:access|api|licen[cs]e|product|activation)[- ]?key|client secret|резервн|аварийн|запасн|восстановлен|ключ\S* (?:доступа|api)|api[- ]?ключ|лицензи|zaxira|favqulodda|tiklash|litsenziya|api[- ]?kalit/i;
/** The id of an access key of Amazon's cloud, base32 by chance. */
const CLOUD_ID = /^A[KS]IA[A-Z2-7]{16}$/;

interface Candidate {
  key: string;
  /** What its own piece of text says before it. */
  lead: string;
  /** In lower case and one piece, as a username or a password would be. */
  plain: boolean;
}

/** The keys within `text`, except what might be words. */
function keysIn(text: string): Candidate[] {
  const keys: Candidate[] = [];
  for (const match of text.matchAll(KEY)) {
    const [found] = match;
    const key = readKey(found.replace(/\u00a0/g, ' '));
    // Without a digit it may be words: few keys have none.
    if (!key || !/[2-7]/.test(key) || CLOUD_ID.test(key)) continue;
    keys.push({ key, lead: text.slice(0, match.index), plain: /^[a-z2-7]+=*$/.test(found) });
  }
  return keys;
}

/**
 * The text around `element` says that `candidate` in it is a key to set an
 * authenticator app up with. Words about 2FA alone don't: a page about
 * security shows names, passwords and other keys next to them.
 */
function isSetupKey(element: HTMLElement, { lead, plain }: Candidate): boolean {
  const field = element instanceof HTMLInputElement ? describe(element) : null;
  const own = field ? `${field.name} ${field.label} ` : '';
  let node: Element | null = element;
  for (let depth = 0; node && depth < NEAR_DEPTH; depth += 1) {
    const text = textIn(node, NEAR_TEXT);
    if (text === null) return false;
    if (OTHER.test(own + text)) return false;
    if (plain) {
      const before = `${textIn(node, NEAR_TEXT, element) ?? ''}${own}${lead}`;
      if (SETUP_KEY.test(before.slice(-CLOSE_TEXT))) return true;
    } else if (APP_SETUP.test(own + text) || SETUP_KEY.test(own + text)) return true;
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

function linkedSetup(doc: Document): Found {
  const links = [...doc.querySelectorAll<HTMLAnchorElement>('a[href^="otpauth:" i]')]
    .slice(0, MAX_ELEMENTS)
    .filter(isVisible)
    .map((link) => link.getAttribute('href') ?? '')
    .map((href) => (href.length <= MAX_SETUP ? readSetup(href) : null))
    .filter((setup) => setup !== null);
  return only(links);
}

/** The one setup of `all`, however often the page shows it. */
export function only(all: Setup[]): Found {
  const [first] = all;
  if (!first) return null;
  return all.every(({ key }) => key === first.key) ? first : 'several';
}

function shownKey(doc: Document): Found {
  if (!doc.body) return null;
  const found: Setup[] = [];
  const note = (element: Element, text: string) => {
    const candidates = keysIn(text);
    if (candidates.length === 0 || !(element instanceof HTMLElement) || !isVisible(element)) return;
    for (const candidate of candidates) {
      const { key } = candidate;
      if (isSetupKey(element, candidate)) found.push({ otp: key, key, issuer: '', account: '' });
    }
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
/**
 * What the page sets 2FA up with. A link says more than a bare key (whose it
 * is, how long the codes are), and so does a QR code, which `qr` finds: they
 * go first. With several of a kind it isn't clear which one is meant: then
 * there is none.
 */
export async function findSetup(
  qr: () => Promise<Found>,
  doc: Document = document,
): Promise<Setup | null> {
  const found = linkedSetup(doc) ?? (await qr()) ?? shownKey(doc);
  return found === 'several' ? null : found;
}
