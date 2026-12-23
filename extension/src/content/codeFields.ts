// Finding the field (or fields) a page asks for a 2FA code in, and filling
// a code into them.
//
// - `autocomplete="one-time-code"` marks one, whatever its type;
// - else a text field whose name, id, label or placeholder says so: words
//   that mean nothing else ("totp", "2FA", "authenticator"), or a vaguer
//   "code" on a short numeric field or on a page about signing in with two
//   factors. Not a postal, promo, card or country code, nor one sent by SMS
//   or email, nor a recovery code;
// - or six to ten one-character fields side by side: a code split over them.
//   Fields that are only narrow need the text around them to say "code": a
//   timesheet's days and an order's quantities are narrow, too.
//
// Only what helps tell a code field apart is read, and only so much of it.

import { autocomplete, fill, isPassword, isVisible, usable } from './fields';
import { APP, describe, ONE_TIME, textIn, words, wordsOf } from './words';

/** Digits in a code an app makes: `TOTP` allows six to ten. */
const MIN_DIGITS = 6;
const MAX_DIGITS = 10;
/** How far up a split code's fields may have their common box. */
const SPLIT_DEPTH = 5;
/** The most fields of a page looked at for one that takes a code. */
const MAX_INPUTS = 200;
/** Wider than this, a field isn't for one character. */
const ONE_CHARACTER_WIDTH = 80;
/** How far around narrow fields, and in how much text, the word "code" may be. */
const NEAR_DEPTH = 3;
const NEAR_TEXT = 400;

const TYPES = new Set(['text', 'tel', 'number']);

/** Words a 2FA code often goes by, and other things too. */
const MAYBE = /code|token|(?<![a-z])pin(?![a-z])|код|kod/;
/** Other codes, and codes that don't come from the app. */
const OTHER =
  /postal|post[-_ ]?code|zip|promo|coupon|discount|voucher|gift|invit|referr|card|cvv|cvc|csc|country|(?<![a-z])area|dial|sms|e-?mail|recovery|backup|captcha|currency|language|product|project|order|track|licen[cs]e|serial|bank|sort[-_ ]?code|swift|routing|(?<![a-z])(?:tax|pincode)|source|индекс|промо|купон|скидк|карт|страны|смс|почт|резерв|восстанов|pochta|chegirma|karta|zaxira/;
/** A name for a code sent to a phone. In a label, a phone may be where the app is. */
const PHONE = /phone|mobile/;
/** A label that asks for the phone's number, to send a code to. */
const PHONE_NUMBER =
  /(?:phone|mobile|cell)[-_ ]?(?:number|no(?![a-z]))|номер\S* (?:мобильн\S* )?телефон|telefon raqam/;
/** `autocomplete` hints for something else. */
const OTHER_HINT =
  /^(?:cc-|tel(?:-|$)|postal-code$|username$|email$|address-|country|bday|transaction-|street-)/;
/** What a page about a second factor calls itself in its path. */
const TWO_FACTOR_PAGE =
  /(?<![a-z])(?:t?otp|2fa|mfa|tfa|2sv)(?![a-z])|(?:two|2|multi)[-_ ]?(?:factor|step)|challenge|verif/;

/** Where a page takes a 2FA code. */
export interface CodeFields {
  /** The one field, or one for each digit in page order. */
  inputs: HTMLInputElement[];
  /** Nothing but a 2FA code goes here, as far as can be told. */
  sure: boolean;
}

/** Marked for a 2FA code; not a password field marked so to keep autofill away. */
function isMarked(input: HTMLInputElement): boolean {
  return autocomplete(input).includes('one-time-code') && !isPassword(input);
}

/** What a field's words say it takes: surely a code from the app, maybe one, or something else. */
function said(input: HTMLInputElement): 'code' | 'maybe' | 'other' | 'nothing' {
  if (autocomplete(input).some((hint) => OTHER_HINT.test(hint))) return 'other';
  const { name, label } = describe(input);
  const all = `${name} ${label}`;
  if (PHONE_NUMBER.test(label)) return 'other';
  if (APP.test(all)) return 'code';
  if (OTHER.test(all) || PHONE.test(name)) return 'other';
  if (ONE_TIME.test(all)) return 'code';
  return MAYBE.test(all) ? 'maybe' : 'nothing';
}

/** What the page says closest around the box `fields` share, as `said` does of one field. */
function saidAround(box: Element): 'code' | 'maybe' | 'other' | 'nothing' {
  let node: Element | null = box;
  for (let depth = 0; node && depth <= NEAR_DEPTH; depth += 1) {
    const text = textIn(node, NEAR_TEXT);
    if (text === null) break;
    const all = wordsOf(text);
    // Around a code, a way without the app is often named, too.
    if (APP.test(all) || ONE_TIME.test(all)) return 'code';
    if (OTHER.test(all)) return 'other';
    if (MAYBE.test(all)) return 'maybe';
    node = node.parentElement;
  }
  return 'nothing';
}

/** Whether `input` takes a short number: by its type, keyboard, pattern or length. */
function isShortNumber(input: HTMLInputElement): boolean {
  const { maxLength } = input;
  // Room for a space in the middle of the code.
  if (maxLength >= 0 && (maxLength < MIN_DIGITS || maxLength > MAX_DIGITS + 1)) return false;
  const digits = /\\d|\[0-9\]/.test(input.pattern);
  const keyboard = input.inputMode === 'numeric' || input.inputMode === 'decimal';
  return maxLength >= 0 || input.type === 'number' || input.type === 'tel' || keyboard || digits;
}

/** Whether `input` is for one character: it takes no more, or has no room for more. */
function isOneCharacter(input: HTMLInputElement): boolean {
  if (!TYPES.has(input.type) && input.type !== 'password') return false;
  if (input.maxLength > 0) return input.maxLength === 1;
  const { width, height } = input.getBoundingClientRect();
  return width > 0 && width <= ONE_CHARACTER_WIDTH && width <= height * 1.6;
}

/** The one-character fields side by side that `input` is one of, and the box they share. */
function splitFields(input: HTMLInputElement): { box: Element; fields: HTMLInputElement[] } | null {
  const partOf = (field: HTMLInputElement) => isOneCharacter(field) || isMarked(field);
  if (!partOf(input)) return null;
  let box = input.parentElement;
  for (let depth = 0; box && depth < SPLIT_DEPTH; depth += 1) {
    const fields = [...box.querySelectorAll('input')].filter(
      (field) => usable(field) && partOf(field),
    );
    if (fields.length >= MIN_DIGITS) return fields.length <= MAX_DIGITS ? { box, fields } : null;
    box = box.parentElement;
  }
  return null;
}

/** Whether the page's own address says it is about a second factor. */
function onTwoFactorPage(input: HTMLInputElement): boolean {
  return TWO_FACTOR_PAGE.test(words([input.ownerDocument.location?.pathname]));
}

/**
 * Where the page takes the 2FA code that `input` is for, whole or in part;
 * `null` if it isn't. `about2fa`: whether the page is known to be about 2FA.
 */
export function codeFieldsFor(
  input: HTMLInputElement,
  about2fa = onTwoFactorPage(input),
): CodeFields | null {
  if (!usable(input)) return null;
  const split = splitFields(input);
  if (split) {
    const { box, fields: inputs } = split;
    if (inputs.some(isMarked)) return { inputs, sure: true };
    const own = said(input);
    if (own === 'other') return null;
    // Made for one character each, or said to be a code.
    if (own === 'code' || inputs.every((field) => field.maxLength === 1)) {
      return { inputs, sure: true };
    }
    const around = own === 'maybe' ? own : saidAround(box);
    if (around === 'other' || (around === 'nothing' && !about2fa)) return null;
    return { inputs, sure: around === 'code' };
  }
  // One digit of something that isn't six to ten long.
  if (input.maxLength === 1) return null;
  if (isMarked(input)) return { inputs: [input], sure: true };
  if (!TYPES.has(input.type)) return null;
  const says = said(input);
  if (says === 'code') return { inputs: [input], sure: true };
  if (says !== 'maybe') return null;
  return isShortNumber(input) || about2fa ? { inputs: [input], sure: false } : null;
}

/** The empty field, or fields, of a page that sets 2FA up where its first code goes. */
export function findCodeFields(doc: Document = document): CodeFields | null {
  const all = [...doc.querySelectorAll('input')]
    .slice(0, MAX_INPUTS)
    .map((input) => codeFieldsFor(input, true))
    .filter((fields) => fields?.inputs.every((input) => input.value === ''));
  return all.find((fields) => fields?.sure) ?? all.find(Boolean) ?? null;
}

/** Whether `code` goes into `fields` whole. */
export function takesCode({ inputs }: CodeFields, code: string): boolean {
  if (!inputs.every((input) => input.isConnected && isVisible(input))) return false;
  const [first] = inputs;
  if (inputs.length > 1) return inputs.length === code.length;
  return first !== undefined && (first.maxLength < 0 || first.maxLength >= code.length);
}

const nextTask = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

/**
 * Fills `code` into `fields`, which take it (`takesCode`). A split code goes
 * in digit by digit, as if typed: such fields follow the focus and the keys,
 * and a page's framework needs a moment to note each. Stops if the page
 * takes the fields away meanwhile. Never sends the form.
 */
export async function fillCode({ inputs }: CodeFields, code: string): Promise<void> {
  const [first] = inputs;
  if (inputs.length === 1 && first) {
    fill(first, code);
    first.focus();
    return;
  }
  for (const [at, input] of inputs.entries()) {
    if (!input.isConnected) return;
    const key = code.charAt(at);
    const press = { key, code: `Digit${key}`, bubbles: true, cancelable: true, composed: true };
    input.focus();
    await nextTask();
    input.dispatchEvent(new KeyboardEvent('keydown', press));
    fill(input, key);
    input.dispatchEvent(new KeyboardEvent('keyup', press));
    await nextTask();
  }
}
