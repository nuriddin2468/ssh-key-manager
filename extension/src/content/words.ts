// The words a page puts on and around a field, for telling what it is for.
// Only what helps with that is read, and only so much of it.

/** The most a page gets to say about one field. */
const MAX_WORDS = 300;

/** Words for the app that makes the codes: whatever else the page says, a code from it. */
export const APP =
  /(?<![a-z])totp(?:[-_ ]?(?:code|token|pin|input|field|value))?(?![a-z])|authenticator|аутентификатор|autentifikator/;
/** Words a one-time code goes by. Whole ones: "otpravitel" and "totprice" are others. */
export const ONE_TIME =
  /(?<![a-z])(?:otp|2fa|mfa|tfa|2sv)(?:code|token|pin|input|field|value|digit)?s?(?![a-z])|(?<![a-z])(?:two|2|multi)[-_ ]?(?:factor|step)|(?<![a-z])auth(?:entication)?[-_ ]?code|one[-_ ]?time[-_ ]?(?:code|pass|pin|token)|двухфактор|двухэтап|одноразов|ikki (?:bosqich|faktor)|bir martalik/;

/** `text` in lower case, split where camelCase starts a word: "userLogin" is "user login". */
export function wordsOf(text: string): string {
  return text.replace(/([a-z\d])([A-Z])/g, '$1 $2').toLowerCase();
}

/** `texts` as words in lower case, only so much of each. */
export function words(texts: (string | null | undefined)[]): string {
  return wordsOf(texts.map((text) => (text ?? '').trim().slice(0, MAX_WORDS)).join(' '));
}

/** What the page calls a field in its code, and what it says of it to people. */
export function describe(input: HTMLInputElement): { name: string; label: string } {
  const doc = input.ownerDocument;
  const labelled = (input.getAttribute('aria-labelledby') ?? '')
    .split(/\s+/, 4)
    .map((id) => (id ? doc.getElementById(id)?.textContent : null));
  const labels = [...(input.labels ?? [])].slice(0, 2).map((label) => label.textContent);
  return {
    name: words([input.name, input.id]),
    label: words([input.placeholder, input.getAttribute('aria-label'), ...labelled, ...labels]),
  };
}

/**
 * The text in `element`, without that of scripts and styles, or only what
 * comes before `until` in it; `null` if it is longer than `most`.
 */
export function textIn(element: Element, most: number, until?: Element): string | null {
  const texts = element.ownerDocument.createTreeWalker(element, NodeFilter.SHOW_TEXT);
  let text = '';
  for (let seen = 0; texts.nextNode(); seen += 1) {
    const { data, parentElement } = texts.currentNode as Text;
    if (until?.contains(parentElement)) return text;
    // Spaces that only lay the page's code out don't count, and two boxes' words stay apart.
    if (!parentElement?.matches('script, style, noscript, template')) {
      text += `${data.replace(/\s+/g, ' ')} `;
    }
    if (text.length > most || seen > most) return null;
  }
  return text;
}
