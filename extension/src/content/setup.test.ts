import { afterEach, describe, expect, it } from 'vitest';
import { findSetup } from './setup';

const KEY = 'JBSWY3DPEHPK3PXP';
const LINK = `otpauth://totp/Bank:nina?secret=${KEY}&issuer=Bank`;

/** What the finder makes of a page with this in its body. */
function on(html: string): string | null {
  document.body.innerHTML = html;
  return findSetup()?.key ?? null;
}

afterEach(() => {
  document.body.innerHTML = '';
});

describe('a setup link', () => {
  it('is found, whatever the page says around it', () => {
    document.body.innerHTML = `<a href="${LINK}">Open in app</a>`;
    expect(findSetup()).toMatchObject({ key: KEY, issuer: 'Bank', account: 'nina' });
    expect(on(`<a href="OTPAUTH://totp/x?secret=${KEY}"><img></a>`)).toBe(KEY);
  });

  it('is not, hidden, broken or among others', () => {
    expect(on(`<a hidden href="${LINK}">x</a>`)).toBeNull();
    expect(on('<a href="otpauth://totp/x?secret=1">x</a>')).toBeNull();
    expect(
      on(`<a href="${LINK}">x</a><a href="otpauth://totp/x?secret=KRSXG5CTMVRXEZLU">y</a>`),
    ).toBe(null);
    expect(on(`<a href="${LINK}">x</a><a href="${LINK}">y</a>`)).toBe(KEY);
  });
});

describe('a setup key', () => {
  it.each([
    ['in one piece', `<p>Scan the QR code, or enter <code>${KEY}</code></p>`],
    ['in groups', '<p>Authenticator app</p><b>jbsw y3dp ehpk 3pxp</b>'],
    ['with fixed spaces', '<p>Authenticator app</p><b>JBSW\u00a0Y3DP\u00a0EHPK\u00a03PXP</b>'],
    ['within a sentence', `<p>For your authenticator, the key is ${KEY}.</p>`],
    [
      'with each group in its own element',
      '<p>Two-factor authentication</p><div><span>JBSW</span> <span>Y3DP</span> <span>EHPK</span> <span>3PXP</span></div>',
    ],
    ['in a field to copy', `<label>2FA key <input readonly value="${KEY}"></label>`],
    ['in Russian', `<p>Приложение-аутентификатор</p><p>Ключ: ${KEY}</p>`],
    ['in Uzbek', `<p>Ikki bosqichli tekshiruv</p><p>${KEY}</p>`],
  ])('is found %s', (_, html) => {
    expect(on(html)).toBe(KEY);
  });

  it.each([
    ['without a word about 2FA', `<p>Your license</p><code>${KEY}</code>`],
    ['among recovery codes', `<p>2FA recovery codes</p><code>${KEY}</code>`],
    [
      'when there are several',
      `<p>Authenticator app</p><code>${KEY}</code><code>KRSXG5CTMVRXEZLU</code>`,
    ],
    ['that people can’t see', `<p>Authenticator app</p><code hidden>${KEY}</code>`],
    ['in a script', `<p>Authenticator app</p><script>${KEY}</script>`],
    ['in mixed case', '<p>Authenticator app</p><code>JbswY3dpEhpk3pxp</code>'],
    ['with letters base32 lacks', '<p>Authenticator app</p><code>JBSWY3DPEHPK3PX8</code>'],
    ['that may be words', '<p>Authenticator app</p><p>scan code with your</p>'],
    ['inside a longer word', `<p>Authenticator app</p><p>x_${KEY}_y</p>`],
    ['in an address', `<p>Authenticator app</p><p>https://a.example/${KEY}</p>`],
    [
      'far from the words',
      `<p>Authenticator app</p><div><p>${'x'.repeat(5000)}</p><div><code>${KEY}</code></div></div>`,
    ],
  ])('is not, %s', (_, html) => {
    expect(on(html)).toBeNull();
  });

  it('is looked for in only so much of a page', () => {
    const filler = '<i>word</i>'.repeat(6000);
    expect(on(`${filler}<p>Authenticator app ${KEY}</p>`)).toBeNull();
    expect(on(`<p>Authenticator app ${KEY}</p>${filler}`)).toBe(KEY);
  });
});
