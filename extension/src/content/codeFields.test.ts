import { afterEach, describe, expect, it } from 'vitest';
import { codeFieldsFor, fillCode, takesCode } from './codeFields';
import { isPassword, loginFieldsFor } from './fields';

function page(html: string): HTMLInputElement[] {
  document.body.innerHTML = html;
  return [...document.querySelectorAll('input')];
}

function first(html: string): HTMLInputElement {
  const [input] = page(html);
  if (!input) throw new Error('no field');
  return input;
}

const digits = (count: number, attributes = 'maxlength="1" inputmode="numeric"') =>
  `<div>${`<span><input ${attributes}></span>`.repeat(count)}</div>`;

afterEach(() => {
  document.body.innerHTML = '';
  window.history.replaceState(null, '', '/');
});

describe('a field for a 2FA code', () => {
  it.each([
    '<input autocomplete="one-time-code">',
    '<input type="password" autocomplete="section-a one-time-code">',
    '<input type="tel" autocomplete="one-time-code" name="sms_code">',
    '<input name="app_otp" id="app_totp">',
    '<input name="otpCode">',
    '<input id="twoFactorCode" type="text">',
    '<input type="number" name="mfa-token">',
    '<label>Two-step verification <input name="q1"></label>',
    '<label for="c">Code from the authenticator app on your phone</label><input id="c">',
    '<input placeholder="One-time code">',
    '<input aria-label="Введите одноразовый код">',
    '<p id="l">Ikki bosqichli tekshiruv</p><input aria-labelledby="l">',
  ])('is told by its marks and words: %s', (html) => {
    const input = first(html);
    expect(codeFieldsFor(input)).toEqual({ inputs: [input], sure: true });
  });

  it.each([
    '<input name="code" maxlength="6">',
    '<input name="passcode" inputmode="numeric">',
    '<input name="token" pattern="[0-9]{6}">',
    '<label>Код <input type="tel" maxlength="7"></label>',
  ])('may be a short numeric code: %s', (html) => {
    const input = first(html);
    expect(codeFieldsFor(input)).toEqual({ inputs: [input], sure: false });
  });

  it('may be a "code" on a page about a second factor', () => {
    const input = first('<input name="code">');
    expect(codeFieldsFor(input)).toBeNull();
    window.history.replaceState(null, '', '/login/two-factor?next=/');
    expect(codeFieldsFor(input)?.sure).toBe(false);
  });

  it.each([
    '<input name="postal_code" maxlength="6">',
    '<input name="promoCode" maxlength="8">',
    '<input name="code" placeholder="Gift card code" inputmode="numeric">',
    '<input name="country_code" type="tel">',
    '<input name="cvv" maxlength="4" inputmode="numeric">',
    '<input name="sms_otp" maxlength="6">',
    '<input name="phone_code" maxlength="6">',
    '<label>Code we sent to your email <input name="code" maxlength="6"></label>',
    '<input name="otp_recovery_code">',
    '<input name="hotpink">',
    '<input name="pinterest" maxlength="8">',
    '<input name="code" maxlength="40">',
    '<input name="username">',
    '<input type="password" name="otp">',
    '<input type="search" name="otp">',
    '<input type="checkbox" name="otp">',
  ])('is not another code or field: %s', (html) => {
    expect(codeFieldsFor(first(html))).toBeNull();
  });

  it('is one the user can type into', () => {
    for (const off of ['disabled', 'readonly', 'hidden', 'style="display:none"']) {
      expect(codeFieldsFor(first(`<input autocomplete="one-time-code" ${off}>`)), off).toBeNull();
    }
  });

  it('is never a password to save, hidden as it may be', () => {
    const input = first('<input type="password" autocomplete="one-time-code">');
    expect(isPassword(input)).toBe(false);
    expect(loginFieldsFor(input)).toBeNull();
  });

  it('reads only the start of what a page says about it', () => {
    const input = first(`<input name="${'x'.repeat(5000)} otp">`);
    expect(codeFieldsFor(input)).toBeNull();
  });
});

describe('a code split over one-digit fields', () => {
  it('is all of them, whichever has the focus', () => {
    const inputs = page(`<form><input name="user">${digits(6)}<button>Go</button></form>`);
    const split = inputs.slice(1);
    for (const input of split) {
      expect(codeFieldsFor(input)).toEqual({ inputs: split, sure: true });
    }
    expect(codeFieldsFor(inputs[0] as HTMLInputElement)).toBeNull();
  });

  it('may have a first field that takes a pasted code, or gaps between groups', () => {
    const pasted = page(
      `<div><input autocomplete="one-time-code" maxlength="6">${'<input maxlength="1">'.repeat(5)}</div>`,
    );
    expect(codeFieldsFor(pasted[3] as HTMLInputElement)?.inputs).toEqual(pasted);
    const groups = page(`<div>${digits(3)}<i>-</i>${digits(3)}</div>`);
    expect(codeFieldsFor(groups[0] as HTMLInputElement)?.inputs).toEqual(groups);
  });

  it('is six to ten long', () => {
    for (const count of [1, 4, 11]) {
      expect(codeFieldsFor(first(digits(count))), String(count)).toBeNull();
    }
    expect(codeFieldsFor(first(digits(8)))?.inputs).toHaveLength(8);
  });

  it('is not another code that is split so', () => {
    expect(codeFieldsFor(first(digits(6, 'maxlength="1" name="postal-code-1"')))).toBeNull();
    expect(codeFieldsFor(first(digits(6, 'maxlength="1" aria-label="SMS code"')))).toBeNull();
  });
});

describe('filling a code', () => {
  it('needs room for all of it', () => {
    const fields = (html: string) => {
      const found = codeFieldsFor(first(html));
      if (!found) throw new Error('no code field');
      return found;
    };
    expect(takesCode(fields('<input name="otp">'), '12345678')).toBe(true);
    expect(takesCode(fields('<input name="otp" maxlength="6">'), '123456')).toBe(true);
    expect(takesCode(fields('<input name="otp" maxlength="6">'), '12345678')).toBe(false);
    expect(takesCode(fields(digits(6)), '123456')).toBe(true);
    expect(takesCode(fields(digits(6)), '12345678')).toBe(false);
    const gone = fields('<input name="otp">');
    document.body.innerHTML = '';
    expect(takesCode(gone, '123456')).toBe(false);
  });

  it('puts it into one field as typing would, and sends nothing', async () => {
    const input = first('<form><input name="otp"></form>');
    const seen: string[] = [];
    for (const type of ['input', 'change', 'submit']) {
      document.addEventListener(type, () => seen.push(type), { once: true });
    }
    await fillCode({ inputs: [input], sure: true }, '012345');
    expect(input.value).toBe('012345');
    expect(document.activeElement).toBe(input);
    expect(seen).toEqual(['input', 'change']);
  });

  it('puts a digit into each field, in a page that keeps the focused one’s digit only', async () => {
    const inputs = page(digits(6));
    // As a page's framework does: which field is active comes from the focus,
    // and is known a moment later; each digit is kept under it.
    let active = -1;
    const kept: string[] = [];
    for (const [at, input] of inputs.entries()) {
      input.addEventListener('focus', () =>
        setTimeout(() => {
          active = at;
        }, 0),
      );
      input.addEventListener('input', () => {
        kept[active] = input.value;
      });
    }
    await fillCode({ inputs, sure: true }, '908172');
    expect(inputs.map((input) => input.value).join('')).toBe('908172');
    expect(kept.join('')).toBe('908172');
  });

  it('stops when the page takes the fields away', async () => {
    const inputs = page(digits(6));
    inputs[1]?.addEventListener('input', () => {
      document.body.innerHTML = '';
    });
    await fillCode({ inputs, sure: true }, '123456');
    expect(inputs.map((input) => input.value).join('')).toBe('12');
  });
});
