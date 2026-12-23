import { afterEach, describe, expect, it, vi } from 'vitest';
import { likelyLogin, MAX_SETUP, NEW_LOGIN, readKey, readSetup } from './otpauth';

const KEY = 'JBSWY3DPEHPK3PXP';

describe('an otpauth address', () => {
  it('is written anew from the parts the app needs', () => {
    expect(
      readSetup(
        ` otpauth://totp/GitHub:octo?secret=${KEY.toLowerCase()}&issuer=GitHub&image=https://evil.example/x `,
      ),
    ).toEqual({
      otp: `otpauth://totp/GitHub%3Aocto?secret=${KEY}&period=30&digits=6&algorithm=SHA1&issuer=GitHub`,
      key: KEY,
      issuer: 'GitHub',
      account: 'octo',
    });
  });

  it('keeps the digits, the time and the algorithm it names', () => {
    const setup = readSetup(
      `otpauth://TOTP/nina@example.com?secret=${KEY}&digits=8&period=60&algorithm=sha256`,
    );
    expect(setup?.otp).toBe(
      `otpauth://totp/nina%40example.com?secret=${KEY}&period=60&digits=8&algorithm=SHA256`,
    );
    expect(setup?.issuer).toBe('');
    expect(setup?.account).toBe('nina@example.com');
  });

  it('reads the issuer and the account from the label, without line breaks or excess', () => {
    const label = encodeURIComponent(`Bank\u0000\n: ${'n'.repeat(400)}`);
    const setup = readSetup(`otpauth://totp/${label}?secret=${KEY}`);
    expect(setup?.issuer).toBe('Bank');
    expect(setup?.account).toBe('n'.repeat(256));
  });

  it.each([
    ['codes by a counter', `otpauth://hotp/x?secret=${KEY}&counter=1`],
    ['another scheme', `https://totp/x?secret=${KEY}`],
    ['no secret', 'otpauth://totp/x'],
    ['a short secret', 'otpauth://totp/x?secret=JBSWY3DP'],
    ['a secret that isn’t base32', 'otpauth://totp/x?secret=JBSWY3DPEHPK3PX1'],
    ['two secrets', `otpauth://totp/x?secret=${KEY}&secret=${KEY}`],
    ['no digits', `otpauth://totp/x?secret=${KEY}&digits=0`],
    ['too many digits', `otpauth://totp/x?secret=${KEY}&digits=20`],
    ['no time', `otpauth://totp/x?secret=${KEY}&period=0`],
    ['too long a time', `otpauth://totp/x?secret=${KEY}&period=301`],
    ['a time that isn’t a number', `otpauth://totp/x?secret=${KEY}&period=3e1`],
    ['an unknown algorithm', `otpauth://totp/x?secret=${KEY}&algorithm=MD5`],
    ['a broken label', `otpauth://totp/%E0%A4%A?secret=${KEY}`],
    ['no type', `otpauth:totp/x?secret=${KEY}`],
    ['a port', `otpauth://totp:80/x?secret=${KEY}`],
    ['too much text', `otpauth://totp/${'x'.repeat(MAX_SETUP)}?secret=${KEY}`],
  ])('with %s is refused', (_, text) => {
    expect(readSetup(text)).toBeNull();
  });
});

describe('an address in a browser whose URL knows no host in it', () => {
  // Before Chrome 130, `new URL('otpauth://totp/x')` is a path, "//totp/x".
  class OldUrl {
    readonly protocol = 'otpauth:';
    readonly host = '';
    readonly pathname: string;
    readonly searchParams: URLSearchParams;
    constructor(address: string) {
      const [path = '', query] = address.replace(/^otpauth:/i, '').split('?');
      this.pathname = path;
      this.searchParams = new URLSearchParams(query);
    }
  }

  afterEach(() => vi.unstubAllGlobals());

  it('is read the same', () => {
    const text = `otpauth://totp/Bank:nina%20k?secret=${KEY}&issuer=Bank#top`;
    const now = readSetup(text);
    expect(now).toMatchObject({ key: KEY, issuer: 'Bank', account: 'nina k' });
    vi.stubGlobal('URL', OldUrl);
    expect(readSetup(text)).toEqual(now);
    expect(readSetup(`otpauth://hotp/x?secret=${KEY}`)).toBeNull();
  });
});

describe('a bare key', () => {
  it('is taken however it is spaced', () => {
    for (const text of [KEY, 'jbsw y3dp ehpk 3pxp', 'JBSW-Y3DP-EHPK-3PXP', `${KEY}====`]) {
      expect(readSetup(text), text).toEqual({ otp: KEY, key: KEY, issuer: '', account: '' });
    }
  });

  it('is refused when it is anything else', () => {
    for (const text of ['', 'hello', '123456', 'JBSWY3DPEHPK3PX0', 'A'.repeat(257), 'пароль']) {
      expect(readKey(text), text).toBeNull();
    }
  });
});

describe('the login 2FA most likely goes to', () => {
  const alice = { id: 'a', username: 'Alice' };
  const bob = { id: 'b', username: 'bob' };

  it('is the one the account names; without a name the one just filled, or the only one', () => {
    expect(likelyLogin([alice, bob], 'alice', 'b')).toBe('a');
    expect(likelyLogin([alice, bob], '', 'b')).toBe('b');
    expect(likelyLogin([bob], '')).toBe('b');
  });

  it('is none when the account is another’s, whatever was filled last', () => {
    expect(likelyLogin([alice, bob], 'someone', 'b')).toBeNull();
    expect(likelyLogin([bob], 'someone')).toBeNull();
  });

  it('is the same by the name or by the email address', () => {
    const mail = { id: 'm', username: 'alice@example.com' };
    expect(likelyLogin([bob, mail], 'Alice')).toBe('m');
    expect(likelyLogin([alice, bob], 'alice@example.com')).toBe('a');
    // The very one goes first; another address is another account.
    expect(likelyLogin([alice, mail], 'alice@example.com')).toBe('m');
    expect(likelyLogin([mail], 'alice@other.example')).toBeNull();
    // Two of one name: the one just filled.
    const second = { id: 'c', username: 'bob' };
    expect(likelyLogin([bob, second], 'bob')).toBeNull();
    expect(likelyLogin([bob, second], 'bob', 'c')).toBe('c');
  });

  it('is a new one on a site without logins, and nobody’s when nothing tells', () => {
    expect(likelyLogin([], 'alice')).toBe(NEW_LOGIN);
    expect(likelyLogin([alice, bob], '')).toBeNull();
    expect(likelyLogin([bob, { ...bob, id: 'c' }], 'bob')).toBeNull();
    expect(likelyLogin([{ id: 'n', username: '' }, bob], '')).toBeNull();
  });
});
