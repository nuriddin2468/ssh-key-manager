import { beforeEach, describe, expect, it, vi } from 'vitest';

const client = vi.hoisted(() => ({ addOtp: vi.fn() }));
vi.mock('./shared/client', () => client);
const ext = vi.hoisted(() => ({ tabs: { captureVisibleTab: vi.fn() } }));
vi.mock('./shared/ext', () => ({ ext }));
const qr = vi.hoisted(() => ({ setupIn: vi.fn() }));
vi.mock('./qr', () => qr);

import { otpForm } from './popupOtp';

const KEY = 'JBSWY3DPEHPK3PXP';
const LOGINS = [
  { id: 'e1', title: 'Bank', username: 'alice', exact: true, otp: true },
  { id: 'e2', title: 'Bank', username: 'bob', exact: true, otp: false },
];
const ORIGIN = 'https://bank.example';

async function settle(): Promise<void> {
  for (let i = 0; i < 5; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

function open(logins = LOGINS) {
  const onSaved = vi.fn();
  const onCancel = vi.fn();
  const { node, focus } = otpForm(ORIGIN, logins, onSaved, onCancel);
  document.body.replaceChildren(node);
  focus();
  const [key, username] = node.querySelectorAll('input');
  const to = node.querySelector('select');
  if (!key || !username || !to) throw new Error('no fields');
  return {
    key,
    username,
    to,
    onSaved,
    onCancel,
    type: (value: string) => {
      key.value = value;
      key.dispatchEvent(new Event('input'));
    },
    choose: (id: string) => {
      to.value = id;
      to.dispatchEvent(new Event('change'));
    },
    press: async (name: string) => {
      const button = [...document.querySelectorAll('button')].find((b) => b.textContent === name);
      if (!button) throw new Error(`no button ${name}`);
      button.click();
      await settle();
    },
    problem: () => document.querySelector('.problem')?.textContent,
  };
}

beforeEach(() => {
  client.addOtp.mockReset();
  client.addOtp.mockResolvedValue({ ok: true, value: { status: 'saved', entryId: 'e2' } });
  ext.tabs.captureVisibleTab.mockReset();
  qr.setupIn.mockReset();
});

describe('adding 2FA in the popup', () => {
  it('saves a pasted key to the login the user chose, and photographs nothing', async () => {
    const form = open();
    expect(form.to.value).toBe('');
    form.type('jbsw y3dp ehpk 3pxp');
    await form.press('Save');
    expect(form.problem()).toBe('Choose a login.');
    expect(client.addOtp).not.toHaveBeenCalled();
    form.choose('e2');
    await form.press('Save');
    expect(client.addOtp.mock.calls).toEqual([
      [ORIGIN, { otp: KEY, entryId: 'e2', replace: false }],
    ]);
    expect(form.onSaved).toHaveBeenCalledExactlyOnceWith('e2', false);
    expect(ext.tabs.captureVisibleTab).not.toHaveBeenCalled();
  });

  it('chooses the login a pasted address names, unless the user chose one', () => {
    const form = open();
    form.type(`otpauth://totp/Bank:Bob?secret=${KEY}`);
    expect(form.to.value).toBe('e2');
    form.choose('e1');
    form.type(`otpauth://totp/Bank:bob?secret=${KEY}`);
    expect(form.to.value).toBe('e1');
  });

  it('asks for a username for a new login only', async () => {
    const form = open([]);
    expect(form.to.value).toBe('new');
    expect(form.username.parentElement?.hidden).toBe(false);
    form.type(`otpauth://totp/Bank:nina?secret=${KEY}`);
    expect(form.username.value).toBe('nina');
    await form.press('Save');
    expect(client.addOtp.mock.calls[0]?.[1]).toMatchObject({ username: 'nina', replace: false });
    const other = open();
    other.choose('e1');
    expect(other.username.parentElement?.hidden).toBe(true);
  });

  it('names a new login by the address given last, unless the user typed a name', () => {
    const form = open([]);
    const paste = (account: string) => form.type(`otpauth://totp/Bank:${account}?secret=${KEY}`);
    paste('alice');
    paste('bob');
    expect(form.username.value).toBe('bob');
    // A key that names nobody isn't bob's.
    form.type(KEY);
    expect(form.username.value).toBe('');
    const name = (value: string) => {
      form.username.value = value;
      form.username.dispatchEvent(new Event('input'));
    };
    name('carol');
    paste('alice');
    expect(form.username.value).toBe('carol');
    name('');
    paste('alice');
    expect(form.username.value).toBe('alice');
  });

  it('says what isn’t a key', async () => {
    const form = open();
    form.choose('e2');
    await form.press('Save');
    expect(form.problem()).toBe('This isn’t a 2FA setup key.');
    expect(form.key.getAttribute('aria-invalid')).toBe('true');
    form.type('123 456');
    expect(form.problem()).toBe('');
    expect(form.key.getAttribute('aria-invalid')).toBeNull();
    await form.press('Save');
    expect(form.problem()).toBe('This isn’t a 2FA setup key.');
    expect(client.addOtp).not.toHaveBeenCalled();
  });

  it('reads the QR code the tab shows only once asked to, and says whose it is', async () => {
    const otp = `otpauth://totp/Bank:bob?secret=${KEY}`;
    qr.setupIn.mockResolvedValue({ otp, key: KEY, issuer: 'Bank', account: 'bob' });
    // jsdom has no pictures: stand-ins for the photo and the canvas.
    vi.stubGlobal(
      'Image',
      class {
        src = '';
        naturalWidth = 5120;
        naturalHeight = 2880;
        decode = async () => undefined;
      },
    );
    const context = { drawImage: vi.fn(), getImageData: vi.fn(() => 'pixels') };
    vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(context as never);
    ext.tabs.captureVisibleTab.mockResolvedValue('data:image/png;base64,');
    const form = open();
    expect(ext.tabs.captureVisibleTab).not.toHaveBeenCalled();
    await form.press('Scan QR code');
    // A picture larger than needed is made smaller first.
    expect(context.getImageData).toHaveBeenCalledWith(0, 0, 3840, 2160);
    expect(document.querySelector('.found')?.textContent).toBe('Found: Bank, bob');
    expect(form.to.value).toBe('e2');
    expect(form.key.closest<HTMLElement>('.field')?.hidden).toBe(true);
    expect(document.activeElement?.textContent).toBe('Save');
    await form.press('Save');
    expect(client.addOtp.mock.calls).toEqual([[ORIGIN, { otp, entryId: 'e2', replace: false }]]);
    // Scanned again without one in view: the key can be pasted.
    qr.setupIn.mockResolvedValue(null);
    await form.press('Scan QR code');
    expect(form.key.closest<HTMLElement>('.field')?.hidden).toBe(false);
    await form.press('Save');
    expect(form.problem()).toBe('This isn’t a 2FA setup key.');
    vi.unstubAllGlobals();
  });

  it('says when the tab shows no code, or can’t be read', async () => {
    const form = open();
    ext.tabs.captureVisibleTab.mockRejectedValue(new Error('not allowed'));
    await form.press('Scan QR code');
    expect(form.problem()).toBe('No 2FA QR code in view. Scroll to it, then try again.');
    expect(document.activeElement?.textContent).toBe('Scan QR code');
  });

  it('replaces the 2FA a login has only after asking', async () => {
    client.addOtp.mockResolvedValueOnce({ ok: true, value: { status: 'exists' } });
    const form = open();
    form.choose('e1');
    form.type(KEY);
    await form.press('Save');
    expect(document.querySelector('[role=alertdialog]')?.textContent).toContain(
      '“Bank” (alice): the old one stays in its history.',
    );
    expect(document.activeElement?.textContent).toBe('Cancel');
    await form.press('Cancel');
    expect(client.addOtp).toHaveBeenCalledTimes(1);
    expect(form.key.value).toBe(KEY);

    client.addOtp.mockResolvedValueOnce({ ok: true, value: { status: 'exists' } });
    await form.press('Save');
    await form.press('Replace');
    expect(client.addOtp.mock.calls.at(-1)?.[1]).toEqual({
      otp: KEY,
      entryId: 'e1',
      replace: true,
    });
    expect(form.onSaved).toHaveBeenCalledTimes(1);
  });

  it('says why the app didn’t save it', async () => {
    const form = open();
    form.choose('e2');
    form.type(KEY);
    for (const [problem, text] of [
      ['outdatedApp', 'Update SSH Key Manager, then try again.'],
      ['locked', 'Unlock the vault, then try again.'],
      ['tooMany', 'Too many changes. Try again in a minute.'],
    ]) {
      client.addOtp.mockResolvedValueOnce({ ok: false, problem });
      await form.press('Save');
      expect(form.problem()).toBe(text);
    }
    expect(form.onSaved).not.toHaveBeenCalled();
  });
});
