import { beforeEach, describe, expect, it, vi } from 'vitest';

const native = vi.hoisted(() => vi.fn());
/** What the app's sealed answer holds. */
const opened = vi.hoisted(() => ({ text: '{"entryId":"e"}' }));
vi.mock('./ext', () => ({
  ext: { runtime: { sendNativeMessage: native } },
  browserName: () => 'Test',
}));
const keystore = vi.hoisted(() => ({
  loadPairing: vi.fn(),
  forgetPairing: vi.fn(),
  savePairing: vi.fn(),
}));
vi.mock('./keystore', () => keystore);
// Sealing is tested in channel.test.ts; here a request goes out as is.
vi.mock('./channel', () => ({
  sealRequest: async (_keys: unknown, _id: string, plain: Uint8Array) => ({
    nonce: new Uint8Array(12),
    sealed: plain.slice(),
  }),
  toBase64: () => 'AA',
  fromBase64: () => new Uint8Array(),
  openResponse: async () => new TextEncoder().encode(opened.text),
}));

import {
  addOtp,
  changeLogin,
  codeFor,
  disconnect,
  request,
  unlockVault,
  whyUnknown,
} from './client';

beforeEach(() => native.mockReset());

describe('unlockVault', () => {
  it('asks the app to unlock, and nothing more', async () => {
    native.mockResolvedValue({ type: 'shown' });
    await unlockVault();
    expect(native.mock.calls.map(([, message]) => message)).toEqual([{ type: 'unlock' }]);
  });

  it('brings an app that predates it forward instead', async () => {
    native.mockResolvedValueOnce({ type: 'error', code: 'invalid' });
    native.mockResolvedValueOnce({ type: 'shown' });
    await unlockVault();
    expect(native.mock.calls.map(([, message]) => message)).toEqual([
      { type: 'unlock' },
      { type: 'show' },
    ]);
  });

  it('opens nothing more when asked too often', async () => {
    native.mockResolvedValue({ type: 'error', code: 'tooMany' });
    await unlockVault();
    expect(native).toHaveBeenCalledTimes(1);
  });
});

describe('a pairing that ends', () => {
  beforeEach(() => {
    keystore.loadPairing.mockResolvedValue({ clientId: 'c', pairedAt: Date.now() });
    keystore.forgetPairing.mockReset();
  });

  it('is remembered as disconnected by the app when it saw a copy of the keys', async () => {
    native.mockResolvedValue({ type: 'error', code: 'revoked' });
    expect(await request('status')).toEqual({ ok: false, problem: 'revoked' });
    expect(keystore.forgetPairing).toHaveBeenCalledWith(true);
  });

  it('is not, when the user disconnects it here', async () => {
    native.mockResolvedValue({ type: 'response', nonce: 'AA', payload: 'AA' });
    await disconnect();
    expect(keystore.forgetPairing).toHaveBeenCalledTimes(1);
    expect(keystore.forgetPairing.mock.calls[0]?.[0]).not.toBe(true);
  });
});

describe('a browser the open vault doesn’t know', () => {
  const hello = (vaultTag?: string) => ({ type: 'hello', vault: 'unlocked', vaultTag });

  it('tells another vault being open from being removed in its own', async () => {
    keystore.loadPairing.mockResolvedValue({ clientId: 'c', pairedAt: 1, vaultTag: 'a' });
    native.mockResolvedValue(hello('b'));
    expect(await whyUnknown()).toBe('otherVault');
    native.mockResolvedValue(hello('a'));
    expect(await whyUnknown()).toBe('removed');
  });

  it('can’t tell with an app or a pairing from before vault tags', async () => {
    keystore.loadPairing.mockResolvedValue({ clientId: 'c', pairedAt: 1, vaultTag: 'a' });
    native.mockResolvedValue(hello());
    expect(await whyUnknown()).toBe('unknown');
    keystore.loadPairing.mockResolvedValue({ clientId: 'c', pairedAt: 1 });
    native.mockResolvedValue(hello('b'));
    expect(await whyUnknown()).toBe('unknown');
  });

  it('is told apart later for a pairing from before tags: its vault is noted once it answers', async () => {
    vi.resetModules();
    const fresh = await import('./client');
    keystore.savePairing.mockReset();
    keystore.loadPairing.mockResolvedValue({ clientId: 'c', pairedAt: Date.now() });
    native.mockImplementation(async (_host: string, message?: { type: string }) =>
      message?.type === 'hello' ? hello('a') : { type: 'response', nonce: 'AA', payload: 'AA' },
    );
    await fresh.request('status');
    await vi.waitFor(() =>
      expect(keystore.savePairing).toHaveBeenCalledWith(
        expect.objectContaining({ clientId: 'c', vaultTag: 'a' }),
      ),
    );
    // Once is enough.
    await fresh.request('status');
    await new Promise((resolve) => setTimeout(resolve, 0));
    expect(keystore.savePairing).toHaveBeenCalledTimes(1);
  });

  it('keeps the tag of the vault that answers, should the one it kept go stale', async () => {
    // A vault recovered over a lost key slots file gets a new id: its
    // browsers keep working, and must not be told another vault is open.
    vi.useFakeTimers({ toFake: ['Date'] });
    try {
      vi.resetModules();
      const fresh = await import('./client');
      keystore.savePairing.mockReset();
      keystore.loadPairing.mockResolvedValue({
        clientId: 'c',
        pairedAt: Date.now(),
        vaultTag: 'a',
      });
      let open = 'b';
      native.mockImplementation(async (_host: string, message?: { type: string }) =>
        message?.type === 'hello' ? hello(open) : { type: 'response', nonce: 'AA', payload: 'AA' },
      );
      await fresh.request('status');
      await vi.waitFor(() =>
        expect(keystore.savePairing).toHaveBeenCalledWith(
          expect.objectContaining({ clientId: 'c', vaultTag: 'b' }),
        ),
      );
      // Not on every request: every 10 minutes at most.
      const asked = () => native.mock.calls.filter(([, m]) => m?.type === 'hello').length;
      keystore.loadPairing.mockResolvedValue({
        clientId: 'c',
        pairedAt: Date.now(),
        vaultTag: 'b',
      });
      const before = asked();
      await fresh.request('status');
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(asked()).toBe(before);
      // The same tag: nothing to keep.
      vi.setSystemTime(Date.now() + 10 * 60_000);
      await fresh.request('status');
      await vi.waitFor(() => expect(asked()).toBe(before + 1));
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(keystore.savePairing).toHaveBeenCalledTimes(1);
      // Nor when the request failed: that vault doesn't know this browser.
      open = 'c';
      vi.setSystemTime(Date.now() + 10 * 60_000);
      native.mockImplementation(async (_host: string, message?: { type: string }) =>
        message?.type === 'hello' ? hello(open) : { type: 'error', code: 'unknownClient' },
      );
      await fresh.request('status');
      await new Promise((resolve) => setTimeout(resolve, 0));
      expect(asked()).toBe(before + 1);
      expect(keystore.savePairing).toHaveBeenCalledTimes(1);
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('changeLogin', () => {
  beforeEach(() => {
    keystore.loadPairing.mockResolvedValue({ clientId: 'c', pairedAt: Date.now() });
  });

  it('edits and removes logins of the page', async () => {
    native.mockResolvedValue({ type: 'response', nonce: 'AA', payload: 'AA' });
    expect(await changeLogin('https://a.com', { edit: { entryId: 'e', password: 'n' } })).toEqual({
      ok: true,
      value: undefined,
    });
    expect(await changeLogin('https://a.com', { remove: { entryId: 'e' } })).toEqual({
      ok: true,
      value: undefined,
    });
  });

  it('tells an app that predates the actions apart', async () => {
    native.mockResolvedValue({ type: 'error', code: 'invalid' });
    expect(await changeLogin('https://a.com', { remove: { entryId: 'e' } })).toEqual({
      ok: false,
      problem: 'outdatedApp',
    });
    native.mockResolvedValue({ type: 'error', code: 'notFound' });
    expect(await changeLogin('https://a.com', { remove: { entryId: 'e' } })).toEqual({
      ok: false,
      problem: 'notFound',
    });
  });
});

describe('addOtp', () => {
  beforeEach(() => {
    keystore.loadPairing.mockResolvedValue({ clientId: 'c', pairedAt: Date.now() });
  });

  it('says that an app from before it needs an update', async () => {
    native.mockResolvedValue({ type: 'error', code: 'invalid' });
    const added = { otp: 'JBSWY3DPEHPK3PXP', entryId: 'e' };
    expect(await addOtp('https://bank.example', added)).toEqual({
      ok: false,
      problem: 'outdatedApp',
    });
    native.mockResolvedValue({ type: 'error', code: 'locked' });
    expect(await addOtp('https://bank.example', added)).toEqual({ ok: false, problem: 'locked' });
  });
});

describe('codeFor', () => {
  const origin = 'https://bank.example';
  const answered = { type: 'response', nonce: '', payload: '' };

  beforeEach(() => {
    keystore.loadPairing.mockResolvedValue({ clientId: 'c', pairedAt: Date.now() });
  });

  it('takes a code from the app, and nothing else it might say', async () => {
    native.mockResolvedValue(answered);
    opened.text = '{"code":"012345","validFor":7,"period":30,"secret":"x"}';
    expect(await codeFor(origin, 'e', false)).toEqual({
      ok: true,
      value: { code: '012345', validFor: 7, period: 30 },
    });
    for (const text of ['{"code":"12 34","validFor":7,"period":30}', '{"entryId":"e"}']) {
      opened.text = text;
      expect(await codeFor(origin, 'e', false), text).toEqual({ ok: false, problem: 'failed' });
    }
    opened.text = '{"entryId":"e"}';
  });

  it('says that an app from before codes needs an update', async () => {
    native.mockResolvedValue({ type: 'error', code: 'invalid' });
    expect(await codeFor(origin, 'e', true)).toEqual({ ok: false, problem: 'outdatedApp' });
    native.mockResolvedValue({ type: 'error', code: 'notAllowed' });
    expect(await codeFor(origin, 'e', false)).toEqual({ ok: false, problem: 'notAllowed' });
  });
});
