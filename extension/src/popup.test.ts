import { beforeEach, describe, expect, it, vi } from 'vitest';
import { t } from './shared/i18n';

const client = vi.hoisted(() => ({
  disconnect: vi.fn(),
  hello: vi.fn(),
  isPaired: vi.fn(async () => false),
  launchAndWait: vi.fn(),
  request: vi.fn(),
  showApp: vi.fn(),
  unlockVault: vi.fn(),
  wasDisconnected: vi.fn(async () => false),
  whyUnknown: vi.fn(async () => 'unknown'),
}));
vi.mock('./shared/client', () => client);
vi.mock('./popupLogins', () => ({
  siteLogins: () => document.createElement('section'),
  tabOrigin: async () => null,
}));
vi.mock('./shared/ext', () => ({
  ext: { tabs: { create: vi.fn() }, runtime: { getURL: (path: string) => path } },
  browserName: () => 'Chrome',
  openDownload: () => undefined,
}));
vi.mock('./shared/suggestions', () => ({
  keepsSavedPasswords: () => false,
  openBrowserPasswords: () => undefined,
  readSuggestions: async () => null,
  setSuggestions: async () => undefined,
}));

/** Opens the popup anew; resolves with its heading once it checked. */
async function heading(): Promise<string> {
  document.body.innerHTML = '<div id="app"></div>';
  vi.resetModules();
  await import('./popup');
  await vi.waitFor(() => {
    if (!document.querySelector('h1')) throw new Error('still checking');
  });
  return document.querySelector('h1')?.textContent ?? '';
}

beforeEach(() => {
  client.hello.mockResolvedValue({ ok: true, value: 'unlocked' });
  client.wasDisconnected.mockResolvedValue(false);
});

describe('the popup of a browser the open vault doesn’t know', () => {
  beforeEach(() => {
    client.isPaired.mockResolvedValue(true);
    client.request.mockResolvedValue({ ok: false, problem: 'unknownClient' });
  });

  it('says another vault is open, and offers the app rather than to connect again', async () => {
    client.whyUnknown.mockResolvedValue('otherVault');
    expect(await heading()).toBe(t('otherVaultTitle'));
    const buttons = [...document.querySelectorAll('button')].map((b) => b.textContent);
    expect(buttons).toContain(t('openApp'));
    expect(buttons).not.toContain(t('connectAgain'));
  });

  it('lets the user disconnect it there, so a wrong tag never leaves them stuck', async () => {
    client.whyUnknown.mockResolvedValue('otherVault');
    await heading();
    client.disconnect.mockImplementation(async () => {
      client.isPaired.mockResolvedValue(false);
    });
    const disconnect = [...document.querySelectorAll('button')].find(
      (b) => b.textContent === t('disconnect'),
    );
    disconnect?.click();
    expect(client.disconnect).toHaveBeenCalledTimes(1);
    await vi.waitFor(() =>
      expect(document.querySelector('h1')?.textContent).toBe(t('unpairedTitle')),
    );
    expect([...document.querySelectorAll('button')].map((b) => b.textContent)).toContain(
      t('connect'),
    );
  });

  it('says it was disconnected when removed there, or when that can’t be told', async () => {
    for (const why of ['removed', 'unknown']) {
      client.whyUnknown.mockResolvedValue(why);
      expect(await heading()).toBe(t('revokedTitle'));
    }
  });
});

describe('the popup without a pairing', () => {
  beforeEach(() => {
    client.isPaired.mockResolvedValue(false);
  });

  it('says the app disconnected this browser, when it did', async () => {
    client.wasDisconnected.mockResolvedValue(true);
    expect(await heading()).toBe(t('revokedTitle'));
  });

  it('offers to connect a browser never connected, or disconnected here', async () => {
    expect(await heading()).toBe(t('unpairedTitle'));
  });

  it('says first when there is no vault to connect to', async () => {
    client.wasDisconnected.mockResolvedValue(true);
    client.hello.mockResolvedValue({ ok: true, value: 'missing' });
    expect(await heading()).toBe(t('noVaultTitle'));
  });
});
