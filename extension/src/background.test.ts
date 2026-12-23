import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import './background';

type Listener = (
  message: unknown,
  sender: WebExt.MessageSender,
  respond: (response?: unknown) => void,
) => boolean | undefined;

// The browser, as far as the background uses it; set up before it loads.
const world = vi.hoisted(() => {
  const state = {
    listener: null as Listener | null,
    connected: null as ((port: WebExt.Port) => void) | null,
    session: {} as Record<string, unknown>,
    /** The tabs the background opened. */
    opened: [] as string[],
    /** What the background told tabs, by tab. */
    told: [] as [number, unknown][],
  };
  (globalThis as { chrome?: unknown }).chrome = {
    runtime: {
      id: 'ext',
      getURL: (path: string) => `chrome-extension://ext/${path}`,
      onMessage: {
        addListener: (listener: Listener) => {
          state.listener = listener;
        },
      },
      onConnect: {
        addListener: (listener: (port: WebExt.Port) => void) => {
          state.connected = listener;
        },
      },
    },
    storage: {
      session: {
        get: async (key: string) => ({ [key]: structuredClone(state.session[key]) }),
        set: async (items: Record<string, unknown>) => {
          Object.assign(state.session, structuredClone(items));
        },
      },
    },
    tabs: {
      sendMessage: async (tabId: number, message: unknown) => {
        state.told.push([tabId, message]);
      },
      create: async ({ url }: { url: string }) => {
        state.opened.push(url);
      },
      onRemoved: { addListener: () => undefined },
    },
    permissions: { onAdded: { addListener: () => undefined } },
  };
  return state;
});

const client = vi.hoisted(() => ({
  hello: vi.fn(),
  launchApp: vi.fn(),
  LAUNCH_WAIT: 15_000,
  request: vi.fn(),
  sameSite: vi.fn(),
  showApp: vi.fn(),
  unlockVault: vi.fn(),
  changeLogin: vi.fn(),
  codeFor: vi.fn(),
  addOtp: vi.fn(),
  wasDisconnected: vi.fn(async () => false),
  whyUnknown: vi.fn(async () => 'unknown'),
}));
vi.mock('./shared/client', () => client);
const qr = vi.hoisted(() => ({ setupInPicture: vi.fn() }));
vi.mock('./qr', () => qr);

/** Sends a message from a content script; resolves with its answer, or `'refused'`. */
function send(message: unknown, sender: WebExt.MessageSender): Promise<unknown> {
  return new Promise((resolve) => {
    const full = { id: 'ext', tab: { id: 1 }, frameId: 0, ...sender };
    if (!world.listener?.(message, full, resolve)) resolve('refused');
  });
}

function checks(): number {
  return client.request.mock.calls.filter(([action]) => 'check' in action).length;
}

beforeEach(() => {
  world.session = {};
  client.hello.mockResolvedValue({ ok: false, problem: 'notRunning' });
  client.request.mockReset();
  client.request.mockResolvedValue({ ok: true, value: { status: 'saved', logins: [] } });
  client.sameSite.mockReset();
});

afterEach(() => {
  vi.useRealTimers();
});

describe('which page is asking', () => {
  it('names a frame by the origin the browser reports', async () => {
    const reply = await send(
      { kind: 'logins' },
      { origin: 'https://bank.example', url: 'https://bank.example/login' },
    );
    expect(reply).toEqual({ state: 'ready', logins: [] });
    expect(client.request).toHaveBeenCalledWith({ logins: { origin: 'https://bank.example' } });
  });

  it('gives an opaque frame nothing, whatever its URL', async () => {
    for (const sender of [
      { origin: 'null', url: 'https://bank.example/sandboxed' },
      { origin: '', url: 'https://bank.example/' },
      { origin: 'chrome-extension://abc', url: 'chrome-extension://abc/page.html' },
    ]) {
      expect(await send({ kind: 'logins' }, sender), JSON.stringify(sender)).toBe('refused');
    }
    expect(client.request).not.toHaveBeenCalled();
  });

  it('falls back to the URL only where the browser reports no origin', async () => {
    await send({ kind: 'logins' }, { url: 'https://shop.example/cart' });
    expect(client.request).toHaveBeenCalledWith({ logins: { origin: 'https://shop.example' } });
    for (const url of ['blob:https://shop.example/0b1c', 'data:text/html,hi', 'about:blank']) {
      expect(await send({ kind: 'logins' }, { url }), url).toBe('refused');
    }
    expect(await send({ kind: 'logins' }, {})).toBe('refused');
  });
});

/** A page's end of a port to the background: what it was told, and whether it is still open. */
interface PagePort {
  told: unknown[];
  open: boolean;
  /** What the page says on the port, as its "still waiting". */
  say(message: unknown): void;
  /** The page goes (closed, navigated) or stops waiting. */
  leave(): void;
}

/** Connects from a content script, as the menu's Unlock does. */
function connect(sender: WebExt.MessageSender, name = 'unlock'): PagePort {
  const page: PagePort = { told: [], open: true, say: () => undefined, leave: () => undefined };
  const heard: ((message: unknown) => void)[] = [];
  const gone: (() => void)[] = [];
  const port: WebExt.Port = {
    name,
    sender: { id: 'ext', tab: { id: 1 }, frameId: 0, ...sender },
    postMessage: (message) => {
      if (!page.open) throw new Error('disconnected');
      page.told.push(message);
    },
    disconnect: () => {
      page.open = false;
    },
    onMessage: { addListener: (listener) => heard.push(listener) },
    onDisconnect: { addListener: (listener) => gone.push(listener) },
  };
  page.say = (message) => {
    for (const listener of heard) listener(message);
  };
  page.leave = () => {
    page.open = false;
    for (const listener of gone) listener();
  };
  world.connected?.(port);
  return page;
}

describe('unlocking', () => {
  const bank = { origin: 'https://bank.example', url: 'https://bank.example/login' };

  beforeEach(async () => {
    client.unlockVault.mockReset();
    client.showApp.mockReset();
    client.hello.mockReset();
    client.launchApp.mockReset();
    client.launchApp.mockResolvedValue({ ok: true, value: undefined });
    vi.useFakeTimers();
    // A background of its own: no watch left from another test.
    vi.resetModules();
    await import('./background');
  });

  it('asks the app to unlock without its main window, and tells the page once the vault is open', async () => {
    // As the page connects, then while the user still types the master password.
    client.hello.mockResolvedValueOnce({ ok: true, value: 'locked' });
    client.hello.mockResolvedValueOnce({ ok: true, value: 'locked' });
    client.hello.mockResolvedValue({ ok: true, value: 'unlocked' });
    const page = connect(bank);
    await vi.advanceTimersByTimeAsync(0);
    expect(client.unlockVault).toHaveBeenCalledTimes(1);
    expect(client.showApp).not.toHaveBeenCalled();
    expect(client.launchApp).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(2000);
    expect(page.told).toEqual([]);
    await vi.advanceTimersByTimeAsync(2000);
    expect(page.told).toEqual([{ unlocked: true }]);
    expect(page.open).toBe(false);
    expect(client.hello).toHaveBeenCalledTimes(3);
  });

  it('starts the app when it isn’t running, and tells the page once its vault is open', async () => {
    client.hello.mockResolvedValue({ ok: false, problem: 'notRunning' });
    const page = connect(bank);
    await vi.advanceTimersByTimeAsync(0);
    expect(client.launchApp).toHaveBeenCalledTimes(1);
    // Starting: not running for a few seconds, then its window asks for the password.
    await vi.advanceTimersByTimeAsync(6000);
    expect(page.told).toEqual([]);
    client.hello.mockResolvedValue({ ok: true, value: 'locked' });
    await vi.advanceTimersByTimeAsync(30_000);
    expect(page.told).toEqual([]);
    client.hello.mockResolvedValue({ ok: true, value: 'unlocked' });
    await vi.advanceTimersByTimeAsync(1500);
    expect(page.told).toEqual([{ unlocked: true }]);
    // Its own window asked: no second one.
    expect(client.unlockVault).not.toHaveBeenCalled();
  });

  it('starts the app once for every page that waits', async () => {
    client.hello.mockResolvedValue({ ok: false, problem: 'notRunning' });
    connect(bank);
    connect({ ...bank, tab: { id: 2 } });
    await vi.advanceTimersByTimeAsync(3000);
    connect({ ...bank, tab: { id: 3 } });
    await vi.advanceTimersByTimeAsync(0);
    expect(client.launchApp).toHaveBeenCalledTimes(1);
  });

  it('waits for the app it started 15 seconds at most', async () => {
    client.hello.mockResolvedValue({ ok: false, problem: 'notRunning' });
    const page = connect(bank);
    await vi.advanceTimersByTimeAsync(13_500);
    expect(page.told).toEqual([]);
    await vi.advanceTimersByTimeAsync(3000);
    expect(page.told).toEqual([{ unlocked: false }]);
  });

  it('waits for nothing when the app couldn’t be started', async () => {
    client.hello.mockResolvedValue({ ok: false, problem: 'notRunning' });
    client.launchApp.mockResolvedValue({ ok: false, problem: 'launchFailed' });
    const page = connect(bank);
    await vi.advanceTimersByTimeAsync(1500);
    expect(page.told).toEqual([{ unlocked: false }]);
  });

  it('gives up after two minutes, asking the app at a modest pace', async () => {
    client.hello.mockResolvedValue({ ok: true, value: 'locked' });
    const page = connect(bank);
    await vi.advanceTimersByTimeAsync(2 * 60_000 + 2000);
    expect(page.told).toEqual([{ unlocked: false }]);
    expect(client.hello.mock.calls.length).toBeLessThanOrEqual(80);
    // Done asking.
    const asked = client.hello.mock.calls.length;
    await vi.advanceTimersByTimeAsync(10_000);
    expect(client.hello).toHaveBeenCalledTimes(asked);
  });

  it('gives up after two minutes even while the page says it still waits', async () => {
    client.hello.mockResolvedValue({ ok: true, value: 'locked' });
    const page = connect(bank);
    for (let at = 0; at < 2 * 60_000; at += 10_000) {
      await vi.advanceTimersByTimeAsync(10_000);
      page.say({ waiting: true });
    }
    await vi.advanceTimersByTimeAsync(2000);
    expect(page.told).toEqual([{ unlocked: false }]);
  });

  it('gives each page two minutes from when it asked', async () => {
    client.hello.mockResolvedValue({ ok: true, value: 'locked' });
    const first = connect(bank);
    await vi.advanceTimersByTimeAsync(110_000);
    const second = connect({ ...bank, tab: { id: 2 } });
    await vi.advanceTimersByTimeAsync(11_000);
    expect(first.told).toEqual([{ unlocked: false }]);
    expect(second.told).toEqual([]);
    // Unlocked at 122 s.
    client.hello.mockResolvedValue({ ok: true, value: 'unlocked' });
    await vi.advanceTimersByTimeAsync(2000);
    expect(second.told).toEqual([{ unlocked: true }]);
  });

  it('stops asking once no page waits', async () => {
    client.hello.mockResolvedValue({ ok: true, value: 'locked' });
    const page = connect(bank);
    await vi.advanceTimersByTimeAsync(2000);
    expect(client.hello).toHaveBeenCalledTimes(2);
    page.leave();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(client.hello).toHaveBeenCalledTimes(2);
  });

  it('stops when the app is gone', async () => {
    client.hello.mockResolvedValue({ ok: false, problem: 'noHost' });
    const page = connect(bank);
    await vi.advanceTimersByTimeAsync(2000);
    expect(page.told).toEqual([{ unlocked: false }]);
    expect(client.hello).toHaveBeenCalledTimes(2);
    expect(client.launchApp).not.toHaveBeenCalled();
  });

  it('watches once for every page that waits', async () => {
    client.hello.mockResolvedValue({ ok: true, value: 'locked' });
    const first = connect(bank);
    const second = connect({ ...bank, tab: { id: 2 } });
    await vi.advanceTimersByTimeAsync(15_000);
    // Once as the first page connects (the second's goes with it: one unlock
    // window), then once every 1.5 s, not once per page.
    expect(client.hello).toHaveBeenCalledTimes(11);
    expect(client.unlockVault).toHaveBeenCalledTimes(1);
    client.hello.mockResolvedValue({ ok: true, value: 'unlocked' });
    await vi.advanceTimersByTimeAsync(1500);
    expect(first.told).toEqual([{ unlocked: true }]);
    expect(second.told).toEqual([{ unlocked: true }]);
    expect(client.hello).toHaveBeenCalledTimes(12);
  });

  it('waits for the app while its first answer is slow', async () => {
    // The app's host can take a while to answer the first time: the watch
    // asks meanwhile, and its "not running" isn't the last word.
    let first = true;
    client.hello.mockImplementation(() => {
      const reply = { ok: false, problem: 'notRunning' };
      if (!first) return Promise.resolve(reply);
      first = false;
      return new Promise((resolve) => setTimeout(() => resolve(reply), 2500));
    });
    const page = connect(bank);
    await vi.advanceTimersByTimeAsync(2000);
    expect(page.told).toEqual([]);
    await vi.advanceTimersByTimeAsync(1000);
    expect(client.launchApp).toHaveBeenCalledTimes(1);
    expect(page.told).toEqual([]);
  });

  it('starts the app, or opens the connect page, a few times at most per tab', async () => {
    client.hello.mockResolvedValue({ ok: false, problem: 'notRunning' });
    client.launchApp.mockResolvedValue({ ok: false, problem: 'launchFailed' });
    const opened = world.opened.length;
    for (let i = 0; i < 10; i += 1) await send({ kind: 'connect' }, bank);
    expect(world.opened.length - opened).toBe(3);
    // A port beyond the tab's share is let go at once.
    const page = connect(bank);
    expect(page.open).toBe(false);
    // Another tab has its own share; time gives some back.
    expect(connect({ ...bank, tab: { id: 2 } }).open).toBe(true);
    await vi.advanceTimersByTimeAsync(5000);
    expect(connect(bank).open).toBe(true);
  });

  it('has the app ask for the master password a few times at most per tab', async () => {
    client.hello.mockResolvedValue({ ok: true, value: 'locked' });
    for (let i = 0; i < 10; i += 1) await send({ kind: 'unlock' }, bank);
    expect(client.unlockVault).toHaveBeenCalledTimes(3);
  });

  it('takes no other port, nor one from outside a page', async () => {
    for (const page of [
      connect(bank, 'other'),
      connect({ ...bank, tab: undefined }),
      connect({ ...bank, id: 'another-extension' }),
      connect({ origin: 'null', url: 'https://bank.example/sandboxed' }),
    ]) {
      expect(page.open).toBe(false);
    }
    await vi.advanceTimersByTimeAsync(10_000);
    expect(client.unlockVault).not.toHaveBeenCalled();
    expect(client.hello).not.toHaveBeenCalled();
  });

  it('only gets the vault opened for a menu that lost its field, watching nothing', async () => {
    client.hello.mockResolvedValue({ ok: true, value: 'locked' });
    expect(await send({ kind: 'unlock' }, bank)).toBeNull();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(client.unlockVault).toHaveBeenCalledTimes(1);
    expect(client.hello).toHaveBeenCalledTimes(1);
  });
});

describe('the menu', () => {
  const bank = { origin: 'https://bank.example', url: 'https://bank.example/login' };
  const asks = async (problem: string) => {
    client.request.mockResolvedValue({ ok: false, problem });
    return send({ kind: 'logins' }, bank);
  };

  beforeEach(() => {
    client.wasDisconnected.mockReset();
    client.wasDisconnected.mockResolvedValue(false);
  });

  it('offers to open the app when it isn’t running', async () => {
    expect(await asks('notRunning')).toEqual({ state: 'notRunning' });
  });

  it('says this browser was disconnected when the app did it', async () => {
    // Removed from the list of the very vault it was connected to.
    client.whyUnknown.mockResolvedValueOnce('removed');
    expect(await asks('unknownClient')).toEqual({ state: 'disconnected' });
    // The app saw a copy of its old keys: now, and from then on.
    expect(await asks('revoked')).toEqual({ state: 'disconnected' });
    client.wasDisconnected.mockResolvedValue(true);
    expect(await asks('unpaired')).toEqual({ state: 'disconnected' });
  });

  it('says another vault is open, rather than offer to connect again', async () => {
    // Connecting again would leave the first vault's connection behind.
    client.whyUnknown.mockResolvedValueOnce('otherVault');
    expect(await asks('unknownClient')).toEqual({ state: 'otherVault' });
    // When that can't be told (an older app, a pairing from before tags): nothing.
    client.whyUnknown.mockResolvedValueOnce('unknown');
    expect(await asks('unknownClient')).toEqual({ state: 'off' });
  });

  it('brings the app forward for a menu that says another vault is open', async () => {
    client.showApp.mockReset();
    expect(await send({ kind: 'showApp' }, { ...bank, tab: { id: 71 } })).toBeNull();
    expect(client.showApp).toHaveBeenCalledTimes(1);
  });

  it('stays quiet for a browser never connected, or disconnected here', async () => {
    expect(await asks('unpaired')).toEqual({ state: 'off' });
    expect(await asks('noHost')).toEqual({ state: 'off' });
    expect(await asks('noVault')).toEqual({ state: 'off' });
  });

  it('opens the page that connects this browser again', async () => {
    world.opened.length = 0;
    expect(await send({ kind: 'connect' }, bank)).toBeNull();
    expect(world.opened).toEqual(['chrome-extension://ext/connect.html']);
  });
});

describe('2FA codes', () => {
  const page = { origin: 'https://code.example', url: 'https://code.example/2fa' };
  const login = (id: string, otp: boolean) => ({
    id,
    title: 'Code',
    username: id,
    exact: true,
    otp,
  });

  beforeEach(() => client.codeFor.mockReset());

  it('list only logins with 2FA, the one filled in this tab first', async () => {
    const logins = [login('a', true), login('b', false), login('c', true)];
    client.request.mockResolvedValue({ ok: true, value: { logins } });
    const ids = async (sender: WebExt.MessageSender) => {
      const reply = (await send({ kind: 'codeLogins' }, sender)) as { logins: { id: string }[] };
      return reply.logins.map(({ id }) => id);
    };
    expect(await ids(page)).toEqual(['a', 'c']);
    await send({ kind: 'filled', entryId: 'c' }, page);
    expect(await ids(page)).toEqual(['c', 'a']);
    // Another tab goes by its own fills.
    expect(await ids({ ...page, tab: { id: 2 } })).toEqual(['a', 'c']);
  });

  it('are not known to an app that doesn’t say which logins have 2FA', async () => {
    const old = {
      origin: 'https://old-app.example',
      url: 'https://old-app.example/',
      tab: { id: 3 },
    };
    client.request.mockResolvedValue({
      ok: true,
      value: { logins: [{ id: 'a', title: 'A', username: 'x', exact: true }] },
    });
    expect(await send({ kind: 'codeLogins' }, old)).toEqual({ state: 'outdatedApp' });
    expect(await send({ kind: 'logins' }, old)).toMatchObject({ state: 'ready' });
  });

  it('come from the app for the origin the browser reports, the code alone', async () => {
    client.codeFor.mockResolvedValue({
      ok: true,
      value: { code: '123456', validFor: 12, period: 30 },
    });
    expect(
      await send({ kind: 'code', entryId: 'a', origin: 'https://evil.example' }, page),
    ).toEqual({ ok: true, code: '123456' });
    expect(client.codeFor.mock.calls).toEqual([['https://code.example', 'a', true]]);
  });

  it('that the app refuses come back as why', async () => {
    client.codeFor.mockResolvedValue({ ok: false, problem: 'denied' });
    expect(await send({ kind: 'code', entryId: 'a' }, page)).toEqual({
      ok: false,
      problem: 'denied',
    });
    expect(await send({ kind: 'code', entryId: 'x'.repeat(65) }, page)).toEqual({
      ok: false,
      problem: 'invalid',
    });
    expect(client.codeFor).toHaveBeenCalledTimes(1);
  });
});

describe('2FA to save', () => {
  const page = { origin: 'https://setup.example', url: 'https://setup.example/2fa' };
  const KEY = 'JBSWY3DPEHPK3PXP';
  const login = (id: string) => ({ id, title: 'Setup', username: id, exact: true, otp: false });

  beforeEach(() => {
    client.addOtp.mockReset();
    client.addOtp.mockResolvedValue({ ok: true, value: { status: 'saved', entryId: 'b' } });
    client.request.mockResolvedValue({ ok: true, value: { logins: [login('a'), login('b')] } });
  });

  it('goes to the app for the origin the browser reports, written anew', async () => {
    const reply = await send(
      {
        kind: 'addOtp',
        otp: `otpauth://totp/x:nina?secret=${KEY}&junk=1`,
        entryId: 'b',
        origin: 'https://evil.example',
      },
      page,
    );
    expect(reply).toEqual({ ok: true, added: { status: 'saved', entryId: 'b' } });
    expect(client.addOtp.mock.calls).toEqual([
      [
        'https://setup.example',
        {
          otp: `otpauth://totp/x%3Anina?secret=${KEY}&period=30&digits=6&algorithm=SHA1&issuer=x`,
          entryId: 'b',
          replace: false,
        },
      ],
    ]);
  });

  it('puts the login it went to first, there and among those with a code', async () => {
    const other = { ...page, origin: 'https://setup2.example' };
    expect(await send({ kind: 'setupLogins' }, other)).toMatchObject({
      logins: [{ id: 'a' }, { id: 'b' }],
      last: false,
    });
    client.request.mockResolvedValue({
      ok: true,
      value: { logins: [login('a'), login('b')].map((l) => ({ ...l, otp: true })) },
    });
    await send({ kind: 'addOtp', otp: KEY, entryId: 'b' }, other);
    expect(await send({ kind: 'setupLogins' }, other)).toMatchObject({
      logins: [{ id: 'b' }, { id: 'a' }],
      last: true,
    });
    expect(await send({ kind: 'codeLogins' }, other)).toMatchObject({
      logins: [{ id: 'b' }, { id: 'a' }],
    });
  });

  it('saved in the popup is offered on its page, first among those with a code', async () => {
    const other = { origin: 'https://setup3.example', url: 'https://setup3.example/2fa' };
    client.request.mockResolvedValue({
      ok: true,
      value: { logins: [login('a'), login('b')].map((l) => ({ ...l, otp: true })) },
    });
    world.told.length = 0;
    const said = { kind: 'loginsChanged', origin: other.origin, otp: { tabId: 5, entryId: 'b' } };
    // Only the extension's own pages may say so.
    await send(said, other);
    expect(world.told).toEqual([]);
    world.listener?.(
      said,
      { id: 'ext', url: 'chrome-extension://ext/popup.html' } as WebExt.MessageSender,
      () => undefined,
    );
    await vi.waitFor(() => expect(world.told).toEqual([[5, { kind: 'otpSaved', entryId: 'b' }]]));
    expect(await send({ kind: 'codeLogins' }, { ...other, tab: { id: 5 } })).toMatchObject({
      logins: [{ id: 'b' }, { id: 'a' }],
    });
  });

  it('is refused from a frame, or when it isn’t 2FA the app can use', async () => {
    const refused = { ok: false, problem: 'invalid' };
    const good = { kind: 'addOtp', otp: KEY, entryId: 'b' };
    expect(await send(good, { ...page, frameId: 3 })).toEqual(refused);
    expect(await send({ kind: 'setupLogins' }, { ...page, frameId: 3 })).toEqual({ state: 'off' });
    for (const bad of [
      { otp: 'hello' },
      { otp: 7 },
      { otp: `otpauth://hotp/x?secret=${KEY}` },
      { entryId: 'x'.repeat(65) },
      { entryId: undefined, username: 'x'.repeat(257) },
    ]) {
      expect(await send({ ...good, ...bad }, page), JSON.stringify(bad)).toEqual(refused);
    }
    expect(client.addOtp).not.toHaveBeenCalled();
  });

  it('that a login has other 2FA than comes back as that, and changes nothing here', async () => {
    client.addOtp.mockResolvedValue({ ok: true, value: { status: 'exists' } });
    expect(await send({ kind: 'addOtp', otp: KEY, entryId: 'b', replace: 'yes' }, page)).toEqual({
      ok: true,
      added: { status: 'exists' },
    });
    // Only a plain yes replaces.
    expect(client.addOtp.mock.calls[0]?.[1]).toMatchObject({ replace: false });
    expect(world.session.filled).toBeUndefined();
  });
});

describe('a picture with a QR code', () => {
  const page = { origin: 'https://qr.example', url: 'https://qr.example/2fa' };
  const picture = { kind: 'readQr', width: 21, height: 21, grey: 'AAAA' };

  beforeEach(() => {
    qr.setupInPicture.mockReset();
    qr.setupInPicture.mockResolvedValue({ otp: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP' });
  });

  it('is read for the top page only, a few at a time', async () => {
    const tab = { id: 31 };
    expect(await send(picture, { ...page, tab })).toEqual({
      otp: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP',
    });
    expect(await send(picture, { ...page, tab, frameId: 2 })).toBeNull();
    expect(qr.setupInPicture).toHaveBeenCalledTimes(1);
    for (let i = 0; i < 30; i += 1) await send(picture, { ...page, tab });
    expect(qr.setupInPicture.mock.calls.length).toBeLessThan(16);
    // Nothing of it goes to the app.
    expect(client.request).not.toHaveBeenCalled();
  });

  it('without one gives nothing', async () => {
    qr.setupInPicture.mockResolvedValue(null);
    expect(await send(picture, { ...page, tab: { id: 32 } })).toEqual({ otp: null });
  });
});

describe('typed logins', () => {
  const typed = { kind: 'capture', username: 'alice', password: 'hunter2' };
  const bank = { origin: 'https://bank.example', url: 'https://bank.example/login' };

  it('are checked a few at a time per tab, then once a second', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(1_000_000);
    for (let i = 0; i < 5; i += 1) await send(typed, { ...bank, tab: { id: 7 } });
    expect(checks()).toBe(3);
    await send(typed, { ...bank, tab: { id: 8 } });
    expect(checks()).toBe(4);
    vi.setSystemTime(1_001_000);
    await send(typed, { ...bank, tab: { id: 7 } });
    await send(typed, { ...bank, tab: { id: 7 } });
    expect(checks()).toBe(5);
  });

  it('without a username take the one sent just before on the same site', async () => {
    client.request.mockResolvedValue({ ok: true, value: { status: 'new' } });
    client.sameSite.mockImplementation(async (_origin: string, page: string) =>
      page.endsWith('.bank.example'),
    );
    const login = { origin: 'https://login.bank.example', tab: { id: 3 } };
    await send({ kind: 'username', username: ' alice ' }, login);
    await send(
      { kind: 'capture', username: '', password: 'hunter2' },
      {
        origin: 'https://www.bank.example',
        tab: { id: 3 },
      },
    );
    expect(client.request).toHaveBeenLastCalledWith({
      check: { origin: 'https://www.bank.example', username: 'alice', password: 'hunter2' },
    });
    // Not on another site, and not in another tab.
    await send(
      { kind: 'capture', username: '', password: 'hunter3' },
      {
        origin: 'https://evil.example',
        tab: { id: 3 },
      },
    );
    expect(client.request).toHaveBeenLastCalledWith({
      check: { origin: 'https://evil.example', username: '', password: 'hunter3' },
    });
    await send(
      { kind: 'capture', username: '', password: 'hunter4' },
      {
        origin: 'https://www.bank.example',
        tab: { id: 4 },
      },
    );
    expect(client.request).toHaveBeenLastCalledWith({
      check: { origin: 'https://www.bank.example', username: '', password: 'hunter4' },
    });
  });

  it('keep a password to set while the app isn’t running, and the banner says so', async () => {
    client.request.mockResolvedValue({ ok: false, problem: 'notRunning' });
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(2_000_000);
    await send({ ...typed, fresh: true }, { ...bank, tab: { id: 5 } });
    await send({ ...typed, password: 'new', change: true }, { ...bank, tab: { id: 6 } });
    const kept = world.session.pending as Record<string, Record<string, unknown>>;
    expect(kept[5]).toMatchObject({ password: 'hunter2', mode: 'save', appOff: true });
    expect(kept[6]).toMatchObject({ password: 'new', mode: 'save', appOff: true });
    expect(await send({ kind: 'pendingSave' }, { ...bank, tab: { id: 5 } })).toMatchObject({
      username: 'alice',
      appOff: true,
    });
    // Opened meanwhile, locked or not: an ordinary Save.
    client.hello.mockResolvedValue({ ok: true, value: 'locked' });
    const now = await send({ kind: 'pendingSave' }, { ...bank, tab: { id: 5 } });
    expect(now).toMatchObject({ username: 'alice' });
    expect(now).not.toHaveProperty('appOff');
  });

  it('let a password to sign in with go while the app isn’t running', async () => {
    client.request.mockResolvedValue({ ok: false, problem: 'notRunning' });
    await send(typed, { ...bank, tab: { id: 5 } });
    expect(world.session.pending).toBeUndefined();
    // Nor one to set, while the app can't be reached at all.
    client.request.mockResolvedValue({ ok: false, problem: 'noHost' });
    await send({ ...typed, fresh: true }, { ...bank, tab: { id: 5 } });
    expect(world.session.pending).toBeUndefined();
  });

  it('are saved with the username the user put in the banner', async () => {
    world.session.pending = {
      1: {
        id: 'p1',
        tabId: 1,
        origin: 'https://bank.example',
        username: '',
        password: 'hunter2',
        mode: 'save',
        at: Date.now(),
      },
    };
    client.request.mockResolvedValue({ ok: true, value: { status: 'new' } });
    const reply = await send({ kind: 'save', id: 'p1', username: ' alice ' }, bank);
    expect(reply).toEqual({ ok: true, mode: 'save' });
    expect(client.request).toHaveBeenLastCalledWith({
      save: { origin: 'https://bank.example', username: 'alice', password: 'hunter2' },
    });
  });

  it('say which project the app put a new login in, the one holding the site’s others', async () => {
    world.session.pending = {
      1: {
        id: 'p1',
        tabId: 1,
        origin: 'https://bank.example',
        username: 'alice',
        password: 'hunter2',
        mode: 'save',
        at: Date.now(),
      },
    };
    client.request.mockImplementation(async (action: Record<string, unknown>) =>
      'check' in action
        ? { ok: true, value: { status: 'new' } }
        : { ok: true, value: { entryId: 'e1', project: 'Shop' } },
    );
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({
      ok: true,
      mode: 'save',
      project: 'Shop',
    });
  });

  it('keep the project off a page of another site that answers the banner', async () => {
    const bankFrame = { origin: 'https://bank.example', frameId: 5, tab: { id: 32 } };
    const newsTop = { origin: 'https://news.example', frameId: 0, tab: { id: 32 } };
    client.sameSite.mockResolvedValue(false);
    client.request.mockImplementation(async (action: Record<string, unknown>) =>
      'check' in action
        ? { ok: true, value: { status: 'new' } }
        : { ok: true, value: { entryId: 'e1', project: 'Banking' } },
    );
    await send({ kind: 'capture', username: 'alice', password: 'typed' }, bankFrame);
    const offer = (await send({ kind: 'pendingSave' }, newsTop)) as { id: string };
    expect(await send({ kind: 'save', id: offer.id }, newsTop)).toEqual({ ok: true, mode: 'save' });
  });

  it('are saved as typed where they were typed, whichever page answers the banner', async () => {
    const bankFrame = { origin: 'https://bank.example', frameId: 5, tab: { id: 31 } };
    const newsTop = { origin: 'https://news.example', frameId: 0, tab: { id: 31 } };
    client.sameSite.mockResolvedValue(false);
    client.request.mockImplementation(async (action: Record<string, unknown>) => {
      const check = action.check as { username: string } | undefined;
      if (check?.username === 'admin') {
        return { ok: true, value: { status: 'update', entryId: 'bank-admin', title: 'Admin' } };
      }
      if (check) return { ok: true, value: { status: 'new' } };
      return { ok: true, value: { entryId: 'x' } };
    });
    // Typed in the bank's sign-in frame, on a page of another site.
    await send({ kind: 'capture', username: 'alice', password: 'typed' }, bankFrame);
    const offer = (await send({ kind: 'pendingSave' }, newsTop)) as { id: string };
    expect(offer).toMatchObject({ site: 'bank.example', username: '', elsewhere: true });

    // Only the top frame answers the banner.
    expect(await send({ kind: 'save', id: offer.id }, { ...newsTop, frameId: 2 })).toBeNull();
    await send({ kind: 'dismissSave', id: offer.id }, { ...newsTop, frameId: 2 });
    expect(client.request).not.toHaveBeenCalledWith(
      expect.objectContaining({ save: expect.anything() }),
    );

    // That page has no username field: a username from it counts for nothing.
    const reply = await send({ kind: 'save', id: offer.id, username: 'admin' }, newsTop);
    expect(reply).toEqual({ ok: true, mode: 'save' });
    expect(client.request).not.toHaveBeenCalledWith(
      expect.objectContaining({ update: expect.anything() }),
    );
    expect(client.request).toHaveBeenLastCalledWith({
      save: { origin: 'https://bank.example', username: 'alice', password: 'typed' },
    });
  });

  it('keep a username the vault supplied off the page, and use it unless one is typed', async () => {
    const site = { origin: 'https://store.example', tab: { id: 32 } };
    client.request.mockImplementation(async (action: Record<string, unknown>) => {
      if ('logins' in action) {
        return {
          ok: true,
          value: { logins: [{ id: 'e1', title: 'Shop', username: 'bob', exact: true }] },
        };
      }
      if ('check' in action)
        return { ok: true, value: { status: 'update', entryId: 'e1', title: 'Shop' } };
      return { ok: true, value: { entryId: 'e1' } };
    });
    // A password-change form with no username field.
    await send({ kind: 'capture', username: '', password: 'new1', change: true }, site);
    const offer = (await send({ kind: 'pendingSave' }, site)) as { id: string };
    expect(offer).toEqual({
      id: offer.id,
      site: 'store.example',
      username: '',
      mode: 'update',
      title: 'Shop',
      fromVault: true,
    });
    // The banner's field left empty: the vault's login is updated.
    await send({ kind: 'save', id: offer.id, username: '' }, site);
    expect(client.request).toHaveBeenCalledWith({
      check: { origin: 'https://store.example', username: 'bob', password: 'new1' },
    });
    expect(client.request).toHaveBeenLastCalledWith({
      update: { origin: 'https://store.example', entryId: 'e1', password: 'new1' },
    });
  });

  it('are offered in full only on pages of the site they were typed on', async () => {
    world.session.pending = {
      1: {
        id: 'p1',
        tabId: 1,
        origin: 'https://accounts.bank.example',
        username: 'alice',
        password: 'hunter2',
        mode: 'save',
        at: Date.now(),
      },
    };
    client.sameSite.mockImplementation(async (_origin: string, page: string) =>
      page.endsWith('.bank.example'),
    );
    const offer = { id: 'p1', site: 'accounts.bank.example', username: 'alice', mode: 'save' };

    const pending = { kind: 'pendingSave' };
    expect(await send(pending, { origin: 'https://accounts.bank.example' })).toEqual(offer);
    expect(client.sameSite).not.toHaveBeenCalled();
    expect(await send(pending, { origin: 'https://www.bank.example' })).toEqual(offer);
    expect(client.sameSite).toHaveBeenCalledWith(
      'https://accounts.bank.example',
      'https://www.bank.example',
    );
    expect(await send(pending, { origin: 'https://www.bank.example', frameId: 3 })).toBeNull();

    // The tab went to another site (a sign-in that sends you on): that page
    // learns the site's name only, and the offer stays for the site itself.
    expect(await send(pending, { origin: 'https://evil.example' })).toEqual({
      id: 'p1',
      site: 'accounts.bank.example',
      username: '',
      mode: 'save',
      elsewhere: true,
    });
    expect(await send(pending, { origin: 'https://accounts.bank.example' })).toEqual(offer);

    // When the app can't say (an older app, or not running), the sites differ.
    client.sameSite.mockRejectedValue(new Error('unknown message'));
    expect(await send(pending, { origin: 'https://www.bank.example' })).toMatchObject({
      username: '',
      elsewhere: true,
    });
  });
});

describe('logins kept for the banner', () => {
  const typed = { kind: 'capture', username: 'alice', password: 'hunter2', fresh: true };
  const kept = () => Object.keys((world.session.pending ?? {}) as object).sort();

  it('are kept for every tab that sends one at the same time', async () => {
    client.request.mockResolvedValue({ ok: true, value: { status: 'new' } });
    await Promise.all(
      [41, 42, 43].map((id) => send(typed, { origin: 'https://bank.example', tab: { id } })),
    );
    expect(kept()).toEqual(['41', '42', '43']);
  });

  it('don’t come back once saved while another tab keeps one', async () => {
    // One unlock answers every waiting tab at once: saves at the same time are usual.
    world.session.pending = {
      51: {
        id: 'p51',
        tabId: 51,
        origin: 'https://bank.example',
        username: 'alice',
        password: 'hunter2',
        mode: 'save',
        at: Date.now(),
      },
    };
    // The save and the other tab's check are answered in the same moment.
    let answer: () => void = () => undefined;
    const answered = new Promise<void>((resolve) => {
      answer = resolve;
    });
    client.request.mockImplementation(async (action: Record<string, { origin?: string }>) => {
      if ('save' in action || action.check?.origin === 'https://shop.example') await answered;
      return 'check' in action ? { ok: true, value: { status: 'new' } } : { ok: true, value: {} };
    });
    const saved = send(
      { kind: 'save', id: 'p51' },
      { origin: 'https://bank.example', tab: { id: 51 } },
    );
    const other = send(typed, { origin: 'https://shop.example', tab: { id: 52 } });
    await new Promise((resolve) => setTimeout(resolve, 0));
    answer();
    await Promise.all([saved, other]);
    expect(kept()).toEqual(['52']);
  });

  it('go once their three minutes are up, with nothing asking for them', async () => {
    vi.useFakeTimers();
    client.request.mockResolvedValue({ ok: true, value: { status: 'new' } });
    await send(typed, { origin: 'https://bank.example', tab: { id: 61 } });
    expect(kept()).toEqual(['61']);
    await vi.advanceTimersByTimeAsync(3 * 60_000 - 1000);
    expect(kept()).toEqual(['61']);
    await vi.advanceTimersByTimeAsync(2000);
    expect(kept()).toEqual([]);
  });
});

describe('saving from the banner', () => {
  const bank = { origin: 'https://bank.example', url: 'https://bank.example/login' };
  const news = { origin: 'https://news.example', url: 'https://news.example/' };
  const waits = (pending: Record<string, unknown> = {}) => {
    world.session.pending = {
      1: {
        id: 'p1',
        tabId: 1,
        origin: 'https://bank.example',
        username: 'alice',
        password: 'hunter2',
        mode: 'save',
        at: Date.now(),
        ...pending,
      },
    };
  };
  const stored = () => (world.session.pending as Record<string, Record<string, unknown>>)[1];
  /** The vault has `entryId` for the username checked, with another password. */
  const savedAs = (entryId: string, title: string) =>
    client.request.mockImplementation(async (action: Record<string, unknown>) =>
      'check' in action
        ? { ok: true, value: { status: 'update', entryId, title } }
        : { ok: true, value: { entryId } },
    );
  const changes = () =>
    client.request.mock.calls.filter(([action]) => 'save' in action || 'update' in action);

  it('says how long the login still waits while the app isn’t running', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(1_000_000);
    waits({ at: 1_000_000 - 30_000, appOff: true });
    client.request.mockResolvedValue({ ok: false, problem: 'notRunning' });
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({
      ok: false,
      problem: 'notRunning',
      left: 150_000,
    });
    // Started meanwhile: saved as any other.
    client.request.mockResolvedValue({ ok: true, value: { status: 'new' } });
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({ ok: true, mode: 'save' });
  });

  it('says how long the login still waits while the vault is locked, and keeps it no longer', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(1_000_000);
    waits({ at: 1_000_000 - 60_000 });
    client.request.mockResolvedValue({ ok: false, problem: 'locked' });
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({
      ok: false,
      problem: 'locked',
      left: 120_000,
    });
    expect(stored()).toMatchObject({ id: 'p1', at: 1_000_000 - 60_000 });
    // Three minutes after it was typed, it's gone.
    vi.setSystemTime(1_000_000 + 120_001);
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({ ok: false, problem: 'expired' });
  });

  it('asks with an ordinary question once the app it started is up', async () => {
    waits({ appOff: true });
    savedAs('e1', 'Bank');
    client.hello.mockResolvedValue({ ok: true, value: 'unlocked' });
    expect(await send({ kind: 'save', id: 'p1', username: 'alice' }, bank)).toEqual({
      ok: false,
      ask: { id: 'p1', site: 'bank.example', username: 'alice', mode: 'update', title: 'Bank' },
    });
  });

  it('asks before it changes the password of a login the banner didn’t name', async () => {
    waits();
    savedAs('e1', 'Bank');
    expect(await send({ kind: 'save', id: 'p1', username: 'alice' }, bank)).toEqual({
      ok: false,
      ask: { id: 'p1', site: 'bank.example', username: 'alice', mode: 'update', title: 'Bank' },
    });
    expect(changes()).toHaveLength(0);
    // Update, as the banner then asks: that login.
    expect(await send({ kind: 'save', id: 'p1', username: 'alice' }, bank)).toEqual({
      ok: true,
      mode: 'update',
    });
    expect(changes()).toEqual([
      [{ update: { origin: 'https://bank.example', entryId: 'e1', password: 'hunter2' } }],
    ]);
  });

  it('asks again when it would change another login than the banner named', async () => {
    waits({ mode: 'update', entryId: 'e1', title: 'Bank' });
    savedAs('e2', 'Bank (work)');
    expect(await send({ kind: 'save', id: 'p1', username: 'alice@work' }, bank)).toEqual({
      ok: false,
      ask: {
        id: 'p1',
        site: 'bank.example',
        username: 'alice@work',
        mode: 'update',
        title: 'Bank (work)',
      },
    });
    expect(changes()).toHaveLength(0);
    expect(stored()).toMatchObject({ entryId: 'e2', username: 'alice@work' });
  });

  it('names no saved login to a page of another site when it asks', async () => {
    client.sameSite.mockResolvedValue(false);
    waits();
    savedAs('e1', 'Bank');
    expect(await send({ kind: 'save', id: 'p1', username: 'mallory' }, news)).toEqual({
      ok: false,
      ask: { id: 'p1', site: 'bank.example', username: '', mode: 'update', elsewhere: true },
    });
    // A username from that page counts for nothing.
    expect(stored()).toMatchObject({ username: 'alice' });
  });

  it('leaves a login typed meanwhile as it is', async () => {
    waits();
    client.request.mockImplementation(async (action: Record<string, unknown>) => {
      // The user signed in again in that tab while the app checked.
      waits({ id: 'p2', password: 'other' });
      return 'check' in action
        ? { ok: true, value: { status: 'update', entryId: 'e1', title: 'Bank' } }
        : { ok: true, value: {} };
    });
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({ ok: false, problem: 'expired' });
    expect(stored()).toMatchObject({ id: 'p2', mode: 'save', password: 'other' });
    expect(stored()?.entryId).toBeUndefined();
  });

  it('saves nothing for a login saved as it was typed, and says so', async () => {
    waits();
    client.request.mockResolvedValue({ ok: true, value: { status: 'saved' } });
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({ ok: true, mode: 'kept' });
    expect(changes()).toHaveLength(0);
    expect(stored()).toBeUndefined();
  });

  it('says the app needs an update when it can’t read the request', async () => {
    waits();
    client.request.mockResolvedValue({ ok: false, problem: 'invalid' });
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({
      ok: false,
      problem: 'outdatedApp',
    });
    client.request.mockImplementation(async (action: Record<string, unknown>) =>
      'check' in action
        ? { ok: true, value: { status: 'new' } }
        : { ok: false, problem: 'invalid' },
    );
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({
      ok: false,
      problem: 'outdatedApp',
    });
    // Anything else as it is.
    client.request.mockResolvedValue({ ok: false, problem: 'tooMany' });
    expect(await send({ kind: 'save', id: 'p1' }, bank)).toEqual({ ok: false, problem: 'tooMany' });
  });
});

describe('a sign-in with a filled login', () => {
  const bank = { origin: 'https://bank.example', url: 'https://bank.example/login' };
  const offer = { id: 'e1', title: 'Bank', username: 'alice', exact: true };

  beforeEach(() => {
    client.request.mockImplementation(async (action: object) =>
      'logins' in action
        ? { ok: true, value: { logins: [offer] } }
        : { ok: true, value: { status: 'new' } },
    );
    client.changeLogin.mockReset();
    client.changeLogin.mockResolvedValue({ ok: true, value: undefined });
  });

  it('that comes back is said once per login and tab', async () => {
    await send({ kind: 'filled', entryId: 'e1' }, { ...bank, tab: { id: 11 } });
    // Not sent yet: nothing to say.
    expect(await send({ kind: 'signInCheck' }, { ...bank, tab: { id: 11 } })).toBeNull();
    await send({ kind: 'signInSent' }, { ...bank, tab: { id: 11 } });
    const failed = { entryId: 'e1', title: 'Bank', username: 'alice' };
    expect(await send({ kind: 'signInCheck' }, { ...bank, tab: { id: 11 } })).toEqual(failed);
    // Only for this very origin, in this tab, in the top frame.
    expect(
      await send({ kind: 'signInCheck' }, { origin: 'https://www.bank.example', tab: { id: 11 } }),
    ).toBeNull();
    expect(await send({ kind: 'signInCheck' }, { ...bank, tab: { id: 12 } })).toBeNull();
    expect(
      await send({ kind: 'signInCheck' }, { ...bank, tab: { id: 11 }, frameId: 2 }),
    ).toBeNull();

    await send({ kind: 'signInWarned', entryId: 'e1' }, { ...bank, tab: { id: 11 } });
    expect(await send({ kind: 'signInCheck' }, { ...bank, tab: { id: 11 } })).toBeNull();
    // Filled and sent again: still not said twice.
    await send({ kind: 'filled', entryId: 'e1' }, { ...bank, tab: { id: 11 } });
    await send({ kind: 'signInSent' }, { ...bank, tab: { id: 11 } });
    expect(await send({ kind: 'signInCheck' }, { ...bank, tab: { id: 11 } })).toBeNull();
  });

  it('is forgotten moments after it was sent', async () => {
    vi.useFakeTimers({ toFake: ['Date'] });
    vi.setSystemTime(5_000_000);
    await send({ kind: 'filled', entryId: 'e1' }, { ...bank, tab: { id: 13 } });
    await send({ kind: 'signInSent' }, { ...bank, tab: { id: 13 } });
    vi.setSystemTime(5_000_000 + 21_000);
    expect(await send({ kind: 'signInCheck' }, { ...bank, tab: { id: 13 } })).toBeNull();
  });

  it('removes only the login the banner named, on its page', async () => {
    const tab = { ...bank, tab: { id: 14 } };
    const remove = { kind: 'removeLogin', entryId: 'e1' };
    expect(await send(remove, tab)).toEqual({ ok: false, problem: 'expired' });
    await send({ kind: 'filled', entryId: 'e1' }, tab);
    await send({ kind: 'signInSent' }, tab);
    await send({ kind: 'signInWarned', entryId: 'e1' }, tab);
    expect(await send({ kind: 'removeLogin', entryId: 'other' }, tab)).toEqual({
      ok: false,
      problem: 'expired',
    });
    expect(await send(remove, { origin: 'https://evil.example', tab: { id: 14 } })).toEqual({
      ok: false,
      problem: 'expired',
    });
    expect(client.changeLogin).not.toHaveBeenCalled();
    expect(await send(remove, tab)).toEqual({ ok: true });
    expect(client.changeLogin).toHaveBeenCalledWith('https://bank.example', {
      remove: { entryId: 'e1' },
    });
    client.changeLogin.mockResolvedValue({ ok: false, problem: 'outdatedApp' });
    expect(await send(remove, tab)).toEqual({ ok: false, problem: 'outdatedApp' });
  });
});

describe('a password-change form', () => {
  const site = { origin: 'https://store.example', url: 'https://store.example/account' };
  const offers = [{ id: 'e1', title: 'Shop', username: 'bob', exact: true }];

  beforeEach(() => {
    client.request.mockImplementation(async (action: object) =>
      'logins' in action
        ? { ok: true, value: { logins: offers } }
        : { ok: true, value: { status: 'update', entryId: 'e1', title: 'Shop' } },
    );
  });

  it('without a username names the site\u2019s only login', async () => {
    await send(
      { kind: 'capture', username: '', password: 'new1', change: true },
      { ...site, tab: { id: 21 } },
    );
    expect(client.request).toHaveBeenLastCalledWith({
      check: { origin: 'https://store.example', username: 'bob', password: 'new1' },
    });
  });

  it('names no login for a form that changes no password', async () => {
    await send({ kind: 'capture', username: '', password: 'pw' }, { ...site, tab: { id: 22 } });
    expect(client.request).toHaveBeenLastCalledWith({
      check: { origin: 'https://store.example', username: '', password: 'pw' },
    });
  });
});

describe('the popup', () => {
  it('drops the logins it changed from the cache', async () => {
    const { runtime } = (globalThis as unknown as { chrome: { runtime: Record<string, unknown> } })
      .chrome;
    runtime.getURL = (path: string) => `chrome-extension://ext/${path}`;
    const bank = { origin: 'https://cache.example', url: 'https://cache.example/login' };
    await send({ kind: 'logins' }, bank);
    await send({ kind: 'logins' }, bank);
    const lookups = () => client.request.mock.calls.filter(([action]) => 'logins' in action).length;
    expect(lookups()).toBe(1);
    // A page may not ask for it.
    await send({ kind: 'loginsChanged', origin: 'https://cache.example' }, bank);
    await send({ kind: 'logins' }, bank);
    expect(lookups()).toBe(1);
    const popup = { id: 'ext', tab: undefined, url: 'chrome-extension://ext/popup.html' };
    await new Promise<void>((resolve) => {
      world.listener?.({ kind: 'loginsChanged', origin: 'https://cache.example' }, popup, () =>
        resolve(),
      );
      resolve();
    });
    await send({ kind: 'logins' }, bank);
    expect(lookups()).toBe(2);
  });
});
