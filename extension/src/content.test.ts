import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { type Confirmed, SetupBanner, type SetupHandlers } from './content/setupBanner';
import {
  type BannerHandlers,
  LoginMenu,
  type MenuHandlers,
  type MenuState,
  SaveBanner,
  SignInBanner,
  type SignInHandlers,
} from './content/surfaces';
import { t } from './shared/i18n';
import { UNLOCK_WAIT } from './shared/messages';
import { click, fireTrusted, press, type } from './test/user';
import './content';

// The browser, as far as the content script uses it; set up before it loads.
// jsdom marks the events it makes itself, as for `focus()` and
// `requestSubmit()`, as trusted, and those a test dispatches as not; the
// user's own come from test/user.ts.
const world = vi.hoisted(() => {
  const state = {
    sent: [] as { kind: string; [key: string]: unknown }[],
    /** What the background answers instead, for a test. */
    answer: null as ((message: { kind: string }) => unknown) | null,
    /** The content script's listener for what the background tells it. */
    told: null as ((message: unknown, sender: { id: string }) => unknown) | null,
    /** The ports the content script opened: `tell` answers as the background does, and lets go. */
    ports: [] as {
      name: string;
      open: boolean;
      said: unknown[];
      tell: (message: unknown) => void;
      /** The background lets go without an answer (Firefox ended it, say). */
      drop: () => void;
    }[],
  };
  const login = { id: 'e1', title: 'Bank', username: 'alice', exact: true };
  (globalThis as { chrome?: unknown }).chrome = {
    runtime: {
      id: 'ext',
      sendMessage: async (message: { kind: string }) => {
        state.sent.push(message);
        if (state.answer) return state.answer(message);
        return message.kind === 'logins' ? { state: 'ready', logins: [login] } : null;
      },
      onMessage: {
        addListener: (listener: (message: unknown, sender: { id: string }) => unknown) => {
          state.told = listener;
        },
      },
      connect: ({ name }: { name: string }) => {
        const heard: ((message: unknown) => void)[] = [];
        const gone: (() => void)[] = [];
        const end = {
          name,
          open: true,
          said: [] as unknown[],
          tell: (message: unknown) => {
            if (!end.open) return;
            for (const listener of heard) listener(message);
            end.drop();
          },
          drop: () => {
            if (!end.open) return;
            end.open = false;
            for (const listener of gone) listener();
          },
        };
        state.ports.push(end);
        return {
          name,
          // Each try counts, as a browser throws on a port that is gone.
          postMessage: (message: unknown) => {
            end.said.push(message);
            if (!end.open) throw new Error('disconnected');
          },
          disconnect: () => {
            end.open = false;
          },
          onMessage: {
            addListener: (listener: (message: unknown) => void) => heard.push(listener),
          },
          onDisconnect: { addListener: (listener: () => void) => gone.push(listener) },
        };
      },
    },
  };
  return state;
});

function kinds(): string[] {
  return world.sent.map((message) => message.kind);
}

function captures(): unknown[] {
  return world.sent.filter((message) => message.kind === 'capture');
}

async function settle(): Promise<void> {
  for (let i = 0; i < 5; i += 1) await new Promise((resolve) => setTimeout(resolve, 0));
}

/** A sign-in form; `password` is what the page put in the password field. */
function loginForm(
  username = 'alice',
  password = '',
): {
  form: HTMLFormElement;
  user: HTMLInputElement;
  pass: HTMLInputElement;
} {
  document.body.innerHTML = `<form>
    <input id="user" type="text" name="login" value="${username}">
    <input id="pass" type="password" value="${password}">
    <button>Sign in</button>
  </form>`;
  const form = document.querySelector('form') as HTMLFormElement;
  const user = document.querySelector('#user') as HTMLInputElement;
  const pass = document.querySelector('#pass') as HTMLInputElement;
  form.addEventListener('submit', (event) => event.preventDefault());
  return { form, user, pass };
}

// Once loaded, the content script looks whether a sign-in sent before came
// back as an empty sign-in form: it asks the background (`signInCheck`) 700 ms
// later, whichever test is running then. Let that look happen before the
// tests, which check what each sends. The background has nothing to warn of
// here, so the later looks ask nothing.
beforeAll(async () => {
  await vi.waitFor(() => expect(kinds()).toContain('signInCheck'), { timeout: 5000 });
  world.sent.length = 0;
});

afterEach(() => {
  (document.activeElement as HTMLElement | null)?.blur();
  document.body.innerHTML = '';
  world.sent.length = 0;
  world.answer = null;
  world.ports.length = 0;
});

// A field that loses focus hides the menu 150 ms later. Let the last such
// timer run while the document is still there.
afterAll(() => new Promise((resolve) => setTimeout(resolve, 200)));

describe('events a page makes up', () => {
  it('open no menu', async () => {
    const { pass } = loginForm();
    pass.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
    pass.dispatchEvent(new PointerEvent('pointerdown', { bubbles: true }));
    pass.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true }));
    await settle();
    expect(kinds()).not.toContain('logins');
  });

  it('move no focus into the menu', async () => {
    const { pass } = loginForm();
    click(pass);
    await settle();
    const down = new KeyboardEvent('keydown', {
      key: 'ArrowDown',
      bubbles: true,
      cancelable: true,
    });
    pass.dispatchEvent(down);
    expect(down.defaultPrevented).toBe(false);
    expect(document.activeElement).toBe(pass);
  });

  it('send no typed login', async () => {
    const { form, pass } = loginForm('alice', 'hunter2');
    form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    pass.dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter', bubbles: true }));
    await settle();
    expect(captures()).toEqual([]);
  });
});

describe('the menu', () => {
  it('opens when the user clicks a field', async () => {
    const { pass } = loginForm();
    click(pass);
    await settle();
    expect(kinds()).toEqual(['logins']);
  });

  it('opens when the user moves to a field with Tab', async () => {
    const { user, pass } = loginForm();
    press(user, 'Tab');
    pass.focus();
    await settle();
    expect(kinds()).toEqual(['logins']);
    // That key press moved focus once.
    user.focus();
    await settle();
    expect(kinds()).toEqual(['logins']);
  });

  it('opens on Down Arrow in a field the page focused, and not on that focus', async () => {
    const { pass } = loginForm();
    // A page's `focus()` (or `autofocus`): trusted, but not the user's.
    pass.focus();
    await settle();
    expect(kinds()).not.toContain('logins');
    press(pass, 'ArrowDown');
    await settle();
    expect(kinds()).toEqual(['logins']);
  });

  it('stays closed by itself over a password already there, and opens on Down Arrow', async () => {
    const { user, pass } = loginForm('alice', 'filled-by-the-browser');
    click(pass);
    click(user);
    await settle();
    expect(kinds()).not.toContain('logins');
    press(user, 'ArrowDown');
    await settle();
    expect(kinds()).toEqual(['logins']);
  });

  it('stays closed when the page moves focus after the user clicked elsewhere', async () => {
    const { user, pass } = loginForm();
    fireTrusted(user, new PointerEvent('pointerdown', { bubbles: true, cancelable: true }));
    pass.focus();
    await settle();
    expect(kinds()).not.toContain('logins');
  });
});

describe('a page that sets 2FA up', () => {
  const KEYS = [
    'JBSWY3DPEHPK3PXP',
    'KRSXG5CTMVRXEZLU',
    'MFRGGZDFMZTWQ2LK',
    'NBSWY3DPEB3W64TM',
    'GEZDGNBVGY3TQOJQ',
  ];
  const alice = { id: 'e1', title: 'Bank', username: 'alice', exact: true, otp: false };
  const bob = { ...alice, id: 'e2', username: 'bob' };
  const PLAIN: Confirmed = { login: true, replace: false, gone: false };

  /** A page with a setup link for `key`, and what the user does that brings it up. */
  const setupPage = (key: string | undefined, more = '') => {
    page(
      `<a href="otpauth://totp/Bank:bob?secret=${key}">Set up</a><button id="next">Next</button>${more}`,
    );
    const next = document.querySelector('#next') as HTMLElement;
    fireTrusted(next, new MouseEvent('click', { bubbles: true, composed: true }));
  };
  const app = (replies: Record<string, unknown>) => {
    world.answer = ({ kind }) => replies[kind] ?? null;
  };
  const banners = () => vi.spyOn(SetupBanner.prototype, 'show').mockClear();
  const handlersOf = (show: ReturnType<typeof banners>) =>
    (show.mock.contexts.at(-1) as unknown as { handlers: SetupHandlers }).handlers;

  afterEach(() => {
    for (const node of [...document.documentElement.children]) {
      if (node !== document.head && node !== document.body) node.remove();
    }
  });

  it('gets the banner after a click, once, and the key stays in the page till Save', async () => {
    app({ setupLogins: { state: 'ready', logins: [alice, bob], last: false } });
    const show = banners();
    setupPage(KEYS[0]);
    await vi.waitFor(() => expect(show).toHaveBeenCalled(), { timeout: 3000 });
    // The login the address names is chosen.
    expect(show.mock.calls).toEqual([
      [{ key: KEYS[0], site: location.host, account: 'bob', logins: [alice, bob], chosen: 'e2' }],
    ]);
    expect(kinds()).toEqual(['setupLogins']);
    expect(JSON.stringify(world.sent)).not.toContain(KEYS[0]);

    app({ addOtp: { ok: true, added: { status: 'saved', entryId: 'e2' } } });
    expect(await handlersOf(show).onSave('e2', PLAIN)).toEqual({ done: 'saved', fill: false });
    expect(world.sent.at(-1)).toMatchObject({ kind: 'addOtp', entryId: 'e2', replace: false });
    expect(JSON.stringify(world.sent.at(-1))).toContain(KEYS[0]);

    // Answered: a later click asks nothing more about it.
    world.sent.length = 0;
    setupPage(KEYS[0]);
    await new Promise((resolve) => setTimeout(resolve, 600));
    expect(kinds()).toEqual([]);
  });

  it('gets its first code filled when the user says so', async () => {
    app({ setupLogins: { state: 'ready', logins: [bob], last: true } });
    const show = banners();
    setupPage(KEYS[1], '<label>Code <input id="code" autocomplete="one-time-code"></label>');
    await vi.waitFor(() => expect(show).toHaveBeenCalled(), { timeout: 3000 });
    const { onSave, onFill } = handlersOf(show);
    app({
      addOtp: { ok: true, added: { status: 'kept', entryId: 'e2' } },
      code: { ok: false, problem: 'denied' },
    });
    expect(await onSave('e2', PLAIN)).toEqual({ done: 'kept', fill: true });
    expect(await onFill(() => undefined)).toBe(t('fillDenied'));
    const code = document.querySelector('#code') as HTMLInputElement;
    expect(code.value).toBe('');
    app({ code: { ok: true, code: '135790' } });
    expect(await onFill(() => undefined)).toBeNull();
    await settle();
    expect(code.value).toBe('135790');
    expect(world.sent.at(-1)).toEqual({ kind: 'code', entryId: 'e2' });
  });

  it('offers the first code once the popup saved the 2FA it shows', async () => {
    app({ setupLogins: { state: 'ready', logins: [bob], last: false } });
    const show = banners();
    const saved = vi.spyOn(SetupBanner.prototype, 'showSaved');
    const tell = () => world.told?.({ kind: 'otpSaved', entryId: 'e2' }, { id: 'ext' });
    setupPage(KEYS[4]);
    tell();
    // No field for a code: nothing to offer.
    expect(saved).not.toHaveBeenCalled();
    setupPage(KEYS[4], '<label>Code <input id="code" autocomplete="one-time-code"></label>');
    world.told?.({ kind: 'otpSaved', entryId: 'e2' }, { id: 'other' });
    expect(saved).not.toHaveBeenCalled();
    tell();
    expect(saved).toHaveBeenCalledExactlyOnceWith(false, true);
    app({ code: { ok: true, code: '246802' } });
    const { onFill } = (saved.mock.contexts[0] as unknown as { handlers: SetupHandlers }).handlers;
    expect(await onFill(() => undefined)).toBeNull();
    expect(world.sent.at(-1)).toEqual({ kind: 'code', entryId: 'e2' });
    // The page isn't asked about what was just saved.
    await new Promise((resolve) => setTimeout(resolve, 600));
    expect(show).not.toHaveBeenCalled();
  });

  it('asks to unlock the vault first, and nothing of a browser that isn’t connected', async () => {
    const show = banners();
    app({ setupLogins: { state: 'off' } });
    setupPage(KEYS[2]);
    await vi.waitFor(() => expect(kinds()).toEqual(['setupLogins']), { timeout: 3000 });
    await settle();
    expect(show).not.toHaveBeenCalled();

    app({ setupLogins: { state: 'locked' } });
    setupPage(KEYS[2]);
    await vi.waitFor(() => expect(show).toHaveBeenCalled(), { timeout: 3000 });
    expect(show.mock.calls[0]?.[0]).toMatchObject({ logins: null, state: 'locked' });
    handlersOf(show).onUnlock();
    app({ setupLogins: { state: 'ready', logins: [], last: false } });
    world.ports.at(-1)?.tell({ unlocked: true });
    await vi.waitFor(() => expect(show).toHaveBeenCalledTimes(2));
    expect(show.mock.calls[1]?.[0]).toMatchObject({ logins: [], chosen: 'new' });
  });

  const bankLink = (key: string, account: string) =>
    `<a href="otpauth://totp/Bank:${account}?secret=${key}">Set up</a>`;
  const click = (id: string) =>
    fireTrusted(
      document.querySelector(id) as HTMLElement,
      new MouseEvent('click', { bubbles: true, composed: true }),
    );

  it('gets the banner though a link comes up while the app is asked, with its login', async () => {
    const key = 'ONSWG4TFOQQHG5DS';
    let answer = (_: unknown) => {};
    world.answer = () => new Promise((resolve) => (answer = resolve));
    const show = banners();
    page(`<p>Setup key: ${key}</p><button id="next">Next</button>`);
    click('#next');
    await vi.waitFor(() => expect(kinds()).toEqual(['setupLogins']), { timeout: 3000 });
    document.body.insertAdjacentHTML('beforeend', bankLink(key, 'bob'));
    await new Promise((resolve) => setTimeout(resolve, 1800));
    expect(show).not.toHaveBeenCalled();
    answer({ state: 'ready', logins: [alice, bob], last: true });
    await vi.waitFor(() => expect(show).toHaveBeenCalled());
    expect(show.mock.calls).toEqual([[expect.objectContaining({ account: 'bob', chosen: 'e2' })]]);
  });

  it('is drawn anew when a link says whose the key is, unless the user chose', async () => {
    const key = 'OBQXG43XN5ZGI2LO';
    app({ setupLogins: { state: 'ready', logins: [alice, bob], last: true } });
    const show = banners();
    const choosing = vi.spyOn(SetupBanner.prototype, 'choosing', 'get');
    page(`<p>Setup key: ${key}</p><button id="next">Next</button>`);
    click('#next');
    await vi.waitFor(() => expect(show).toHaveBeenCalledTimes(1), { timeout: 3000 });
    expect(show.mock.calls[0]?.[0]).toMatchObject({ account: '', chosen: 'e1' });
    document.body.insertAdjacentHTML('beforeend', bankLink(key, 'bob'));
    await vi.waitFor(() => expect(show).toHaveBeenCalledTimes(2), { timeout: 3000 });
    expect(show.mock.calls[1]?.[0]).toMatchObject({ account: 'bob', chosen: 'e2' });

    choosing.mockReturnValue(false);
    (document.querySelector('a') as HTMLElement).outerHTML = bankLink(key, 'alice');
    click('#next');
    await new Promise((resolve) => setTimeout(resolve, 600));
    expect(show).toHaveBeenCalledTimes(2);
    choosing.mockRestore();
  });

  it('is looked at again on Save, which takes nothing the page no longer shows', async () => {
    const [first, second] = ['PFXXKIDJOMQHI2DF', 'MZUXE43UEBXG63RA'] as const;
    app({
      setupLogins: { state: 'ready', logins: [bob], last: false },
      addOtp: { ok: true, added: { status: 'saved', entryId: 'e2' } },
    });
    const show = banners();
    setupPage(first);
    await vi.waitFor(() => expect(show).toHaveBeenCalled(), { timeout: 3000 });
    const { onSave } = handlersOf(show);
    world.sent.length = 0;

    document.body.innerHTML = '<p>Enter the code</p>';
    expect(await onSave('e2', PLAIN)).toEqual({ done: 'gone' });
    document.body.innerHTML = bankLink(second, 'bob');
    expect(await onSave('e2', PLAIN)).toMatchObject({
      done: 'show',
      offer: { key: second, chosen: 'e2' },
      message: t('setupChanged'),
    });
    expect(kinds()).toEqual(['setupLogins']);
    // The new one is what is saved then; one that went, once the user confirms it.
    document.body.innerHTML = '';
    expect(await onSave('e2', { ...PLAIN, gone: true })).toMatchObject({ done: 'saved' });
    expect(JSON.stringify(world.sent.at(-1))).toContain(second);
    expect(JSON.stringify(world.sent)).not.toContain(first);
  });

  it('isn’t saved to the login suggested when the page says only on Save whose it is', async () => {
    const key = 'NZSXOZLSEBZXI33S';
    app({
      setupLogins: { state: 'ready', logins: [alice, bob], last: true },
      addOtp: { ok: true, added: { status: 'saved', entryId: 'e1' } },
    });
    const show = banners();
    page(`<p>Setup key: ${key}</p><button id="next">Next</button>`);
    click('#next');
    await vi.waitFor(() => expect(show).toHaveBeenCalled(), { timeout: 3000 });
    const { onSave } = handlersOf(show);
    document.body.innerHTML = bankLink(key, 'bob');
    expect(await onSave('e1', { ...PLAIN, login: false })).toMatchObject({
      done: 'show',
      offer: { key, account: 'bob', chosen: 'e2' },
    });
    expect(kinds()).not.toContain('addOtp');
    // A login the user chose is theirs to choose.
    expect(await onSave('e1', PLAIN)).toMatchObject({ done: 'saved' });
  });

  it('is saved with all the page says by then, to the login the user chose', async () => {
    const key = 'KRUGS4ZANFZSAYJA';
    app({
      setupLogins: { state: 'ready', logins: [alice, bob], last: true },
      addOtp: { ok: true, added: { status: 'saved', entryId: 'e1' } },
    });
    const show = banners();
    page(`<p>Setup key: ${key}</p><button id="next">Next</button>`);
    click('#next');
    await vi.waitFor(() => expect(show).toHaveBeenCalled(), { timeout: 3000 });
    document.body.innerHTML = `<a href="otpauth://totp/Bank:bob?secret=${key}&digits=8">Set up</a>`;
    expect(await handlersOf(show).onSave('e1', PLAIN)).toMatchObject({ done: 'saved' });
    expect(world.sent.at(-1)).toMatchObject({
      kind: 'addOtp',
      entryId: 'e1',
      otp: expect.stringContaining('digits=8'),
    });
  });

  it('isn’t asked about again once the user said not now', async () => {
    app({ setupLogins: { state: 'ready', logins: [bob], last: false } });
    const show = banners();
    setupPage(KEYS[3]);
    await vi.waitFor(() => expect(show).toHaveBeenCalled(), { timeout: 3000 });
    handlersOf(show).onDismiss();
    show.mockClear();
    setupPage(KEYS[3]);
    await new Promise((resolve) => setTimeout(resolve, 600));
    expect(show).not.toHaveBeenCalled();
  });
});

describe('a field for a 2FA code', () => {
  const picked = { id: 'e2', title: 'Bank', username: 'bob', exact: true, otp: true };
  const other = { id: 'e1', title: 'Bank', username: 'alice', exact: true, otp: true };

  const codeForm = (html = '<input id="code" autocomplete="one-time-code">') =>
    page(`<form>${html}<button>Verify</button></form>`);

  /** The app's side: these logins, and `code` for the one picked. */
  function app(code: unknown, logins: unknown = { state: 'ready', logins: [picked, other] }) {
    world.answer = ({ kind }) => (kind === 'codeLogins' ? logins : kind === 'code' ? code : null);
  }

  /** What the menu shows from now on, and a way to pick from it. */
  function watch() {
    const codes = vi.spyOn(LoginMenu.prototype, 'showCodes').mockClear();
    const states = vi.spyOn(LoginMenu.prototype, 'showState').mockClear();
    const notices = vi.spyOn(LoginMenu.prototype, 'showNotice').mockClear();
    const pick = async () => {
      const menu = codes.mock.contexts.at(-1) as unknown as { handlers: MenuHandlers };
      menu.handlers.onPick(picked);
      await settle();
    };
    return { codes, states, notices, pick };
  }

  it('lists the logins with 2FA as the background sorted them, and asks for no code yet', async () => {
    app({ ok: true, code: '123456' });
    const { codes } = watch();
    const code = codeForm();
    click(code);
    await settle();
    expect(kinds()).toEqual(['codeLogins']);
    expect(codes).toHaveBeenCalledWith(code, [picked, other]);
    expect(code.value).toBe('');
  });

  it('gets the code of the login the user picks, and nothing is sent or saved', async () => {
    app({ ok: true, code: '012345' });
    const { pick } = watch();
    const code = codeForm();
    let submitted = 0;
    code.form?.addEventListener('submit', (event) => {
      event.preventDefault();
      submitted += 1;
    });
    click(code);
    await settle();
    await pick();
    expect(world.sent.at(-1)).toEqual({ kind: 'code', entryId: 'e2' });
    expect(code.value).toBe('012345');
    expect(submitted).toBe(0);
    press(code, 'Enter');
    await settle();
    expect(kinds()).toEqual(['codeLogins', 'code']);
  });

  it('split over one-digit fields is filled whole', async () => {
    app({ ok: true, code: '908172' });
    const { pick } = watch();
    click(codeForm(`<div>${'<input maxlength="1">'.repeat(6)}</div>`));
    await settle();
    await pick();
    await vi.waitFor(() =>
      expect([...document.querySelectorAll('input')].map((input) => input.value).join('')).toBe(
        '908172',
      ),
    );
  });

  it('too short for the code gets none, and the menu says where it is', async () => {
    app({ ok: true, code: '12345678' });
    const { pick, notices } = watch();
    const code = codeForm('<input autocomplete="one-time-code" maxlength="6">');
    click(code);
    await settle();
    await pick();
    expect(code.value).toBe('');
    expect(notices).toHaveBeenCalledWith(code, t('codeDoesntFit'), 'problem');
  });

  it('says why nothing was filled', async () => {
    app({ ok: false, problem: 'denied' });
    const { pick, notices } = watch();
    const code = codeForm();
    click(code);
    await settle();
    await pick();
    expect(code.value).toBe('');
    expect(notices).toHaveBeenCalledWith(code, t('fillDenied'), 'problem');
  });

  it('says to update an app from before codes, on a field surely for one', async () => {
    app(null, { state: 'outdatedApp' });
    const { codes, notices } = watch();
    const code = codeForm();
    click(code);
    await settle();
    expect(codes).not.toHaveBeenCalled();
    expect(notices).toHaveBeenCalledWith(code, t('codesOutdatedApp'), 'problem');
    notices.mockClear();
    click(codeForm('<input name="code" maxlength="6">'));
    await settle();
    expect(notices).not.toHaveBeenCalled();
  });

  it('opens nothing for the page’s own focus, nor over a code already there', async () => {
    app({ ok: true, code: '123456' });
    const code = codeForm();
    code.focus();
    await settle();
    expect(kinds()).toEqual([]);
    code.blur();
    code.value = '111111';
    click(code);
    await settle();
    expect(kinds()).toEqual([]);
    press(code, 'ArrowDown');
    await settle();
    expect(kinds()).toEqual(['codeLogins']);
  });

  it('offers to unlock the vault only where it is surely one', async () => {
    app(null, { state: 'locked' });
    const { states } = watch();
    const code = codeForm();
    click(code);
    await settle();
    expect(states).toHaveBeenCalledWith(code, 'locked');
    states.mockClear();
    click(codeForm('<input name="code" maxlength="6">'));
    await settle();
    expect(kinds()).toEqual(['codeLogins', 'codeLogins']);
    expect(states).not.toHaveBeenCalled();
  });

  it('is a login’s when it may be one of a login form’s', async () => {
    document.body.innerHTML = `<form>
      <input id="user" name="login_code" maxlength="8"><input type="password">
    </form>`;
    click(document.querySelector('#user') as HTMLInputElement);
    await settle();
    expect(kinds()).toEqual(['logins']);
  });
});

describe('typed logins', () => {
  it('are sent when the user typed the password and pressed Enter', async () => {
    const { pass } = loginForm('alice');
    type(pass, 'hunter2');
    press(pass, 'Enter');
    await settle();
    expect(captures()).toEqual([{ kind: 'capture', username: 'alice', password: 'hunter2' }]);
  });

  it('from a password-change form pass on the new password, as one', async () => {
    document.body.innerHTML = `<form>
      <input id="old" type="password" autocomplete="current-password">
      <input id="new" type="password" autocomplete="new-password">
      <input id="again" type="password" autocomplete="new-password">
    </form>`;
    const field = (id: string) => document.getElementById(id) as HTMLInputElement;
    type(field('old'), 'before');
    type(field('new'), 'after');
    type(field('again'), 'after');
    press(field('again'), 'Enter');
    await settle();
    expect(captures()).toEqual([
      { kind: 'capture', username: '', password: 'after', change: true, fresh: true },
    ]);
  });

  it('are sent when a click or key press of the user sends the form', async () => {
    const { form, pass } = loginForm('bob');
    type(pass, 'swordfish');
    // The page sends it with script, in the same moment.
    form.requestSubmit();
    await settle();
    expect(captures()).toEqual([{ kind: 'capture', username: 'bob', password: 'swordfish' }]);
  });

  it('are not sent when the page sends the form later by itself', async () => {
    const { form, pass } = loginForm('carol');
    type(pass, 'opensesame');
    const later = performance.now() + 5000;
    vi.spyOn(performance, 'now').mockReturnValue(later);
    form.requestSubmit();
    await settle();
    expect(captures()).toEqual([]);
  });

  it('name a password sent alone by a hidden username field of the form', async () => {
    document.body.innerHTML = `<form>
      <input type="email" autocomplete="username" value="alice@bank.example" hidden>
      <input id="pass" type="password">
    </form>`;
    const pass = document.querySelector('#pass') as HTMLInputElement;
    type(pass, 'hunter2');
    press(pass, 'Enter');
    await settle();
    expect(captures()).toEqual([
      { kind: 'capture', username: 'alice@bank.example', password: 'hunter2' },
    ]);
  });

  it('pass on the username of a two-step login’s first step', async () => {
    document.body.innerHTML = `<form><input id="user" type="email" name="identifier"></form>`;
    const user = document.querySelector('#user') as HTMLInputElement;
    type(user, 'alice@bank.example');
    press(user, 'Enter');
    press(user, 'Enter');
    await settle();
    expect(world.sent.filter((message) => message.kind === 'username')).toEqual([
      { kind: 'username', username: 'alice@bank.example' },
    ]);
  });

  it('are not sent with a password the page set or changed', async () => {
    // Set by the page: `requestSubmit()` sends a trusted `submit`, and
    // `execCommand` a trusted `input`.
    const { form, pass } = loginForm('dave', 'guess1');
    press(pass, 'Enter');
    form.requestSubmit();
    pass.value = 'guess2';
    fireTrusted(pass, new InputEvent('input', { inputType: 'insertText', data: 'guess2' }));
    press(pass, 'Enter');
    // Typed by the user, then changed by the page.
    pass.value = '';
    type(pass, 'hunter2');
    pass.value = 'guess3';
    press(pass, 'Enter');
    await settle();
    expect(captures()).toEqual([]);
  });
});

const LOGIN = { id: 'e1', title: 'Bank', username: 'alice', exact: true };

/** A page of `html`; its field `selector`, where the user sees it. */
function page(html: string, selector = 'input'): HTMLInputElement {
  document.body.innerHTML = html;
  for (const input of document.querySelectorAll('input')) {
    const rect = { left: 10, top: 100, width: 200, height: 30, right: 210, bottom: 130 };
    input.getBoundingClientRect = () => ({ ...rect, x: 10, y: 100, toJSON: () => rect });
  }
  return document.querySelector(selector) as HTMLInputElement;
}

/** A locked vault, as the background tells; `open` answers the pages that wait. */
function lockedVault(): { open: (unlocked?: boolean) => void } {
  let unlocked = false;
  world.answer = (message) => {
    if (message.kind === 'logins') {
      return unlocked ? { state: 'ready', logins: [LOGIN] } : { state: 'locked' };
    }
    return null;
  };
  return {
    open: (yes = true) => {
      unlocked = yes;
      for (const port of world.ports) port.tell({ unlocked: yes });
    },
  };
}

/** Whether the page still waits for the vault: its port to the background is open. */
function waits(): boolean {
  return world.ports.some((port) => port.name === 'unlock' && port.open);
}

/** What the content script shows in its menu, and the user's choice of Unlock there. */
function watchMenu() {
  const locked = vi.spyOn(LoginMenu.prototype, 'showState');
  const logins = vi.spyOn(LoginMenu.prototype, 'showLogins');
  return {
    locked,
    logins,
    // Down Arrow in the field moves focus to Unlock, and the menu takes only
    // the user's own key press or click on it for this choice
    // (surfaces.test.ts).
    chooseUnlock: (field: HTMLInputElement, state: MenuState = 'locked') => {
      press(field, 'ArrowDown');
      expect(document.activeElement).not.toBe(field);
      const menu = locked.mock.contexts.at(-1) as unknown as { handlers: MenuHandlers };
      menu.handlers.onAction(state);
    },
  };
}

const SIGN_IN = `<form>
  <input type="text" name="login">
  <input id="pass" type="password">
  <button id="go">Sign in</button>
</form>`;

const EMAIL_STEP = `<form action="/signin">
  <input type="email" autocomplete="username">
  <button>Next</button>
</form>`;

describe('a locked vault', () => {
  it('offers Unlock on the email step of a two-step sign-in', async () => {
    lockedVault();
    const menu = watchMenu();
    const email = page(EMAIL_STEP);
    click(email);
    await settle();
    expect(menu.locked).toHaveBeenCalledWith(email, 'locked');
  });

  it('offers nothing on a newsletter or sign-up email field', async () => {
    lockedVault();
    const menu = watchMenu();
    for (const html of [
      '<form class="newsletter"><input type="email" name="email"><button>Subscribe</button></form>',
      '<form action="/signup"><input type="email" name="email"><button>Continue</button></form>',
    ]) {
      click(page(html));
      await settle();
    }
    expect(kinds()).toEqual(['logins', 'logins']);
    expect(menu.locked).not.toHaveBeenCalled();
  });
});

describe('an app that isn’t running, or a browser it disconnected', () => {
  /** The background says `state` for the page's logins, then the logins once `ready()`. */
  function app(state: string) {
    let ready = false;
    world.answer = (message) => {
      if (message.kind === 'logins') return ready ? { state: 'ready', logins: [LOGIN] } : { state };
      if (message.kind === 'fill')
        return { ok: false, problem: state === 'notRunning' ? 'notRunning' : 'unknownClient' };
      return null;
    };
    return {
      ready: () => {
        ready = true;
        for (const port of world.ports) port.tell({ unlocked: true });
      },
    };
  }

  it('offers Open on a login field, and its logins once the app is up and unlocked', async () => {
    const started = app('notRunning');
    const menu = watchMenu();
    const field = page(SIGN_IN, '#pass');
    click(field);
    await settle();
    expect(menu.locked).toHaveBeenCalledWith(field, 'notRunning');
    menu.chooseUnlock(field, 'notRunning');
    await settle();
    // The background starts the app and waits for its vault, as for Unlock.
    expect(waits()).toBe(true);
    expect(document.activeElement).toBe(field);
    started.ready();
    await settle();
    expect(menu.logins.mock.calls.map(([input]) => input)).toEqual([field]);
  });

  it('offers Connect again for a browser the app disconnected, and opens that page', async () => {
    app('disconnected');
    const menu = watchMenu();
    const field = page(EMAIL_STEP);
    click(field);
    await settle();
    expect(menu.locked).toHaveBeenCalledWith(field, 'disconnected');
    menu.chooseUnlock(field, 'disconnected');
    await settle();
    expect(kinds()).toEqual(['logins', 'connect']);
    expect(waits()).toBe(false);
  });

  it('offers the app, not to connect again, while another vault is open', async () => {
    app('otherVault');
    const menu = watchMenu();
    const field = page(EMAIL_STEP);
    click(field);
    await settle();
    expect(menu.locked).toHaveBeenCalledWith(field, 'otherVault');
    menu.chooseUnlock(field, 'otherVault');
    await settle();
    expect(kinds()).toEqual(['logins', 'showApp']);
    expect(waits()).toBe(false);
  });

  it('leaves the menu when a pick finds the app no longer knows this browser', async () => {
    // Removed, or another vault opened meanwhile: the next look at the field tells.
    const menu = watchMenu();
    const field = page(SIGN_IN, '#pass');
    world.answer = (message) =>
      message.kind === 'logins'
        ? { state: 'ready', logins: [LOGIN] }
        : { ok: false, problem: 'unknownClient' };
    click(field);
    await settle();
    const shownMenu = menu.logins.mock.contexts.at(-1) as unknown as { handlers: MenuHandlers };
    shownMenu.handlers.onPick(LOGIN);
    await settle();
    expect(menu.locked).not.toHaveBeenCalled();
  });

  it('offers neither on fields that get no menu', async () => {
    const menu = watchMenu();
    for (const state of ['notRunning', 'disconnected']) {
      app(state);
      click(
        page(
          '<form class="newsletter"><input type="email" name="email"><button>Subscribe</button></form>',
        ),
      );
      await settle();
    }
    expect(menu.locked).not.toHaveBeenCalled();
  });

  it('says so when the app went, or disconnected this browser, as a login is picked', async () => {
    for (const [state, shown] of [
      ['notRunning', 'notRunning'],
      ['disconnected', 'disconnected'],
    ]) {
      const menu = watchMenu();
      const field = page(SIGN_IN, '#pass');
      world.answer = (message) =>
        message.kind === 'logins'
          ? { state: 'ready', logins: [LOGIN] }
          : { ok: false, problem: state === 'notRunning' ? 'notRunning' : 'revoked' };
      click(field);
      await settle();
      const shownMenu = menu.logins.mock.contexts.at(-1) as unknown as { handlers: MenuHandlers };
      shownMenu.handlers.onPick(LOGIN);
      await settle();
      expect(menu.locked).toHaveBeenLastCalledWith(field, shown);
      vi.restoreAllMocks();
    }
  });
});

describe('after the user chose Unlock', () => {
  /** The menu on `selector` of `html` said the vault is locked, and the user chose Unlock. */
  async function unlockFrom(html = SIGN_IN, selector = '#pass') {
    const vault = lockedVault();
    const menu = watchMenu();
    const field = page(html, selector);
    click(field);
    await settle();
    expect(menu.locked).toHaveBeenCalledWith(field, 'locked');
    menu.chooseUnlock(field);
    await settle();
    expect(document.activeElement).toBe(field);
    expect(waits()).toBe(true);
    expect(kinds()).toEqual(['logins']);
    return { vault, menu, field };
  }

  const shownOn = (menu: ReturnType<typeof watchMenu>) =>
    menu.logins.mock.calls.map(([input]) => input);

  it('shows the logins on the field once the vault opened, and fills nothing', async () => {
    const { vault, menu, field } = await unlockFrom();
    expect(menu.logins).not.toHaveBeenCalled();
    vault.open();
    await settle();
    expect(kinds()).toEqual(['logins', 'logins']);
    expect(shownOn(menu)).toEqual([field]);
  });

  it('shows them on the email step of a two-step sign-in too', async () => {
    const { vault, menu, field } = await unlockFrom(EMAIL_STEP, 'input');
    vault.open();
    await settle();
    expect(shownOn(menu)).toEqual([field]);
  });

  it('waits for the user to come back to the window, which a page can’t fake', async () => {
    const { vault, menu, field } = await unlockFrom();
    // The app's unlock window is in front.
    const focused = vi.spyOn(document, 'hasFocus').mockReturnValue(false);
    vault.open();
    await settle();
    expect(menu.logins).not.toHaveBeenCalled();
    // Back in the window, focus comes back to the field.
    focused.mockReturnValue(true);
    field.dispatchEvent(new FocusEvent('focusin', { bubbles: true }));
    window.dispatchEvent(new FocusEvent('focus'));
    await settle();
    expect(menu.logins).not.toHaveBeenCalled();
    fireTrusted(field, new FocusEvent('focusin', { bubbles: true }));
    await settle();
    expect(shownOn(menu)).toEqual([field]);
  });

  it('opens them once: not again after the user opened them', async () => {
    const { vault, menu, field } = await unlockFrom();
    const focused = vi.spyOn(document, 'hasFocus').mockReturnValue(false);
    vault.open();
    await settle();
    // The user clicks the field, and closes the menu.
    click(field);
    await settle();
    press(field, 'Escape');
    focused.mockReturnValue(true);
    fireTrusted(field, new FocusEvent('focusin', { bubbles: true }));
    await settle();
    expect(kinds()).toEqual(['logins', 'logins']);
    expect(shownOn(menu)).toEqual([field]);
  });

  it('stops waiting once the user moved to another field, even back', async () => {
    const { vault, menu, field } = await unlockFrom();
    const user = document.querySelector('input[name="login"]') as HTMLInputElement;
    press(field, 'Tab', { shiftKey: true });
    user.focus();
    expect(waits()).toBe(false);
    await settle();
    press(user, 'Tab');
    field.focus();
    await settle();
    vault.open();
    await settle();
    expect(menu.logins).not.toHaveBeenCalled();
  });

  it('shows nothing once focus left the field', async () => {
    const { vault, menu, field } = await unlockFrom();
    press(field, 'Tab');
    (document.querySelector('#go') as HTMLButtonElement).focus();
    expect(waits()).toBe(false);
    vault.open();
    await settle();
    expect(kinds()).toEqual(['logins']);
    expect(menu.logins).not.toHaveBeenCalled();
  });

  it('asks nothing once the page took focus away', async () => {
    const { vault, menu, field } = await unlockFrom();
    vi.spyOn(document, 'hasFocus').mockReturnValue(true);
    // No `focusin` anywhere: focus is on the page itself.
    field.blur();
    vault.open();
    await settle();
    expect(kinds()).toEqual(['logins']);
    expect(menu.logins).not.toHaveBeenCalled();
  });

  it('stops waiting once the user typed', async () => {
    const { vault, menu, field } = await unlockFrom(EMAIL_STEP, 'input');
    type(field, 'a');
    expect(waits()).toBe(false);
    vault.open();
    await settle();
    expect(menu.logins).not.toHaveBeenCalled();
  });

  it('keeps the background awake while it waits, and stops once it doesn’t', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      const { field } = await unlockFrom(EMAIL_STEP, 'input');
      const port = world.ports[0];
      vi.advanceTimersByTime(25_000);
      expect(port?.said).toEqual([{ waiting: true }, { waiting: true }]);
      type(field, 'a');
      vi.advanceTimersByTime(25_000);
      expect(port?.said).toHaveLength(2);
    } finally {
      vi.useRealTimers();
    }
  });

  it.each([
    ['the vault opened', 'opened'],
    ['the background let go', 'dropped'],
  ] as const)('stops keeping it awake once %s', async (_, end) => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    try {
      const { vault } = await unlockFrom();
      const port = world.ports[0];
      vi.advanceTimersByTime(15_000);
      if (end === 'opened') vault.open();
      else port?.drop();
      await settle();
      vi.advanceTimersByTime(25_000);
      expect(port?.said).toHaveLength(1);
    } finally {
      vi.useRealTimers();
    }
  });

  it('shows nothing after two minutes', async () => {
    const { vault, menu } = await unlockFrom();
    vi.spyOn(performance, 'now').mockReturnValue(performance.now() + UNLOCK_WAIT + 1);
    vault.open();
    await settle();
    expect(kinds()).toEqual(['logins']);
    expect(menu.logins).not.toHaveBeenCalled();
  });

  it('shows nothing while the vault stays locked', async () => {
    const { vault, menu } = await unlockFrom();
    vault.open(false);
    await settle();
    expect(kinds()).toEqual(['logins']);
    expect(menu.logins).not.toHaveBeenCalled();
  });
});

const OFFER = { id: 'p1', site: 'bank.example', username: 'alice', mode: 'save' as const };

/**
 * The background has a login waiting to be saved, and answers Save with
 * `saves`, one after another. Resolves with the banner's handlers, once it
 * shows.
 */
async function saveBanner(saves: unknown[]): Promise<BannerHandlers> {
  world.answer = (message) => {
    if (message.kind === 'pendingSave') return OFFER;
    if (message.kind === 'save') return saves.shift() ?? null;
    return null;
  };
  const shown = vi.spyOn(SaveBanner.prototype, 'show');
  world.told?.({ kind: 'offerSave' }, { id: 'ext' });
  await settle();
  expect(shown).toHaveBeenCalledWith(OFFER);
  const banner = shown.mock.contexts.at(-1) as unknown as SaveBanner;
  shownBanners.push(banner);
  return (banner as unknown as { handlers: BannerHandlers }).handlers;
}

/** The banners a test showed: they stay on the page (outside `body`) until closed. */
const shownBanners: { hide: () => void }[] = [];

function saves(): number {
  return world.sent.filter((message) => message.kind === 'save').length;
}

describe('the save banner on a locked vault', () => {
  const LOCKED = { ok: false, problem: 'locked', left: 120_000 };

  afterEach(() => {
    for (const banner of shownBanners.splice(0)) banner.hide();
  });

  it('waits for the vault, then saves by itself once it opened', async () => {
    const banner = await saveBanner([LOCKED, { ok: true, mode: 'save' }]);
    const resumed = vi.spyOn(SaveBanner.prototype, 'resume');
    const stopped = vi.spyOn(SaveBanner.prototype, 'stopWaiting');
    expect(await banner.onSave(OFFER, 'alice')).toEqual({
      ok: false,
      message: t('unlockWaiting'),
      waiting: true,
    });
    expect(waits()).toBe(true);
    for (const port of world.ports) port.tell({ unlocked: true });
    await settle();
    expect(resumed).toHaveBeenCalledTimes(1);
    // The background lets go once it answered: that's no "still locked".
    expect(stopped).not.toHaveBeenCalled();
    expect(saves()).toBe(2);
    expect(waits()).toBe(false);
  });

  it('stops waiting once another login waits to be saved', async () => {
    const banner = await saveBanner([LOCKED]);
    await banner.onSave(OFFER, 'alice');
    expect(waits()).toBe(true);
    await saveBanner([]);
    expect(waits()).toBe(false);
  });

  it('says why, and saves nothing, once the vault stays locked', async () => {
    const banner = await saveBanner([LOCKED]);
    const stopped = vi.spyOn(SaveBanner.prototype, 'stopWaiting');
    await banner.onSave(OFFER, 'alice');
    for (const port of world.ports) port.tell({ unlocked: false });
    await settle();
    expect(stopped).toHaveBeenCalledWith(t('changeLocked'), false);
    expect(saves()).toBe(1);
  });

  it('waits no longer than the login does', async () => {
    const banner = await saveBanner([{ ...LOCKED, left: 30 }]);
    const stopped = vi.spyOn(SaveBanner.prototype, 'stopWaiting');
    await banner.onSave(OFFER, 'alice');
    expect(waits()).toBe(true);
    // Its 30 ms, on real time: however busy the machine, it ends.
    await vi.waitFor(() => {
      expect(waits()).toBe(false);
      expect(stopped).toHaveBeenCalledWith(t('saveExpired'), true);
    });
    // Nor does it wait once the login is gone.
    const late = await saveBanner([{ ...LOCKED, left: 0 }]);
    world.ports.length = 0;
    expect(await late.onSave(OFFER, 'alice')).toEqual({
      ok: false,
      message: t('saveExpired'),
      gone: true,
    });
    expect(world.ports).toEqual([]);
  });

  it('says the time is up even when the clock is a moment behind the timer', async () => {
    const banner = await saveBanner([{ ...LOCKED, left: 30 }]);
    const stopped = vi.spyOn(SaveBanner.prototype, 'stopWaiting');
    vi.spyOn(Date, 'now').mockReturnValue(Date.now());
    await banner.onSave(OFFER, 'alice');
    await vi.waitFor(() => expect(stopped).toHaveBeenCalledWith(t('saveExpired'), true));
  });

  it('stops waiting once the user closes it, or chooses Save again', async () => {
    const banner = await saveBanner([LOCKED, LOCKED, LOCKED]);
    await banner.onSave(OFFER, 'alice');
    await banner.onSave(OFFER, 'alice');
    expect(world.ports.map((port) => port.open)).toEqual([false, true]);
    banner.onDismiss(OFFER);
    expect(waits()).toBe(false);
    expect(kinds()).toContain('dismissSave');
  });

  it('stops waiting once saved: unlocked meanwhile, and Save chosen again', async () => {
    const resumed = vi.spyOn(SaveBanner.prototype, 'resume');
    const banner = await saveBanner([LOCKED, { ok: true, mode: 'save' }]);
    await banner.onSave(OFFER, 'alice');
    expect(await banner.onSave(OFFER, 'alice')).toEqual({ ok: true, message: t('saved') });
    expect(waits()).toBe(false);
    for (const port of world.ports) port.tell({ unlocked: true });
    await settle();
    expect(resumed).not.toHaveBeenCalled();
  });

  it('says which project a new login went into', async () => {
    const banner = await saveBanner([{ ok: true, mode: 'save', project: 'Shop' }]);
    expect(await banner.onSave(OFFER, 'alice')).toEqual({
      ok: true,
      message: t('savedIn', { project: 'Shop' }),
      fromVault: true,
    });
  });

  it('stops waiting once it asks: the vault opening chooses nothing for the user', async () => {
    const ask = { ...OFFER, mode: 'update', title: 'Bank' };
    const resumed = vi.spyOn(SaveBanner.prototype, 'resume');
    const banner = await saveBanner([LOCKED, { ok: false, ask }]);
    await banner.onSave(OFFER, 'alice');
    // The user unlocked it in the app's own window, and chose Save again.
    await banner.onSave(OFFER, 'alice');
    expect(waits()).toBe(false);
    for (const port of world.ports) port.tell({ unlocked: true });
    await settle();
    expect(resumed).not.toHaveBeenCalled();
  });

  it('asks about the login it would change, as the background says', async () => {
    const ask = { ...OFFER, mode: 'update', title: 'Bank' };
    const banner = await saveBanner([{ ok: false, ask }]);
    expect(await banner.onSave(OFFER, 'alice')).toEqual({ ok: false, message: '', ask });
    expect(world.ports).toEqual([]);
  });

  it('says what came of it', async () => {
    const banner = await saveBanner([
      { ok: true, mode: 'save' },
      { ok: true, mode: 'update' },
      { ok: true, mode: 'kept' },
      { ok: false, problem: 'outdatedApp' },
      { ok: false, problem: 'expired' },
      { ok: false, problem: 'failed' },
    ]);
    const said = [];
    const gone = [];
    for (let i = 0; i < 6; i += 1) {
      const result = await banner.onSave(OFFER, 'alice');
      said.push(result.message);
      gone.push(result.gone === true);
    }
    // Only a login no longer kept takes Save away.
    expect(gone).toEqual([false, false, false, false, true, false]);
    expect(said).toEqual([
      t('saved'),
      t('updated'),
      t('alreadySaved'),
      t('saveOutdatedApp'),
      t('saveExpired'),
      t('saveFailed'),
    ]);
  });

  it('starts an app that isn’t running, and saves once its vault is open', async () => {
    const resumed = vi.spyOn(SaveBanner.prototype, 'resume');
    const banner = await saveBanner([{ ok: false, problem: 'notRunning', left: 60_000 }]);
    expect(await banner.onSave({ ...OFFER, appOff: true }, 'alice')).toEqual({
      ok: false,
      message: t('unlockWaiting'),
      waiting: true,
    });
    expect(waits()).toBe(true);
    for (const port of world.ports) port.tell({ unlocked: true });
    await settle();
    expect(resumed).toHaveBeenCalledTimes(1);
  });

  it('says what to do when the app didn’t start or stayed locked', async () => {
    const stopped = vi.spyOn(SaveBanner.prototype, 'stopWaiting');
    const banner = await saveBanner([{ ok: false, problem: 'notRunning', left: 60_000 }]);
    await banner.onSave({ ...OFFER, appOff: true }, 'alice');
    for (const port of world.ports) port.drop();
    await settle();
    expect(stopped).toHaveBeenCalledWith(t('changeLocked'), false);
    // And once the login is gone, that it's gone.
    const late = await saveBanner([{ ok: false, problem: 'notRunning', left: 0 }]);
    expect(await late.onSave(OFFER, 'alice')).toEqual({
      ok: false,
      message: t('saveExpired'),
      gone: true,
    });
  });
});

describe('"couldn’t sign in?" on a locked vault', () => {
  afterEach(() => {
    for (const banner of shownBanners.splice(0)) banner.hide();
  });

  /**
   * The user signed in with a login filled from the menu, and the page
   * showed its sign-in form again, empty. Resolves with that banner's
   * handlers, once it shows.
   */
  async function failedSignIn(removes: unknown[]): Promise<SignInHandlers> {
    const pass = page(SIGN_IN, '#pass');
    const user = document.querySelector('input[name=login]') as HTMLInputElement;
    world.answer = (message) => {
      switch (message.kind) {
        case 'logins':
          return { state: 'ready', logins: [LOGIN] };
        case 'fill':
          return { ok: true, username: 'alice', password: 'old-password' };
        case 'signInCheck':
          return { entryId: 'e1', title: 'Bank', username: 'alice' };
        case 'removeLogin':
          return removes.shift() ?? null;
        default:
          return null;
      }
    };
    const menu = watchMenu();
    const shown = vi.spyOn(SignInBanner.prototype, 'show');
    click(pass);
    await settle();
    const logins = menu.logins.mock.contexts.at(-1) as unknown as { handlers: MenuHandlers };
    logins.handlers.onPick(LOGIN);
    await settle();
    expect(pass.value).toBe('old-password');
    vi.useFakeTimers({ toFake: ['setTimeout'] });
    try {
      press(pass, 'Enter');
      user.value = '';
      pass.value = '';
      await vi.advanceTimersByTimeAsync(1600);
    } finally {
      vi.useRealTimers();
    }
    await settle();
    expect(shown).toHaveBeenCalled();
    const banner = shown.mock.contexts.at(-1) as unknown as SignInBanner;
    shownBanners.push(banner);
    return (banner as unknown as { handlers: SignInHandlers }).handlers;
  }

  function removes(): number {
    return world.sent.filter((message) => message.kind === 'removeLogin').length;
  }

  it('comes back ready once the vault opened, and removes nothing by itself', async () => {
    const banner = await failedSignIn([{ ok: false, problem: 'locked' }]);
    const ready = vi.spyOn(SignInBanner.prototype, 'ready');
    expect(await banner.onRemove()).toEqual({
      ok: false,
      message: t('unlockWaiting'),
      waiting: true,
    });
    expect(waits()).toBe(true);
    for (const port of world.ports) port.tell({ unlocked: true });
    await settle();
    expect(ready).toHaveBeenCalledWith(t('removeReady'));
    expect(removes()).toBe(1);
  });

  it('says why it removed nothing for anything else, and waits for nothing', async () => {
    const banner = await failedSignIn([{ ok: false, problem: 'notFound' }]);
    expect(await banner.onRemove()).toEqual({ ok: false, message: t('changeNotFound') });
    expect(world.ports).toEqual([]);
  });

  it('says why once the vault stays locked, and stops waiting once closed', async () => {
    const banner = await failedSignIn([
      { ok: false, problem: 'locked' },
      { ok: false, problem: 'locked' },
    ]);
    const stopped = vi.spyOn(SignInBanner.prototype, 'stopWaiting');
    await banner.onRemove();
    for (const port of world.ports) port.tell({ unlocked: false });
    await settle();
    expect(stopped).toHaveBeenCalledWith(t('changeLocked'));
    await banner.onRemove();
    expect(waits()).toBe(true);
    banner.onDismiss();
    expect(waits()).toBe(false);
    expect(removes()).toBe(2);
  });

  it('stops waiting once removed: unlocked meanwhile, and Move chosen again', async () => {
    const banner = await failedSignIn([{ ok: false, problem: 'locked' }, { ok: true }]);
    await banner.onRemove();
    expect(await banner.onRemove()).toEqual({ ok: true, message: t('movedToBin') });
    expect(waits()).toBe(false);
  });
});

describe('a sign-in with a login filled from the menu', () => {
  /** Fills the login from the menu, lets `change` happen to its password, and sends the form. */
  async function fillAndSend(change: 'none' | 'typed' | 'page'): Promise<boolean> {
    const pass = page(SIGN_IN, '#pass');
    world.answer = (message) => {
      if (message.kind === 'logins') return { state: 'ready', logins: [LOGIN] };
      if (message.kind === 'fill') return { ok: true, username: 'alice', password: 'filled' };
      return null;
    };
    const menu = watchMenu();
    click(pass);
    await settle();
    const logins = menu.logins.mock.contexts.at(-1) as unknown as { handlers: MenuHandlers };
    logins.handlers.onPick(LOGIN);
    await settle();
    if (change === 'typed') type(pass, '1');
    if (change === 'page') pass.value = 'hashed-by-the-page';
    press(pass, 'Enter');
    await settle();
    const noted = kinds().includes('signInSent');
    world.sent.length = 0;
    return noted;
  }

  it('is noted as sent only with the password as the menu filled it', async () => {
    expect(await fillAndSend('none')).toBe(true);
    // The user typed their own: the saved one isn't what failed.
    expect(await fillAndSend('typed')).toBe(false);
    expect(await fillAndSend('page')).toBe(false);
  });
});
