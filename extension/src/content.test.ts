import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { LoginMenu, type MenuHandlers } from './content/surfaces';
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
      onMessage: { addListener: () => undefined },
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
      { kind: 'capture', username: '', password: 'after', change: true },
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
  const locked = vi.spyOn(LoginMenu.prototype, 'showLocked');
  const logins = vi.spyOn(LoginMenu.prototype, 'showLogins');
  return {
    locked,
    logins,
    // Down Arrow in the field moves focus to Unlock, and the menu takes only
    // the user's own key press or click on it for this choice
    // (surfaces.test.ts).
    chooseUnlock: (field: HTMLInputElement) => {
      press(field, 'ArrowDown');
      expect(document.activeElement).not.toBe(field);
      const menu = locked.mock.contexts.at(-1) as unknown as { handlers: MenuHandlers };
      menu.handlers.onUnlock();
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
    expect(menu.locked).toHaveBeenCalledWith(email);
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

describe('after the user chose Unlock', () => {
  /** The menu on `selector` of `html` said the vault is locked, and the user chose Unlock. */
  async function unlockFrom(html = SIGN_IN, selector = '#pass') {
    const vault = lockedVault();
    const menu = watchMenu();
    const field = page(html, selector);
    click(field);
    await settle();
    expect(menu.locked).toHaveBeenCalledWith(field);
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
