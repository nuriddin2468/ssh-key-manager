import { afterEach, describe, expect, it, vi } from 'vitest';
import { fireTrusted, press } from '../test/user';
import {
  drawnText,
  LoginMenu,
  SaveBanner,
  type SaveResult,
  SETTLE_MS,
  Settling,
  SignInBanner,
  uncovered,
  uncoveredAt,
} from './surfaces';

const LOGIN = { id: 'e1', title: 'Bank', username: 'alice', exact: true };

function menu(): LoginMenu {
  return new LoginMenu({ onPick: vi.fn(), onAction: vi.fn(), onLeave: vi.fn() });
}

function settlingOf(surface: LoginMenu | SaveBanner | SignInBanner): Settling {
  return (surface as unknown as { settling: Settling }).settling;
}

function field(top: number): HTMLInputElement {
  const input = document.createElement('input');
  document.body.append(input);
  const rect = { left: 10, top, width: 200, height: 30, right: 210, bottom: top + 30 };
  input.getBoundingClientRect = () => ({ ...rect, x: 10, y: top, toJSON: () => rect });
  return input;
}

afterEach(() => {
  document.body.innerHTML = '';
  for (const node of [...document.documentElement.children]) {
    if (node !== document.head && node !== document.body) node.remove();
  }
  delete (document as { elementFromPoint?: unknown }).elementFromPoint;
});

describe('settling', () => {
  it('counts a choice only a while after the surface appeared, moved or took focus', () => {
    let now = 1000;
    const settling = new Settling(() => now);
    expect(settling.settled).toBe(false);
    settling.restart();
    now += SETTLE_MS - 1;
    expect(settling.settled).toBe(false);
    now += 1;
    expect(settling.settled).toBe(true);
    settling.restart();
    expect(settling.settled).toBe(false);
  });

  it('starts over when the menu is shown or moves, not when the arrow keys move into it', () => {
    const clock = vi.spyOn(performance, 'now').mockReturnValue(10_000);
    const logins = menu();
    const input = field(100);
    logins.showLogins(input, [LOGIN]);
    const settling = settlingOf(logins);
    expect(settling.settled).toBe(false);
    clock.mockReturnValue(10_000 + SETTLE_MS);
    expect(settling.settled).toBe(true);

    // A scroll that leaves it in place changes nothing; one that moves it does.
    window.dispatchEvent(new Event('scroll'));
    expect(settling.settled).toBe(true);
    input.getBoundingClientRect = () => {
      const rect = { left: 10, top: 300, width: 200, height: 30, right: 210, bottom: 330 };
      return { ...rect, x: 10, y: 300, toJSON: () => rect };
    };
    window.dispatchEvent(new Event('scroll'));
    expect(settling.settled).toBe(false);

    clock.mockReturnValue(20_000);
    expect(settling.settled).toBe(true);
    logins.focusFirst();
    expect(settling.settled).toBe(true);
  });

  it('starts over when the banner is shown', () => {
    vi.spyOn(performance, 'now').mockReturnValue(10_000);
    const banner = new SaveBanner({ onSave: vi.fn(), onDismiss: vi.fn() });
    banner.show({ id: 'p1', site: 'bank.example', username: 'alice', mode: 'save' });
    expect(settlingOf(banner).settled).toBe(false);
  });
});

describe('cover check', () => {
  it('counts a choice only where the surface is on top', () => {
    const logins = menu();
    logins.showLogins(field(100), [LOGIN]);
    const part = document.createElement('span');
    const rect = { left: 0, top: 0, width: 100, height: 20, right: 100, bottom: 20 };
    part.getBoundingClientRect = () => ({ ...rect, x: 0, y: 0, toJSON: () => rect });
    const hit = vi.fn<(x: number, y: number) => Element | null>(() => logins.host);
    Object.defineProperty(document, 'elementFromPoint', { configurable: true, value: hit });
    expect(uncovered(logins.host, part)).toBe(true);
    expect(hit).toHaveBeenCalledWith(50, 10);
    hit.mockReturnValue(document.body);
    expect(uncovered(logins.host, part)).toBe(false);
    hit.mockReturnValue(null);
    expect(uncovered(logins.host, part)).toBe(false);
  });

  it('looks at what of a part the window shows, or where a click landed', () => {
    const logins = menu();
    logins.showLogins(field(100), [LOGIN]);
    const part = document.createElement('span');
    const rect = { left: 0, top: -30, width: 100, height: 40, right: 100, bottom: 10 };
    part.getBoundingClientRect = () => ({ ...rect, x: 0, y: -30, toJSON: () => rect });
    const hit = vi.fn<(x: number, y: number) => Element | null>(() => logins.host);
    Object.defineProperty(document, 'elementFromPoint', { configurable: true, value: hit });
    expect(uncovered(logins.host, part)).toBe(true);
    expect(hit).toHaveBeenLastCalledWith(50, 5);
    expect(uncoveredAt(logins.host, { x: 7, y: 9 })).toBe(true);
    expect(hit).toHaveBeenLastCalledWith(7, 9);
  });
});

/** What the page can't see: the surface's own state. */
function inside(surface: LoginMenu | SaveBanner | SignInBanner) {
  return surface as unknown as {
    root: ShadowRoot;
    body: HTMLElement | null;
    seen: boolean | null;
    intact(): boolean;
  };
}

/** Lets jsdom, which has no top layer, pretend to show popovers. */
function withPopover(host: HTMLElement): { shown: ReturnType<typeof vi.fn> } {
  const shown = vi.fn();
  Object.assign(host, { showPopover: shown, hidePopover: vi.fn() });
  return { shown };
}

async function microtasks(): Promise<void> {
  await new Promise((resolve) => setTimeout(resolve, 0));
}

describe('the page changing the surface', () => {
  it('takes it down when the page restyles its element', async () => {
    const logins = menu();
    logins.showLogins(field(100), [LOGIN]);
    expect(inside(logins).intact()).toBe(true);
    logins.host.style.setProperty('opacity', '0', 'important');
    expect(inside(logins).intact()).toBe(false);
    await microtasks();
    expect(logins.shown).toBe(false);
  });

  it('takes it down when the page moves its element', () => {
    const logins = menu();
    logins.showLogins(field(100), [LOGIN]);
    document.body.append(logins.host);
    expect(inside(logins).intact()).toBe(false);
  });

  it('comes back to the front when the page opens a layer over it, and waits again', () => {
    const clock = vi.spyOn(performance, 'now').mockReturnValue(10_000);
    const logins = menu();
    const { shown } = withPopover(logins.host);
    logins.showLogins(field(100), [LOGIN]);
    expect(shown).toHaveBeenCalledTimes(1);
    clock.mockReturnValue(10_000 + SETTLE_MS);
    expect(settlingOf(logins).settled).toBe(true);

    const layer = document.createElement('div');
    document.body.append(layer);
    const opened = () =>
      layer.dispatchEvent(Object.assign(new Event('toggle'), { newState: 'open' }));
    opened();
    expect(shown).toHaveBeenCalledTimes(2);
    expect(settlingOf(logins).settled).toBe(false);
    expect(logins.shown).toBe(true);

    // A page that keeps doing it gets no menu.
    for (let i = 0; i < 5; i += 1) opened();
    expect(logins.shown).toBe(false);
  });
});

describe('the menu', () => {
  it('fits in the window', () => {
    const logins = menu();
    logins.showLogins(field(100), [LOGIN]);
    expect(inside(logins).body?.style.height).toBe('126px');
    // A short window: the menu goes above the field, and shrinks.
    const height = window.innerHeight;
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 300 });
    try {
      logins.showLogins(field(160), [LOGIN]);
      expect(inside(logins).body?.style.height).toBe('112px');
    } finally {
      Object.defineProperty(window, 'innerHeight', { configurable: true, value: height });
    }
  });

  it('is as tall with one login as with many, locked or with a notice', () => {
    const logins = menu();
    const input = field(100);
    const many = Array.from({ length: 12 }, (_, n) => ({ ...LOGIN, id: `e${n}` }));
    const heights = [
      () => logins.showLogins(input, [LOGIN]),
      () => logins.showLogins(input, many),
      () => logins.showCodes(input, [LOGIN]),
      () => logins.showState(input, 'locked'),
      () => logins.showNotice(input, 'Confirm in SSH Key Manager', 'waiting'),
      () => logins.showNotice(input, 'Not filled', 'problem'),
    ].map((show) => {
      show();
      return inside(logins).body?.style.height;
    });
    expect(new Set(heights)).toEqual(new Set(['126px']));
  });

  it('draws titles and usernames where find-in-page doesn’t look', () => {
    const logins = menu();
    const login = {
      id: 'e1',
      title: 'Corp SSO',
      username: 'alice.smith@corp.example',
      exact: true,
    };
    logins.showLogins(field(100), [login, { ...login, id: 'e2', username: '' }]);
    const root = inside(logins).root;
    // `window.find` searches the text of closed shadow roots, not CSS
    // generated content.
    expect(root.textContent).not.toContain('Corp SSO');
    expect(root.textContent).not.toContain('alice.smith');
    const drawn = [...root.querySelectorAll('[data-text]')].map(drawnText);
    // The username first: it tells two logins for the same site apart.
    expect(drawn).toEqual(['alice.smith@corp.example', 'Corp SSO', 'Corp SSO', 'No username']);
    const style = root.querySelector('style')?.textContent ?? '';
    expect(style).toContain('[data-text]::before { content: attr(data-text); }');
  });

  it('names the logins a 2FA code can come from, and never shows one', () => {
    const logins = menu();
    logins.showCodes(field(100), [LOGIN, { ...LOGIN, id: 'e2', username: '' }]);
    const root = inside(logins).root;
    expect(root.querySelector('.body')?.textContent).toBe('');
    expect([...root.querySelectorAll('[data-text]')].map(drawnText)).toEqual([
      'alice',
      '2FA code for Bank',
      'Bank',
      '2FA code',
    ]);
    expect(root.querySelector('[role=menu]')?.getAttribute('aria-label')).toBe(
      'SSH Key Manager: 2FA codes',
    );
  });

  it('draws that the vault is locked, so find-in-page can’t tell', () => {
    const logins = menu();
    logins.showState(field(100), 'locked');
    const root = inside(logins).root;
    // Text in the DOM: only the header and the hint for screen readers, the same in every state.
    expect(root.querySelector('.body')?.textContent).toBe('');
    expect([...root.querySelectorAll('[data-text]')].map(drawnText)).toEqual([
      'The vault is locked',
      'Unlock',
    ]);
  });
});

describe('the menu’s other states', () => {
  it.each([
    ['notRunning', 'SSH Key Manager isn’t running', 'Open the app'],
    ['disconnected', 'Browser disconnected', 'Connect again'],
  ] as const)('%s: one action, described by what stands in the way', (state, line, label) => {
    vi.spyOn(performance, 'now').mockReturnValue(10_000);
    const onAction = vi.fn();
    const logins = new LoginMenu({ onPick: vi.fn(), onAction, onLeave: vi.fn() });
    logins.showState(field(100), state);
    const root = inside(logins).root;
    expect(root.querySelector('.body')?.textContent).toBe('');
    const items = root.querySelectorAll<HTMLButtonElement>('[role=menuitem]');
    expect(items).toHaveLength(1);
    const action = items[0] as HTMLButtonElement;
    expect(drawnText(action)).toBe(label);
    const described = root.getElementById(action.getAttribute('aria-describedby') ?? '');
    expect(drawnText(described)).toBe(line);
    // Its own icon: not the lock.
    const icons = [...root.querySelectorAll('.badge path')].map((path) => path.getAttribute('d'));
    logins.showState(field(100), 'locked');
    const lock = [...root.querySelectorAll('.badge path')].map((path) => path.getAttribute('d'));
    expect(icons).not.toEqual(lock);
    logins.showState(field(100), state);
    vi.spyOn(performance, 'now').mockReturnValue(10_000 + SETTLE_MS);
    const now = root.querySelector<HTMLButtonElement>('[role=menuitem]') as HTMLButtonElement;
    fireTrusted(now, new MouseEvent('click', { detail: 1, bubbles: true, composed: true }));
    expect(onAction).toHaveBeenCalledWith(state);
  });
});

describe('the locked menu', () => {
  it('offers one action, described by the line that the vault is locked', () => {
    const logins = menu();
    logins.showState(field(100), 'locked');
    const root = inside(logins).root;
    expect(root.querySelector('[role=menu]')).not.toBeNull();
    const items = root.querySelectorAll<HTMLButtonElement>('[role=menuitem]');
    expect(items).toHaveLength(1);
    const unlock = items[0] as HTMLButtonElement;
    expect(drawnText(unlock)).toBe('Unlock');
    const described = root.getElementById(unlock.getAttribute('aria-describedby') ?? '');
    expect(drawnText(described)).toBe('The vault is locked');
  });

  it('takes focus with the arrow keys and unlocks on Enter, once settled', () => {
    const clock = vi.spyOn(performance, 'now').mockReturnValue(10_000);
    const onAction = vi.fn();
    const logins = new LoginMenu({ onPick: vi.fn(), onAction, onLeave: vi.fn() });
    logins.showState(field(100), 'locked');
    const root = inside(logins).root;
    const unlock = root.querySelector<HTMLButtonElement>('[role=menuitem]');
    if (!unlock) throw new Error('no unlock action');
    logins.focusFirst();
    expect(root.activeElement).toBe(unlock);
    press(unlock, 'ArrowDown');
    expect(root.activeElement).toBe(unlock);
    const enter = () =>
      fireTrusted(unlock, new MouseEvent('click', { detail: 0, bubbles: true, composed: true }));
    // Too soon after it appeared: the press may have been meant for the page.
    enter();
    expect(onAction).not.toHaveBeenCalled();
    clock.mockReturnValue(10_000 + SETTLE_MS);
    // A click the page makes up never counts.
    unlock.click();
    expect(onAction).not.toHaveBeenCalled();
    enter();
    expect(onAction).toHaveBeenCalledTimes(1);
    expect(onAction).toHaveBeenCalledWith('locked');
  });

  it('leaves out its icon where the window leaves too little room', () => {
    const logins = menu();
    logins.showState(field(100), 'locked');
    expect(inside(logins).body?.classList.contains('short')).toBe(false);
    const height = window.innerHeight;
    Object.defineProperty(window, 'innerHeight', { configurable: true, value: 260 });
    try {
      logins.showState(field(140), 'locked');
      expect(inside(logins).body?.style.height).toBe('92px');
      expect(inside(logins).body?.classList.contains('short')).toBe(true);
    } finally {
      Object.defineProperty(window, 'innerHeight', { configurable: true, value: height });
    }
  });
});

describe('a page that scales the surface', () => {
  const zoomed = (zoom: number | undefined) =>
    Object.defineProperty(document.documentElement, 'currentCSSZoom', {
      configurable: true,
      value: zoom,
    });
  const at = (host: HTMLElement, box: { left: number; top: number; width: number }) => {
    const rect = { ...box, height: 180, right: box.left + box.width, bottom: box.top + 180 };
    host.getBoundingClientRect = () => ({ ...rect, x: rect.left, y: rect.top, toJSON: () => rect });
  };
  const item = (logins: LoginMenu) => {
    const button = inside(logins).root.querySelector<HTMLButtonElement>('button.item');
    if (!button) throw new Error('no menu item');
    return button;
  };
  const clickAt = (button: HTMLElement, x: number, y: number) =>
    fireTrusted(
      button,
      new MouseEvent('click', { detail: 1, clientX: x, clientY: y, bubbles: true, composed: true }),
    );

  afterEach(() => {
    zoomed(undefined);
  });

  it('gets it back to its size, where it was put', () => {
    zoomed(0.1);
    const logins = menu();
    logins.showLogins(field(100), [LOGIN]);
    expect(logins.host.style.getPropertyValue('zoom')).toBe('10');
    zoomed(1);
    logins.showLogins(field(100), [LOGIN]);
    expect(logins.host.style.getPropertyValue('zoom')).toBe('');
  });

  it('gets no choice from a click on it while it shows smaller or elsewhere', () => {
    const clock = vi.spyOn(performance, 'now').mockReturnValue(10_000);
    const onPick = vi.fn();
    const logins = new LoginMenu({ onPick, onAction: vi.fn(), onLeave: vi.fn() });
    logins.showLogins(field(100), [LOGIN]);
    Object.defineProperty(document, 'elementFromPoint', {
      configurable: true,
      value: () => logins.host,
    });
    clock.mockReturnValue(10_000 + SETTLE_MS);
    // Put at (10, 134), 260 px wide; the page shrank it to a speck.
    at(logins.host, { left: 1, top: 13.4, width: 26 });
    expect(inside(logins).intact()).toBe(false);
    clickAt(item(logins), 5, 20);
    expect(onPick).not.toHaveBeenCalled();
    expect(logins.shown).toBe(false);

    // Shown where it was put, it counts.
    logins.showLogins(field(100), [LOGIN]);
    clock.mockReturnValue(20_000);
    at(logins.host, { left: 10, top: 134, width: 260 });
    expect(inside(logins).intact()).toBe(true);
    clickAt(item(logins), 50, 150);
    expect(onPick).toHaveBeenCalledWith(LOGIN);
  });
});

describe('a key press in the menu', () => {
  it('counts only while the browser says nothing hides the menu', () => {
    const clock = vi.spyOn(performance, 'now').mockReturnValue(10_000);
    const onPick = vi.fn();
    const logins = new LoginMenu({ onPick, onAction: vi.fn(), onLeave: vi.fn() });
    logins.showLogins(field(100), [LOGIN]);
    clock.mockReturnValue(10_000 + SETTLE_MS);
    const button = inside(logins).root.querySelector<HTMLButtonElement>('button.item');
    if (!button) throw new Error('no menu item');
    const enter = () =>
      fireTrusted(button, new MouseEvent('click', { detail: 0, bubbles: true, composed: true }));
    // IntersectionObserver v2 said it is hidden or faded (an invisible frame).
    inside(logins).seen = false;
    enter();
    expect(onPick).not.toHaveBeenCalled();
    inside(logins).seen = true;
    enter();
    expect(onPick).toHaveBeenCalledWith(LOGIN);
  });
});

describe('the banner', () => {
  const field = (banner: SaveBanner) =>
    inside(banner).root.querySelector<HTMLInputElement>('input.input');

  describe('saves for the user only', () => {
    // Save also starts the app and opens its unlock window: a page must not.
    const shown = () => {
      const clock = vi.spyOn(performance, 'now').mockReturnValue(40_000);
      const onSave = vi.fn(async () => ({ ok: true, message: 'Saved' }));
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      banner.show({ id: 'p1', site: 'bank.example', username: 'alice', mode: 'save' });
      const save = inside(banner).root.querySelector<HTMLButtonElement>('button.primary');
      const input = field(banner);
      if (!save || !input) throw new Error('no banner');
      const userClick = () =>
        fireTrusted(save, new MouseEvent('click', { bubbles: true, composed: true, detail: 0 }));
      return { clock, onSave, save, input, userClick };
    };

    it('not for a click a page script makes up', async () => {
      const { clock, onSave, save, userClick } = shown();
      clock.mockReturnValue(40_000 + SETTLE_MS);
      save.click();
      save.dispatchEvent(new MouseEvent('click', { bubbles: true, composed: true, detail: 1 }));
      await microtasks();
      expect(onSave).not.toHaveBeenCalled();
      userClick();
      await microtasks();
      expect(onSave).toHaveBeenCalledTimes(1);
    });

    it('not for an Enter a page script makes up in its field', async () => {
      const { clock, onSave, input } = shown();
      clock.mockReturnValue(40_000 + SETTLE_MS);
      input.dispatchEvent(
        new KeyboardEvent('keydown', {
          key: 'Enter',
          bubbles: true,
          cancelable: true,
          composed: true,
        }),
      );
      await microtasks();
      expect(onSave).not.toHaveBeenCalled();
      press(input, 'Enter');
      await microtasks();
      expect(onSave).toHaveBeenCalledTimes(1);
    });

    it('not for the user’s own click or Enter before it settled', async () => {
      // The page could have put the banner under a click on its way.
      const { clock, onSave, input, userClick } = shown();
      userClick();
      press(input, 'Enter');
      await microtasks();
      expect(onSave).not.toHaveBeenCalled();
      clock.mockReturnValue(40_000 + SETTLE_MS);
      userClick();
      await microtasks();
      expect(onSave).toHaveBeenCalledTimes(1);
    });
  });

  it('names only the site for a login typed on another site', () => {
    const banner = new SaveBanner({ onSave: vi.fn(), onDismiss: vi.fn() });
    banner.show({ id: 'p1', site: 'bank.example', username: '', mode: 'save', elsewhere: true });
    expect(field(banner)).toBeNull();
    const heading = () => inside(banner).root.querySelector('h2');
    expect(drawnText(heading())).toContain('bank.example');
    expect(inside(banner).root.textContent).not.toContain('bank.example');
    banner.show({ id: 'p1', site: 'bank.example', username: 'alice', mode: 'save' });
    expect(field(banner)?.value).toBe('alice');
  });

  it('keeps a username from the vault, and the saved login’s title, off the page', () => {
    const banner = new SaveBanner({ onSave: vi.fn(), onDismiss: vi.fn() });
    banner.show({
      id: 'p1',
      site: 'shop.example',
      username: '',
      mode: 'update',
      title: 'Shop (work)',
      fromVault: true,
    });
    expect(field(banner)?.value).toBe('');
    expect(drawnText(inside(banner).root.querySelector('h2'))).toContain('Shop (work)');
    expect(inside(banner).root.textContent).not.toContain('Shop (work)');
  });

  it('offers to open the app and save for a login kept while it wasn’t running', async () => {
    const banner = new SaveBanner({ onSave: vi.fn(), onDismiss: vi.fn() });
    const offer = { id: 'p1', site: 'bank.example', username: 'alice', mode: 'save' as const };
    banner.show({ ...offer, appOff: true });
    const root = inside(banner).root;
    expect(root.querySelector('.btn.primary')?.textContent).toBe('Open and save');
    expect(root.querySelector('.status')?.textContent).toBe('SSH Key Manager isn’t running');
    expect(root.querySelector('.status')?.className).toBe('status info');
    // Shown without focus: said with its title.
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(drawnText(root.querySelector('.sr-only'))).toContain('SSH Key Manager isn’t running');
    // An ordinary one says nothing of the app.
    banner.show({ ...offer, mode: 'update', title: 'Bank' });
    expect(root.querySelector('.btn.primary')?.textContent).toBe('Update');
    expect(root.querySelector('.status')?.textContent).toBe('');
    await new Promise((resolve) => setTimeout(resolve, 60));
    expect(drawnText(root.querySelector('.sr-only'))).not.toContain('running');
  });

  it('saves with the username the user put in its field', async () => {
    vi.spyOn(performance, 'now').mockReturnValue(10_000);
    const onSave = vi.fn(async () => ({ ok: true, message: 'Saved' }));
    const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
    const offer = { id: 'p1', site: 'bank.example', username: '', mode: 'save' as const };
    banner.show(offer);
    const input = field(banner);
    expect(input?.value).toBe('');
    expect(input?.getAttribute('aria-label')).toBeTruthy();
    if (!input) return;
    input.value = ' alice@bank.example ';
    vi.spyOn(performance, 'now').mockReturnValue(10_000 + SETTLE_MS);
    input.focus();
    press(input, 'Enter');
    await microtasks();
    expect(onSave).toHaveBeenCalledWith(offer, 'alice@bank.example');
    // Saved: the field and the buttons are done, and focus stays in the banner.
    expect(input.disabled).toBe(true);
    expect(inside(banner).root.activeElement).toBe(
      inside(banner).root.querySelector('button.close'),
    );
  });

  it('draws the project a login went into, out of find-in-page’s reach', async () => {
    vi.spyOn(performance, 'now').mockReturnValue(20_000);
    const onSave = vi.fn(async () => ({
      ok: true,
      message: 'Saved in the Banking project',
      fromVault: true,
    }));
    const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
    banner.show({ id: 'p1', site: 'bank.example', username: 'alice', mode: 'save' });
    vi.spyOn(performance, 'now').mockReturnValue(20_000 + SETTLE_MS);
    const input = field(banner);
    if (!input) throw new Error('no field');
    input.focus();
    press(input, 'Enter');
    await microtasks();
    const status = inside(banner).root.querySelector('.status');
    expect(drawnText(status)).toBe('Saved in the Banking project');
    expect(inside(banner).root.textContent).not.toContain('Banking');
    // Drawn, it has no text of its own: still shown.
    if (!status) throw new Error('no status');
    expect(getComputedStyle(status).display).not.toBe('none');
  });

  describe('while the vault is locked', () => {
    const offer = { id: 'p1', site: 'bank.example', username: 'alice', mode: 'save' as const };
    const status = (banner: SaveBanner) => inside(banner).root.querySelector('.status');
    /** Shows `offer` and chooses Save with Enter in its field, once it settled. */
    const saveFrom = async (banner: SaveBanner) => {
      vi.spyOn(performance, 'now').mockReturnValue(50_000);
      banner.show(offer);
      vi.spyOn(performance, 'now').mockReturnValue(50_000 + SETTLE_MS);
      const input = field(banner);
      if (!input) throw new Error('no field');
      input.focus();
      press(input, 'Enter');
      await microtasks();
      return input;
    };

    it('says it waits, and saves once told the vault opened, with the field as it is then', async () => {
      const results = [
        { ok: false, message: 'Waiting', waiting: true },
        { ok: true, message: 'Saved' },
      ];
      const onSave = vi.fn(async () => results.shift() ?? { ok: false, message: '' });
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      const input = await saveFrom(banner);
      expect(status(banner)?.textContent).toBe('Waiting');
      expect(status(banner)?.className).toBe('status info');
      // Save stays, to ask the app again.
      expect(inside(banner).root.querySelector('.btn.primary')).not.toBeNull();
      input.value = 'alice@bank.example';
      banner.resume();
      await microtasks();
      expect(onSave).toHaveBeenLastCalledWith(offer, 'alice@bank.example');
      expect(status(banner)?.textContent).toBe('Saved');
      expect(status(banner)?.className).toBe('status ok');
    });

    it('says why once it waits no more', async () => {
      const onSave = vi.fn(async () => ({ ok: false, message: 'Waiting', waiting: true }));
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      await saveFrom(banner);
      banner.stopWaiting('Still locked');
      expect(status(banner)?.textContent).toBe('Still locked');
      expect(status(banner)?.className).toBe('status');
    });

    it('saves nothing on its own once closed', async () => {
      const onSave = vi.fn(async () => ({ ok: false, message: 'Waiting', waiting: true }));
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      await saveFrom(banner);
      banner.hide();
      banner.resume();
      await microtasks();
      expect(onSave).toHaveBeenCalledTimes(1);
    });

    it('lets Save go once the login is gone, with focus on the close button', async () => {
      const onSave = vi.fn(async () => ({ ok: false, message: 'Gone', gone: true }));
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      const input = await saveFrom(banner);
      const root = inside(banner).root;
      expect(status(banner)?.textContent).toBe('Gone');
      expect(root.querySelector('.btn')).toBeNull();
      expect(input.disabled).toBe(true);
      expect(root.activeElement).toBe(root.querySelector('button.close'));
    });

    it('keeps Save when the wait ends with the login still kept, and not once it’s gone', async () => {
      const onSave = vi.fn(async () => ({ ok: false, message: 'Waiting', waiting: true }));
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      await saveFrom(banner);
      const root = inside(banner).root;
      banner.stopWaiting('Still locked');
      expect(status(banner)?.textContent).toBe('Still locked');
      expect(root.querySelector('.btn.primary')).not.toBeNull();
      banner.stopWaiting('Gone', true);
      expect(root.querySelector('.btn.primary')).toBeNull();
    });

    it('asks about the login it would change in place of what it asked, focus kept in it', async () => {
      const ask = { ...offer, mode: 'update' as const, title: 'Bank (work)' };
      const onSave = vi.fn(async () => ({ ok: false, message: '', ask }));
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      await saveFrom(banner);
      expect(drawnText(inside(banner).root.querySelector('h2'))).toContain('Bank (work)');
      expect(inside(banner).root.activeElement).toBe(inside(banner).root.querySelector('.banner'));
      expect(status(banner)?.textContent).toBe('');
      // Its name says it, once: not the hidden line too.
      expect(inside(banner).root.querySelector('.banner')?.getAttribute('aria-label')).toContain(
        'Bank (work)',
      );
      await new Promise((resolve) => setTimeout(resolve, 60));
      expect(drawnText(inside(banner).root.querySelector('.sr-only'))).toBeNull();
    });

    it('takes nothing from the page’s focus when it asks again without the user in it', async () => {
      const ask = { ...offer, mode: 'update' as const, title: 'Bank' };
      const results = [
        { ok: false, message: 'Waiting', waiting: true },
        { ok: false, message: '', ask },
      ];
      const onSave = vi.fn(async () => results.shift() ?? { ok: false, message: '' });
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      document.body.innerHTML = '<input id="page">';
      await saveFrom(banner);
      const page = document.querySelector<HTMLInputElement>('#page');
      page?.focus();
      banner.resume();
      await microtasks();
      expect(drawnText(inside(banner).root.querySelector('h2'))).toContain('Bank');
      expect(document.activeElement).toBe(page);
      await new Promise((resolve) => setTimeout(resolve, 60));
      expect(drawnText(inside(banner).root.querySelector('.sr-only'))).toContain('Bank');
      document.body.innerHTML = '';
    });

    it('shows nothing that came back once closed meanwhile', async () => {
      const ask = { ...offer, mode: 'update' as const, title: 'Bank' };
      let answer: (result: SaveResult) => void = () => undefined;
      const onSave = vi.fn(() => new Promise<SaveResult>((resolve) => (answer = resolve)));
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      await saveFrom(banner);
      banner.hide();
      answer({ ok: false, message: '', ask });
      await microtasks();
      expect(banner.shown).toBe(false);
    });

    it('leaves another offer shown in its place when it goes', async () => {
      vi.spyOn(document, 'hasFocus').mockReturnValue(true);
      const onSave = vi.fn(async () => ({ ok: true, message: 'Saved' }));
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      await saveFrom(banner);
      vi.useFakeTimers({ toFake: ['setTimeout'] });
      try {
        banner.resume();
        await vi.advanceTimersByTimeAsync(0);
        banner.show({ ...offer, id: 'p2' });
        await vi.advanceTimersByTimeAsync(5000);
        expect(banner.shown).toBe(true);
      } finally {
        vi.useRealTimers();
      }
    });

    it('stays, once saved, until a moment after the user is back at the window', async () => {
      const results = [
        { ok: false, message: 'Waiting', waiting: true },
        { ok: true, message: 'Saved' },
      ];
      const onSave = vi.fn(async () => results.shift() ?? { ok: false, message: '' });
      const banner = new SaveBanner({ onSave, onDismiss: vi.fn() });
      await saveFrom(banner);
      // The user is in the app's unlock window.
      vi.spyOn(document, 'hasFocus').mockReturnValue(false);
      const added = vi.spyOn(window, 'addEventListener');
      vi.useFakeTimers({ toFake: ['setTimeout'] });
      try {
        banner.resume();
        await vi.advanceTimersByTimeAsync(0);
        const back = added.mock.calls.find(([type]) => type === 'focus')?.[1] as
          | ((event: Partial<Event>) => void)
          | undefined;
        vi.advanceTimersByTime(10_000);
        expect(banner.shown).toBe(true);
        // A page's own `focus` event counts for nothing.
        back?.({ isTrusted: false });
        vi.advanceTimersByTime(10_000);
        expect(banner.shown).toBe(true);
        back?.({ isTrusted: true });
        vi.advanceTimersByTime(2000);
        expect(banner.shown).toBe(true);
        vi.advanceTimersByTime(1000);
        expect(banner.shown).toBe(false);
      } finally {
        vi.useRealTimers();
      }
    });
  });

  it('keeps the key presses in its field from the page', () => {
    const banner = new SaveBanner({ onSave: vi.fn(), onDismiss: vi.fn() });
    banner.show({ id: 'p1', site: 'bank.example', username: '', mode: 'save' });
    const heard = vi.fn();
    document.addEventListener('keydown', heard);
    const input = field(banner);
    if (input) press(input, 'a');
    document.removeEventListener('keydown', heard);
    expect(heard).not.toHaveBeenCalled();
  });
});

describe('surfaces', () => {
  it('live on a built-in element, out of reach of a custom element the page defines', () => {
    const logins = menu();
    logins.showLogins(field(100), [LOGIN]);
    expect(logins.host.localName).toBe('div');
    expect(logins.host.shadowRoot).toBeNull();
    expect(logins.host.isConnected).toBe(true);
  });
});

describe('notices', () => {
  it('take the place of the logins until the menu hides', () => {
    const logins = menu();
    const input = field(100);
    logins.showLogins(input, [LOGIN]);
    expect(logins.showsNotice).toBe(false);
    logins.showNotice(input, 'Confirm in SSH Key Manager', 'waiting');
    const root = inside(logins).root;
    expect(drawnText(root.querySelector('.notice'))).toBe('Confirm in SSH Key Manager');
    expect(root.querySelector('.notice')?.getAttribute('role')).toBe('status');
    expect(root.querySelectorAll('[role=menuitem]')).toHaveLength(0);
    expect(logins.showsNotice).toBe(true);
    logins.hide();
    expect(logins.showsNotice).toBe(false);
  });

  it('show waiting in the accent and nothing filled as a warning', () => {
    const logins = menu();
    const input = field(100);
    logins.showNotice(input, 'Confirm in SSH Key Manager', 'waiting');
    expect(inside(logins).root.querySelector('.badge')?.className).toBe('badge');
    logins.showNotice(input, 'Not filled', 'problem');
    expect(inside(logins).root.querySelector('.badge')?.className).toBe('badge warning');
  });
});

describe('the "couldn\u2019t sign in?" banner', () => {
  /** A click with the keyboard (Enter or Space on a button), as the browser sends it. */
  const choose = (button: HTMLElement | undefined) => {
    if (!button) throw new Error('no such button');
    fireTrusted(button, new MouseEvent('click', { bubbles: true, composed: true, detail: 0 }));
  };
  const buttons = (banner: SignInBanner) => [
    ...inside(banner).root.querySelectorAll<HTMLButtonElement>('.actions button'),
  ];
  const login = { title: 'Bank', username: 'alice' };

  it('names the login and points the user at the page for Update', () => {
    const clock = vi.spyOn(performance, 'now').mockReturnValue(10_000);
    const onUpdate = vi.fn();
    const banner = new SignInBanner({ onUpdate, onRemove: vi.fn(), onDismiss: vi.fn() });
    banner.show(login);
    const detail = inside(banner).root.querySelector('.detail');
    expect(drawnText(detail)).toContain('Bank');
    expect(detail?.textContent).toBe('');
    const [, update] = buttons(banner);
    // Not in the first moments: the page could have put it under a click.
    choose(update);
    expect(onUpdate).not.toHaveBeenCalled();
    clock.mockReturnValue(10_000 + SETTLE_MS);
    update?.focus();
    choose(update);
    expect(onUpdate).toHaveBeenCalledTimes(1);
    expect(inside(banner).root.querySelector('.status')?.textContent).not.toBe('');
    expect(buttons(banner)).toHaveLength(0);
    // Focus was on Update, which left: it goes to the close button, not the page.
    expect(inside(banner).root.activeElement).toBe(
      inside(banner).root.querySelector('button.close'),
    );
  });

  it('asks before it removes the login, and lets the user keep it', async () => {
    const clock = vi.spyOn(performance, 'now').mockReturnValue(20_000);
    const onRemove = vi.fn(async () => ({ ok: true, message: 'Moved' }));
    const banner = new SignInBanner({ onUpdate: vi.fn(), onRemove, onDismiss: vi.fn() });
    banner.show(login);
    clock.mockReturnValue(20_000 + SETTLE_MS);
    choose(buttons(banner)[0]);
    expect(onRemove).not.toHaveBeenCalled();
    // The question waits again before its answer counts.
    expect(settlingOf(banner).settled).toBe(false);
    choose(buttons(banner)[1]);
    expect(onRemove).not.toHaveBeenCalled();
    // Cancel: back to the two choices.
    choose(buttons(banner)[0]);
    expect(buttons(banner)).toHaveLength(2);

    clock.mockReturnValue(20_000 + 3 * SETTLE_MS);
    choose(buttons(banner)[0]);
    clock.mockReturnValue(20_000 + 5 * SETTLE_MS);
    choose(buttons(banner)[1]);
    await microtasks();
    expect(onRemove).toHaveBeenCalledTimes(1);
    expect(inside(banner).root.querySelector('.status')?.textContent).toBe('Moved');
    // Answered: the question goes, not to say it twice.
    expect(inside(banner).root.querySelector('.detail')).toBeNull();
  });

  it('keeps the question while the removal waits for the vault', async () => {
    const clock = vi.spyOn(performance, 'now').mockReturnValue(20_000);
    const onRemove = vi.fn(async () => ({ ok: false, message: 'Waiting', waiting: true }));
    const banner = new SignInBanner({ onUpdate: vi.fn(), onRemove, onDismiss: vi.fn() });
    banner.show(login);
    clock.mockReturnValue(20_000 + SETTLE_MS);
    choose(buttons(banner)[0]);
    clock.mockReturnValue(20_000 + 3 * SETTLE_MS);
    choose(buttons(banner)[1]);
    await microtasks();
    expect(inside(banner).root.querySelector('.detail')).not.toBeNull();
  });

  it('comes back ready once the vault opened after Remove, and removes nothing by itself', async () => {
    const clock = vi.spyOn(performance, 'now').mockReturnValue(60_000);
    const onRemove = vi.fn(async () => ({ ok: false, message: 'Waiting', waiting: true }));
    const banner = new SignInBanner({ onUpdate: vi.fn(), onRemove, onDismiss: vi.fn() });
    banner.show(login);
    clock.mockReturnValue(60_000 + SETTLE_MS);
    choose(buttons(banner)[0]);
    clock.mockReturnValue(60_000 + 3 * SETTLE_MS);
    choose(buttons(banner)[1]);
    await microtasks();
    const status = () => inside(banner).root.querySelector('.status');
    expect(status()?.textContent).toBe('Waiting');
    expect(status()?.className).toBe('status info');
    banner.ready('Ready');
    expect(status()?.textContent).toBe('Ready');
    expect(status()?.className).toBe('status info');
    // The question and its two answers stay; nothing was asked again.
    expect(buttons(banner)).toHaveLength(2);
    expect(onRemove).toHaveBeenCalledTimes(1);
    banner.stopWaiting('Still locked');
    expect(status()?.className).toBe('status');
    banner.hide();
    banner.ready('Ready');
    expect(status()?.textContent).toBe('Still locked');
  });

  it('ignores clicks a page script makes up', () => {
    vi.spyOn(performance, 'now').mockReturnValue(30_000 + SETTLE_MS);
    const onRemove = vi.fn();
    const onUpdate = vi.fn();
    const banner = new SignInBanner({ onUpdate, onRemove, onDismiss: vi.fn() });
    banner.show(login);
    for (const button of buttons(banner)) button.click();
    expect(buttons(banner)).toHaveLength(2);
    expect(onUpdate).not.toHaveBeenCalled();
  });
});
