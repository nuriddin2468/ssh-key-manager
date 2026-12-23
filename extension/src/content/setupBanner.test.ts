import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { NEW_LOGIN } from '../shared/otpauth';
import { fireTrusted, press } from '../test/user';
import { SetupBanner, type SetupHandlers, type SetupOffer } from './setupBanner';
import { drawnText, SETTLE_MS } from './surfaces';

const LOGINS = [
  { id: 'e1', title: 'Bank', username: 'alice', exact: true, otp: false },
  { id: 'e2', title: 'Bank (work)', username: 'bob', exact: true, otp: true },
];
const OFFER: SetupOffer = { site: 'bank.example', account: 'nina', logins: LOGINS, chosen: 'e1' };

let now = 100_000;
beforeEach(() => {
  vi.spyOn(performance, 'now').mockImplementation(() => now);
});

function shown(offer: SetupOffer, handlers: Partial<SetupHandlers> = {}) {
  const all: SetupHandlers = {
    onSave: vi.fn(async () => ({ done: 'saved' as const, fill: true })),
    onUnlock: vi.fn(),
    onFill: vi.fn(async () => null),
    onDismiss: vi.fn(),
    ...handlers,
  };
  const banner = new SetupBanner(all);
  banner.show(offer);
  now += 2 * SETTLE_MS;
  const { root } = banner as unknown as { root: ShadowRoot };
  return {
    banner,
    root,
    handlers: all,
    title: () => drawnText(root.querySelector('h2')),
    status: () => root.querySelector('.status')?.textContent ?? '',
    options: () => [...root.querySelectorAll<HTMLButtonElement>('[role=radio]')],
    checked: () =>
      [...root.querySelectorAll<HTMLElement>('[aria-checked=true]')].map((o) => o.dataset.id),
    /** Clicks the button with this label, by the keyboard, and waits for what comes of it. */
    choose: async (label: string) => {
      const button = [...root.querySelectorAll('button')].find((b) => b.textContent === label);
      if (!button) throw new Error(`no button ${label}`);
      click(button);
      for (let i = 0; i < 5; i += 1) await Promise.resolve();
    },
  };
}

function click(button: Element): void {
  fireTrusted(button, new MouseEvent('click', { bubbles: true, composed: true, detail: 0 }));
}

afterEach(() => {
  for (const node of [...document.documentElement.children]) {
    if (node !== document.head && node !== document.body) node.remove();
  }
});

describe('the banner about 2FA to save', () => {
  it('names the site and the logins, drawn, with the likely one chosen', () => {
    const { root, title, options, checked } = shown(OFFER);
    expect(title()).toBe('Save 2FA for bank.example?');
    expect(
      options().map((o) => [
        drawnText(o.querySelector('.main')),
        drawnText(o.querySelector('.sub')),
      ]),
    ).toEqual([
      ['alice', 'Bank'],
      ['bob', 'Bank (work), has 2FA'],
      ['New login', 'nina'],
    ]);
    expect(checked()).toEqual(['e1']);
    // Nothing of the vault is text a page's search could find.
    expect(root.querySelector('.choices')?.textContent).toBe('');
  });

  it('saves to the login chosen, by a click or the arrow keys, and only once asked to', async () => {
    const { handlers, options, checked, choose } = shown(OFFER);
    const [alice, , fresh] = options();
    if (!alice || !fresh) throw new Error('no options');
    press(alice, 'ArrowUp');
    expect(checked()).toEqual([NEW_LOGIN]);
    click(options()[1] as Element);
    expect(checked()).toEqual(['e2']);
    expect(options().map((o) => o.tabIndex)).toEqual([-1, 0, -1]);
    expect(handlers.onSave).not.toHaveBeenCalled();
    await choose('Save');
    expect(handlers.onSave).toHaveBeenCalledExactlyOnceWith('e2', false);
  });

  it('asks which login when nothing told', async () => {
    const { handlers, status, checked, choose, options } = shown({ ...OFFER, chosen: null });
    expect(checked()).toEqual([]);
    await choose('Save');
    expect(handlers.onSave).not.toHaveBeenCalled();
    expect(status()).toBe('Choose a login.');
    click(options()[0] as Element);
    expect(status()).toBe('');
  });

  it('doesn’t count a click in its first moments, or one a page made up', async () => {
    const { banner, handlers, root, choose } = shown(OFFER);
    banner.show(OFFER);
    await choose('Save');
    now += 2 * SETTLE_MS;
    for (const button of root.querySelectorAll('button')) button.click();
    expect(handlers.onSave).not.toHaveBeenCalled();
    expect(handlers.onDismiss).not.toHaveBeenCalled();
    expect(banner.shown).toBe(true);
  });

  it('offers to fill the first code once saved, and goes when it did', async () => {
    const { banner, handlers, title, choose } = shown(OFFER);
    await choose('Save');
    expect(title()).toBe('2FA saved');
    now += 2 * SETTLE_MS;
    await choose('Fill code');
    expect(handlers.onFill).toHaveBeenCalledTimes(1);
    expect(banner.shown).toBe(false);
  });

  it('says why the code wasn’t filled, and offers none without a field for it', async () => {
    const declined = shown(OFFER, { onFill: vi.fn(async () => 'Declined in the app.') });
    await declined.choose('Save');
    now += 2 * SETTLE_MS;
    await declined.choose('Fill code');
    expect(declined.status()).toBe('Declined in the app.');
    const none = shown(OFFER, {
      onSave: vi.fn(async () => ({ done: 'kept' as const, fill: false })),
    });
    await none.choose('Save');
    expect(none.title()).toBe('This 2FA is already saved');
    await expect(none.choose('Fill code')).rejects.toThrow();
  });

  it('replaces the 2FA a login has only after asking about it', async () => {
    const onSave = vi.fn(async (_: string, replace: boolean) =>
      replace ? { done: 'saved' as const, fill: false } : { done: 'exists' as const },
    );
    const { root, title, checked, choose } = shown({ ...OFFER, chosen: 'e2' }, { onSave });
    await choose('Save');
    expect(title()).toBe('Replace the saved 2FA?');
    expect(drawnText(root.querySelector('.detail'))).toBe(
      '“Bank (work)” (bob): the old one stays in its history.',
    );
    // The safe choice has focus.
    expect(root.activeElement?.textContent).toBe('Cancel');
    // The question waits again before its answer counts.
    await choose('Replace');
    expect(onSave).toHaveBeenCalledTimes(1);
    await choose('Cancel');
    expect(checked()).toEqual(['e2']);
    now += 2 * SETTLE_MS;
    await choose('Save');
    now += 2 * SETTLE_MS;
    await choose('Replace');
    expect(onSave).toHaveBeenLastCalledWith('e2', true);
    expect(title()).toBe('2FA saved');
  });

  it('asks to unlock the vault first, then shows the logins in its place', async () => {
    const { banner, handlers, root, status, choose, options } = shown({
      ...OFFER,
      logins: null,
      state: 'locked',
      chosen: null,
    });
    expect(options()).toEqual([]);
    expect(drawnText(root.querySelector('.state-title'))).toBe('The vault is locked');
    await choose('Unlock');
    expect(handlers.onUnlock).toHaveBeenCalledTimes(1);
    expect(status()).toBe('Waiting for the vault to unlock…');
    banner.stopWaiting('Unlock the vault, then try again.');
    expect(status()).toBe('Unlock the vault, then try again.');
    banner.show(OFFER);
    expect(options()).toHaveLength(3);
  });

  it('closes by Not now, the cross or Escape, and keeps key presses from the page', () => {
    for (const close of ['Not now', 'x', 'Escape']) {
      const { banner, handlers, root } = shown(OFFER);
      const heard = vi.fn();
      document.addEventListener('keydown', heard);
      if (close === 'Escape') press(root.querySelector('button') as HTMLElement, 'Escape');
      else
        click(
          (close === 'x'
            ? root.querySelector('.close')
            : [...root.querySelectorAll('button')].find((b) => b.textContent === close)) as Element,
        );
      document.removeEventListener('keydown', heard);
      expect(heard).not.toHaveBeenCalled();
      expect(handlers.onDismiss, close).toHaveBeenCalledTimes(1);
      expect(banner.shown).toBe(false);
    }
  });
});
