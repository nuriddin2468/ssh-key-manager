import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { t } from './shared/i18n';

// The browser's native messaging, as the app's host answers it: the page
// and the client run as they are.
const host = vi.hoisted(() => ({
  sent: [] as string[],
  answer: (_message: { type: string }): unknown => null,
}));
vi.mock('./shared/ext', () => ({
  ext: {
    runtime: {
      sendNativeMessage: async (_host: string, message: { type: string }) => {
        host.sent.push(message.type);
        return host.answer(message);
      },
    },
  },
  browserName: () => 'Chrome',
  openDownload: () => undefined,
}));

/** The app answers `hello` with `vault`, or isn't running; starts and unlocks when asked. */
function app(state: { vault: string; running?: boolean }): void {
  host.answer = (message) => {
    if (state.running === false) {
      if (message.type === 'launch') {
        state.running = true;
        return { type: 'launched' };
      }
      return { type: 'error', code: 'notRunning' };
    }
    if (message.type === 'hello') return { type: 'hello', vault: state.vault };
    return { type: 'ok' };
  };
}

function text(): string {
  return document.querySelector('#app')?.textContent ?? '';
}

function choose(label: string): void {
  const button = [...document.querySelectorAll('button')].find((b) => b.textContent === label);
  if (!button) throw new Error(`no ${label} button in: ${text()}`);
  button.click();
}

function hellos(): number {
  return host.sent.filter((type) => type === 'hello').length;
}

/** Opens the connect page anew. */
async function open(): Promise<void> {
  document.body.innerHTML = '<div id="app"></div>';
  vi.resetModules();
  await import('./connect');
  await vi.advanceTimersByTimeAsync(0);
}

beforeEach(() => {
  host.sent.length = 0;
  vi.useFakeTimers({ toFake: ['setTimeout', 'Date'] });
});

afterEach(() => {
  vi.useRealTimers();
  document.body.innerHTML = '';
});

describe('the connect page', () => {
  it('on a locked vault, unlocks in the app’s small window, and goes on by itself', async () => {
    const state = { vault: 'locked' };
    app(state);
    await open();
    expect(text()).toContain(t('connectLocked'));
    choose(t('unlockInApp'));
    await vi.advanceTimersByTimeAsync(0);
    expect(host.sent).toContain('unlock');
    expect(host.sent).not.toContain('show');
    await vi.advanceTimersByTimeAsync(3000);
    expect(text()).toContain(t('connectLocked'));
    // However the user unlocks it.
    state.vault = 'unlocked';
    await vi.advanceTimersByTimeAsync(1500);
    expect(text()).toContain(t('connectIntro'));
    expect(text()).not.toContain(t('connectLocked'));
  });

  it('asks the app at a modest pace, for two minutes at most', async () => {
    app({ vault: 'locked' });
    await open();
    const first = hellos();
    await vi.advanceTimersByTimeAsync(2 * 60_000 + 5000);
    const asked = hellos() - first;
    expect(asked).toBeGreaterThanOrEqual(70);
    expect(asked).toBeLessThanOrEqual(80);
    await vi.advanceTimersByTimeAsync(10_000);
    expect(hellos() - first).toBe(asked);
  });

  it('waits once: Try again starts the wait anew', async () => {
    app({ vault: 'locked' });
    await open();
    await vi.advanceTimersByTimeAsync(3000);
    choose(t('tryAgain'));
    await vi.advanceTimersByTimeAsync(0);
    const from = hellos();
    await vi.advanceTimersByTimeAsync(15_000);
    expect(hellos() - from).toBe(10);
  });

  it('goes on only from where the page still is', async () => {
    const state = { vault: 'locked' };
    const slow: { hold: boolean; answer?: (reply: unknown) => void } = { hold: false };
    host.answer = (message) => {
      if (message.type !== 'hello') return { type: 'ok' };
      if (!slow.hold) return { type: 'hello', vault: state.vault };
      slow.hold = false;
      return new Promise((resolve) => {
        slow.answer = resolve;
      });
    };
    await open();
    // The page asks the app; the answer is slow to come.
    slow.hold = true;
    await vi.advanceTimersByTimeAsync(1500);
    expect(slow.answer).toBeDefined();
    // Meanwhile the user chose Try again, and the vault is still locked.
    choose(t('tryAgain'));
    await vi.advanceTimersByTimeAsync(0);
    const asked = hellos();
    state.vault = 'unlocked';
    slow.answer?.({ type: 'hello', vault: 'unlocked' });
    await vi.advanceTimersByTimeAsync(0);
    // The page's own wait goes on: the old answer starts nothing.
    expect(hellos()).toBe(asked);
    expect(text()).toContain(t('connectLocked'));
  });

  it('on a vault locked once the user chose Connect, connects once it’s unlocked', async () => {
    const state = { vault: 'unlocked' };
    const answer = { locked: true };
    host.answer = (message) => {
      if (message.type === 'hello') return { type: 'hello', vault: state.vault };
      if (message.type === 'pairStart') {
        if (answer.locked) {
          answer.locked = false;
          state.vault = 'locked';
          return { type: 'error', code: 'locked' };
        }
        return { type: 'error', code: 'denied' };
      }
      return { type: 'ok' };
    };
    await open();
    choose(t('connect'));
    // Pairing makes its keys first (WebCrypto, outside the timers).
    await vi.waitFor(() => expect(text()).toContain(t('connectLocked')));
    state.vault = 'unlocked';
    await vi.advanceTimersByTimeAsync(1500);
    await vi.waitFor(() => expect(text()).toContain(t('connectDenied')));
    expect(host.sent.filter((type) => type === 'pairStart')).toHaveLength(2);
  });

  it('when the app isn’t running, starts it and goes on once it answers', async () => {
    const state = { vault: 'unlocked', running: false };
    app(state);
    await open();
    expect(text()).toContain(t('connectNotRunning'));
    choose(t('openApp'));
    await vi.advanceTimersByTimeAsync(0);
    expect(host.sent).toContain('launch');
    expect(document.querySelector('[role=status]')?.textContent).toBe(t('checking'));
    await vi.advanceTimersByTimeAsync(1000);
    expect(text()).toContain(t('connectIntro'));
  });
});
