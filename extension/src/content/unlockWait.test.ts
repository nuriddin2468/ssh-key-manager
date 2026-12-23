import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

// The page's end of the port to the background. Unlike a browser's, it
// delivers whatever a test says, even after the page let go: the wait
// itself must not answer twice, or after it stopped.
const port = vi.hoisted(() => ({
  heard: [] as ((message: unknown) => void)[],
  gone: [] as (() => void)[],
  said: [] as unknown[],
  disconnected: 0,
}));
vi.mock('../shared/ext', () => ({
  ext: {
    runtime: {
      connect: () => ({
        postMessage: (message: unknown) => port.said.push(message),
        disconnect: () => {
          port.disconnected += 1;
        },
        onMessage: {
          addListener: (listener: (message: unknown) => void) => port.heard.push(listener),
        },
        onDisconnect: { addListener: (listener: () => void) => port.gone.push(listener) },
      }),
    },
  },
}));

import { UNLOCK_KEEP_AWAKE } from '../shared/messages';
import { waitForUnlock } from './unlockWait';

function tell(message: unknown): void {
  for (const listener of port.heard) listener(message);
}

function letGo(): void {
  for (const listener of port.gone) listener();
}

beforeEach(() => {
  port.heard.length = 0;
  port.gone.length = 0;
  port.said.length = 0;
  port.disconnected = 0;
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe('waiting for the vault to open', () => {
  it('answers once, and lets the background go', () => {
    const answer = vi.fn();
    waitForUnlock(answer);
    tell({ unlocked: true });
    letGo();
    tell({ unlocked: false });
    expect(answer.mock.calls).toEqual([[true, false]]);
    expect(port.disconnected).toBe(1);
  });

  it('answers no when the background lets go without an answer, and only then', () => {
    const answer = vi.fn();
    waitForUnlock(answer);
    letGo();
    letGo();
    expect(answer.mock.calls).toEqual([[false, false]]);
  });

  it('answers nothing once stopped: not the background, nor its own time', () => {
    const answer = vi.fn();
    const stop = waitForUnlock(answer, 30_000);
    stop?.();
    // Nothing left running.
    expect(vi.getTimerCount()).toBe(0);
    tell({ unlocked: true });
    letGo();
    vi.advanceTimersByTime(60_000);
    expect(answer).not.toHaveBeenCalled();
    expect(port.disconnected).toBe(1);
  });

  it('answers no when the background says the vault stayed locked', () => {
    const answer = vi.fn();
    waitForUnlock(answer);
    tell({ unlocked: false });
    expect(answer.mock.calls).toEqual([[false, false]]);
  });

  it('waits no longer than it was given', () => {
    const answer = vi.fn();
    waitForUnlock(answer, 30_000);
    vi.advanceTimersByTime(29_999);
    expect(answer).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(answer.mock.calls).toEqual([[false, true]]);
    expect(port.disconnected).toBe(1);
  });

  it('keeps the background awake only while it waits', () => {
    const stop = waitForUnlock(vi.fn());
    vi.advanceTimersByTime(3 * UNLOCK_KEEP_AWAKE);
    expect(port.said).toEqual([{ waiting: true }, { waiting: true }, { waiting: true }]);
    stop?.();
    vi.advanceTimersByTime(3 * UNLOCK_KEEP_AWAKE);
    expect(port.said).toHaveLength(3);
  });
});
