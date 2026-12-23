import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const client = vi.hoisted(() => ({ codeFor: vi.fn() }));
vi.mock('./shared/client', () => client);

import { codeLine, spaced } from './popupCode';

const ORIGIN = 'https://bank.example';
const LOGIN = { id: 'e1', title: 'Bank', username: 'alice', exact: true, otp: true };
const allowed = (code: string, validFor = 20) => ({
  ok: true,
  value: { code, validFor, period: 30 },
});
const refused = (problem: string) => ({ ok: false, problem });

const written = vi.fn<(text: string) => Promise<void>>();

async function started() {
  const line = codeLine(ORIGIN, LOGIN);
  document.body.replaceChildren(line.node);
  await line.start();
  return line.node;
}

function only(node: HTMLElement): HTMLButtonElement {
  const [button, ...more] = node.querySelectorAll('button');
  if (!button || more.length > 0) throw new Error('not one button');
  return button;
}

const digits = (node: HTMLElement) => node.querySelector('.digits')?.textContent;

beforeEach(() => {
  vi.useFakeTimers();
  client.codeFor.mockReset();
  written.mockReset();
  written.mockResolvedValue(undefined);
  Object.defineProperty(navigator, 'clipboard', {
    configurable: true,
    value: { writeText: written },
  });
});

afterEach(() => {
  document.body.innerHTML = '';
  vi.useRealTimers();
});

describe('a 2FA code in the popup', () => {
  it('shows at once, with the time left, where the user allowed the login already', async () => {
    client.codeFor.mockResolvedValue(allowed('012345'));
    const node = await started();
    expect(client.codeFor.mock.calls).toEqual([[ORIGIN, 'e1', false]]);
    expect(digits(node)).toBe('012 345');
    const ring = node.querySelector('[role=img]');
    expect(ring?.getAttribute('aria-label')).toBe('New code in 20 s');
    await vi.advanceTimersByTimeAsync(16_000);
    expect(ring?.getAttribute('aria-label')).toBe('New code in 4 s');
    expect(ring?.classList.contains('ending')).toBe(true);
    // The popup is a live region; a code that ticks isn't read out.
    expect(node.getAttribute('aria-live')).toBe('off');
  });

  it('asks in the app only when the user says so', async () => {
    client.codeFor.mockResolvedValueOnce(refused('notAllowed'));
    const node = await started();
    const show = only(node);
    expect(show.textContent).toBe('Show 2FA code');
    expect(show.getAttribute('aria-label')).toBe('Show 2FA code: “Bank” (alice)');
    expect(node.querySelector('.problem')).toBeNull();

    let answer: (reply: unknown) => void = () => undefined;
    client.codeFor.mockReturnValueOnce(
      new Promise((resolve) => {
        answer = resolve;
      }),
    );
    show.click();
    expect(client.codeFor).toHaveBeenLastCalledWith(ORIGIN, 'e1', true);
    // Focus stays on it, and a second press asks nothing more.
    expect(show.disabled).toBe(false);
    show.click();
    expect(client.codeFor).toHaveBeenCalledTimes(2);
    await vi.advanceTimersByTimeAsync(500);
    expect(node.textContent).toContain('Confirm in the app.');
    answer(allowed('123456'));
    await vi.advanceTimersByTimeAsync(0);
    expect(digits(node)).toBe('123 456');
    expect(document.activeElement).toBe(only(node));
  });

  it.each([
    ['denied', 'Declined in the app.'],
    ['expired', 'No answer in time. Try again.'],
    ['locked', 'Unlock the vault, then try again.'],
    ['outdatedApp', 'Update SSH Key Manager, then try again.'],
    ['failed', 'Try again in a moment.'],
  ])('says why there is none (%s), and lets the user try again', async (problem, text) => {
    client.codeFor.mockResolvedValue(refused('notAllowed'));
    const node = await started();
    client.codeFor.mockResolvedValue(refused(problem));
    only(node).click();
    await vi.advanceTimersByTimeAsync(0);
    expect(node.querySelector('[role=alert]')?.textContent).toBe(text);
    expect(only(node).getAttribute('aria-disabled')).toBeNull();
    expect(document.activeElement).toBe(only(node));
  });

  it('gives way to the next one without asking the user', async () => {
    client.codeFor.mockResolvedValueOnce(allowed('111111', 2));
    const node = await started();
    only(node).focus();
    client.codeFor.mockResolvedValueOnce(allowed('222222', 30));
    await vi.advanceTimersByTimeAsync(3000);
    expect(digits(node)).toBe('222 222');
    expect(client.codeFor.mock.calls.map(([, , ask]) => ask)).toEqual([false, false]);
    expect(document.activeElement).toBe(only(node));
    // Allowed no more (the vault locked, say): the button again.
    client.codeFor.mockResolvedValueOnce(refused('locked'));
    await vi.advanceTimersByTimeAsync(31_000);
    expect(digits(node)).toBeUndefined();
    expect(only(node).textContent).toBe('Show 2FA code');
  });

  it('stops asking once its row is gone', async () => {
    client.codeFor.mockResolvedValue(allowed('111111', 2));
    const node = await started();
    node.remove();
    await vi.advanceTimersByTimeAsync(10_000);
    expect(client.codeFor).toHaveBeenCalledTimes(1);
  });

  it('is copied without the space', async () => {
    client.codeFor.mockResolvedValue(allowed('123456'));
    const node = await started();
    const copy = only(node);
    copy.click();
    await vi.advanceTimersByTimeAsync(0);
    expect(written).toHaveBeenCalledWith('123456');
    expect(copy.getAttribute('aria-label')).toBe('Copy: 2FA code for “Bank” (alice)');
    expect(copy.textContent).toBe('Copied');
    expect(node.querySelector('[role=status]')?.textContent).toBe('Copied');
    await vi.advanceTimersByTimeAsync(2100);
    expect(copy.textContent).toBe('Copy');
  });

  it('says so when it can’t be copied', async () => {
    client.codeFor.mockResolvedValue(allowed('123456'));
    written.mockRejectedValue(new Error('no'));
    const node = await started();
    only(node).click();
    await vi.advanceTimersByTimeAsync(0);
    expect(node.querySelector('[role=alert]')?.textContent).toBe(
      'Couldn’t copy. Type the code in.',
    );
  });

  it('is split in the middle for reading', () => {
    expect(['123456', '1234567', '12345678'].map(spaced)).toEqual([
      '123 456',
      '1234 567',
      '1234 5678',
    ]);
  });
});
