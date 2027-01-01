import { QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import type { NearbyStatus } from '@/bindings/NearbyStatus';
import type { Pairing } from '@/bindings/Pairing';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { AddPhoneDialog } from './AddPhoneDialog';
import { setStatus } from './queries';

const api = vi.hoisted(() => ({
  nearbyFirewall: vi.fn(() => Promise.resolve(null)),
  nearbyStatus: vi.fn(),
  nearbyInvite: vi.fn(),
  nearbyJoinInvite: vi.fn(),
  nearbyGetApp: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
const clipboard = vi.hoisted(() => ({ copyText: vi.fn(() => Promise.resolve()) }));
vi.mock('@/lib/clipboard', () => clipboard);

function status(inviteUntil: string | null, pairing: Pairing | null = null): NearbyStatus {
  return {
    name: 'macbook',
    visibleUntil: null,
    address: null,
    joining: false,
    hiddenAfterAttempts: false,
    inviteUntil,
    firstSync: null,
    reachable: true,
    present: true,
    auto: false,
    ownFound: [],
    devices: [],
    pairing,
  };
}

const inFiveMinutes = () => new Date(Date.now() + 5 * 60_000 + 500).toISOString();

function code(expires: string) {
  return { size: 21, path: 'M0 0h7v1H0z', expires };
}

function show(onClose = vi.fn()) {
  render(
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <AddPhoneDialog open onClose={onClose} />
      </TooltipProvider>
    </QueryClientProvider>,
  );
  return onClose;
}

beforeEach(() => {
  vi.clearAllMocks();
  queryClient.clear();
  api.nearbyStatus.mockImplementation(() =>
    Promise.resolve(queryClient.getQueryData(['nearby', 'status'])),
  );
});

describe('AddPhoneDialog', () => {
  it('shows a new code with the time it has left, and stops it on close', async () => {
    const until = inFiveMinutes();
    queryClient.setQueryData(['nearby', 'status'], status(null));
    api.nearbyInvite.mockImplementation(async (on: boolean) => {
      setStatus(status(on ? until : null));
      return on ? code(until) : null;
    });
    const onClose = show();
    expect(api.nearbyInvite).toHaveBeenCalledWith(true);
    const dialog = await screen.findByRole('dialog', { name: 'Add a phone' });
    expect(await within(dialog).findByRole('img', { name: 'QR code for your phone' })).toBeTruthy();
    expect(within(dialog).getByText('Works once. 5:00 left.')).toBeTruthy();
    expect(within(dialog).getByText(/open SSH Key Manager and tap “Scan the code”/)).toBeTruthy();

    const buttons = within(dialog).getAllByRole('button', { name: 'Close' });
    await userEvent.click(buttons[buttons.length - 1] as HTMLElement);
    expect(api.nearbyInvite).toHaveBeenLastCalledWith(false);
    expect(onClose).toHaveBeenCalled();
  });

  it('says the code expired once the computer stops listening, and shows a new one', async () => {
    const until = inFiveMinutes();
    queryClient.setQueryData(['nearby', 'status'], status(null));
    api.nearbyInvite.mockImplementation(async () => {
      setStatus(status(until));
      return code(until);
    });
    show();
    const dialog = await screen.findByRole('dialog', { name: 'Add a phone' });
    await within(dialog).findByRole('img', { name: 'QR code for your phone' });

    act(() => setStatus(status(null)));
    expect(await within(dialog).findByText(/This code has expired/)).toBeTruthy();
    expect(within(dialog).queryByRole('img', { name: 'QR code for your phone' })).toBeNull();

    await userEvent.click(within(dialog).getByRole('button', { name: 'Show a new code' }));
    expect(api.nearbyInvite).toHaveBeenCalledTimes(2);
    expect(await within(dialog).findByRole('img', { name: 'QR code for your phone' })).toBeTruthy();
  });

  it('stops the code when it goes with the page', async () => {
    const until = inFiveMinutes();
    queryClient.setQueryData(['nearby', 'status'], status(null));
    api.nearbyInvite.mockImplementation(async (on: boolean) => (on ? code(until) : null));
    const view = render(
      <QueryClientProvider client={queryClient}>
        <TooltipProvider>
          <AddPhoneDialog open onClose={vi.fn()} />
        </TooltipProvider>
      </QueryClientProvider>,
    );
    await waitFor(() => expect(api.nearbyInvite).toHaveBeenCalledWith(true));
    view.unmount();
    expect(api.nearbyInvite).toHaveBeenLastCalledWith(false);
  });

  it('stops a code that comes once the dialog has closed', async () => {
    let resolve: (value: ReturnType<typeof code>) => void = () => undefined;
    queryClient.setQueryData(['nearby', 'status'], status(null));
    api.nearbyInvite.mockImplementation((on: boolean) =>
      on ? new Promise((done) => (resolve = done)) : Promise.resolve(null),
    );
    const onClose = show();
    const dialog = await screen.findByRole('dialog', { name: 'Add a phone' });
    const buttons = within(dialog).getAllByRole('button', { name: 'Close' });
    await userEvent.click(buttons[buttons.length - 1] as HTMLElement);
    expect(onClose).toHaveBeenCalled();
    api.nearbyInvite.mockClear();
    await act(async () => resolve(code(inFiveMinutes())));
    expect(api.nearbyInvite).toHaveBeenCalledWith(false);
  });

  it('shows the code of the latest request, whichever answer comes first', async () => {
    const until = inFiveMinutes();
    const first = { size: 21, path: 'M1 1h1v1H1z', expires: until };
    const second = { size: 21, path: 'M2 2h1v1H2z', expires: until };
    const answers: Array<(value: typeof first) => void> = [];
    queryClient.setQueryData(['nearby', 'status'], status(until));
    api.nearbyInvite.mockImplementation((on: boolean) =>
      on ? new Promise((done) => answers.push(done)) : Promise.resolve(null),
    );
    const dialog = (open: boolean) => (
      <QueryClientProvider client={queryClient}>
        <TooltipProvider>
          <AddPhoneDialog open={open} onClose={vi.fn()} />
        </TooltipProvider>
      </QueryClientProvider>
    );
    // Closed and opened again before the first code came.
    const view = render(dialog(true));
    await waitFor(() => expect(answers).toHaveLength(1));
    view.rerender(dialog(false));
    view.rerender(dialog(true));
    await waitFor(() => expect(answers).toHaveLength(2));

    // The second answer comes first, then the first's, which the computer
    // has replaced already: the second code stays.
    await act(async () => answers[1]?.(second));
    const qr = await screen.findByRole('img', { name: 'QR code for your phone' });
    await act(async () => answers[0]?.(first));
    expect(qr.querySelector('path')?.getAttribute('d')).toBe(second.path);
    // Nor is it asked to stop: the computer would stop the second.
    expect(api.nearbyInvite).not.toHaveBeenCalledWith(false);
  });

  it('gives way to the pairing dialog once a phone connects', async () => {
    const until = inFiveMinutes();
    queryClient.setQueryData(['nearby', 'status'], status(null));
    api.nearbyInvite.mockImplementation(async () => {
      setStatus(status(until));
      return code(until);
    });
    const onClose = show();
    await screen.findByRole('img', { name: 'QR code for your phone' });
    act(() =>
      setStatus(
        status(null, {
          id: 7,
          peer: 'Galaxy A56',
          outgoing: true,
          kind: 'device',
          phone: true,
          auto: false,
          received: null,
          phase: { type: 'compare', code: '482913' },
        }),
      ),
    );
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    // The code isn't asked to stop: the computer stopped listening itself.
    expect(api.nearbyInvite).toHaveBeenCalledTimes(1);
  });

  it('on a computer without a vault, shows a code for the phone to give it, and stops that one', async () => {
    const until = inFiveMinutes();
    queryClient.setQueryData(['nearby', 'status'], status(null));
    api.nearbyJoinInvite.mockImplementation(async (on: boolean) => {
      setStatus(status(on ? until : null));
      return on ? code(until) : null;
    });
    const onClose = vi.fn();
    render(
      <QueryClientProvider client={queryClient}>
        <TooltipProvider>
          <AddPhoneDialog join open onClose={onClose} />
        </TooltipProvider>
      </QueryClientProvider>,
    );
    const dialog = await screen.findByRole('dialog', { name: 'Get your vault from your phone' });
    expect(await within(dialog).findByRole('img', { name: 'QR code for your phone' })).toBeTruthy();
    expect(within(dialog).getByText(/My devices → “Set up a new computer”/)).toBeTruthy();
    expect(api.nearbyJoinInvite).toHaveBeenCalledWith(true);
    expect(api.nearbyInvite).not.toHaveBeenCalled();

    const buttons = within(dialog).getAllByRole('button', { name: 'Close' });
    await userEvent.click(buttons[buttons.length - 1] as HTMLElement);
    expect(api.nearbyJoinInvite).toHaveBeenLastCalledWith(false);
    expect(onClose).toHaveBeenCalled();
  });

  describe('without the app on the phone', () => {
    const page = 'https://github.com/nuriddin2468/ssh-key-manager/releases/latest';
    const fingerprint = `${'AB:'.repeat(31)}AB`;

    function listening() {
      const until = inFiveMinutes();
      queryClient.setQueryData(['nearby', 'status'], status(null));
      api.nearbyInvite.mockImplementation(async (on: boolean) => {
        setStatus(status(on ? until : null));
        return on ? code(until) : null;
      });
    }

    it('shows a code for the release page, its address and the signing certificate', async () => {
      listening();
      api.nearbyGetApp.mockResolvedValue({ url: page, size: 21, path: 'M0 0h7v1H0z', fingerprint });
      show();
      const dialog = await screen.findByRole('dialog', { name: 'Add a phone' });
      await within(dialog).findByRole('img', { name: 'QR code for your phone' });

      await userEvent.click(
        within(dialog).getByRole('button', { name: 'No app on the phone yet?' }),
      );
      const getApp = await screen.findByRole('dialog', { name: 'Get the app on your phone' });
      expect(
        await within(getApp).findByRole('img', { name: 'QR code of the download page' }),
      ).toBeTruthy();
      expect(within(getApp).getByText(page)).toBeTruthy();
      expect(within(getApp).getByText(fingerprint)).toBeTruthy();
      // The way back is where focus starts.
      expect(document.activeElement).toBe(
        within(getApp).getByRole('button', { name: 'Back to the code' }),
      );

      await userEvent.click(within(getApp).getByRole('button', { name: 'Copy link' }));
      expect(clipboard.copyText).toHaveBeenLastCalledWith(page);
      await userEvent.click(within(getApp).getByRole('button', { name: 'Copy fingerprint' }));
      expect(clipboard.copyText).toHaveBeenLastCalledWith(fingerprint);

      // The pairing code goes on meanwhile: back, it is still the same one.
      expect(api.nearbyInvite).toHaveBeenCalledTimes(1);
      await userEvent.click(within(getApp).getByRole('button', { name: 'Back to the code' }));
      const back = await screen.findByRole('dialog', { name: 'Add a phone' });
      expect(within(back).getByRole('img', { name: 'QR code for your phone' })).toBeTruthy();
      expect(api.nearbyInvite).toHaveBeenCalledTimes(1);
      await waitFor(() =>
        expect(document.activeElement).toBe(
          within(back).getByRole('button', { name: 'No app on the phone yet?' }),
        ),
      );
    });

    it('leaves out the certificate while none is pinned', async () => {
      listening();
      api.nearbyGetApp.mockResolvedValue({
        url: page,
        size: 21,
        path: 'M0 0h7v1H0z',
        fingerprint: null,
      });
      show();
      const dialog = await screen.findByRole('dialog', { name: 'Add a phone' });
      await userEvent.click(
        within(dialog).getByRole('button', { name: 'No app on the phone yet?' }),
      );
      const getApp = await screen.findByRole('dialog', { name: 'Get the app on your phone' });
      await within(getApp).findByText(page);
      expect(within(getApp).queryByText('Signing certificate (SHA-256)')).toBeNull();
      expect(within(getApp).queryByRole('button', { name: 'Copy fingerprint' })).toBeNull();
    });

    it('shows a new code on the way back if this one ran out meanwhile', async () => {
      listening();
      api.nearbyGetApp.mockResolvedValue({
        url: page,
        size: 21,
        path: 'M0 0h7v1H0z',
        fingerprint: null,
      });
      show();
      const dialog = await screen.findByRole('dialog', { name: 'Add a phone' });
      await within(dialog).findByRole('img', { name: 'QR code for your phone' });
      await userEvent.click(
        within(dialog).getByRole('button', { name: 'No app on the phone yet?' }),
      );
      const getApp = await screen.findByRole('dialog', { name: 'Get the app on your phone' });
      act(() => setStatus(status(null)));
      await userEvent.click(within(getApp).getByRole('button', { name: 'Back to the code' }));
      await waitFor(() => expect(api.nearbyInvite).toHaveBeenCalledTimes(2));
      const back = await screen.findByRole('dialog', { name: 'Add a phone' });
      expect(await within(back).findByRole('img', { name: 'QR code for your phone' })).toBeTruthy();
    });

    it('is offered when getting the vault from a phone too', async () => {
      const until = inFiveMinutes();
      queryClient.setQueryData(['nearby', 'status'], status(null));
      api.nearbyJoinInvite.mockImplementation(async (on: boolean) => {
        setStatus(status(on ? until : null));
        return on ? code(until) : null;
      });
      api.nearbyGetApp.mockResolvedValue({
        url: page,
        size: 21,
        path: 'M0 0h7v1H0z',
        fingerprint: null,
      });
      render(
        <QueryClientProvider client={queryClient}>
          <TooltipProvider>
            <AddPhoneDialog open onClose={vi.fn()} join />
          </TooltipProvider>
        </QueryClientProvider>,
      );
      const dialog = await screen.findByRole('dialog', { name: 'Get your vault from your phone' });
      await userEvent.click(
        within(dialog).getByRole('button', { name: 'No app on the phone yet?' }),
      );
      expect(await screen.findByRole('dialog', { name: 'Get the app on your phone' })).toBeTruthy();
    });
  });
});
