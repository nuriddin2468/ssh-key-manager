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
  nearbyStatus: vi.fn(),
  nearbyInvite: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));

function status(inviteUntil: string | null, pairing: Pairing | null = null): NearbyStatus {
  return {
    name: 'macbook',
    visibleUntil: null,
    address: null,
    joining: false,
    hiddenAfterAttempts: false,
    phones: true,
    inviteUntil,
    reachable: true,
    present: true,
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
          phase: { type: 'compare', code: '482913' },
        }),
      ),
    );
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    // The code isn't asked to stop: the computer stopped listening itself.
    expect(api.nearbyInvite).toHaveBeenCalledTimes(1);
  });
});
