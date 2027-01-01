import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import { RouterProvider } from '@/app/router';
import type { NearbyStatus } from '@/bindings/NearbyStatus';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { NearbyPage } from './NearbyPage';

const api = vi.hoisted(() => ({
  nearbyFirewall: vi.fn(() => Promise.resolve(null)),
  vaultStatus: vi.fn(),
  nearbyStatus: vi.fn(),
  nearbySetLooking: vi.fn(),
  nearbyContacts: vi.fn(),
  nearbyDevices: vi.fn(),
  nearbyVaultCloud: vi.fn(),
  nearbyHistory: vi.fn(),
  nearbyLostDevices: vi.fn(),
  nearbyRecoveryNews: vi.fn(),
  nearbyRemovedDevices: vi.fn(),
  nearbyPair: vi.fn(),
  nearbyAddDevice: vi.fn(),
  chatList: vi.fn(),
  chatSetOpen: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
vi.mock('@/app/dialogs', () => ({ useDialogs: () => ({ unlockVault: vi.fn() }) }));

const STATUS: NearbyStatus = {
  name: 'macbook',
  visibleUntil: null,
  address: null,
  joining: false,
  hiddenAfterAttempts: false,
  inviteUntil: null,
  firstSync: null,
  reachable: true,
  auto: false,
  present: true,
  ownFound: [],
  devices: [
    { id: 'ann', name: 'Ann’s laptop', joining: false },
    { id: 'bob', name: 'Bob’s PC', joining: false },
    { id: 'new', name: 'New Mac', joining: true },
    { id: 'old', name: 'Old iMac', joining: true },
  ],
  pairing: null,
};

beforeEach(() => {
  vi.clearAllMocks();
  api.vaultStatus.mockResolvedValue({ state: 'unlocked' });
  api.nearbyStatus.mockResolvedValue(STATUS);
  api.nearbySetLooking.mockResolvedValue(STATUS);
  api.nearbyContacts.mockResolvedValue([]);
  api.nearbyDevices.mockResolvedValue([]);
  api.nearbyVaultCloud.mockResolvedValue(null);
  api.nearbyHistory.mockResolvedValue([]);
  api.nearbyLostDevices.mockResolvedValue([]);
  api.nearbyRemovedDevices.mockResolvedValue([]);
  api.chatList.mockResolvedValue({ chats: [] });
  api.chatSetOpen.mockResolvedValue(undefined);
  // What the user pressed waits for the other computer.
  api.nearbyPair.mockReturnValue(new Promise(() => {}));
  api.nearbyAddDevice.mockReturnValue(new Promise(() => {}));
});

function show() {
  queryClient.clear();
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider initial={{ page: 'nearby' }}>
        <TooltipProvider>
          <NearbyPage />
        </TooltipProvider>
      </RouterProvider>
    </QueryClientProvider>,
  );
}

describe('the computers found', () => {
  it('shows only the computer being paired with as busy', async () => {
    const user = userEvent.setup();
    show();
    const ann = await screen.findByRole('button', { name: 'Pair with Ann’s laptop' });
    await waitFor(() => expect(ann).toBeEnabled());
    await user.click(ann);
    await waitFor(() => expect(ann).toHaveAttribute('aria-busy', 'true'));
    const bob = screen.getByRole('button', { name: 'Pair with Bob’s PC' });
    expect(bob).not.toHaveAttribute('aria-busy');
    expect(bob).toBeDisabled();
    const add = screen.getByRole('button', { name: 'Add New Mac as my device' });
    expect(add).not.toHaveAttribute('aria-busy');
    expect(add).toBeDisabled();
  });

  it('shows only the computer being added as busy', async () => {
    const user = userEvent.setup();
    show();
    const add = await screen.findByRole('button', { name: 'Add New Mac as my device' });
    await waitFor(() => expect(add).toBeEnabled());
    await user.click(add);
    await waitFor(() => expect(add).toHaveAttribute('aria-busy', 'true'));
    for (const name of [
      'Add Old iMac as my device',
      'Pair with Ann’s laptop',
      'Pair with Bob’s PC',
    ]) {
      const other = screen.getByRole('button', { name });
      expect(other).not.toHaveAttribute('aria-busy');
      expect(other).toBeDisabled();
    }
  });
});
