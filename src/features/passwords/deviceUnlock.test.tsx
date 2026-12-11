import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { queryClient, useVaultStatus } from '@/api/queries';
import type { BiometricKind } from '@/bindings/BiometricKind';
import type { DeviceBlocker } from '@/bindings/DeviceBlocker';
import type { VaultStatus } from '@/bindings/VaultStatus';
import { Dialog } from '@/components/ui/Dialog';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { UnlockVault } from './UnlockVault';
import { VaultUnlockForm } from './UnlockVaultDialog';

const api = vi.hoisted(() => ({
  vaultStatus: vi.fn(),
  vaultUnlock: vi.fn(),
  vaultUnlockDevice: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));

/** Device unlock of `kind`, turned on here while `enabled`. */
let kind: BiometricKind = 'touchId';
let enabled = true;
/** Linux: what stops device unlock now, as the status says. */
let blocker: DeviceBlocker | null = null;

function status(): VaultStatus {
  return {
    state: 'locked',
    files: {
      exists: true,
      hasMasterPassword: true,
      hasDeviceUnlock: enabled,
      deviceSlots: enabled ? ['slot'] : [],
      vaultId: 'id',
    },
    paths: { database: '/data/vault.kdbx', keys: '/data/vault.keys' },
    settings: {
      database: null,
      autoLockMinutes: 5,
      clipboardSeconds: 30,
      lockOnSleep: true,
      lockOnScreenLock: true,
      lockOnMinimize: false,
      unlockKeysOnOpen: false,
    },
    device: {
      kind: blocker ? null : kind,
      unavailableReason: blocker ? 'blocked' : null,
      blocker,
      confirms: kind === 'touchId' || kind === 'windowsHello',
      enabled,
    },
  };
}

function wrap(children: ReactNode) {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>{children}</TooltipProvider>
    </QueryClientProvider>
  );
}

/** The Passwords page's lock screen, fed by the status as the page is. */
function LockScreen() {
  const data = useVaultStatus().data;
  return data ? <UnlockVault files={data.files} device={data.device} /> : null;
}

describe('device unlock that fails', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    queryClient.clear();
    kind = 'touchId';
    enabled = true;
    blocker = null;
    api.vaultStatus.mockImplementation(async () => status());
  });

  it('set up no more: the message stays and the master password takes the focus', async () => {
    render(wrap(<LockScreen />));
    const button = await screen.findByRole('button', { name: 'Unlock with Touch ID' });
    // The app forgot device unlock here: the next status says so.
    api.vaultUnlockDevice.mockImplementation(async () => {
      enabled = false;
      throw { code: 'not_found', message: 'the device key is gone' };
    });
    await userEvent.click(button);

    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Unlock with Touch ID' })).toBeNull(),
    );
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Touch ID is no longer set up for this vault. Use the master password, then turn it on again in Settings.',
    );
    await waitFor(() => expect(screen.getByLabelText('Master password')).toHaveFocus());
  });

  it('on Linux, in the unlock dialog: each failure in its own words', async () => {
    kind = 'systemPassword';
    render(
      wrap(
        <Dialog open>
          <VaultUnlockForm title="Unlock the vault" submitLabel="Unlock" onUnlocked={() => {}} />
        </Dialog>,
      ),
    );
    const button = await screen.findByRole('button', { name: 'Unlock with system password' });

    api.vaultUnlockDevice.mockRejectedValueOnce({ code: 'permission_denied', message: 'no' });
    await userEvent.click(button);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'The system dialog didn’t confirm it’s you. Try again.',
    );

    api.vaultUnlockDevice.mockRejectedValueOnce({ code: 'unsupported', message: 'no agent' });
    await userEvent.click(button);
    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent(
        'Unlocking with the system password isn’t available right now. Use the master password.',
      ),
    );

    api.vaultUnlockDevice.mockImplementationOnce(async () => {
      enabled = false;
      throw { code: 'not_found', message: 'a rule lets it run without a password' };
    });
    await userEvent.click(button);
    await waitFor(() =>
      expect(screen.queryByRole('button', { name: 'Unlock with system password' })).toBeNull(),
    );
    expect(screen.getByRole('alert')).toHaveTextContent(
      'Unlocking with the system password is no longer set up for this vault.',
    );
    await waitFor(() => expect(screen.getByLabelText('Master password')).toHaveFocus());
  });

  it('a broken install says to reinstall, not to try again', async () => {
    kind = 'systemPassword';
    render(wrap(<LockScreen />));
    const button = await screen.findByRole('button', { name: 'Unlock with system password' });
    // The helper is there but doesn't work: the next status calls the
    // install incomplete.
    api.vaultUnlockDevice.mockImplementation(async () => {
      blocker = 'incomplete';
      throw { code: 'unsupported', message: 'the device unlock helper refused the request' };
    });
    await userEvent.click(button);

    await waitFor(() =>
      expect(screen.getByRole('alert')).toHaveTextContent(
        'Some of its files are missing or damaged. Reinstall the .deb or .rpm package.',
      ),
    );
    expect(screen.queryByRole('button', { name: 'Unlock with system password' })).toBeNull();
    await waitFor(() => expect(screen.getByLabelText('Master password')).toHaveFocus());
  });
});
