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
  vaultRecover: vi.fn(),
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

const MISMATCH = 'The vault’s files may still be syncing. Wait, or use a recovery key';

describe('files that don’t go together', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    queryClient.clear();
    kind = 'touchId';
    enabled = true;
    blocker = null;
    api.vaultStatus.mockImplementation(async () => status());
    const mismatch = { code: 'keys_mismatch', message: 'vault.keys and vault.kdbx' };
    api.vaultUnlock.mockRejectedValue(mismatch);
  });

  it('the lock screen says to wait or use a recovery key, until the next try', async () => {
    render(wrap(<LockScreen />));
    await userEvent.type(await screen.findByLabelText('Master password'), 'master');
    await userEvent.click(screen.getByRole('button', { name: 'Unlock' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(`${MISMATCH}.`);

    // The password was right: the field doesn't say otherwise.
    expect(screen.queryByText('Wrong master password')).toBeNull();
    api.vaultUnlock.mockRejectedValue({ code: 'wrong_passphrase', message: 'wrong' });
    await userEvent.click(screen.getByRole('button', { name: 'Unlock' }));
    expect(await screen.findByText('Wrong master password')).toBeInTheDocument();
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('asks for a recovery key alone then, as the password was right', async () => {
    enabled = false;
    api.vaultRecover.mockResolvedValue(undefined);
    render(wrap(<LockScreen />));
    const password = await screen.findByLabelText('Master password');
    await userEvent.type(password, 'master');
    await userEvent.click(screen.getByRole('button', { name: 'Unlock' }));
    const useKey = await screen.findByRole('button', { name: 'Use your recovery key' });
    // Another password typed since is not known to be right.
    await userEvent.type(password, '2');
    expect(screen.queryByRole('alert')).toBeNull();
    expect(screen.getByRole('button', { name: 'Forgot it? Use the recovery key' })).toBe(useKey);
    await userEvent.type(password, '{Backspace}{Enter}');
    await screen.findByRole('alert');

    await userEvent.click(useKey);
    expect(document.querySelectorAll('input')).toHaveLength(1);
    await userEvent.type(screen.getByLabelText('Recovery key'), 'OLD{Enter}');
    expect(api.vaultRecover).toHaveBeenCalledWith('OLD', 'master');
  });

  it('takes no password for right that was typed while another was checked', async () => {
    enabled = false;
    let refuse: (error: unknown) => void = () => {};
    api.vaultUnlock.mockReturnValue(
      new Promise((_, reject) => {
        refuse = reject;
      }),
    );
    render(wrap(<LockScreen />));
    const password = await screen.findByLabelText('Master password');
    await userEvent.type(password, 'master{Enter}');
    await waitFor(() => expect(api.vaultUnlock).toHaveBeenCalled());
    await userEvent.type(password, '2');
    refuse({ code: 'keys_mismatch', message: 'vault.keys and vault.kdbx' });
    await waitFor(() => expect(screen.getByRole('button', { name: 'Unlock' })).toBeEnabled());

    expect(screen.queryByRole('alert')).toBeNull();
    await userEvent.click(screen.getByRole('button', { name: 'Forgot it? Use the recovery key' }));
    // It asks for a new one.
    expect(document.querySelectorAll('input')).toHaveLength(3);
  });

  it('the lock screen says it in place of device unlock being off', async () => {
    render(wrap(<LockScreen />));
    api.vaultUnlockDevice.mockImplementation(async () => {
      enabled = false;
      throw { code: 'not_found', message: 'the device key is gone' };
    });
    await userEvent.click(await screen.findByRole('button', { name: 'Unlock with Touch ID' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Touch ID');

    await userEvent.type(await screen.findByLabelText('Master password'), 'master');
    await userEvent.click(screen.getByRole('button', { name: 'Unlock' }));
    expect(await screen.findByText(new RegExp(MISMATCH))).toBeInTheDocument();
    expect(screen.getAllByRole('alert')).toHaveLength(1);
  });

  it('a dialog keeps it by the password, and says where the recovery key goes', async () => {
    enabled = false;
    render(
      wrap(
        <Dialog open>
          <VaultUnlockForm title="Unlock the vault" submitLabel="Unlock" onUnlocked={() => {}} />
        </Dialog>,
      ),
    );
    await userEvent.type(await screen.findByLabelText('Master password'), 'master');
    await userEvent.click(screen.getByRole('button', { name: 'Unlock' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(`${MISMATCH} in Passwords.`);
  });
});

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
