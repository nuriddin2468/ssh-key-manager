import { QueryClientProvider } from '@tanstack/react-query';
import { act, render, renderHook, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { keys, queryClient } from '@/api/queries';
import type { MyDevice } from '@/bindings/MyDevice';
import type { VaultStatus } from '@/bindings/VaultStatus';
import { Dialog } from '@/components/ui/Dialog';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { nearbyKeys } from '@/features/nearby/queries';
import { RecoveryKeyScreen, UnsavedRecoveryKey } from './CreateVault';
import { NewRecoveryKeyDialog } from './SecurityDialogs';
import {
  checkUnsavedRecoveryKey,
  markLocked,
  setPendingRecoveryKey,
  usePendingRecoveryKey,
  useUnsavedRecoveryKeyReminder,
} from './vault';

const api = vi.hoisted(() => ({
  vaultStatus: vi.fn(),
  vaultNewRecoveryKey: vi.fn(),
  vaultCopyRecoveryKey: vi.fn(),
  vaultRecoveryKeyPending: vi.fn(),
  vaultUnsavedRecoveryKey: vi.fn(),
  vaultRecoveryKeySaved: vi.fn(),
  nearbyDevices: vi.fn(),
  nearbyVaultCloud: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));

const KEY = '7K3M-ABCD-EFGH-JKMN-PQRS-TVWX-YZ23-4567';
const OLD_KEY = '0000-ABCD-EFGH-JKMN-PQRS-TVWX-YZ23-4567';

let state: VaultStatus['state'] = 'unlocked';

function status(): VaultStatus {
  return {
    state,
    files: {
      exists: true,
      hasMasterPassword: true,
      hasDeviceUnlock: false,
      deviceSlots: [],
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
    device: { kind: null, unavailableReason: null, blocker: null, confirms: false, enabled: false },
  };
}

function device(key: string, me: boolean): MyDevice {
  return {
    key,
    name: key,
    this: me,
    phone: false,
    sshKey: null,
    keyState: null,
    sshKeys: null,
    added: '2026-12-01T10:00:00Z',
    reachable: false,
    learned: null,
    keyNote: null,
    lastSync: null,
    waits: null,
    auto: null,
  };
}

function wrap(children: ReactNode) {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>{children}</TooltipProvider>
    </QueryClientProvider>
  );
}

describe('a new recovery key', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    queryClient.clear();
    setPendingRecoveryKey(null);
    state = 'unlocked';
    api.vaultStatus.mockImplementation(async () => status());
    api.vaultNewRecoveryKey.mockResolvedValue(KEY);
    api.vaultRecoveryKeyPending.mockResolvedValue(true);
    api.vaultUnsavedRecoveryKey.mockResolvedValue(KEY);
    api.vaultRecoveryKeySaved.mockResolvedValue(undefined);
    api.nearbyDevices.mockResolvedValue([device('this', true)]);
    api.nearbyVaultCloud.mockResolvedValue(null);
  });

  it('leaves the screen when the vault locks', () => {
    const { result } = renderHook(() => usePendingRecoveryKey());
    act(() => setPendingRecoveryKey(KEY));
    expect(result.current).toBe(KEY);
    act(() => markLocked());
    expect(result.current).toBeNull();
  });

  it('is only a reminder after an unlock, shown when the user asks', async () => {
    const shown = renderHook(() => ({
      key: usePendingRecoveryKey(),
      remind: useUnsavedRecoveryKeyReminder(),
    }));
    await act(async () => {
      expect(await checkUnsavedRecoveryKey()).toBe(true);
    });
    // Unlocking asks nothing and fetches no key.
    expect(shown.result.current).toEqual({ key: null, remind: true });
    expect(api.vaultUnsavedRecoveryKey).not.toHaveBeenCalled();

    render(wrap(<UnsavedRecoveryKey />));
    // The user says no in the native dialog: nothing shown, the reminder stays.
    api.vaultUnsavedRecoveryKey.mockRejectedValueOnce({
      code: 'cancelled',
      message: 'not approved',
    });
    await userEvent.click(screen.getByRole('button', { name: 'Show key' }));
    expect(api.vaultUnsavedRecoveryKey).toHaveBeenCalledTimes(1);
    expect(shown.result.current).toEqual({ key: null, remind: true });

    // Yes: the key is on screen until confirmed as saved.
    await userEvent.click(screen.getByRole('button', { name: 'Show key' }));
    expect(api.vaultUnsavedRecoveryKey).toHaveBeenCalledTimes(2);
    expect(shown.result.current).toEqual({ key: KEY, remind: false });
  });

  it('is confirmed as saved once, and then not asked about again', async () => {
    const { result } = renderHook(() => usePendingRecoveryKey());
    act(() => setPendingRecoveryKey(KEY));
    render(wrap(<RecoveryKeyScreen recoveryKey={KEY} />));
    await userEvent.click(screen.getByLabelText('I’ve saved my recovery key'));
    await userEvent.click(screen.getByRole('button', { name: 'Continue' }));
    expect(api.vaultRecoveryKeySaved).toHaveBeenCalled();
    expect(result.current).toBeNull();

    api.vaultRecoveryKeyPending.mockResolvedValue(false);
    expect(await checkUnsavedRecoveryKey()).toBe(false);
    expect(api.vaultUnsavedRecoveryKey).not.toHaveBeenCalled();
  });

  it('can wait until the next unlock', async () => {
    const { result } = renderHook(() => useUnsavedRecoveryKeyReminder());
    await act(async () => {
      await checkUnsavedRecoveryKey();
    });
    render(wrap(<UnsavedRecoveryKey />));
    await userEvent.click(screen.getByRole('button', { name: 'Later' }));
    expect(result.current).toBe(false);
    expect(api.vaultUnsavedRecoveryKey).not.toHaveBeenCalled();
    expect(api.vaultRecoveryKeySaved).not.toHaveBeenCalled();
  });

  it('closes the Settings dialog that shows it when the vault locks', async () => {
    queryClient.setQueryData(keys.vaultStatus, status());
    const onDone = vi.fn();
    render(
      wrap(
        <Dialog open>
          <NewRecoveryKeyDialog onDone={onDone} />
        </Dialog>,
      ),
    );
    await userEvent.type(screen.getByLabelText('Master password'), 'master{Enter}');
    expect(await screen.findByTestId('recovery-key')).toBeInTheDocument();
    expect(api.vaultNewRecoveryKey).toHaveBeenCalledWith('master');

    state = 'locked';
    act(() => markLocked());
    await waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(screen.queryByTestId('recovery-key')).not.toBeInTheDocument();
    // Not confirmed: it comes back after the next unlock.
    expect(api.vaultRecoveryKeySaved).not.toHaveBeenCalled();
  });

  it('says that the other devices stop syncing, when there are any', async () => {
    queryClient.setQueryData(keys.vaultStatus, status());
    // Known before the dialog opens, so what it leaves out isn't just late.
    queryClient.setQueryData(nearbyKeys.devices, [device('this', true)]);
    const dialog = wrap(
      <Dialog open>
        <NewRecoveryKeyDialog onDone={vi.fn()} />
      </Dialog>,
    );
    const master = () => screen.getByLabelText('Master password');
    const alone = render(dialog);
    expect(screen.queryByText(/will stop syncing/)).not.toBeInTheDocument();
    expect(master()).not.toHaveAccessibleDescription(/new key/);
    alone.unmount();

    const both = [device('this', true), device('laptop', false)];
    queryClient.setQueryData(nearbyKeys.devices, both);
    api.nearbyDevices.mockResolvedValue(both);
    const { unmount } = render(dialog);
    expect(
      screen.getByText('Your other devices will stop syncing with this computer'),
    ).toBeInTheDocument();
    // Focus starts in the field, and Enter there is enough to go on.
    expect(master()).toHaveAccessibleDescription(/can’t give them the new key/);
    expect(master()).not.toHaveAccessibleDescription(/same file/);
    unmount();

    queryClient.setQueryData(nearbyKeys.vaultCloud, 'iCloudDrive');
    api.nearbyVaultCloud.mockResolvedValue('iCloudDrive');
    render(dialog);
    expect(master()).toHaveAccessibleDescription(
      /this same file in iCloud Drive only need your master password again/,
    );
  });

  it('made in Settings replaces one not yet saved, and is confirmed with Done', async () => {
    queryClient.setQueryData(keys.vaultStatus, status());
    const { result } = renderHook(() => usePendingRecoveryKey());
    act(() => setPendingRecoveryKey(OLD_KEY));
    const onDone = vi.fn();
    render(
      wrap(
        <Dialog open>
          <NewRecoveryKeyDialog onDone={onDone} />
        </Dialog>,
      ),
    );
    await userEvent.type(screen.getByLabelText('Master password'), 'master{Enter}');
    expect(await screen.findByTestId('recovery-key')).toBeInTheDocument();
    expect(result.current).toBeNull();

    await userEvent.click(screen.getByLabelText('I’ve saved my recovery key'));
    await userEvent.click(screen.getByRole('button', { name: 'Done' }));
    expect(api.vaultRecoveryKeySaved).toHaveBeenCalled();
    expect(onDone).toHaveBeenCalled();
  });
});
