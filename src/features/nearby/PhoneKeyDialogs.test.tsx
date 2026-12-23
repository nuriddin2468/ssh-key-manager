import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { keys, queryClient } from '@/api/queries';
import type { HostEntry } from '@/bindings/HostEntry';
import type { HostOption } from '@/bindings/HostOption';
import type { LostPhone } from '@/bindings/LostPhone';
import type { MyDevice } from '@/bindings/MyDevice';
import type { ServerKeys } from '@/bindings/ServerKeys';
import type { ServerKeysAction } from '@/bindings/ServerKeysAction';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { PhoneLostDialog, type PhoneOfMine, PhoneServersDialog } from './PhoneKeyDialogs';
import { PhoneNotices } from './PhoneNotices';
import { nearbyKeys } from './queries';

const api = vi.hoisted(() => ({
  config: vi.fn(),
  vaultServerKeys: vi.fn(),
  vaultStatus: vi.fn(),
  nearbyMarkLost: vi.fn(),
  nearbyDevicesMine: vi.fn(),
  nearbyLostHandled: vi.fn(),
  nearbyLostPhones: vi.fn(),
  nearbyVaultCloud: vi.fn(),
  nearbyKeyOffered: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
const toast = vi.hoisted(() => ({ error: vi.fn() }));
vi.mock('sonner', async (original) => ({ ...(await original<object>()), toast }));

const LINE =
  'ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBG5UkNGj+AKNaf1uJGD3gkKZtbiE8z351Z/68UZ5AivZAs/Ljeyfbcx6ahrRs8lqSAR0hKErjdCcorQ7pg34Vto=';
const PHONE: PhoneOfMine = {
  key: 'cGhvbmU=',
  name: 'Pixel 9',
  sshKey: {
    line: `${LINE} Pixel 9`,
    publicKey: LINE,
    fingerprint: 'SHA256:1AknmnB355dvpFBt6YxCSatzX+YzRyCwMqx8rl1TWUw',
  },
};

function host(alias: string, options: HostOption[] = []): HostEntry {
  return {
    id: 0,
    kind: 'host',
    patterns: [alias],
    criteria: null,
    options,
    hostName: null,
    user: null,
    port: null,
    identityFiles: [],
    proxyJump: options.find((o) => o.key === 'ProxyJump')?.value ?? null,
    isWildcard: false,
    lineStart: 1,
    lineEnd: 1,
  };
}

const HOSTS = [
  host('web-1'),
  host('db', [{ key: 'ProxyJump', value: 'bastion' }]),
  host('build', [{ key: 'ProxyCommand', value: 'ssh -W %h:%p jump' }]),
];

function result(partial: Partial<ServerKeys>): ServerKeys {
  return {
    ok: true,
    changed: true,
    read: true,
    file: { keys: [], invalid: [] },
    output: '',
    prompts: [],
    ...partial,
  };
}

const DENIED = result({
  ok: false,
  changed: false,
  read: false,
  output: 'deploy@db: Permission denied (publickey,password).',
});

/** Touch ID asks, so the dialogs need no password of their own. */
const TOUCH_ID = { state: 'unlocked', device: { kind: 'touchId', confirms: true } };

function other(key: string, name: string, rest: Partial<MyDevice> = {}): MyDevice {
  return {
    key,
    name,
    added: '2026-10-02T08:00:00Z',
    this: false,
    phone: false,
    lastSync: null,
    reachable: false,
    learned: null,
    keyNote: null,
    sshKey: null,
    keyState: null,
    sshKeys: null,
    waits: null,
    auto: null,
    ...rest,
  };
}

function show(ui: React.ReactNode) {
  render(
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>{ui}</TooltipProvider>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  queryClient.clear();
  api.config.mockResolvedValue({ path: '', exists: true, view: { hosts: HOSTS }, usage: [] });
  api.vaultStatus.mockResolvedValue(TOUCH_ID);
  api.nearbyLostHandled.mockResolvedValue(undefined);
  api.nearbyVaultCloud.mockResolvedValue(null);
  api.nearbyDevicesMine.mockResolvedValue(undefined);
  api.nearbyKeyOffered.mockResolvedValue(undefined);
  queryClient.setQueryData(keys.vaultStatus, TOUCH_ID);
});

describe('PhoneServersDialog', () => {
  it('changes nothing until "Add", then adds the key to the ticked servers', async () => {
    const user = userEvent.setup();
    api.vaultServerKeys.mockImplementation(async (alias: string) =>
      result({ changed: alias === 'web-1' }),
    );
    const onFinished = vi.fn();
    show(
      <PhoneServersDialog phone={PHONE} change="add" onClose={vi.fn()} onFinished={onFinished} />,
    );
    const dialog = await screen.findByRole('dialog', { name: 'Put Pixel 9’s key on your servers' });
    expect(within(dialog).getByText(PHONE.sshKey?.fingerprint ?? '')).toBeInTheDocument();
    // The phone can connect to the first two; not to one through ProxyCommand.
    await waitFor(() =>
      expect(within(dialog).getByRole('checkbox', { name: 'web-1' })).toBeChecked(),
    );
    expect(within(dialog).getByRole('checkbox', { name: 'db' })).toBeChecked();
    const build = within(dialog).getByRole('checkbox', { name: 'build' });
    expect(build).not.toBeChecked();
    expect(within(dialog).getByText('The phone can’t connect: ProxyCommand')).toBeInTheDocument();
    expect(api.vaultServerKeys).not.toHaveBeenCalled();

    await user.click(within(dialog).getByRole('checkbox', { name: 'db' }));
    await user.click(within(dialog).getByRole('button', { name: 'Add to 1 server' }));
    await within(dialog).findByText('Key added');
    expect(api.vaultServerKeys).toHaveBeenCalledTimes(1);
    // The phone and the key shown: the backend reads the line from its record.
    expect(api.vaultServerKeys).toHaveBeenCalledWith('web-1', {
      type: 'addPhoneKey',
      device: PHONE.key,
      fingerprint: PHONE.sshKey?.fingerprint ?? '',
      compared: false,
    } satisfies ServerKeysAction);
    expect(onFinished).toHaveBeenCalled();
  });

  it('a key other than the one seen before goes on only once compared with the phone', async () => {
    const user = userEvent.setup();
    api.vaultServerKeys.mockImplementation(async (alias: string) => {
      if (alias === 'db') throw { code: 'conflict', message: "the phone's key changed" };
      return result({ changed: true });
    });
    show(
      <PhoneServersDialog
        phone={{ ...PHONE, keyState: 'changed' }}
        change="add"
        onClose={vi.fn()}
      />,
    );
    const dialog = await screen.findByRole('dialog', { name: 'Put Pixel 9’s key on your servers' });
    expect(
      within(dialog).getByText(/This isn’t the key this computer saw for Pixel 9 before/),
    ).toBeInTheDocument();
    const add = await within(dialog).findByRole('button', { name: 'Add to 2 servers' });
    expect(add).toBeDisabled();

    await user.click(
      within(dialog).getByRole('checkbox', {
        name: 'Pixel 9 shows this fingerprint under “This phone’s key”',
      }),
    );
    await user.click(add);
    await within(dialog).findByText('Key added');
    expect(api.vaultServerKeys).toHaveBeenCalledWith('web-1', {
      type: 'addPhoneKey',
      device: PHONE.key,
      fingerprint: PHONE.sshKey?.fingerprint ?? '',
      compared: true,
    } satisfies ServerKeysAction);
    // The record changed meanwhile: nothing went on there.
    expect(
      await within(dialog).findByText(/the phone’s key changed while this was open/),
    ).toBeInTheDocument();
  });

  it('takes a lost phone’s key off only where this computer gets in by its own key', async () => {
    const user = userEvent.setup();
    api.vaultServerKeys.mockImplementation(async (alias: string) =>
      alias === 'db' ? DENIED : result({ changed: false }),
    );
    const onFinished = vi.fn();
    show(
      <PhoneServersDialog
        phone={PHONE}
        change="remove"
        onClose={vi.fn()}
        onFinished={onFinished}
      />,
    );
    const dialog = await screen.findByRole('dialog', {
      name: 'Take Pixel 9’s key off your servers',
    });
    await user.click(await within(dialog).findByRole('button', { name: 'Remove from 2 servers' }));
    await within(dialog).findByText('The key wasn’t there');
    expect(
      await within(dialog).findByText(/this computer doesn’t sign in here with a key of its own/),
    ).toBeInTheDocument();
    expect(api.vaultServerKeys).toHaveBeenCalledWith(
      'db',
      { type: 'remove', publicKey: LINE } satisfies ServerKeysAction,
      true,
    );
    expect(onFinished).not.toHaveBeenCalled();
    expect(within(dialog).getByText('1 of 2 done')).toBeInTheDocument();

    // Once this computer gets in there, trying again finishes it.
    api.vaultServerKeys.mockResolvedValue(result({ changed: true }));
    await user.click(within(dialog).getByRole('button', { name: 'Try 1 again' }));
    await within(dialog).findByText('Key removed');
    expect(onFinished).toHaveBeenCalled();
  });
});

describe('PhoneLostDialog', () => {
  it('marks the phone lost, takes its key off servers, and says what else to do', async () => {
    const user = userEvent.setup();
    // A sync brought another key just before: that one comes off.
    const synced = { ...PHONE.sshKey, publicKey: 'ssh-ed25519 AAAANEW' } as typeof PHONE.sshKey;
    api.nearbyMarkLost.mockResolvedValue({
      key: PHONE.key,
      name: PHONE.name,
      sshKey: synced,
      lost: '2026-12-02T10:00:00Z',
    });
    api.vaultServerKeys.mockImplementation(async (alias: string) =>
      alias === 'db' ? DENIED : result({ changed: true }),
    );
    show(<PhoneLostDialog phone={PHONE} others={[]} onClose={vi.fn()} />);
    const dialog = await screen.findByRole('dialog', { name: 'Mark Pixel 9 as lost?' });
    const confirm = await within(dialog).findByRole('button', {
      name: 'Mark as lost and remove its key from 2 servers',
    });
    expect(api.nearbyMarkLost).not.toHaveBeenCalled();
    await user.click(confirm);

    await screen.findByRole('dialog', { name: 'Pixel 9 is marked lost' });
    expect(api.nearbyMarkLost).toHaveBeenCalledWith(PHONE.key, [], null);
    // Nothing a sync brought: nothing to ask about.
    expect(api.nearbyDevicesMine).not.toHaveBeenCalled();
    await screen.findByText('Key removed');
    await screen.findByText(/doesn’t sign in here with a key of its own/);
    expect(api.vaultServerKeys).toHaveBeenCalledWith(
      'web-1',
      { type: 'remove', publicKey: 'ssh-ed25519 AAAANEW' },
      true,
    );
    // A host is left: the notice stays for this computer to come back to.
    expect(api.nearbyLostHandled).not.toHaveBeenCalled();
    expect(screen.getByText(/Change them, the ones that matter most first/)).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Create a new recovery key' }));
    expect(
      await screen.findByRole('dialog', { name: 'Create a new recovery key' }),
    ).toBeInTheDocument();
  });

  it('a phone with no key is only marked lost, and dealt with here', async () => {
    const user = userEvent.setup();
    api.nearbyMarkLost.mockResolvedValue({ ...PHONE, sshKey: null, lost: '2026-12-02T10:00:00Z' });
    show(<PhoneLostDialog phone={{ ...PHONE, sshKey: null }} others={[]} onClose={vi.fn()} />);
    const dialog = await screen.findByRole('dialog', { name: 'Mark Pixel 9 as lost?' });
    expect(
      within(dialog).getByText('Pixel 9 has no SSH key yet, so there’s none to take off servers.'),
    ).toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Mark as lost' }));
    await screen.findByRole('dialog', { name: 'Pixel 9 is marked lost' });
    await waitFor(() =>
      expect(api.nearbyLostHandled).toHaveBeenCalledWith(PHONE.key, '2026-12-02T10:00:00Z'),
    );
    expect(api.vaultServerKeys).not.toHaveBeenCalled();
  });
});

describe('PhoneLostDialog, the other devices', () => {
  const loss = { ...PHONE, sshKey: null, lost: '2026-12-22T10:00:00Z' };
  const learned = { from: 'iMac', at: '2026-12-01T08:00:00Z', throughLost: false, mine: false };
  const phone = { ...PHONE, sshKey: null };

  it('lists those syncs brought, and marks one the user doesn’t know lost too', async () => {
    const user = userEvent.setup();
    api.nearbyMarkLost.mockResolvedValue(loss);
    show(
      <PhoneLostDialog
        phone={phone}
        others={[
          other('aW1hYw==', 'iMac', { keyNote: 'behind' }),
          // It has the new key: it heard.
          other('YWly', 'MacBook Air', { learned }),
          other('eA==', 'Pixel 7', { phone: true, learned }),
          // The user said so before.
          other('bWluaQ==', 'Mac mini', { learned: { ...learned, mine: true } }),
        ]}
        onClose={vi.fn()}
      />,
    );
    const group = within(await screen.findByRole('group', { name: 'Are these devices yours?' }));
    expect(group.getAllByRole('checkbox')).toHaveLength(2);
    expect(group.getByText('Computer · added through iMac on Dec 1, 2026')).toBeInTheDocument();
    await user.click(group.getByRole('checkbox', { name: /Pixel 7/ }));
    await user.click(screen.getByRole('button', { name: 'Mark as lost' }));

    await screen.findByRole('dialog', { name: 'Pixel 9 is marked lost' });
    expect(api.nearbyMarkLost).toHaveBeenCalledWith(PHONE.key, ['eA=='], null);
    expect(api.nearbyDevicesMine).toHaveBeenCalledWith(['YWly']);
    expect(screen.getByText('Now sync with your other devices: iMac.')).toBeInTheDocument();
  });

  it('names all the others when the vault is in a cloud folder: it gets no new key', async () => {
    const user = userEvent.setup();
    api.nearbyVaultCloud.mockResolvedValue('iCloudDrive');
    api.nearbyMarkLost.mockResolvedValue(loss);
    show(
      <PhoneLostDialog
        phone={phone}
        others={[other('aW1hYw==', 'iMac'), other('bWluaQ==', 'Mac mini')]}
        onClose={vi.fn()}
      />,
    );
    await user.click(await screen.findByRole('button', { name: 'Mark as lost' }));
    expect(
      await screen.findByText('Now sync with your other devices: iMac, Mac mini.'),
    ).toBeInTheDocument();
  });

  it('takes the master password where the system doesn’t ask', async () => {
    const user = userEvent.setup();
    const status = { state: 'unlocked', device: { kind: 'systemPassword', confirms: false } };
    api.vaultStatus.mockResolvedValue(status);
    queryClient.setQueryData(keys.vaultStatus, status);
    api.nearbyMarkLost.mockRejectedValueOnce({ code: 'wrong_passphrase', message: '' });
    show(<PhoneLostDialog phone={phone} others={[]} onClose={vi.fn()} />);
    const confirm = await screen.findByRole('button', { name: 'Mark as lost' });
    expect(confirm).toBeDisabled();
    await user.type(screen.getByLabelText('Master password'), 'mine{Enter}');
    expect(await screen.findByText('That’s not the master password.')).toBeInTheDocument();
    expect(api.nearbyMarkLost).toHaveBeenCalledWith(PHONE.key, [], 'mine');
    expect(toast.error).not.toHaveBeenCalled();
    expect(screen.getByRole('dialog', { name: 'Mark Pixel 9 as lost?' })).toBeInTheDocument();
  });

  it('offers the master password once Touch ID said no', async () => {
    const user = userEvent.setup();
    api.nearbyMarkLost.mockRejectedValueOnce({ code: 'cancelled', message: '' });
    api.nearbyMarkLost.mockResolvedValueOnce(loss);
    show(<PhoneLostDialog phone={phone} others={[]} onClose={vi.fn()} />);
    await user.click(await screen.findByRole('button', { name: 'Mark as lost' }));
    const field = await screen.findByLabelText('Or confirm with the master password');
    await user.type(field, 'mine');
    await user.click(screen.getByRole('button', { name: 'Mark as lost' }));
    await screen.findByRole('dialog', { name: 'Pixel 9 is marked lost' });
    expect(api.nearbyMarkLost).toHaveBeenLastCalledWith(PHONE.key, [], 'mine');
  });
});

describe('PhoneNotices', () => {
  it('offers a new phone key, and a lost phone’s key to take off', async () => {
    const user = userEvent.setup();
    const lost: LostPhone = {
      key: 'bG9zdA==',
      name: 'Galaxy S21',
      lost: '2026-11-28T19:40:00Z',
      sshKey: PHONE.sshKey,
    };
    api.nearbyLostPhones.mockResolvedValue([lost]);
    const onOffer = vi.fn();
    const onNotNow = vi.fn();
    show(
      <PhoneNotices
        phones={[PHONE, { ...PHONE, key: 'Y2hhbmdlZA==', name: 'Galaxy A56', keyState: 'changed' }]}
        onOffer={onOffer}
        onNotNow={onNotNow}
      />,
    );

    const changed = {
      ...PHONE,
      key: 'Y2hhbmdlZA==',
      name: 'Galaxy A56',
      keyState: 'changed' as const,
    };
    const offer = await screen.findByRole('region', { name: 'Pixel 9 has its own SSH key' });
    const toCompare = screen.getByRole('region', { name: 'Galaxy A56’s key changed' });
    await user.click(within(toCompare).getByRole('button', { name: 'Compare…' }));
    expect(onOffer).toHaveBeenCalledWith(changed);
    await user.click(within(offer).getByRole('button', { name: 'Put its key on servers…' }));
    expect(onOffer).toHaveBeenCalledWith(PHONE);
    await user.click(within(offer).getByRole('button', { name: 'Not now' }));
    expect(onNotNow).toHaveBeenCalledWith(PHONE);

    const gone = await screen.findByRole('region', { name: 'Galaxy S21 was marked lost' });
    await user.click(within(gone).getByRole('button', { name: 'Skip' }));
    // By the loss, so the same phone lost again later shows again.
    expect(api.nearbyLostHandled).toHaveBeenCalledWith('bG9zdA==', '2026-11-28T19:40:00Z');
    await user.click(within(gone).getByRole('button', { name: 'Remove its key…' }));
    expect(
      await screen.findByRole('dialog', { name: 'Take Galaxy S21’s key off your servers' }),
    ).toBeInTheDocument();
    expect(queryClient.getQueryState(nearbyKeys.lost)).toBeDefined();
  });
});
