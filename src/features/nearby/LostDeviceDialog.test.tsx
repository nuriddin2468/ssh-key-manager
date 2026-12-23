import { QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { keys, queryClient } from '@/api/queries';
import { RouterProvider, useRouter } from '@/app/router';
import type { AuthorizedKey } from '@/bindings/AuthorizedKey';
import type { HostEntry } from '@/bindings/HostEntry';
import type { KeysTakenOff } from '@/bindings/KeysTakenOff';
import type { KeysToTakeOff } from '@/bindings/KeysToTakeOff';
import type { KeyView } from '@/bindings/KeyView';
import type { LostKey } from '@/bindings/LostKey';
import type { LostKeys } from '@/bindings/LostKeys';
import type { MyDevice } from '@/bindings/MyDevice';
import type { ServerKeys } from '@/bindings/ServerKeys';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { LostDeviceDialog } from './LostDeviceDialog';
import { type DeviceToLose, openLostDevice } from './lostDevice';

const api = vi.hoisted(() => ({
  config: vi.fn(),
  listKeys: vi.fn(),
  agentStatus: vi.fn(),
  findKnownHosts: vi.fn(),
  vaultStatus: vi.fn(),
  vaultServerKeys: vi.fn(),
  nearbyDevices: vi.fn(),
  nearbyContacts: vi.fn(),
  nearbyVaultCloud: vi.fn(),
  nearbyVaultFolder: vi.fn(),
  nearbyLostKeys: vi.fn(),
  nearbyLostKeyFound: vi.fn(),
  nearbyMarkLost: vi.fn(),
  nearbyDevicesMine: vi.fn(),
  nearbyTakeKeysOff: vi.fn(),
  nearbyLostHandled: vi.fn(),
  nearbyLostDevices: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
const toast = vi.hoisted(() => ({ error: vi.fn(), success: vi.fn() }));
vi.mock('sonner', async (original) => ({ ...(await original<object>()), toast }));
const dialogs = vi.hoisted(() => ({ rotateKey: vi.fn(), unlockVault: vi.fn() }));
vi.mock('@/app/dialogs', () => ({ useDialogs: () => dialogs }));

const AIR: DeviceToLose = { key: 'YWly', name: 'MacBook Air', phone: false, lost: null };
const PHONE: DeviceToLose = { key: 'cGhvbmU=', name: 'Pixel 9', phone: true, lost: null };
const LOST = '2026-12-23T10:00:00Z';

function key(name: string, rest: Partial<LostKey> = {}): LostKey {
  return {
    publicKey: `ssh-ed25519 AAAA${name}`,
    fingerprint: `SHA256:${name}`,
    name,
    agent: false,
    hardware: false,
    here: false,
    also: [],
    maybe: [],
    ...rest,
  };
}

const told = (list: LostKey[], rest: Partial<LostKeys> = {}): LostKeys => ({
  keys: list,
  told: true,
  more: false,
  untold: [],
  ...rest,
});

function host(alias: string, hostName: string | null = null): HostEntry {
  return {
    id: 0,
    kind: 'host',
    patterns: [alias],
    criteria: null,
    options: hostName ? [{ key: 'HostName', value: hostName }] : [],
    hostName,
    user: null,
    port: null,
    identityFiles: [],
    proxyJump: null,
    isWildcard: false,
    lineStart: 1,
    lineEnd: 1,
  };
}

function other(deviceKey: string, name: string, rest: Partial<MyDevice> = {}): MyDevice {
  return {
    key: deviceKey,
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

const server = (partial: Partial<ServerKeys> = {}): ServerKeys => ({
  ok: true,
  changed: true,
  read: true,
  file: { keys: [], invalid: [] },
  output: '',
  prompts: [],
  ...partial,
});
const took = (alias: string, partial: Partial<KeysTakenOff> = {}): KeysTakenOff => ({
  by: 'other',
  host: alias,
  key: null,
  left: false,
  server: server(),
  ...partial,
});
const DENIED = server({
  ok: false,
  changed: false,
  read: false,
  output: 'deploy@db: Permission denied (publickey,password).',
});

function Route() {
  return <output aria-label="route">{JSON.stringify(useRouter().route)}</output>;
}

/** Touch ID asks, so the dialogs need no password of their own. */
const TOUCH_ID = { state: 'unlocked', device: { kind: 'touchId', confirms: true } };

function unlockedBy(status: object) {
  api.vaultStatus.mockResolvedValue(status);
  queryClient.setQueryData(keys.vaultStatus, status);
}

function show(device: DeviceToLose) {
  openLostDevice(device);
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider>
        <TooltipProvider>
          <LostDeviceDialog />
          <Route />
        </TooltipProvider>
      </RouterProvider>
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

const askDialog = (name: string) => screen.findByRole('dialog', { name: `Mark ${name} as lost?` });
const lostDialog = (name: string) =>
  screen.findByRole('dialog', { name: `${name} is marked lost` });

beforeEach(() => {
  vi.clearAllMocks();
  queryClient.clear();
  openLostDevice(null);
  api.config.mockResolvedValue({
    path: '',
    exists: true,
    view: { hosts: [host('web-1'), host('db')] },
    usage: [],
  });
  api.listKeys.mockResolvedValue({ keys: [] });
  api.agentStatus.mockResolvedValue({ identities: [] });
  api.findKnownHosts.mockResolvedValue([]);
  api.nearbyDevices.mockResolvedValue([other('dGhpcw==', 'macbook', { this: true })]);
  api.nearbyContacts.mockResolvedValue([]);
  api.nearbyLostDevices.mockResolvedValue([]);
  api.nearbyVaultCloud.mockResolvedValue(null);
  api.nearbyVaultFolder.mockResolvedValue('own');
  api.nearbyLostKeys.mockResolvedValue(told([key('id_ed25519')]));
  api.nearbyMarkLost.mockImplementation(async (lost: string) =>
    lost === AIR.key ? { ...AIR, lost: LOST } : { ...PHONE, lost: LOST },
  );
  api.nearbyDevicesMine.mockResolvedValue(undefined);
  api.nearbyLostHandled.mockResolvedValue(undefined);
  api.nearbyTakeKeysOff.mockImplementation(async (alias: string) => took(alias));
  unlockedBy(TOUCH_ID);
});

describe('LostDeviceDialog', () => {
  it('marks a computer lost, then takes its key off the ticked servers, and is done', async () => {
    const user = show(AIR);
    const dialog = await askDialog('MacBook Air');
    const mark = await within(dialog).findByRole('button', {
      name: 'Mark as lost and remove its keys from 2 servers',
    });
    // A key only the lost computer had is ticked; the heading has the focus.
    expect(within(dialog).getByRole('checkbox', { name: 'id_ed25519' })).toBeChecked();
    expect(within(dialog).getByText('Mark MacBook Air as lost?')).toHaveFocus();
    expect(api.nearbyMarkLost).not.toHaveBeenCalled();
    expect(api.nearbyTakeKeysOff).not.toHaveBeenCalled();

    await user.click(within(dialog).getByRole('checkbox', { name: 'db' }));
    expect(mark).toHaveAccessibleName('Mark as lost and remove its keys from 1 server');
    await user.click(mark);

    const done = await lostDialog('MacBook Air');
    expect(api.nearbyMarkLost).toHaveBeenCalledWith(AIR.key, [], false, null);
    // Nothing a sync brought: nothing to say about it.
    expect(api.nearbyDevicesMine).not.toHaveBeenCalled();
    await within(done).findByText('Removed');
    expect(api.nearbyTakeKeysOff).toHaveBeenCalledTimes(1);
    expect(api.nearbyTakeKeysOff).toHaveBeenCalledWith('web-1', [], {
      device: AIR.key,
      fingerprints: ['SHA256:id_ed25519'],
      sure: [],
    } satisfies KeysToTakeOff);
    expect(within(done).getByText('1 of 1 done')).toBeInTheDocument();

    expect(api.nearbyLostHandled).not.toHaveBeenCalled();
    await user.click(within(done).getByRole('button', { name: 'Done' }));
    expect(api.nearbyLostHandled).toHaveBeenCalledWith(AIR.key, LOST);
    await waitFor(() => expect(done).not.toBeInTheDocument());
  });

  it('takes nothing off a server when it wasn’t marked', async () => {
    api.nearbyMarkLost.mockRejectedValue({ code: 'busy', message: '' });
    const user = show(AIR);
    await user.click(await screen.findByRole('button', { name: /^Mark as lost/ }));
    await waitFor(() => expect(toast.error).toHaveBeenCalled());
    expect(api.nearbyTakeKeysOff).not.toHaveBeenCalled();
    expect(await askDialog('MacBook Air')).toBeInTheDocument();
  });

  it('says where a key stayed and why, keeps the notice, and tries those again', async () => {
    api.config.mockResolvedValue({
      path: '',
      exists: true,
      view: {
        hosts: [
          host('web-1', '10.0.0.1'),
          host('web-root', '10.0.0.1'),
          host('db'),
          host('nas'),
          host('old'),
        ],
      },
      usage: [],
    });
    api.nearbyTakeKeysOff.mockImplementation(async (alias: string) => {
      if (alias === 'web-1') {
        return took('web-root', { by: 'lostKey', key: 'SHA256:id_ed25519' });
      }
      if (alias === 'web-root') return took(alias, { server: server({ changed: false }) });
      if (alias === 'db') return took(alias, { server: DENIED });
      if (alias === 'nas') return took(alias, { by: 'unknown' });
      throw { code: 'conflict', message: 'another computer has that key' };
    });
    const user = show({ ...AIR, lost: LOST });
    await user.click(await screen.findByRole('button', { name: 'Remove from 5 servers' }));
    // Both names of one account are looked at, whichever of them is ticked.
    expect(api.nearbyTakeKeysOff).toHaveBeenCalledWith('web-1', ['web-root'], expect.anything());
    const dialog = await lostDialog('MacBook Air');
    await within(dialog).findByText(/signs in to web-root with id_ed25519 itself/);
    // The button that had the focus is gone; it goes to the list of servers.
    expect(within(dialog).getByRole('region', { name: 'Servers' })).toHaveFocus();
    await within(dialog).findByText('Its keys weren’t there');
    await within(dialog).findByText(/this computer has no key of its own there/);
    await within(dialog).findByText(/isn’t clear which key let this computer in to nas/);
    await within(dialog).findByText(/another of your devices may need this key/);
    expect(within(dialog).getByText('1 of 5 done')).toBeInTheDocument();

    api.nearbyTakeKeysOff.mockClear();
    api.nearbyTakeKeysOff.mockImplementation(async (alias: string) => took(alias));
    await user.click(within(dialog).getByRole('button', { name: 'Try 4 again' }));
    expect(await within(dialog).findByText('5 of 5 done')).toBeInTheDocument();
    expect(api.nearbyTakeKeysOff).toHaveBeenCalledTimes(4);
    expect(within(dialog).queryByRole('button', { name: 'Later' })).not.toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Done' })).toBeInTheDocument();
  });

  it('asks again about a computer that turned out to need the key', async () => {
    api.nearbyTakeKeysOff.mockRejectedValue({ code: 'conflict', message: '' });
    const user = show({ ...AIR, lost: LOST });
    const remove = await screen.findByRole('button', { name: 'Remove from 2 servers' });
    api.nearbyLostKeys.mockResolvedValue(
      told([key('id_ed25519')], { untold: [{ key: 'bWluaQ==', name: 'Mac mini' }] }),
    );
    await user.click(remove);
    // Trying again as it is would only fail again.
    const mini = await screen.findByRole('checkbox', { name: 'Mac mini uses other keys' });
    expect(screen.queryByRole('button', { name: /^Try/ })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Done' })).not.toBeInTheDocument();
    await user.click(mini);
    api.nearbyTakeKeysOff.mockImplementation(async (alias: string) => took(alias));
    await user.click(screen.getByRole('button', { name: 'Try 2 again' }));
    expect(await screen.findByText('2 of 2 done')).toBeInTheDocument();
    expect(api.nearbyTakeKeysOff).toHaveBeenLastCalledWith(
      'db',
      [],
      expect.objectContaining({ sure: ['bWluaQ=='] }),
    );
  });

  it('lets a key that is in the way be unticked, and says why another one stays', async () => {
    api.nearbyLostKeys.mockResolvedValue(told([key('work'), key('ci'), key('old')]));
    api.nearbyTakeKeysOff.mockImplementation(async (alias: string) =>
      took(alias, { by: 'lostKey', key: 'SHA256:work' }),
    );
    const user = show({ ...AIR, lost: LOST });
    const remove = await screen.findByRole('button', { name: 'Remove from 2 servers' });
    // Another computer told meanwhile that it has one of them.
    api.nearbyLostKeys.mockResolvedValue(
      told([key('work'), key('ci', { also: ['iMac'] }), key('old')]),
    );
    await user.click(remove);
    expect(await screen.findAllByText(/with work itself/)).toHaveLength(2);
    expect(await screen.findByText('Also on iMac: replace it there first.')).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: 'work' }));
    api.nearbyTakeKeysOff.mockClear();
    api.nearbyTakeKeysOff.mockImplementation(async (alias: string) => took(alias));
    await user.click(screen.getByRole('button', { name: 'Try 2 again' }));
    expect(await screen.findByText('2 of 2 done')).toBeInTheDocument();
    expect(api.nearbyTakeKeysOff).toHaveBeenCalledWith(
      'db',
      [],
      expect.objectContaining({ fingerprints: ['SHA256:old'] }),
    );
    // What came off has no box any more; what was left on can go still.
    expect(screen.queryByRole('checkbox', { name: 'old' })).not.toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'work' })).not.toBeChecked();
  });

  it('isn’t done with a key that stayed on a server once another is ticked', async () => {
    api.nearbyLostKeys.mockResolvedValue(told([key('work'), key('agent', { agent: true })]));
    api.nearbyTakeKeysOff.mockImplementation(async (alias: string) =>
      took(alias, alias === 'db' ? { left: true } : {}),
    );
    const user = show({ ...AIR, lost: LOST });
    await user.click(await screen.findByRole('button', { name: 'Remove from 2 servers' }));
    expect(await screen.findByText(/still in authorized_keys/)).toBeInTheDocument();
    await user.click(screen.getByRole('checkbox', { name: 'work' }));
    await user.click(screen.getByRole('checkbox', { name: 'agent' }));
    for (const alias of ['web-1', 'db']) {
      await user.click(screen.getByRole('checkbox', { name: alias }));
    }
    expect(screen.getByRole('checkbox', { name: 'work' })).not.toBeChecked();
    expect(screen.queryByRole('button', { name: 'Done' })).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Later' })).toBeInTheDocument();
  });

  it('keeps a server that failed in view when the next run leaves it out', async () => {
    api.nearbyLostKeys.mockResolvedValue(told([key('work'), key('agent', { agent: true })]));
    api.nearbyTakeKeysOff.mockImplementation(async (alias: string) =>
      took(alias, alias === 'db' ? { left: true } : {}),
    );
    const user = show({ ...AIR, lost: LOST });
    await user.click(await screen.findByRole('button', { name: 'Remove from 2 servers' }));
    await screen.findByText(/still in authorized_keys/);
    await user.click(screen.getByRole('checkbox', { name: 'agent' }));
    await user.click(screen.getByRole('checkbox', { name: 'db' }));
    await user.click(screen.getByRole('button', { name: 'Remove from 1 server' }));
    await screen.findByText('1 of 2 done');
    expect(screen.getByText(/still in authorized_keys/)).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'work' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Done' })).not.toBeInTheDocument();
  });

  it('leaves a key that another device may have to the user', async () => {
    api.nearbyLostKeys.mockResolvedValue(
      told([key('work', { maybe: [{ key: 'cGl4ZWw=', name: 'Pixel 7' }] })]),
    );
    const user = show({ ...AIR, lost: LOST });
    await screen.findByText('May also be on Pixel 7. If so, replace it there first.');
    const box = screen.getByRole('checkbox', { name: 'work' });
    expect(box).not.toBeChecked();
    expect(screen.queryByRole('button', { name: /^Remove/ })).not.toBeInTheDocument();
    await user.click(box);
    await user.click(screen.getByRole('button', { name: 'Remove from 2 servers' }));
    await screen.findByText('2 of 2 done');
    expect(api.nearbyTakeKeysOff).toHaveBeenLastCalledWith(
      'db',
      [],
      expect.objectContaining({ sure: ['cGl4ZWw='] }),
    );
  });

  it('says so of a removed device that kept no name', async () => {
    api.nearbyLostKeys.mockResolvedValue(
      told([key('work', { maybe: [{ key: 'b2xk', name: '' }] })]),
    );
    show({ ...AIR, lost: LOST });
    await screen.findByText('May also be on a device you removed. If so, replace it there first.');
  });

  it('lists all the keys a lost phone ever had', async () => {
    api.nearbyLostKeys.mockResolvedValue(
      told([key('new', { name: null }), key('before', { name: null })], { more: true }),
    );
    show({ ...PHONE, lost: LOST });
    const dialog = await lostDialog('Pixel 9');
    await within(dialog).findByText('SHA256:before');
    expect(within(dialog).getAllByRole('checkbox', { name: 'ED25519 key' })).toHaveLength(2);
    expect(within(dialog).getByText('It may have had other keys too.')).toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Find a key…' })).toBeInTheDocument();
  });

  it('says that the keys can’t be read, and isn’t done until they are', async () => {
    api.nearbyLostKeys.mockRejectedValue({ code: 'io', message: 'disk error' });
    const user = show({ ...AIR, lost: LOST });
    const dialog = await lostDialog('MacBook Air');
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument();
    expect(within(dialog).queryByText(/never said which SSH keys/)).not.toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'Done' })).not.toBeInTheDocument();
    expect(within(dialog).getByRole('button', { name: 'Later' })).toBeInTheDocument();

    api.nearbyLostKeys.mockResolvedValue(told([key('id_ed25519')]));
    await user.click(within(dialog).getByRole('button', { name: 'Try again' }));
    await within(dialog).findByRole('button', { name: 'Remove from 2 servers' });
    expect(within(dialog).queryByRole('alert')).not.toBeInTheDocument();
  });

  it('says that the servers can’t be read, not that there are none', async () => {
    api.config.mockRejectedValue({ code: 'io', message: 'disk error' });
    show({ ...AIR, lost: LOST });
    const dialog = await lostDialog('MacBook Air');
    expect(await within(dialog).findByRole('alert')).toBeInTheDocument();
    expect(within(dialog).getByRole('checkbox', { name: 'id_ed25519' })).toBeChecked();
    expect(within(dialog).queryByText(/has no servers/)).not.toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'Done' })).not.toBeInTheDocument();
  });

  it('leaves a key another computer has, and offers to replace this computer’s', async () => {
    const file = {
      name: 'deploy',
      privatePath: '/home/dev/.ssh/deploy',
      publicKey: 'ssh-ed25519 AAAAdeploy',
      fingerprint: 'SHA256:deploy',
      format: 'openssh',
    } as unknown as KeyView;
    api.listKeys.mockResolvedValue({ keys: [file] });
    api.nearbyLostKeys.mockResolvedValue(
      told([
        key('deploy', { here: true }),
        key('ci', { also: ['iMac', 'Desktop'] }),
        key('agent', { name: null, agent: true }),
        key('token', { hardware: true }),
      ]),
    );
    const user = show(AIR);
    const dialog = await askDialog('MacBook Air');
    await within(dialog).findByText('Also on this computer, so it stays for now.');
    expect(
      within(dialog).getByText('Also on iMac and Desktop, so it stays for now.'),
    ).toBeInTheDocument();
    // No box for those two; the others may be on more computers, so not ticked.
    const boxes = within(dialog).getAllByRole('checkbox');
    expect(boxes).toHaveLength(2);
    for (const box of boxes) expect(box).not.toBeChecked();
    expect(within(dialog).queryByRole('button', { name: 'Replace…' })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Mark as lost' }));

    const marked = await lostDialog('MacBook Air');
    expect(api.nearbyTakeKeysOff).not.toHaveBeenCalled();
    await user.click(within(marked).getByRole('button', { name: 'Replace…' }));
    expect(dialogs.rotateKey).toHaveBeenCalledWith(file);
    // Two keys are left to replace: this computer isn't done.
    expect(within(marked).queryByRole('button', { name: 'Done' })).not.toBeInTheDocument();
    await user.click(within(marked).getByRole('button', { name: 'Later' }));
    expect(api.nearbyLostHandled).not.toHaveBeenCalled();
  });

  it('takes no key off while a computer that may use it hasn’t been answered for', async () => {
    api.nearbyLostKeys.mockResolvedValue(
      told([key('id_ed25519')], { untold: [{ key: 'bWluaQ==', name: 'Mac mini' }] }),
    );
    const user = show(AIR);
    const dialog = await askDialog('MacBook Air');
    const group = await within(dialog).findByRole('group', {
      name: 'Do these computers use other keys?',
    });
    const mini = within(group).getByRole('checkbox', { name: 'Mac mini uses other keys' });
    expect(mini).not.toBeChecked();
    expect(within(dialog).queryByRole('checkbox', { name: 'web-1' })).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Mark as lost' }));

    const marked = await lostDialog('MacBook Air');
    expect(api.nearbyTakeKeysOff).not.toHaveBeenCalled();
    await user.click(within(marked).getByRole('checkbox', { name: 'Mac mini uses other keys' }));
    await user.click(within(marked).getByRole('button', { name: 'Remove from 2 servers' }));
    await within(marked).findByText('2 of 2 done');
    expect(api.nearbyTakeKeysOff).toHaveBeenLastCalledWith('db', [], {
      device: AIR.key,
      fingerprints: ['SHA256:id_ed25519'],
      sure: ['bWluaQ=='],
    } satisfies KeysToTakeOff);
  });

  it('a phone: its one key, by the same rules', async () => {
    api.nearbyLostKeys.mockResolvedValue(told([key('phone', { name: null })]));
    const user = show(PHONE);
    const dialog = await askDialog('Pixel 9');
    expect(await within(dialog).findByText('SHA256:phone')).toBeInTheDocument();
    await user.click(
      within(dialog).getByRole('button', {
        name: 'Mark as lost and remove its keys from 2 servers',
      }),
    );
    const marked = await lostDialog('Pixel 9');
    await within(marked).findByText('2 of 2 done');
    // A phone has no SSH key on git services, nor browser sessions of the user's.
    expect(within(marked).queryByText(/git service/)).not.toBeInTheDocument();
    expect(within(marked).queryByText(/browser sessions/)).not.toBeInTheDocument();
  });

  it('a phone whose key a computer has too: it stays, with why', async () => {
    api.nearbyLostKeys.mockResolvedValue(told([key('phone', { name: null, also: ['iMac'] })]));
    show({ ...PHONE, lost: LOST });
    const dialog = await lostDialog('Pixel 9');
    await within(dialog).findByText('Also on iMac: replace it there first.');
    expect(within(dialog).getByText('ED25519 key')).toBeInTheDocument();
    expect(within(dialog).queryByRole('checkbox')).not.toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: /^Remove/ })).not.toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'Done' })).not.toBeInTheDocument();
  });

  it('a device without a key is only marked', async () => {
    api.nearbyLostKeys.mockResolvedValue(told([]));
    const user = show(PHONE);
    const dialog = await askDialog('Pixel 9');
    await within(dialog).findByText('Pixel 9 has no SSH key, so there’s none to take off servers.');
    await user.click(within(dialog).getByRole('button', { name: 'Mark as lost' }));
    const marked = await lostDialog('Pixel 9');
    await user.click(within(marked).getByRole('button', { name: 'Done' }));
    expect(api.nearbyTakeKeysOff).not.toHaveBeenCalled();
    expect(api.nearbyLostHandled).toHaveBeenCalledWith(PHONE.key, LOST);
  });
});

describe('LostDeviceDialog, the vault and the other devices', () => {
  const learned = { from: 'iMac', at: '2026-12-01T08:00:00Z', throughLost: false, mine: false };

  it('lists those syncs brought, and marks one the user doesn’t know lost too', async () => {
    api.nearbyDevices.mockResolvedValue([
      other(AIR.key, AIR.name, { learned }),
      other('aW1hYw==', 'iMac', { keyNote: 'behind' }),
      // It has the new sync key, so it heard, but not the recovery key yet.
      other('c3R1ZGlv', 'Studio', { keyNote: 'recovery' }),
      // It has the new key: it heard.
      other('ZGVzaw==', 'Desktop', { learned }),
      other('eA==', 'Pixel 7', { phone: true, learned }),
      // The user said so before.
      other('bWluaQ==', 'Mac mini', { learned: { ...learned, mine: true } }),
    ]);
    const user = show(AIR);
    const group = within(await screen.findByRole('group', { name: 'Are these devices yours?' }));
    expect(group.getAllByRole('checkbox')).toHaveLength(2);
    expect(group.getByText('Computer · added through iMac on Dec 1, 2026')).toBeInTheDocument();
    await user.click(group.getByRole('checkbox', { name: /Pixel 7/ }));
    await user.click(await screen.findByRole('button', { name: /^Mark as lost/ }));

    const marked = await lostDialog('MacBook Air');
    expect(api.nearbyMarkLost).toHaveBeenCalledWith(AIR.key, ['eA=='], false, null);
    expect(api.nearbyDevicesMine).toHaveBeenCalledWith(['ZGVzaw==']);
    expect(within(marked).getByText('Now sync with your other devices: iMac.')).toBeInTheDocument();
  });

  it('asks about the vault’s folder only when others may have it, and only for a computer', async () => {
    const name = /MacBook Air has this vault’s folder too/;
    let answer: (folder: string) => void = () => undefined;
    api.nearbyVaultFolder.mockReturnValue(
      new Promise((resolve) => {
        answer = resolve;
      }),
    );
    // Heard of the loss, but it gets no new key in a folder shared so.
    api.nearbyDevices.mockResolvedValue([other('aW1hYw==', 'iMac')]);
    const user = show(AIR);
    // Not before it is known whether there is something to ask.
    const mark = await screen.findByRole('button', { name: /^Mark as lost/ });
    expect(mark).toBeDisabled();
    act(() => answer('elsewhere'));
    await user.click(await screen.findByRole('checkbox', { name }));
    api.nearbyVaultFolder.mockResolvedValue('shared');
    await user.click(await screen.findByRole('button', { name: /^Mark as lost/ }));
    const marked = await lostDialog('MacBook Air');
    expect(api.nearbyMarkLost).toHaveBeenCalledWith(AIR.key, [], true, null);
    expect(
      await within(marked).findByText(/Stop sharing the vault’s folder with MacBook Air/),
    ).toBeInTheDocument();
    expect(within(marked).getByText('Now sync with your other devices: iMac.')).toBeInTheDocument();

    act(() => openLostDevice(PHONE));
    await askDialog('Pixel 9');
    expect(screen.queryByRole('checkbox', { name: /folder/ })).not.toBeInTheDocument();
  });

  it('names all the others, and the service to sign it out of, for a vault in a cloud folder', async () => {
    api.nearbyVaultCloud.mockResolvedValue('iCloudDrive');
    api.nearbyVaultFolder.mockResolvedValue('cloud');
    api.nearbyDevices.mockResolvedValue([other('aW1hYw==', 'iMac'), other('bWluaQ==', 'Mac mini')]);
    show({ ...AIR, lost: LOST });
    expect(
      await screen.findByText('Now sync with your other devices: iMac, Mac mini.'),
    ).toBeInTheDocument();
    expect(screen.getByText(/Sign MacBook Air out of iCloud Drive/)).toBeInTheDocument();
  });

  it('leads to the git services, the old passwords and a new recovery key', async () => {
    api.config.mockResolvedValue({
      path: '',
      exists: true,
      view: { hosts: [host('github.com')] },
      usage: [],
    });
    api.findKnownHosts.mockImplementation(async (name: string) =>
      name === 'codeberg.org' ? [{}] : [],
    );
    api.nearbyContacts.mockResolvedValue([{}]);
    const user = show({ ...AIR, lost: LOST });
    const dialog = await lostDialog('MacBook Air');
    const git = await within(dialog).findByRole('group', {
      name: 'Remove its keys on these sites too',
    });
    expect(within(git).getAllByRole('checkbox')).toHaveLength(2);
    expect(within(git).getByRole('checkbox', { name: 'Removed on Codeberg' })).not.toBeChecked();
    expect(
      within(git).getByRole('button', { name: 'Open the keys page on GitHub' }),
    ).toBeInTheDocument();
    expect(within(dialog).getByText(/People you shared with still trust it/)).toBeInTheDocument();

    // Escape in the step over it comes back here.
    await user.click(within(dialog).getByRole('button', { name: 'Create a new recovery key' }));
    await screen.findByRole('dialog', { name: 'Create a new recovery key' });
    await user.keyboard('{Escape}');
    await waitFor(() =>
      expect(
        screen.queryByRole('dialog', { name: 'Create a new recovery key' }),
      ).not.toBeInTheDocument(),
    );
    await user.click(
      within(await lostDialog('MacBook Air')).getByRole('button', { name: 'Show them' }),
    );
    expect(screen.getByLabelText('route')).toHaveTextContent(
      JSON.stringify({ page: 'passwords', since: LOST }),
    );
    // Not done by leaving: the notice stays.
    expect(api.nearbyLostHandled).not.toHaveBeenCalled();
  });

  it('asks for no other recovery key once it was made after the loss', async () => {
    api.nearbyLostDevices.mockResolvedValue([
      { key: AIR.key, name: AIR.name, phone: false, lost: LOST, recoveryRenewed: true },
    ]);
    show({ ...AIR, lost: LOST });
    const dialog = await lostDialog('MacBook Air');
    expect(await within(dialog).findByRole('button', { name: 'Show them' })).toBeInTheDocument();
    await waitFor(() =>
      expect(
        within(dialog).queryByRole('button', { name: 'Create a new recovery key' }),
      ).not.toBeInTheDocument(),
    );
  });

  it('takes the master password where the system doesn’t ask', async () => {
    unlockedBy({ state: 'unlocked', device: { kind: 'systemPassword', confirms: false } });
    api.nearbyMarkLost.mockRejectedValueOnce({ code: 'wrong_passphrase', message: '' });
    const user = show(AIR);
    const confirm = await screen.findByRole('button', { name: /^Mark as lost/ });
    expect(confirm).toBeDisabled();
    await waitFor(() => expect(screen.getByRole('checkbox', { name: 'db' })).toBeInTheDocument());
    await user.type(screen.getByLabelText('Master password'), 'mine{Enter}');
    expect(await screen.findByText('That’s not the master password.')).toBeInTheDocument();
    expect(api.nearbyMarkLost).toHaveBeenCalledWith(AIR.key, [], false, 'mine');
    expect(toast.error).not.toHaveBeenCalled();
    expect(await askDialog('MacBook Air')).toBeInTheDocument();
  });

  it('offers the master password once Touch ID said no', async () => {
    api.nearbyMarkLost.mockRejectedValueOnce({ code: 'cancelled', message: '' });
    const user = show(AIR);
    await user.click(await screen.findByRole('button', { name: /^Mark as lost/ }));
    await user.type(await screen.findByLabelText('Or confirm with the master password'), 'mine');
    await user.click(screen.getByRole('button', { name: /^Mark as lost/ }));
    await lostDialog('MacBook Air');
    expect(api.nearbyMarkLost).toHaveBeenLastCalledWith(AIR.key, [], false, 'mine');
  });

  it('closes when the vault locks', async () => {
    show(AIR);
    const dialog = await askDialog('MacBook Air');
    act(() => void queryClient.setQueryData(keys.vaultStatus, { state: 'locked' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
  });
});

describe('LostDeviceDialog, finding a key', () => {
  const entry = (line: number, comment: string, rest: Partial<AuthorizedKey> = {}) =>
    ({
      line,
      comment,
      keyType: 'ssh-ed25519',
      algorithm: 'ed25519',
      bits: 256,
      publicKey: `ssh-ed25519 AAAA${comment}`,
      fingerprint: `SHA256:${comment}`,
      certAuthority: false,
      options: [],
      expires: null,
      expired: false,
      ...rest,
    }) as unknown as AuthorizedKey;

  it('from a server it signs in to, for the user to say which is its key', async () => {
    api.nearbyLostKeys.mockResolvedValue(told([], { told: false }));
    api.listKeys.mockResolvedValue({
      keys: [{ name: 'mine', privatePath: '/k', publicKey: 'x', fingerprint: 'SHA256:mine' }],
    });
    api.nearbyDevices.mockResolvedValue([
      other('cGhvbmU=', 'Pixel 9', {
        phone: true,
        sshKey: { line: '', publicKey: '', fingerprint: 'SHA256:pixel' },
      }),
    ]);
    api.vaultServerKeys.mockResolvedValue(
      server({
        file: {
          keys: [
            entry(1, 'mine'),
            entry(2, 'air'),
            entry(3, 'pixel'),
            entry(4, 'ca', { certAuthority: true }),
          ],
          invalid: [],
        },
      }),
    );
    api.nearbyLostKeyFound.mockResolvedValue(told([key('air')], { more: true }));
    const user = show({ ...AIR, lost: LOST });
    const dialog = await lostDialog('MacBook Air');
    await within(dialog).findByText('MacBook Air never said which SSH keys it has.');
    await user.click(within(dialog).getByRole('button', { name: 'Find a key…' }));

    const find = await screen.findByRole('dialog', { name: 'Find a key of MacBook Air' });
    expect(api.vaultServerKeys).not.toHaveBeenCalled();
    await user.click(within(find).getByRole('button', { name: 'Look' }));
    expect(api.vaultServerKeys).toHaveBeenCalledWith('web-1', { type: 'list' });
    const list = await within(find).findByRole('list');
    // Neither this computer's own key nor one that signs certificates. One that
    // another device's record tells may be the lost one's all the same.
    expect(within(list).getAllByRole('listitem')).toHaveLength(2);
    expect(within(list).getAllByRole('button')).toHaveLength(2);
    await user.click(within(list).getByRole('button', { name: 'air is a key of MacBook Air' }));
    expect(api.nearbyLostKeyFound).toHaveBeenCalledWith(AIR.key, 'ssh-ed25519 AAAAair', 'air');
    await within(find).findByText('Added');
    const done = within(find).getByRole('button', { name: 'Done' });
    expect(done).toHaveFocus();

    // Back in the dialog, it is ticked to come off.
    await user.click(done);
    const back = await lostDialog('MacBook Air');
    expect(await within(back).findByRole('checkbox', { name: 'air' })).toBeChecked();
    expect(within(back).getByRole('button', { name: 'Remove from 2 servers' })).toBeInTheDocument();
  });

  it('from a pasted public key, once it is one', async () => {
    api.nearbyLostKeys.mockResolvedValue(told([], { told: false }));
    api.nearbyLostKeyFound.mockResolvedValue(told([key('air')], { more: true }));
    const user = show({ ...AIR, lost: LOST });
    await user.click(await screen.findByRole('button', { name: 'Find a key…' }));
    const find = await screen.findByRole('dialog', { name: 'Find a key of MacBook Air' });
    const field = within(find).getByLabelText('Public key');
    await user.type(field, 'id_ed25519.pub{Enter}');
    expect(within(find).getByText(/That isn’t a public key/)).toBeInTheDocument();
    expect(api.nearbyLostKeyFound).not.toHaveBeenCalled();

    // One the backend can't read is refused in the same words.
    api.nearbyLostKeyFound.mockRejectedValueOnce({ code: 'invalid_input', message: '' });
    await user.clear(field);
    await user.type(field, 'ssh-ed25519 AAAAC3Nz dev@air{Enter}');
    expect(await within(find).findByText(/That isn’t a public key/)).toBeInTheDocument();
    expect(toast.error).not.toHaveBeenCalled();
    await user.type(field, '{Enter}');
    await waitFor(() => expect(field).toHaveValue(''));
    expect(api.nearbyLostKeyFound).toHaveBeenLastCalledWith(
      AIR.key,
      'ssh-ed25519 AAAAC3Nz',
      'dev@air',
    );
    // Escape goes back a step, not away.
    await user.keyboard('{Escape}');
    expect(await lostDialog('MacBook Air')).toBeInTheDocument();
  });
});
