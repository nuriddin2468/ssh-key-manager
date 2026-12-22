import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import { RouterProvider } from '@/app/router';
import type { MyDevice } from '@/bindings/MyDevice';
import type { NearbyStatus } from '@/bindings/NearbyStatus';
import type { VaultStatus } from '@/bindings/VaultStatus';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { MyDevices } from './MyDevices';

const api = vi.hoisted(() => ({
  vaultStatus: vi.fn(),
  nearbyDevices: vi.fn(),
  nearbyVaultCloud: vi.fn(),
  nearbyHistory: vi.fn(),
  nearbyLostPhones: vi.fn(),
  nearbySync: vi.fn(),
  nearbySetReachable: vi.fn(),
  nearbySetAuto: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
const toast = vi.hoisted(() => ({ error: vi.fn(), success: vi.fn() }));
vi.mock('sonner', async (original) => ({ ...(await original<object>()), toast }));

function status(auto: boolean, ownFound: string[] = ['aW1hYw==', 'bWluaQ==']): NearbyStatus {
  return {
    name: 'macbook',
    visibleUntil: null,
    address: null,
    joining: false,
    hiddenAfterAttempts: false,
    inviteUntil: null,
    firstSync: null,
    reachable: true,
    auto,
    present: true,
    ownFound,
    devices: [],
    pairing: null,
  };
}

function device(key: string, name: string, rest: Partial<MyDevice> = {}): MyDevice {
  return {
    key,
    name,
    added: '2026-10-02T08:00:00Z',
    this: false,
    phone: false,
    lastSync: '2026-12-14T08:00:00Z',
    reachable: false,
    learnedFrom: null,
    sshKey: null,
    keyState: null,
    sshKeys: null,
    waits: null,
    auto: null,
    ...rest,
  };
}

const DEVICES: MyDevice[] = [
  device('dGhpcw==', 'macbook', { this: true, lastSync: null }),
  device('aW1hYw==', 'iMac', { reachable: true, waits: { changes: 2, conflicts: 1 } }),
  device('bWluaQ==', 'Mac mini', {
    reachable: true,
    auto: { type: 'failing', reason: 'timedOut' },
  }),
  device('dGhpbmtwYWQ=', 'ThinkPad', { auto: { type: 'off' } }),
  device('cGl4ZWw=', 'Pixel 9', { phone: true, auto: { type: 'learn' } }),
];

function show(current: NearbyStatus) {
  queryClient.clear();
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider>
        <TooltipProvider>
          <MyDevices status={current} />
        </TooltipProvider>
      </RouterProvider>
    </QueryClientProvider>,
  );
}

/** The row of the device named `name`. */
async function row(name: string): Promise<HTMLElement> {
  const label = await screen.findByText(name, { selector: 'span' });
  const item = label.closest('li');
  if (!item) throw new Error(`no row for ${name}`);
  return item;
}

describe('MyDevices', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.vaultStatus.mockResolvedValue({ state: 'unlocked' } as VaultStatus);
    api.nearbyDevices.mockResolvedValue(DEVICES);
    api.nearbyVaultCloud.mockResolvedValue(null);
    api.nearbyHistory.mockResolvedValue([]);
    api.nearbyLostPhones.mockResolvedValue([]);
    api.nearbySync.mockResolvedValue(undefined);
    api.nearbySetAuto.mockResolvedValue(status(true));
  });

  it('lists the public keys a computer told, and what it left out', async () => {
    const user = userEvent.setup();
    const key = (name: string | null, mark: string) => ({
      publicKey: `ssh-ed25519 ${mark}`,
      fingerprint: `SHA256:${mark}`,
      name,
      agent: name === null,
      hardware: false,
    });
    const [me, imac, mini, thinkpad, pixel] = DEVICES as [
      MyDevice,
      MyDevice,
      MyDevice,
      MyDevice,
      MyDevice,
    ];
    api.nearbyDevices.mockResolvedValue([
      { ...me, sshKeys: { keys: [key('id_ed25519', 'a')], more: false } },
      { ...imac, sshKeys: { keys: [key('work', 'b'), key(null, 'c')], more: true } },
      { ...mini, sshKeys: { keys: [], more: false } },
      thinkpad,
      pixel,
    ]);
    show(status(false));

    await user.click(within(await row('iMac')).getByRole('button', { name: '2 SSH keys: iMac' }));
    const list = await screen.findByRole('dialog', { name: 'SSH keys' });
    expect(within(list).getAllByRole('listitem')).toHaveLength(2);
    expect(list).toHaveTextContent('workED25519SHA256:b');
    expect(list).toHaveTextContent('In an SSH agent');
    expect(list).toHaveTextContent('It may have others that couldn’t be listed.');
    expect(list).toHaveTextContent('The private ones stay on iMac.');
    await user.keyboard('{Escape}');

    await user.click(
      within(await row('macbook')).getByRole('button', { name: '1 SSH key: macbook' }),
    );
    const mine = await screen.findByRole('dialog', { name: 'SSH keys' });
    expect(mine).toHaveTextContent('Your other devices see only these public keys.');
    expect(mine).not.toHaveTextContent('It may have others');

    // None is said; one that hasn't told, and a phone, say nothing.
    expect(await row('Mac mini')).toHaveTextContent('No SSH keys');
    expect(await row('ThinkPad')).not.toHaveTextContent('SSH key');
    expect(await row('Pixel 9')).not.toHaveTextContent('SSH key');
  });

  it('turns automatic sync on with its own switch', async () => {
    const user = userEvent.setup();
    show(status(false));
    const on = screen.getByRole('switch', { name: /Sync automatically/ });
    expect(on).not.toBeChecked();
    await user.click(on);
    await waitFor(() => expect(api.nearbySetAuto).toHaveBeenCalledWith(true));
    expect(api.nearbySetReachable).not.toHaveBeenCalled();
  });

  it('says what waits, and reviews it with the sync by hand', async () => {
    const user = userEvent.setup();
    show(status(true));
    const imac = await row('iMac');
    expect(imac).toHaveTextContent('3 changes wait for you');
    const review = within(imac).getByRole('button', { name: 'Review changes from iMac' });
    expect(review).toHaveTextContent('Review');
    await user.click(review);
    await waitFor(() => expect(api.nearbySync).toHaveBeenCalledWith('aW1hYw=='));
  });

  it('says how automatic syncs go with each device while they are on', async () => {
    show(status(true));
    expect(await row('Mac mini')).toHaveTextContent(
      'Didn’t sync automatically: it stopped answering',
    );
    expect(await row('ThinkPad')).toHaveTextContent(
      'Syncs only by hand: automatic sync is off there',
    );
    const pixel = await row('Pixel 9');
    expect(pixel).toHaveTextContent('Syncs automatically after one sync by hand');
    // Its Sync button is the way: never the failure text of an older app.
    expect(pixel).not.toHaveTextContent('updating');
    // Its button says so too, to someone who tabs to it.
    expect(
      within(pixel).getByRole('button', { name: 'Sync with Pixel 9' }),
    ).toHaveAccessibleDescription('Syncs automatically after one sync by hand');
  });

  it('says nothing of automatic syncs while they are off here, only what waits', async () => {
    api.nearbyDevices.mockResolvedValue(DEVICES.map((one) => ({ ...one, auto: null })));
    show(status(false));
    expect(await row('iMac')).toHaveTextContent('3 changes wait for you');
    expect(await row('Mac mini')).not.toHaveTextContent('automatically');
    expect(await row('Pixel 9')).not.toHaveTextContent('automatically');
  });

  it('puts what waits before what automatic syncs say, and both describe the button', async () => {
    api.nearbyDevices.mockResolvedValue([
      device('aW1hYw==', 'iMac', {
        reachable: true,
        waits: { changes: 1, conflicts: 0 },
        auto: { type: 'off' },
      }),
    ]);
    show(status(true));
    const imac = await row('iMac');
    const text = imac.textContent ?? '';
    const waits = text.indexOf('1 change waits for you');
    expect(waits).toBeGreaterThan(-1);
    expect(text.indexOf('automatic sync is off there')).toBeGreaterThan(waits);
    expect(
      within(imac).getByRole('button', { name: 'Review changes from iMac' }),
    ).toHaveAccessibleDescription(
      '1 change waits for you Syncs only by hand: automatic sync is off there',
    );
  });

  it('tells a device whose app is older from one not taught yet', async () => {
    api.nearbyDevices.mockResolvedValue([
      device('cGl4ZWw=', 'Pixel 9', { phone: true, reachable: true, auto: { type: 'old' } }),
    ]);
    show(status(true, ['cGl4ZWw=']));
    const pixel = await row('Pixel 9');
    expect(pixel).toHaveTextContent('Syncs only by hand: its app needs updating');
    expect(pixel).not.toHaveTextContent('after one sync by hand');
  });

  it('says automatic syncs failed only while the device is here', async () => {
    show(status(true, ['aW1hYw==']));
    const mini = await row('Mac mini');
    expect(mini).toHaveTextContent('Not on this network');
    expect(mini).not.toHaveTextContent('Didn’t sync automatically');
  });

  it('shows the row whose sync waits as busy, and no other', async () => {
    const user = userEvent.setup();
    api.nearbySync.mockReturnValue(new Promise(() => undefined));
    show(status(true));
    const imac = await row('iMac');
    const review = within(imac).getByRole('button', { name: 'Review changes from iMac' });
    await user.click(review);
    await waitFor(() => expect(review).toHaveAttribute('aria-busy', 'true'));
    const mini = within(await row('Mac mini')).getByRole('button', { name: 'Sync with Mac mini' });
    expect(mini).not.toHaveAttribute('aria-busy');
    expect(mini).toBeDisabled();
    const all = screen.getByRole('button', { name: 'Sync now' });
    expect(all).not.toHaveAttribute('aria-busy');
    expect(all).toBeDisabled();
  });

  it('leaves the switch as it was when turning it on fails, and says why', async () => {
    const user = userEvent.setup();
    api.nearbySetAuto.mockRejectedValue({ code: 'io', message: 'disk full' });
    show(status(false));
    const on = screen.getByRole('switch', { name: /Sync automatically/ });
    await user.click(on);
    await waitFor(() => expect(toast.error).toHaveBeenCalledTimes(1));
    expect(on).not.toBeChecked();
  });

  it('leaves Sync on while an automatic sync goes on', async () => {
    const current = status(true);
    current.pairing = {
      id: 3,
      peer: 'Mac mini',
      outgoing: true,
      kind: 'sync',
      phone: false,
      auto: true,
      phase: { type: 'syncing' },
      received: null,
    };
    show(current);
    const imac = await row('iMac');
    expect(within(imac).getByRole('button', { name: 'Review changes from iMac' })).toBeEnabled();
  });
});
