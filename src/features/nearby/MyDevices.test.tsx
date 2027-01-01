import { QueryClientProvider } from '@tanstack/react-query';
import { render, renderHook, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import { RouterProvider } from '@/app/router';
import type { MyDevice } from '@/bindings/MyDevice';
import type { NearbyStatus } from '@/bindings/NearbyStatus';
import type { VaultStatus } from '@/bindings/VaultStatus';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { openLostDevice, useOpenLostDevice } from './lostDevice';
import { MyDevices } from './MyDevices';

const api = vi.hoisted(() => ({
  nearbyFirewall: vi.fn(() => Promise.resolve(null)),
  vaultStatus: vi.fn(),
  nearbyDevices: vi.fn(),
  nearbyVaultCloud: vi.fn(),
  nearbyHistory: vi.fn(),
  nearbyLostDevices: vi.fn(),
  nearbyRecoveryNews: vi.fn(),
  nearbyRemovedDevices: vi.fn(),
  nearbyRemoveDevice: vi.fn(),
  nearbyLossQuestions: vi.fn(),
  nearbyDevicesMine: vi.fn(),
  nearbySync: vi.fn(),
  nearbySetReachable: vi.fn(),
  nearbySetAuto: vi.fn(),
  nearbyStartOverPreview: vi.fn(),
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
    api.nearbyLostDevices.mockResolvedValue([]);
    api.nearbyRecoveryNews.mockResolvedValue({ waits: false, switched: null });
    api.nearbyRemovedDevices.mockResolvedValue([]);
    openLostDevice(null);
    api.nearbyLossQuestions.mockResolvedValue([]);
    api.nearbyDevicesMine.mockResolvedValue(undefined);
    api.nearbySync.mockResolvedValue(undefined);
    api.nearbySetAuto.mockResolvedValue(status(true));
  });

  it('says which device lacks the new sync key, and which came through a lost one', async () => {
    const user = userEvent.setup();
    const learned = { from: 'MacBook Air', at: '2026-12-01T08:00:00Z', mine: false };
    api.nearbyDevices.mockResolvedValue([
      device('dGhpcw==', 'macbook', { this: true, lastSync: null }),
      device('aW1hYw==', 'iMac', { learned: { ...learned, throughLost: true } }),
      device('bWluaQ==', 'Mac mini', { keyNote: 'behind' }),
      device('dGhpbmtwYWQ=', 'ThinkPad', { keyNote: 'old', auto: { type: 'old' } }),
      device('cGl4ZWw=', 'Pixel 9', { phone: true, learned: { ...learned, throughLost: false } }),
      device('ZGVzaw==', 'Desktop', { keyNote: 'recovery' }),
    ]);
    show(status(true));
    expect(within(await row('Desktop')).getByText(/On the old recovery key/)).toBeInTheDocument();
    expect(
      within(await row('Mac mini')).getByText(/Doesn’t have the new sync key yet/),
    ).toBeInTheDocument();
    // An old app is told once, not as a sync only by hand too.
    const thinkpad = within(await row('ThinkPad'));
    expect(thinkpad.getByText(/Update the app on it/)).toBeInTheDocument();
    expect(thinkpad.queryByText(/its app needs updating/)).not.toBeInTheDocument();
    expect(
      within(await row('Pixel 9')).queryByText(/through a device that’s now lost/),
    ).not.toBeInTheDocument();

    const imac = within(await row('iMac'));
    expect(imac.getByText(/through a device that’s now lost/)).toBeInTheDocument();
    await user.click(imac.getByRole('button', { name: 'More for iMac' }));
    await user.click(await screen.findByRole('menuitem', { name: 'It’s mine' }));
    expect(api.nearbyDevicesMine).toHaveBeenCalledWith(['aW1hYw==']);
  });

  it('can start over with no other devices too', async () => {
    const user = userEvent.setup();
    api.nearbyDevices.mockResolvedValue([device('dGhpcw==', 'macbook', { this: true })]);
    api.nearbyStartOverPreview.mockResolvedValue({ onlyHere: [], elsewhere: [], kept: null });
    show(status(false));
    await user.click(await screen.findByRole('button', { name: 'Start over on this computer…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Start over on this computer?' });
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });

  it('marks any other device lost from its menu, and one removed before', async () => {
    const user = userEvent.setup();
    api.nearbyRemovedDevices.mockResolvedValue([
      { key: 'b2xk', name: 'Old MacBook', phone: false },
    ]);
    const opened = renderHook(() => useOpenLostDevice()).result;
    show(status(false));
    // Not this computer itself: there it is starting over.
    await user.click(
      within(await row('macbook')).getByRole('button', { name: 'More for macbook' }),
    );
    expect(screen.getAllByRole('menuitem').map((item) => item.textContent)).toEqual([
      'Start over on this computer…',
    ]);
    await user.keyboard('{Escape}');

    await user.click(within(await row('iMac')).getByRole('button', { name: 'More for iMac' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Computer lost…' }));
    expect(opened.current).toEqual({ key: 'aW1hYw==', name: 'iMac', phone: false, lost: null });

    const pixel = within(await row('Pixel 9'));
    await user.click(pixel.getByRole('button', { name: 'More for Pixel 9' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Phone lost…' }));
    expect(opened.current).toEqual({ key: 'cGl4ZWw=', name: 'Pixel 9', phone: true, lost: null });

    await user.click(await screen.findByRole('button', { name: 'Removed devices' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Old MacBook is lost…' }));
    expect(opened.current).toEqual({
      key: 'b2xk',
      name: 'Old MacBook',
      phone: false,
      lost: null,
    });
  });

  it('says what to choose for a lost one before removing it', async () => {
    const user = userEvent.setup();
    show(status(false));
    await user.click(within(await row('iMac')).getByRole('button', { name: 'More for iMac' }));
    await user.click(await screen.findByRole('menuitem', { name: /Remove from my devices/ }));
    const confirm = await screen.findByRole('alertdialog');
    expect(confirm).toHaveTextContent('Lost it? Choose “Computer lost…” instead');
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
    expect(list).toHaveTextContent('There may be others.');
    expect(list).toHaveTextContent('Public keys only.');
    await user.keyboard('{Escape}');

    await user.click(
      within(await row('macbook')).getByRole('button', { name: '1 SSH key: macbook' }),
    );
    const mine = await screen.findByRole('dialog', { name: 'SSH keys' });
    expect(mine).toHaveTextContent('Your other devices see only these public keys.');
    expect(mine).not.toHaveTextContent('There may be others');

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
      phase: { type: 'syncing', percent: null },
      received: null,
    };
    show(current);
    const imac = await row('iMac');
    expect(within(imac).getByRole('button', { name: 'Review changes from iMac' })).toBeEnabled();
  });
});
