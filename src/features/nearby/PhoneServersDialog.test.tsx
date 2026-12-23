import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { keys, queryClient } from '@/api/queries';
import type { HostEntry } from '@/bindings/HostEntry';
import type { HostOption } from '@/bindings/HostOption';
import type { MyLostDevice } from '@/bindings/MyLostDevice';
import type { ServerKeys } from '@/bindings/ServerKeys';
import type { ServerKeysAction } from '@/bindings/ServerKeysAction';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { DeviceNotices } from './DeviceNotices';
import { openLostDevice, useOpenLostDevice } from './lostDevice';
import { type PhoneOfMine, PhoneServersDialog } from './PhoneServersDialog';

const api = vi.hoisted(() => ({
  config: vi.fn(),
  vaultServerKeys: vi.fn(),
  vaultStatus: vi.fn(),
  nearbyLostHandled: vi.fn(),
  nearbyLostDevices: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));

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
  api.vaultStatus.mockResolvedValue({ state: 'unlocked' });
  api.nearbyLostHandled.mockResolvedValue(undefined);
  queryClient.setQueryData(keys.vaultStatus, { state: 'unlocked' });
});

describe('PhoneServersDialog', () => {
  it('changes nothing until "Add", then adds the key to the ticked servers', async () => {
    const user = userEvent.setup();
    api.vaultServerKeys.mockImplementation(async (alias: string) =>
      result({ changed: alias === 'web-1' }),
    );
    show(<PhoneServersDialog phone={PHONE} onClose={vi.fn()} />);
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
  });

  it('a key other than the one seen before goes on only once compared with the phone', async () => {
    const user = userEvent.setup();
    api.vaultServerKeys.mockImplementation(async (alias: string) => {
      if (alias === 'db') throw { code: 'conflict', message: "the phone's key changed" };
      return result({ changed: true });
    });
    show(<PhoneServersDialog phone={{ ...PHONE, keyState: 'changed' }} onClose={vi.fn()} />);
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
});

function Opened() {
  return <output>{JSON.stringify(useOpenLostDevice())}</output>;
}

describe('DeviceNotices', () => {
  it('offers a new phone key, and what is left to do for a lost device', async () => {
    const user = userEvent.setup();
    const lost: MyLostDevice = {
      key: 'bG9zdA==',
      name: 'MacBook Air',
      phone: false,
      lost: '2026-11-28T19:40:00Z',
      recoveryRenewed: false,
    };
    api.nearbyLostDevices.mockResolvedValue([lost]);
    openLostDevice(null);
    const changed = {
      ...PHONE,
      key: 'Y2hhbmdlZA==',
      name: 'Galaxy A56',
      keyState: 'changed' as const,
    };
    const onOffer = vi.fn();
    const onNotNow = vi.fn();
    show(
      <>
        <DeviceNotices phones={[PHONE, changed]} onOffer={onOffer} onNotNow={onNotNow} />
        <Opened />
      </>,
    );

    const offer = await screen.findByRole('region', { name: 'Pixel 9 has its own SSH key' });
    const toCompare = screen.getByRole('region', { name: 'Galaxy A56’s key changed' });
    await user.click(within(toCompare).getByRole('button', { name: 'Compare…' }));
    expect(onOffer).toHaveBeenCalledWith(changed);
    await user.click(within(offer).getByRole('button', { name: 'Put its key on servers…' }));
    expect(onOffer).toHaveBeenCalledWith(PHONE);
    await user.click(within(offer).getByRole('button', { name: 'Not now' }));
    expect(onNotNow).toHaveBeenCalledWith(PHONE);

    const gone = await screen.findByRole('region', { name: 'MacBook Air is marked lost' });
    await user.click(within(gone).getByRole('button', { name: 'Continue…' }));
    expect(screen.getByRole('status')).toHaveTextContent(JSON.stringify(lost));
    await user.click(within(gone).getByRole('button', { name: 'Skip' }));
    // By the loss, so the same device lost again later shows again.
    expect(api.nearbyLostHandled).toHaveBeenCalledWith('bG9zdA==', '2026-11-28T19:40:00Z');
  });
});
