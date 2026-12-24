import { QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import { RouterProvider, useRouter } from '@/app/router';
import type { StartedOver as Done } from '@/bindings/StartedOver';
import type { StartOverPreview } from '@/bindings/StartOverPreview';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { StartedOver, useStartedOverPage } from './StartedOver';
import { StartOverDialog } from './StartOverDialog';

const api = vi.hoisted(() => ({
  vaultStatus: vi.fn(),
  nearbyStartOverPreview: vi.fn(),
  nearbyStartOver: vi.fn(),
  nearbyStartedOver: vi.fn(),
  nearbyStartedOverRead: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
vi.mock('@/features/passwords/files', () => ({
  ExportDialog: ({ copyOnly }: { copyOnly?: boolean }) => <p>The {copyOnly ? 'copy' : 'export'}</p>,
}));
const toast = vi.hoisted(() => ({ error: vi.fn(), success: vi.fn() }));
vi.mock('sonner', async (original) => ({ ...(await original<object>()), toast }));

const PREVIEW: StartOverPreview = {
  onlyHere: [
    { kind: 'login', title: 'Bank', changed: false },
    { kind: 'login', title: 'Mail', changed: true },
    { kind: 'environment', title: 'Shop · prod', changed: false },
  ],
  elsewhere: [
    { name: 'Phone', synced: '2026-12-20T12:00:00Z' },
    { name: 'Desk', synced: '2026-12-03T12:00:00Z' },
  ],
  kept: null,
};

const DONE: Done = {
  justNow: false,
  changedHosts: [],
  kept: null,
  setAside: null,
  otherDevices: true,
  left: [],
};

function show(content: React.ReactNode) {
  queryClient.clear();
  render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider initial={{ page: 'keys' }}>
        <TooltipProvider>{content}</TooltipProvider>
      </RouterProvider>
    </QueryClientProvider>,
  );
}

function Page() {
  const { route } = useRouter();
  useStartedOverPage();
  return <p>Page: {route.page}</p>;
}

beforeEach(() => {
  vi.clearAllMocks();
  api.vaultStatus.mockResolvedValue({ state: 'unlocked' });
  api.nearbyStartOverPreview.mockResolvedValue(PREVIEW);
  api.nearbyStartOver.mockResolvedValue(undefined);
  api.nearbyStartedOver.mockResolvedValue(DONE);
  api.nearbyStartedOverRead.mockResolvedValue(undefined);
});

describe('starting over', () => {
  const onClose = vi.fn();
  const open = () => show(<StartOverDialog open onClose={onClose} />);
  const confirm = () => screen.findByRole('button', { name: 'Delete and start over…' });

  it('says what goes, what stays and what only this computer has', async () => {
    const user = userEvent.setup();
    open();
    expect(await screen.findByText(/sync history and all chats/)).toBeInTheDocument();
    expect(screen.getByText(/Everything in ~\/.ssh/)).toBeInTheDocument();
    const list = within(screen.getByRole('region', { name: 'Only on this computer: 3' }));
    expect(list.getByRole('heading', { name: 'Passwords · 2' })).toBeInTheDocument();
    expect(list.getByRole('heading', { name: 'Environments · 1' })).toBeInTheDocument();
    expect(list.getAllByRole('listitem').map((item) => item.textContent)).toEqual([
      'Bank',
      'Mail· differs elsewhere',
      'Shop · prod',
    ]);
    // What that rests on, the last sync first.
    expect(
      screen.getByText('Last synced with: Phone (Dec 20, 2026), Desk (Dec 3, 2026).'),
    ).toBeInTheDocument();
    // A copy first: nothing is deleted by it.
    await user.click(screen.getByRole('button', { name: 'Save a copy…' }));
    expect(await screen.findByText('The copy')).toBeInTheDocument();
    expect(api.nearbyStartOver).not.toHaveBeenCalled();
  });

  it('names the devices that had everything', async () => {
    api.nearbyStartOverPreview.mockResolvedValue({ ...PREVIEW, onlyHere: [] });
    open();
    expect(await screen.findByText(/other devices had every password/)).toBeInTheDocument();
    expect(screen.getByText(/Phone \(Dec 20, 2026\), Desk/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save a copy…' })).not.toBeInTheDocument();
  });

  it('claims nothing of other devices when none synced', async () => {
    api.nearbyStartOverPreview.mockResolvedValue({ ...PREVIEW, elsewhere: [] });
    open();
    expect(await screen.findByText('Only on this computer: 3')).toBeInTheDocument();
    expect(screen.queryByText(/Last synced/)).not.toBeInTheDocument();
  });

  it('says where a vault stays, and counts nothing then', async () => {
    api.nearbyStartOverPreview.mockResolvedValue({
      onlyHere: [],
      elsewhere: [],
      kept: '/Dropbox/work.kdbx',
    });
    open();
    expect(await screen.findByText(/\/Dropbox\/work\.kdbx/)).toBeInTheDocument();
    expect(screen.getByText(/app’s backups of the vault/)).toBeInTheDocument();
    expect(screen.queryByText(/other devices had every password/)).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Save a copy…' })).not.toBeInTheDocument();
  });

  it('waits for the preview before it can start', async () => {
    api.nearbyStartOverPreview.mockRejectedValue({ code: 'io', message: 'no' });
    open();
    expect(await screen.findByRole('alert')).toBeInTheDocument();
    expect(await confirm()).toBeDisabled();
  });

  it('stays open, without a word, when the system dialog is declined', async () => {
    const user = userEvent.setup();
    api.nearbyStartOver.mockRejectedValue({ code: 'cancelled', message: 'no' });
    open();
    await screen.findByText(/all chats/);
    await user.click(await confirm());
    await waitFor(() => expect(api.nearbyStartOver).toHaveBeenCalledTimes(1));
    await waitFor(async () => expect(await confirm()).toBeEnabled());
    expect(toast.error).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('shows what goes now when the vault was moved meanwhile', async () => {
    const user = userEvent.setup();
    open();
    await screen.findByText(/all chats/);
    api.nearbyStartOver.mockRejectedValue({ code: 'conflict', message: 'moved' });
    api.nearbyStartOverPreview.mockResolvedValue({
      onlyHere: [],
      elsewhere: [],
      kept: '/Dropbox/work.kdbx',
    });
    await user.click(await confirm());
    expect(await screen.findByText(/\/Dropbox\/work\.kdbx/)).toBeInTheDocument();
    expect(toast.error).toHaveBeenCalledWith(
      'The vault was moved meanwhile. Check what will be deleted now.',
    );
    expect(onClose).not.toHaveBeenCalled();
  });

  it('closes when the vault locks', async () => {
    open();
    await confirm();
    expect(onClose).not.toHaveBeenCalled();
    api.vaultStatus.mockResolvedValue({ state: 'locked' });
    await act(() => queryClient.invalidateQueries());
    await waitFor(() => expect(onClose).toHaveBeenCalled());
  });
});

describe('once this computer has started over', () => {
  beforeEach(() => api.vaultStatus.mockResolvedValue({ state: 'missing' }));

  it('opens the page once', async () => {
    api.nearbyStartedOver.mockResolvedValue({ ...DONE, justNow: true });
    show(<Page />);
    expect(await screen.findByText('Page: nearby')).toBeInTheDocument();
  });

  it('leaves the user where they are later', async () => {
    show(<Page />);
    await waitFor(() => expect(api.nearbyStartedOver).toHaveBeenCalled());
    expect(screen.getByText('Page: keys')).toBeInTheDocument();
  });

  it('names the servers changed here, what was kept and what is left', async () => {
    const user = userEvent.setup();
    api.nearbyStartedOver.mockResolvedValue({
      ...DONE,
      changedHosts: ['web', 'db'],
      kept: '/Dropbox/work.kdbx',
      setAside: '/data/vault-2026-12-24.kdbx',
      left: ['/data/chats'],
    });
    show(
      <>
        <StartedOver />
        <Page />
      </>,
    );
    expect(
      await screen.findByText('Servers changed in ~/.ssh/config since the last sync: 2'),
    ).toBeInTheDocument();
    for (const text of [
      'web',
      'db',
      /still here: \/Dropbox\/work\.kdbx/,
      /now here: \/data\/vault-2026-12-24\.kdbx/,
      /remove the old one there/,
      /make a new SSH key/,
      '/data/chats',
    ]) {
      expect(screen.getByText(text)).toBeInTheDocument();
    }
    await user.click(screen.getByRole('button', { name: 'Open Servers' }));
    expect(screen.getByText('Page: hosts')).toBeInTheDocument();
  });

  it('goes away when the user hides it', async () => {
    const user = userEvent.setup();
    show(<StartedOver />);
    await user.click(await screen.findByRole('button', { name: 'Hide' }));
    expect(api.nearbyStartedOverRead).toHaveBeenCalled();
    await waitFor(() =>
      expect(screen.queryByText('This computer has started over')).not.toBeInTheDocument(),
    );
  });
});
