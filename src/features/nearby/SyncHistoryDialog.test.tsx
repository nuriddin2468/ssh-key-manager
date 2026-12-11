import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { SyncHistoryItem } from '@/bindings/SyncHistoryItem';
import type { SyncHistoryRecord } from '@/bindings/SyncHistoryRecord';
import type { SyncUndone } from '@/bindings/SyncUndone';
import type { SyncUndoPreview } from '@/bindings/SyncUndoPreview';
import type { VaultStatus } from '@/bindings/VaultStatus';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { SyncHistoryDialog } from './SyncHistoryDialog';
import { closeSyncHistory, openSyncHistory } from './syncHistory';

const api = vi.hoisted(() => ({
  vaultStatus: vi.fn(),
  nearbyHistory: vi.fn(),
  nearbyHistoryRecord: vi.fn(),
  nearbyUndoPreview: vi.fn(),
  nearbyUndoClose: vi.fn(),
  nearbyUndo: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));

const noVault = {
  logins: { added: 0, changed: 0, removed: 0 },
  environments: { added: 0, changed: 0, removed: 0 },
  shared: { added: 0, changed: 0, removed: 0 },
  folders: { added: 0, changed: 0, removed: 0 },
};

const counts = {
  hosts: { added: 1, changed: 0, removed: 0 },
  keysAdded: 0,
  vault: { ...noVault, logins: { added: 0, changed: 1, removed: 0 } },
  deferred: 0,
  deferredThere: 0,
  conflicts: 0,
  devicesAdded: [],
  there: null,
};

const kept: SyncHistoryRecord = {
  id: '1765450000000-a',
  at: '2025-12-11T10:46:40Z',
  peerName: 'iMac',
  initiator: true,
  unreadable: false,
  undone: null,
  undoable: true,
  counts,
  hosts: [{ id: 'staging', op: 'added', fields: [] }],
  keys: [],
  items: [
    { id: 'gh', kind: 'login', op: 'changed', fields: ['s:Password', 's:URL'], label: 'GitHub' },
  ],
  conflicts: [
    {
      id: 'gh',
      kind: 'login',
      label: 'GitHub',
      here: 'changed',
      there: 'changed',
      fields: ['s:Password'],
      settled: 'theirs',
    },
  ],
};

const fromPhone: SyncHistoryItem = {
  id: '1765360000000-b',
  at: '2025-12-10T09:46:40Z',
  peerName: 'Pixel 9',
  initiator: false,
  unreadable: false,
  undone: '2025-12-10T10:00:00Z',
  undoable: false,
  counts,
};

const unreadable: SyncHistoryItem = {
  id: '1765000000000-c',
  at: '2025-12-06T05:46:40Z',
  peerName: '',
  initiator: false,
  unreadable: true,
  undone: null,
  undoable: false,
  counts: null,
};

const preview: SyncUndoPreview = {
  id: kept.id,
  at: kept.at,
  peerName: 'iMac',
  hosts: [{ id: 'staging', op: 'delete' }],
  keys: [],
  vault: [
    {
      id: 'shop',
      kind: 'environment',
      label: 'Shop · prod',
      op: 'add',
      fields: [],
      removal: false,
      fromBin: false,
      risky: [],
      version: '',
    },
  ],
  hostConflicts: [],
  vaultConflicts: [
    {
      id: 'gh',
      kind: 'login',
      label: 'GitHub',
      here: 'changed',
      there: 'changed',
      fields: ['s:Password'],
      risky: [],
      toBin: false,
    },
  ],
  unavailable: [{ id: 'old', kind: 'login', op: 'removed', fields: [], label: 'Jenkins' }],
  vaultOff: null,
  returns: [{ id: 'shop', projects: [], lost: ['Billing'] }],
};

const done: SyncUndone = {
  hosts: { added: 0, changed: 0, removed: 1 },
  keysRemoved: 0,
  vault: { ...noVault, logins: { added: 0, changed: 1, removed: 0 } },
  skipped: ['Mail'],
  failed: ['Stripe key'],
  kept: 0,
  notBack: [],
  hostsLeft: false,
  keysLeft: true,
};

function show() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <TooltipProvider>
        <SyncHistoryDialog />
      </TooltipProvider>
    </QueryClientProvider>,
  );
}

describe('SyncHistoryDialog', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    api.vaultStatus.mockResolvedValue({ state: 'unlocked' } as VaultStatus);
    api.nearbyHistory.mockResolvedValue([kept, fromPhone, unreadable]);
    api.nearbyHistoryRecord.mockResolvedValue(kept);
    api.nearbyUndoPreview.mockResolvedValue(preview);
    api.nearbyUndoClose.mockResolvedValue(undefined);
    api.nearbyUndo.mockResolvedValue(done);
  });
  afterEach(() => act(() => closeSyncHistory()));

  it('lists the syncs, who started each, what it changed here, and one that can’t be read', async () => {
    show();
    act(() => openSyncHistory());
    const list = await screen.findByRole('list');
    const rows = within(list).getAllByRole('listitem');
    expect(rows).toHaveLength(3);
    const [newest, undone, gone] = rows as [HTMLElement, HTMLElement, HTMLElement];
    expect(within(newest).getByRole('button')).toHaveTextContent('iMac');
    expect(newest).toHaveTextContent('Started here');
    expect(newest).toHaveTextContent('1 server added; Passwords: 1 changed');
    expect(undone).toHaveTextContent('Started on that device');
    expect(within(undone).getByText('Undone')).toBeInTheDocument();
    expect(gone).toHaveTextContent('Can’t be read');
    expect(within(gone).queryByRole('button')).toBeNull();
    // The focus goes to the newest sync, not to the close button's tooltip.
    await waitFor(() => expect(within(newest).getByRole('button')).toHaveFocus());
  });

  it('opens a sync item by item, with how its conflicts were settled', async () => {
    const user = userEvent.setup();
    show();
    act(() => openSyncHistory());
    await user.click(await screen.findByRole('button', { name: /iMac/ }));
    expect(await screen.findByRole('heading', { name: 'Passwords' })).toBeInTheDocument();
    expect(screen.getByText('Changed: Password, URL')).toBeInTheDocument();
    expect(screen.getByText('Took iMac’s')).toBeInTheDocument();
    expect(api.nearbyHistoryRecord).toHaveBeenCalledWith(kept.id);
    expect(screen.getByRole('button', { name: 'Undo this sync…' })).toBeEnabled();
  });

  it('says why a sync undone already can’t be undone again', async () => {
    api.nearbyHistoryRecord.mockResolvedValue({
      ...kept,
      undone: '2025-12-11T11:00:00Z',
      undoable: false,
    });
    show();
    act(() => openSyncHistory({ record: kept.id }));
    expect(await screen.findByText(/^Undone /)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Undo this sync…' })).toBeDisabled();
  });

  it('undoes with the choices made, then says what failed apart from what was left', async () => {
    const user = userEvent.setup();
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    const back = await screen.findByRole('region', { name: 'Goes back' });
    expect(within(back).getByText('Deleted')).toBeInTheDocument();
    expect(within(back).getByText(/In Personal: Billing was deleted/)).toBeInTheDocument();
    const cant = screen.getByRole('region', { name: 'Can’t be undone' });
    expect(cant).toHaveTextContent('Jenkins');
    await user.click(screen.getByRole('radio', { name: 'Put back as before the sync' }));
    await user.click(screen.getByRole('button', { name: 'Undo sync' }));
    expect(api.nearbyUndo).toHaveBeenCalledWith(kept.id, { hosts: [], vault: ['gh'] });
    const status = await screen.findByRole('status');
    expect(status).toHaveTextContent('Undone. Your other devices get this with their next sync.');
    expect(status).toHaveTextContent('Couldn’t be put back: Stripe key');
    expect(status).toHaveTextContent('Changed while you looked, so left as it is: Mail');
    expect(status).toHaveTextContent('known_hosts changed while you looked');
  });

  it('says a sync or another Undo is under way', async () => {
    api.nearbyUndoPreview.mockRejectedValue({
      code: 'conflict',
      message: 'wait for the sync with your device to end',
    });
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    expect(await screen.findByText(/Something else is under way/)).toBeInTheDocument();
  });

  it('forgets the previewed Undo when going back or closing', async () => {
    const user = userEvent.setup();
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    await screen.findByText('Goes back');
    await user.click(screen.getByRole('button', { name: 'Back' }));
    expect(api.nearbyUndoClose).toHaveBeenCalledTimes(1);
    await user.click(await screen.findByRole('button', { name: 'Undo this sync…' }));
    await screen.findByText('Goes back');
    await user.keyboard('{Escape}');
    await waitFor(() => expect(api.nearbyUndoClose).toHaveBeenCalledTimes(2));
  });
});
