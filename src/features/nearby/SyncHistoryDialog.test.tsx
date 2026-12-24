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
  auto: false,
  unreadable: false,
  undone: null,
  undoneInPart: null,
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
  auto: false,
  unreadable: false,
  undone: '2025-12-10T10:00:00Z',
  undoneInPart: null,
  undoable: false,
  counts,
};

const unreadable: SyncHistoryItem = {
  id: '1765000000000-c',
  at: '2025-12-06T05:46:40Z',
  peerName: '',
  initiator: false,
  auto: false,
  unreadable: true,
  undone: null,
  undoneInPart: null,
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
  settled: false,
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
  vaultLeft: false,
  partly: true,
};

const nothingDone: SyncUndone = {
  ...done,
  hosts: { added: 0, changed: 0, removed: 0 },
  vault: noVault,
  skipped: [],
  failed: [],
};

function show(): QueryClient {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <TooltipProvider>
        <SyncHistoryDialog />
      </TooltipProvider>
    </QueryClientProvider>,
  );
  return client;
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

  it('says a sync nobody started was automatic, in the list and when it opens', async () => {
    const user = userEvent.setup();
    api.nearbyHistory.mockResolvedValue([{ ...kept, auto: true }]);
    api.nearbyHistoryRecord.mockResolvedValue({ ...kept, auto: true });
    show();
    act(() => openSyncHistory());
    const list = await screen.findByRole('list');
    const newest = within(list).getByRole('listitem');
    expect(newest).toHaveTextContent('Automatic');
    expect(newest).not.toHaveTextContent('Started here');
    await user.click(within(newest).getByRole('button'));
    const dialog = await screen.findByRole('dialog', { name: 'Synced with iMac' });
    expect(dialog).toHaveTextContent('· Automatic');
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
    expect(within(back).getByText(/To Personal \(deleted projects: Billing\)/)).toBeInTheDocument();
    const cant = screen.getByRole('region', { name: 'Can’t be undone' });
    expect(cant).toHaveTextContent('Jenkins');
    // The reason is the section's, not an item of its list.
    expect(within(within(cant).getByRole('list')).getAllByRole('listitem')).toHaveLength(1);
    await user.click(screen.getByRole('radio', { name: 'Put back as before the sync' }));
    await user.click(screen.getByRole('button', { name: 'Undo sync' }));
    expect(api.nearbyUndo).toHaveBeenCalledWith(kept.id, { hosts: [], vault: ['gh'] });
    const status = await screen.findByRole('status');
    // known_hosts was left for a later Undo, as the list's badge will say.
    expect(status).toHaveTextContent(
      'Partly undone. Your other devices follow at their next sync.',
    );
    expect(status).toHaveTextContent('Couldn’t be put back: Stripe key');
    expect(status).toHaveTextContent('Changed meanwhile and left as is: Mail');
    expect(status).toHaveTextContent('known_hosts changed or couldn’t be written');
  });

  it('says a sync or another Undo is under way', async () => {
    api.nearbyUndoPreview.mockRejectedValue({
      code: 'busy',
      message: 'wait for the sync with your device to end',
    });
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    expect(
      await screen.findByText(/Another sync, Undo or recovery key change is under way/),
    ).toBeInTheDocument();
  });

  it('forgets the previewed Undo when going back, by button or Escape, or closing', async () => {
    const user = userEvent.setup();
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    await screen.findByText('Goes back');
    await user.click(screen.getByRole('button', { name: 'Back' }));
    expect(api.nearbyUndoClose).toHaveBeenCalledTimes(1);
    await user.click(await screen.findByRole('button', { name: 'Undo this sync…' }));
    await screen.findByText('Goes back');
    // Escape goes back a step at a time: to the sync, to the list, then closes.
    await user.keyboard('{Escape}');
    expect(await screen.findByRole('button', { name: 'Undo this sync…' })).toBeInTheDocument();
    expect(api.nearbyUndoClose).toHaveBeenCalledTimes(2);
    await user.keyboard('{Escape}');
    expect(await screen.findByRole('button', { name: /iMac/ })).toBeInTheDocument();
    await user.keyboard('{Escape}');
    await waitFor(() => expect(api.nearbyUndoClose).toHaveBeenCalledTimes(3));
  });

  it('keeps the preview and the choices made when the history changes meanwhile', async () => {
    const user = userEvent.setup();
    const client = show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    const putBack = await screen.findByRole('radio', { name: 'Put back as before the sync' });
    await user.click(putBack);
    await act(() => client.invalidateQueries({ queryKey: ['nearby', 'history'] }));
    expect(api.nearbyUndoPreview).toHaveBeenCalledTimes(1);
    expect(putBack).toBeChecked();
  });

  it('leaves Undo off, and says why, while a failure stands in for the preview', async () => {
    api.nearbyUndoPreview.mockRejectedValue({ code: 'io', message: 'the disk is full' });
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    await screen.findByRole('alert');
    const undo = screen.getByRole('button', { name: 'Undo sync' });
    expect(undo).toBeDisabled();
    expect(undo).toHaveAccessibleDescription('The file could not be read or written.');
    expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
  });

  it('says a sync undone already has nothing left, with nothing to try again', async () => {
    api.nearbyUndoPreview.mockRejectedValue({
      code: 'already_exists',
      message: 'that sync was undone already',
    });
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    expect(await screen.findByRole('alert')).toHaveTextContent('nothing left to undo');
    expect(screen.queryByRole('button', { name: 'Try again' })).toBeNull();
  });

  it('can’t be closed while the Undo writes', async () => {
    const user = userEvent.setup();
    let finish: (value: SyncUndone) => void = () => undefined;
    api.nearbyUndo.mockReturnValue(new Promise<SyncUndone>((resolve) => (finish = resolve)));
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    await screen.findByText('Goes back');
    expect(screen.getByRole('button', { name: 'Close' })).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: 'Undo sync' }));
    expect(screen.queryByRole('button', { name: 'Close' })).toBeNull();
    await act(async () => finish(done));
    expect(await screen.findByRole('status')).toHaveTextContent('Partly undone.');
  });

  it('says nothing was changed only when nothing failed or was left either', async () => {
    const user = userEvent.setup();
    api.nearbyUndo.mockResolvedValue(nothingDone);
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    await user.click(await screen.findByRole('button', { name: 'Undo sync' }));
    const status = await screen.findByRole('status');
    expect(status).toHaveTextContent('known_hosts changed or couldn’t be written');
    expect(status).not.toHaveTextContent('Nothing was changed');
  });

  it('heads the result as the sync now stands: undone, all choices kept included', async () => {
    const user = userEvent.setup();
    api.nearbyUndo.mockResolvedValue({
      ...done,
      skipped: [],
      failed: [],
      keysLeft: false,
      partly: false,
    });
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    await user.click(await screen.findByRole('button', { name: 'Undo sync' }));
    const status = await screen.findByRole('status');
    expect(status).toHaveTextContent('Undone. Your other devices follow at their next sync.');
    expect(status).not.toHaveTextContent('Partly');
  });

  it('says a sync with nothing left to undo now counts as undone', async () => {
    api.nearbyUndoPreview.mockResolvedValue({
      ...preview,
      hosts: [],
      vault: [],
      vaultConflicts: [],
      unavailable: [],
      returns: [],
      settled: true,
    });
    show();
    act(() => openSyncHistory({ record: kept.id, undo: true }));
    expect(
      await screen.findByText('Nothing here needs undoing, so this sync counts as undone.'),
    ).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Undo sync' })).toBeDisabled();
  });

  it('says part of a sync was undone, and keeps the rest to undo', async () => {
    api.nearbyHistory.mockResolvedValue([{ ...fromPhone, undone: null, undoneInPart: kept.at }]);
    api.nearbyHistoryRecord.mockResolvedValue({ ...kept, undoneInPart: kept.at });
    const user = userEvent.setup();
    show();
    act(() => openSyncHistory());
    expect(await screen.findByText('Partly undone')).toBeInTheDocument();
    await user.click(screen.getByRole('button', { name: /Pixel 9/ }));
    expect(await screen.findByText(/^Part of this sync was undone/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Undo this sync…' })).toBeEnabled();
  });
});
