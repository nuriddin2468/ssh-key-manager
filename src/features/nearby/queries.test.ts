import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import type { LossQuestion } from '@/bindings/LossQuestion';
import type { NearbyStatus } from '@/bindings/NearbyStatus';
import type { Pairing } from '@/bindings/Pairing';
import type { SyncSummary } from '@/bindings/SyncSummary';
import { lossNotice, nearbyKeys, setStatus } from './queries';

const toast = vi.hoisted(() => ({ success: vi.fn(), warning: vi.fn() }));
vi.mock('sonner', () => ({ toast }));
const history = vi.hoisted(() => ({ openSyncHistory: vi.fn() }));
vi.mock('./syncHistory', () => history);
const question = vi.hoisted(() => ({ openLossQuestion: vi.fn() }));
vi.mock('./lossQuestion', () => question);

const noVault = {
  logins: { added: 0, changed: 0, removed: 0 },
  environments: { added: 0, changed: 0, removed: 0 },
  shared: { added: 0, changed: 0, removed: 0 },
  folders: { added: 0, changed: 0, removed: 0 },
};

function summary(added: number, record: string | null): SyncSummary {
  return {
    added,
    changed: 0,
    removed: 0,
    keysAdded: 0,
    devicesAdded: [],
    keysDiffer: [],
    deferred: 0,
    deferredThere: 0,
    conflicts: 0,
    failed: 0,
    vault: noVault,
    vaultOff: null,
    there: null,
    record,
  };
}

function status(pairing: Pairing): NearbyStatus {
  return {
    name: 'macbook',
    visibleUntil: null,
    address: null,
    joining: false,
    hiddenAfterAttempts: false,
    inviteUntil: null,
    firstSync: null,
    reachable: true,
    auto: true,
    present: true,
    ownFound: [],
    devices: [],
    pairing,
  };
}

let nextId = 1;

/** A sync with the iMac, going on then over with `done`. */
function sync(how: { outgoing: boolean; auto: boolean }, done: SyncSummary) {
  const pairing: Pairing = {
    id: nextId++,
    peer: 'iMac',
    kind: 'sync',
    phone: false,
    received: null,
    phase: { type: 'syncing', percent: null },
    ...how,
  };
  setStatus(status(pairing));
  setStatus(status({ ...pairing, phase: { type: 'synced', summary: done } }));
}

function visible(state: DocumentVisibilityState) {
  Object.defineProperty(document, 'visibilityState', { value: state, configurable: true });
}

describe('setStatus', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    queryClient.clear();
    visible('visible');
  });
  afterEach(() => visible('visible'));

  it('tells of an automatic sync that changed something here, with its Undo', () => {
    sync({ outgoing: true, auto: true }, summary(2, 'r-1'));
    expect(toast.success).toHaveBeenCalledTimes(1);
    const [title, options] = toast.success.mock.calls[0] as [
      string,
      { description: string; action: { label: string; onClick: () => void } },
    ];
    expect(title).toBe('Synced with iMac');
    expect(options.description).toBe('2 servers added');
    expect(options.action.label).toBe('Undo…');
    options.action.onClick();
    expect(history.openSyncHistory).toHaveBeenCalledWith({ record: 'r-1', undo: true });
  });

  it('says nothing of an automatic sync that changed nothing here, or while the window is hidden', () => {
    sync({ outgoing: true, auto: true }, summary(0, null));
    visible('hidden');
    sync({ outgoing: false, auto: true }, summary(2, 'r-2'));
    expect(toast.success).not.toHaveBeenCalled();
  });

  it('tells of an automatic sync that left changes waiting, though nothing changed here', () => {
    sync({ outgoing: true, auto: true }, { ...summary(0, 'r-4'), deferred: 2, conflicts: 1 });
    expect(toast.success).toHaveBeenCalledTimes(1);
    const options = toast.success.mock.calls[0]?.[1];
    expect(options).toMatchObject({ description: '3 changes wait for you' });
    // Nothing changed here: nothing to undo.
    expect(options).not.toHaveProperty('action');
  });

  it('puts what waits before what changed', () => {
    sync({ outgoing: true, auto: true }, { ...summary(2, 'r-5'), deferred: 1 });
    expect(toast.success.mock.calls[0]?.[1]).toMatchObject({
      description: '1 change waits for you; 2 servers added',
      action: { label: 'Undo…' },
    });
  });

  /** What `setStatus` asked to read again: every query, or only the devices. */
  function refreshed(spy: { mock: { calls: unknown[][] } }) {
    const calls = spy.mock.calls.map(([filters]) => filters as Record<string, unknown>);
    return {
      all: calls.some((filters) => 'predicate' in filters),
      devices: calls.some(
        (filters) => JSON.stringify(filters.queryKey) === JSON.stringify(nearbyKeys.devices),
      ),
    };
  }

  it('reads the rows again after an automatic sync that changed nothing here, and only them', () => {
    const spy = vi.spyOn(queryClient, 'invalidateQueries');
    sync({ outgoing: true, auto: true }, summary(0, null));
    expect(refreshed(spy)).toEqual({ all: false, devices: true });
    spy.mockClear();
    sync({ outgoing: true, auto: true }, summary(2, 'r-6'));
    expect(refreshed(spy).all).toBe(true);
    spy.mockRestore();
  });

  it('reads the rows again after a sync that failed', () => {
    const spy = vi.spyOn(queryClient, 'invalidateQueries');
    const pairing: Pairing = {
      id: nextId++,
      peer: 'iMac',
      kind: 'sync',
      phone: false,
      received: null,
      outgoing: true,
      auto: true,
      phase: { type: 'syncing', percent: null },
    };
    setStatus(status(pairing));
    setStatus(status({ ...pairing, phase: { type: 'failed', reason: 'timedOut' } }));
    expect(refreshed(spy)).toEqual({ all: false, devices: true });
    spy.mockRestore();
  });

  it('reads the rows again when a device comes or goes', () => {
    const spy = vi.spyOn(queryClient, 'invalidateQueries');
    const here = (ownFound: string[]) => ({
      ...status(null as unknown as Pairing),
      pairing: null,
      ownFound,
    });
    setStatus(here(['aW1hYw==']));
    expect(refreshed(spy).devices).toBe(false);
    setStatus(here(['aW1hYw==']));
    expect(refreshed(spy).devices).toBe(false);
    setStatus(here([]));
    expect(refreshed(spy)).toEqual({ all: false, devices: true });
    spy.mockRestore();
  });

  it('leaves a sync by hand to its dialog, and tells of one another device started', () => {
    sync({ outgoing: true, auto: false }, summary(2, 'r-3'));
    expect(toast.success).not.toHaveBeenCalled();
    sync({ outgoing: false, auto: false }, summary(1, null));
    expect(toast.success).toHaveBeenCalledTimes(1);
    // Nothing to undo kept: no Undo.
    expect(toast.success.mock.calls[0]?.[1]).not.toHaveProperty('action');
  });
});

describe('lossNotice', () => {
  it('says which device says that one is lost, and opens the question', () => {
    const device = (key: string, name: string) => ({
      key,
      name,
      firstName: null,
      phone: false,
      since: '2026-12-01T08:00:00Z',
      from: null,
      addedHere: true,
    });
    const asked: LossQuestion = {
      device: device('YWly', 'MacBook Air'),
      by: device('ZGVzaw==', 'Desktop'),
      lost: '2026-12-22T19:00:00Z',
    };
    lossNotice([asked]);
    expect(toast.warning).toHaveBeenCalledWith(
      'Desktop says MacBook Air is lost',
      expect.objectContaining({ description: 'Syncing with both is paused until you answer.' }),
    );
    toast.warning.mock.calls[0]?.[1].action.onClick();
    expect(question.openLossQuestion).toHaveBeenCalledWith(asked);
  });
});
