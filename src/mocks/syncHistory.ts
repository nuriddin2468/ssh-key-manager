// The sync history and its Undo, for the dev backend: a few syncs kept, one
// that can't be read, and each mock sync adds one. `?nearby=undo` makes an
// Undo end with each of its notes.

import type { SyncHistoryItem } from '@/bindings/SyncHistoryItem';
import type { SyncHistoryRecord } from '@/bindings/SyncHistoryRecord';
import type { SyncHistoryVaultItem } from '@/bindings/SyncHistoryVaultItem';
import type { SyncRecordCounts } from '@/bindings/SyncRecordCounts';
import type { SyncSummary } from '@/bindings/SyncSummary';
import type { SyncUndoChoices } from '@/bindings/SyncUndoChoices';
import type { SyncUndone } from '@/bindings/SyncUndone';
import type { SyncUndoPreview } from '@/bindings/SyncUndoPreview';
import type { VaultChange } from '@/bindings/VaultChange';
import type { VaultCounts } from '@/bindings/VaultCounts';
import { MOCK_HISTORY_EVENT } from '@/features/nearby/queries';

const SWITCH = new URLSearchParams(window.location.search).get('nearby');
const HOUR = 3600 * 1000;
const uuid = (n: number) => `9b1d4e20-5c2a-4f7e-8d31-6a0c5e9f2b${String(n).padStart(2, '0')}`;

const noVault = (): VaultCounts => ({
  logins: { added: 0, changed: 0, removed: 0 },
  environments: { added: 0, changed: 0, removed: 0 },
  shared: { added: 0, changed: 0, removed: 0 },
  folders: { added: 0, changed: 0, removed: 0 },
});

function counts(record: Omit<SyncHistoryRecord, 'counts'>, there: boolean): SyncRecordCounts {
  const vault = noVault();
  const keys = {
    login: 'logins',
    environment: 'environments',
    shared: 'shared',
    folder: 'folders',
  };
  for (const item of record.items) {
    const kind = vault[keys[item.kind] as keyof VaultCounts];
    if (item.op === 'added' || item.op === 'unbinned') kind.added += 1;
    else if (item.op === 'changed') kind.changed += 1;
    else kind.removed += 1;
  }
  const hosts = { added: 0, changed: 0, removed: 0 };
  for (const host of record.hosts) {
    if (host.op === 'added') hosts.added += 1;
    else if (host.op === 'changed') hosts.changed += 1;
    else hosts.removed += 1;
  }
  return {
    hosts,
    keysAdded: record.keys.length,
    vault,
    deferred: 0,
    deferredThere: 0,
    conflicts: 0,
    devicesAdded: [],
    there: there
      ? {
          hosts: { added: 1, changed: 0, removed: 0 },
          keysAdded: 0,
          vault: { ...noVault(), logins: { added: 1, changed: 0, removed: 0 } },
        }
      : null,
  };
}

function record(
  at: number,
  rest: Omit<SyncHistoryRecord, 'counts' | 'id' | 'at' | 'unreadable' | 'auto'> & {
    auto?: boolean;
  },
): SyncHistoryRecord {
  const base = {
    ...rest,
    auto: rest.auto ?? false,
    id: `${at}-mock`,
    at: new Date(at).toISOString(),
    unreadable: false,
  };
  return { ...base, counts: counts(base, rest.initiator) };
}

const now = Date.now();

const records: SyncHistoryRecord[] = [
  record(now - 2 * HOUR, {
    peerName: 'iMac at home',
    initiator: true,
    undone: null,
    undoneInPart: null,
    undoable: true,
    hosts: [
      { id: 'staging-web', op: 'added', fields: [] },
      { id: 'prod-api', op: 'changed', fields: ['HostName', 'Port'] },
      { id: 'old-vpn', op: 'removed', fields: [] },
    ],
    keys: [
      {
        host: 'staging-web',
        port: 22,
        keyType: 'ssh-ed25519',
        fingerprint: 'SHA256:Qm3vX8yJ2pL0aN6cT4rB9wE1uK7sD5fH3gZ2xC8vB4n',
      },
    ],
    items: [
      {
        id: uuid(1),
        kind: 'login',
        op: 'changed',
        fields: ['s:Password', 's:URL'],
        label: 'GitHub',
      },
      {
        id: uuid(2),
        kind: 'environment',
        op: 'added',
        fields: [],
        label: 'Shop · backend · prod',
      },
      { id: uuid(3), kind: 'login', op: 'binned', fields: [], label: 'Old CI token' },
      { id: uuid(4), kind: 'shared', op: 'removed', fields: [], label: 'Stripe key' },
      { id: uuid(5), kind: 'folder', op: 'added', fields: [], label: 'Work/Clients' },
    ],
    conflicts: [
      {
        id: 'prod-api',
        kind: null,
        label: 'prod-api',
        here: 'changed',
        there: 'changed',
        fields: ['HostName'],
        settled: 'theirs',
      },
      {
        id: uuid(1),
        kind: 'login',
        label: 'GitHub',
        here: 'changed',
        there: 'changed',
        fields: ['s:Password'],
        settled: 'mine',
      },
      {
        id: uuid(6),
        kind: 'environment',
        label: 'Shop · backend · staging',
        here: 'deleted',
        there: 'changed',
        fields: [],
        settled: 'later',
      },
    ],
  }),
  record(now - 26 * HOUR, {
    peerName: 'Pixel 9',
    initiator: false,
    undone: new Date(now - 25 * HOUR).toISOString(),
    undoneInPart: null,
    undoable: false,
    hosts: [],
    keys: [],
    items: [
      { id: uuid(7), kind: 'login', op: 'added', fields: [], label: 'Bank of Tashkent' },
      { id: uuid(8), kind: 'login', op: 'changed', fields: ['s:UserName'], label: 'AWS console' },
    ],
    conflicts: [],
  }),
  record(now - 3 * 24 * HOUR, {
    peerName: 'iMac at home',
    initiator: false,
    undone: null,
    undoneInPart: null,
    undoable: false,
    hosts: [],
    keys: [],
    items: [],
    conflicts: [],
  }),
];

/** Made with a device key this computer no longer has: listed, never opened. */
const unreadable: SyncHistoryItem = {
  id: `${now - 6 * 24 * HOUR}-gone`,
  at: new Date(now - 6 * 24 * HOUR).toISOString(),
  peerName: '',
  initiator: false,
  auto: false,
  unreadable: true,
  undone: null,
  undoneInPart: null,
  undoable: false,
  counts: null,
};

let previewed: string | null = null;

/** The parts of each sync an Undo did: a later one does only the rest, as the app's. */
const partsDone = new Map<string, Set<'hosts' | 'keys' | 'vault'>>();

const fail = (code: string, message: string) => Promise.reject({ code, message });

function changed(): void {
  window.dispatchEvent(new CustomEvent(MOCK_HISTORY_EVENT));
}

function item(record: SyncHistoryRecord): SyncHistoryItem {
  const { hosts: _hosts, keys: _keys, items: _items, conflicts: _conflicts, ...rest } = record;
  return rest;
}

/**
 * Keeps a mock sync in the history, as the app does when one ends: its id
 * for the summary. `auto`: an automatic sync.
 */
export function keepSyncRecord(peerName: string, summary: SyncSummary, auto = false): string {
  const at = Date.now();
  const kept: SyncHistoryRecord = {
    id: `${at}-mock`,
    at: new Date(at).toISOString(),
    peerName,
    initiator: true,
    auto,
    unreadable: false,
    undone: null,
    undoneInPart: null,
    undoable: true,
    counts: {
      hosts: { added: summary.added, changed: summary.changed, removed: summary.removed },
      keysAdded: summary.keysAdded,
      vault: summary.vault,
      deferred: summary.deferred,
      deferredThere: summary.deferredThere,
      conflicts: summary.conflicts,
      devicesAdded: summary.devicesAdded,
      there: summary.there,
    },
    hosts: (records[0]?.hosts ?? []).slice(0, 2),
    keys: records[0]?.keys ?? [],
    items: (records[0]?.items ?? []).slice(0, 3),
    conflicts: [],
  };
  records.unshift(kept);
  changed();
  return kept.id;
}

/** What Undo does to an item, from what the sync did to it. */
function undoChange(touched: SyncHistoryVaultItem): VaultChange {
  const back = {
    added: { op: 'delete', removal: true, fromBin: false },
    changed: { op: 'update', removal: false, fromBin: false },
    binned: { op: 'update', removal: false, fromBin: true },
    unbinned: { op: 'update', removal: true, fromBin: false },
    removed: { op: 'add', removal: false, fromBin: false },
  } as const;
  return {
    id: touched.id,
    kind: touched.kind,
    label: touched.label,
    ...back[touched.op],
    fields: touched.fields,
    risky: [],
    version: '',
  };
}

function preview(record: SyncHistoryRecord): SyncUndoPreview {
  const done = partsDone.get(record.id) ?? new Set();
  const full = preview_(record);
  return {
    ...full,
    hosts: done.has('hosts') ? [] : full.hosts,
    hostConflicts: done.has('hosts') ? [] : full.hostConflicts,
    keys: done.has('keys') ? [] : full.keys,
    vault: done.has('vault') ? [] : full.vault,
    vaultConflicts: done.has('vault') ? [] : full.vaultConflicts,
    unavailable: done.has('vault') ? [] : full.unavailable,
    returns: done.has('vault') ? [] : full.returns,
    vaultOff: done.has('vault') ? 'undone' : full.vaultOff,
  };
}

function preview_(record: SyncHistoryRecord): SyncUndoPreview {
  const [first, ...rest] = record.items;
  const asked = first?.op === 'changed' ? first : null;
  const vault = (asked ? rest : record.items).map(undoChange);
  const hostBack = { added: 'delete', changed: 'update', removed: 'add' } as const;
  const conflicted = record.hosts.find((host) => host.op === 'changed');
  return {
    id: record.id,
    at: record.at,
    peerName: record.peerName,
    hosts: record.hosts
      .filter((host) => host !== conflicted && host.op in hostBack)
      .map((host) => ({ id: host.id, op: hostBack[host.op as keyof typeof hostBack] })),
    keys: record.keys,
    vault,
    hostConflicts: conflicted
      ? [
          {
            id: conflicted.id,
            mine: {
              id: conflicted.id,
              fields: [
                { key: 'HostName', values: ['10.0.4.41'] },
                { key: 'Port', values: ['2222'] },
                { key: 'User', values: ['deploy'] },
              ],
            },
            theirs: {
              id: conflicted.id,
              fields: [
                { key: 'HostName', values: ['10.0.4.12'] },
                { key: 'User', values: ['deploy'] },
              ],
            },
          },
        ]
      : [],
    vaultConflicts: asked
      ? [
          {
            id: asked.id,
            kind: asked.kind,
            label: asked.label,
            here: 'changed',
            there: 'changed',
            fields: asked.fields,
            risky: [],
            toBin: false,
          },
        ]
      : [],
    unavailable:
      SWITCH === 'undo'
        ? [{ id: uuid(9), kind: 'login', op: 'removed', fields: [], label: 'Jenkins admin' }]
        : [],
    vaultOff: null,
    returns: vault
      .filter((change) => change.op === 'add')
      .map((change) => ({
        id: change.id,
        projects: SWITCH === 'undo' ? [] : ['Shop'],
        lost: SWITCH === 'undo' ? ['Billing'] : [],
      })),
    settled: false,
  };
}

/** Nothing to write or to choose: the backend marks such a record undone. */
function nothingLeft(plan: SyncUndoPreview): boolean {
  return (
    plan.hosts.length +
      plan.hostConflicts.length +
      plan.keys.length +
      plan.vault.length +
      plan.vaultConflicts.length ===
      0 && plan.vaultOff !== 'otherVault'
  );
}

function undone(plan: SyncUndoPreview, choices: SyncUndoChoices): SyncUndone {
  const vault = noVault();
  const keys = {
    login: 'logins',
    environment: 'environments',
    shared: 'shared',
    folder: 'folders',
  };
  const changes = [
    ...plan.vault,
    ...plan.vaultConflicts
      .filter((conflict) => choices.vault.includes(conflict.id))
      .map((conflict) => ({ ...conflict, op: 'update' as const })),
  ];
  for (const change of changes) {
    const kind = vault[keys[change.kind] as keyof VaultCounts];
    if (change.op === 'add') kind.added += 1;
    else if (change.op === 'update') kind.changed += 1;
    else kind.removed += 1;
  }
  const hosts = { added: 0, changed: 0, removed: 0 };
  for (const host of plan.hosts) {
    if (host.op === 'add') hosts.added += 1;
    else if (host.op === 'update') hosts.changed += 1;
    else hosts.removed += 1;
  }
  hosts.changed += choices.hosts.length;
  // Every note, the first time: a second Undo of the sync does what was left.
  const notes = SWITCH === 'undo' && !partsDone.has(plan.id);
  const keysLeft = notes && plan.keys.length > 0;
  return {
    hosts,
    // known_hosts changed meanwhile with the notes: none of its keys went.
    keysRemoved: keysLeft ? 0 : plan.keys.length,
    vault,
    skipped: notes ? ['GitHub'] : [],
    failed: notes ? ['Stripe key'] : [],
    kept: notes ? 1 : 0,
    notBack: notes ? [{ item: 'Stripe key', project: 'Billing' }] : [],
    hostsLeft: false,
    keysLeft,
    vaultLeft: false,
    partly: false,
  };
}

/** `busy` says whether a sync with one of the user's devices is under way. */
export function historyHandlers(
  busy: () => boolean,
): Record<string, (args: Record<string, unknown>) => unknown> {
  const find = (id: unknown) => records.find((kept) => kept.id === id);
  return {
    nearby_history: () => [...records.map(item), unreadable],
    nearby_history_record: ({ id }) =>
      find(id) ?? fail('not_found', "that sync isn't in the history"),
    nearby_undo_preview: ({ id }) => {
      if (busy()) return fail('busy', 'wait for the sync with your device to end');
      const kept = find(id);
      if (!kept) return fail('not_found', "that sync isn't in the history");
      if (kept.undone) return fail('already_exists', 'that sync was undone already');
      const plan = preview(kept);
      if (nothingLeft(plan)) {
        kept.undone = new Date().toISOString();
        kept.undoneInPart = null;
        kept.undoable = false;
        changed();
        return { ...plan, settled: true };
      }
      previewed = kept.id;
      return new Promise((resolve) => window.setTimeout(() => resolve(plan), 400));
    },
    nearby_undo_close: () => {
      previewed = null;
    },
    nearby_undo: ({ id, choices }) => {
      if (busy()) return fail('busy', 'wait for the sync with your device to end');
      const kept = find(id);
      if (!kept || previewed !== id) return fail('conflict', 'look at what Undo does again');
      previewed = null;
      const done = undone(preview(kept), choices as SyncUndoChoices);
      // The parts done are marked: the vault's stays with an item skipped or
      // failed, the keys' when known_hosts changed meanwhile.
      const parts = partsDone.get(kept.id) ?? new Set();
      parts.add('hosts');
      if (done.skipped.length + done.failed.length === 0) parts.add('vault');
      if (!done.keysLeft) parts.add('keys');
      partsDone.set(kept.id, parts);
      const now = new Date().toISOString();
      if (parts.size === 3) {
        kept.undone = now;
        kept.undoneInPart = null;
        kept.undoable = false;
      } else {
        kept.undoneInPart = now;
        done.partly = true;
      }
      changed();
      return new Promise((resolve) => window.setTimeout(() => resolve(done), 600));
    },
  };
}
