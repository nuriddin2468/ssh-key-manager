// Small pure helpers for the Nearby page, the pairing dialog and the sync
// dialog.

import type { TFunction } from 'i18next';
import type { Conflict } from '@/bindings/Conflict';
import type { Pairing } from '@/bindings/Pairing';
import type { PairingFailure } from '@/bindings/PairingFailure';
import type { Review } from '@/bindings/Review';
import type { Server } from '@/bindings/Server';
import type { SyncChangeOp } from '@/bindings/SyncChangeOp';
import type { SyncCounts } from '@/bindings/SyncCounts';
import type { SyncItemKind } from '@/bindings/SyncItemKind';
import type { SyncRecordCounts } from '@/bindings/SyncRecordCounts';
import type { SyncSummary } from '@/bindings/SyncSummary';
import type { SyncTouchOp } from '@/bindings/SyncTouchOp';
import type { SyncUndone } from '@/bindings/SyncUndone';
import type { Took } from '@/bindings/Took';
import type { VaultChange } from '@/bindings/VaultChange';
import type { VaultConflict } from '@/bindings/VaultConflict';
import type { VaultCounts } from '@/bindings/VaultCounts';
import type { VaultOff } from '@/bindings/VaultOff';
import { cloudName } from '@/features/envs/files/model';
import { AppError } from '@/lib/ipc';

/** Seconds left until `until` (RFC 3339), never below zero; `null` without one. */
export function secondsLeft(until: string | null, now: number = Date.now()): number | null {
  if (!until) return null;
  const end = new Date(until).getTime();
  if (Number.isNaN(end)) return null;
  return Math.max(0, Math.round((end - now) / 1000));
}

/** `9:05` — minutes and seconds. */
export function clock(seconds: number): string {
  const minutes = Math.floor(seconds / 60);
  return `${minutes}:${String(seconds % 60).padStart(2, '0')}`;
}

/** The pairing is still waiting for something (it can be cancelled). */
export function isActive(pairing: Pairing | null | undefined): boolean {
  if (!pairing) return false;
  const { type } = pairing.phase;
  return ACTIVE.has(type);
}

/**
 * A conversation going on that the user's own wait for: not an automatic
 * sync, which a sync or pairing the user starts waits out on its own.
 */
export function blocksUser(pairing: Pairing | null | undefined): boolean {
  return isActive(pairing) && !pairing?.auto;
}

/** Whether a sync changed anything on this computer: hosts, server keys, the vault or the devices. */
export function changedHere(summary: SyncSummary): boolean {
  const { vault } = summary;
  const counts = [vault.logins, vault.environments, vault.shared, vault.folders];
  return (
    summary.added + summary.changed + summary.removed + summary.keysAdded > 0 ||
    summary.devicesAdded.length > 0 ||
    counts.some((c) => c.added + c.changed + c.removed > 0)
  );
}

/** Why automatic syncs with a device keep failing, in short. */
export type AutoReason = 'unreachable' | 'timedOut' | 'broken' | 'version' | 'locked' | 'other';

/** The short reason for a failure, as the end of "Didn't sync automatically: …". */
export function autoFailure(reason: PairingFailure): AutoReason {
  switch (reason) {
    case 'unreachable':
    case 'timedOut':
      return reason;
    case 'peerLeft':
    case 'broken':
      return 'broken';
    case 'version':
    case 'peerUnsupported':
    case 'oldRecoveryKey':
      return 'version';
    case 'vaultLocked':
      return 'locked';
    default:
      return 'other';
  }
}

const ACTIVE = new Set([
  'connecting',
  'compare',
  'waiting',
  'nameMismatch',
  'offering',
  'offered',
  'authorize',
  'approving',
  'transfer',
  'setMaster',
  'syncing',
  'decide',
]);

/** Failures the user should try again after, as opposed to a decision. */
export function canRetry(reason: PairingFailure): boolean {
  return ![
    'declined',
    'peerDeclined',
    'cancelled',
    'refused',
    'turned',
    'otherVault',
    'notOwn',
    'autoOff',
    // Again once the question is answered.
    'lossAsked',
    'peerLossAsked',
    'unsupported',
    'peerUnsupported',
    // Again once the app there is updated.
    'oldRecoveryKey',
  ].includes(reason);
}

/** Whole percent of `done` out of `total`; 0 without a total. */
export function percent(done: number, total: number): number {
  if (total <= 0) return 0;
  return Math.min(100, Math.floor((done / total) * 100));
}

/** The vault's kinds of items, in the order the dialogs list them. */
export const VAULT_KINDS: (keyof VaultCounts)[] = ['logins', 'environments', 'shared', 'folders'];

/** Where an item's kind is counted in a sync's summary. */
export function kindKey(kind: SyncItemKind): keyof VaultCounts {
  const keys: Record<SyncItemKind, keyof VaultCounts> = {
    login: 'logins',
    environment: 'environments',
    shared: 'shared',
    folder: 'folders',
  };
  return keys[kind];
}

/** One line per kind of the vault's items a sync changed: "Passwords: 3 added, 1 changed". */
export function vaultLines(t: TFunction, counts: VaultCounts): string[] {
  return VAULT_KINDS.flatMap((kind) => {
    const { added, changed, removed } = counts[kind];
    const changes = [
      added ? t('nearby.sync.vault.added', { count: added }) : null,
      changed ? t('nearby.sync.vault.changed', { count: changed }) : null,
      removed ? t('nearby.sync.vault.removed', { count: removed }) : null,
    ].filter((part) => part !== null);
    return changes.length > 0
      ? [
          t('nearby.sync.vault.line', {
            kind: t(`nearby.sync.vault.kinds.${kind}`),
            changes: changes.join(', '),
          }),
        ]
      : [];
  });
}

/** What happened to the hosts, then to server keys (`keys`), in one line; then the vault by kind. */
function countLines(
  t: TFunction,
  hosts: SyncCounts,
  keys: string | null,
  vault: VaultCounts,
): string[] {
  const parts = [
    hosts.added ? t('nearby.sync.added', { count: hosts.added }) : null,
    hosts.changed ? t('nearby.sync.changed', { count: hosts.changed }) : null,
    hosts.removed ? t('nearby.sync.removed', { count: hosts.removed }) : null,
    keys,
  ].filter((part) => part !== null);
  return [...(parts.length > 0 ? [parts.join(', ')] : []), ...vaultLines(t, vault)];
}

/** The lines of what one side changed: hosts and server keys, then the vault by kind. */
function changeLines(
  t: TFunction,
  hosts: SyncCounts,
  keysAdded: number,
  vault: VaultCounts,
): string[] {
  const keys = keysAdded ? t('nearby.sync.keysAdded', { count: keysAdded }) : null;
  return countLines(t, hosts, keys, vault);
}

/** What a sync changed here, and the devices it made the user's, which are always named. */
function hereChanges(t: TFunction, summary: SyncSummary): string[] {
  return recordLines(t, { ...summary, hosts: summary });
}

/** What a sync of the history changed here; none when it changed nothing. */
export function recordLines(
  t: TFunction,
  counts: Pick<SyncRecordCounts, 'hosts' | 'keysAdded' | 'vault' | 'devicesAdded'>,
): string[] {
  return [
    ...changeLines(t, counts.hosts, counts.keysAdded, counts.vault),
    ...(counts.devicesAdded.length > 0
      ? [t('nearby.sync.devicesAdded', { names: counts.devicesAdded.join(', ') })]
      : []),
  ];
}

/** What an Undo changed: hosts, then server keys, then the vault by kind; none when nothing. */
export function undoneLines(t: TFunction, done: SyncUndone): string[] {
  const keys = done.keysRemoved
    ? t('nearby.history.done.keysRemoved', { count: done.keysRemoved })
    : null;
  return countLines(t, done.hosts, keys, done.vault);
}

/**
 * Whether a command was refused because a sync with one of the user's devices,
 * an Undo of one or a new recovery key is under way (`ErrorCode::Busy`): one the
 * user waits out.
 */
export function isBusy(error: unknown): boolean {
  return AppError.from(error).code === 'busy';
}

/** What a sync did to an item, for the sync history: "Changed: Password, URL". */
export function touchText(t: TFunction, op: SyncTouchOp, fields: string[]): string {
  if (op === 'changed') {
    return fields.length > 0
      ? t('nearby.history.op.changed', { fields: fields.join(', ') })
      : t('nearby.history.op.changedPlain');
  }
  return t(`nearby.history.op.${op}`);
}

/** What an Undo does to one of the vault's items: entries go to the recycle bin, never deleted. */
export function undoText(t: TFunction, change: VaultChange): string {
  if (change.op === 'add') return t('nearby.history.preview.does.add');
  if (change.op === 'delete') {
    return change.kind === 'folder'
      ? t('nearby.history.preview.does.delete')
      : t('nearby.history.preview.does.bin');
  }
  if (change.removal) return t('nearby.history.preview.does.bin');
  if (change.fromBin) return t('nearby.history.preview.does.fromBin');
  return t('nearby.history.preview.does.update');
}

/** What an Undo does to a host. */
export function hostUndoText(t: TFunction, op: SyncChangeOp): string {
  const keys = { add: 'add', update: 'update', delete: 'delete' } as const;
  return t(`nearby.history.preview.does.${keys[op]}`);
}

/** The lines of what a sync changed here: hosts and server keys, then the vault by kind. */
export function summaryLines(t: TFunction, summary: SyncSummary): string[] {
  const lines = hereChanges(t, summary);
  return lines.length > 0 ? lines : [t('nearby.sync.nothing')];
}

/** What a sync changed here, for the summary of both sides. */
export function hereLines(t: TFunction, summary: SyncSummary): string[] {
  const lines = hereChanges(t, summary);
  return lines.length > 0 ? lines : [t('nearby.sync.nothingToChange')];
}

/**
 * What a sync changed on the other side, as it said; `null` when it didn't
 * (a version before it, or its writes failed): not known, which is never
 * shown as nothing.
 */
export function thereLines(t: TFunction, there: Took | null): string[] | null {
  if (there === null) return null;
  const lines = changeLines(t, there.hosts, there.keysAdded, there.vault);
  return lines.length > 0 ? lines : [t('nearby.sync.nothingToChange')];
}

/** One line for what a sync changed here, e.g. "2 hosts added; Passwords: 1 changed". */
export function summaryLine(t: TFunction, summary: SyncSummary): string {
  return summaryLines(t, summary).join('; ');
}

/** Why the vault's entries didn't sync, in a sentence. */
export function vaultOffText(t: TFunction, off: VaultOff, peer: string): string {
  if (off.type === 'version') return t('nearby.sync.vault.offVersion', { peer });
  const service = cloudName(t, off.service);
  return off.here
    ? t('nearby.sync.vault.offCloudHere', { service, peer })
    : t('nearby.sync.vault.offCloudThere', { service, peer });
}

/** What each side did to an item in a conflict. */
export function conflictStory(t: TFunction, conflict: VaultConflict, peer: string): string {
  if (conflict.here === 'deleted') return t('nearby.sync.vault.deletedHere', { peer });
  if (conflict.there === 'deleted') return t('nearby.sync.vault.deletedThere', { peer });
  if (conflict.toBin) return t('nearby.sync.vault.binnedThere', { peer });
  return t('nearby.sync.vault.changedBoth', { peer });
}

/** The labels fields go under. */
type FieldKey =
  | 'title'
  | 'username'
  | 'password'
  | 'url'
  | 'notes'
  | 'otp'
  | 'link'
  | 'value'
  | 'variables'
  | 'files'
  | 'part'
  | 'folder'
  | 'tags'
  | 'look'
  | 'custom'
  | 'name';

/** KeePass's own text fields, by the label they go under. */
const STANDARD: Record<string, FieldKey> = {
  Title: 'title',
  UserName: 'username',
  Password: 'password',
  URL: 'url',
  Notes: 'notes',
  otp: 'otp',
  'Unrecognized 2FA secret': 'otp',
  'sshkm.kind': 'link',
  'sshkm.host': 'link',
  'sshkm.fingerprint': 'link',
};

/** Fields of an item's look and settings, shown as one. */
const LOOK = new Set([
  'icon',
  'fg',
  'bg',
  'overrideUrl',
  'autotype',
  'expiry',
  'qualityCheck',
  'sequence',
  'search',
]);

/** What a field of a synced item is, for people: an environment's variable by its name. */
export function fieldLabel(t: TFunction, field: string, kind: SyncItemKind): string {
  const label = (key: FieldKey) => t(`nearby.sync.vault.fields.${key}`);
  if (field.startsWith('s:')) {
    const name = field.slice(2);
    if (kind === 'shared' && name === 'Password') return label('value');
    if (kind === 'environment' && !['Title', 'Notes', 'Password'].includes(name)) {
      return name.replace(/^env\./, '');
    }
    const key = STANDARD[name];
    return key ? label(key) : name;
  }
  if (field.startsWith('a:')) return t('nearby.sync.vault.fields.file', { name: field.slice(2) });
  if (field === 'cd:sshkm.env') return label('variables');
  if (field === 'cd:sshkm.env.files') return label('files');
  if (field === 'cd:sshkm.env.part') return label('part');
  if (field.startsWith('cd:')) return label('custom');
  if (field === 'group') return label('folder');
  if (field === 'tags') return label('tags');
  if (field === 'name') return label('name');
  if (field === 'notes') return label('notes');
  if (LOOK.has(field)) return label('look');
  return field;
}

/** The labels of a conflict's fields, each once. */
export function fieldLabels(t: TFunction, fields: string[], kind: SyncItemKind): string[] {
  return [...new Set(fields.map((field) => fieldLabel(t, field, kind)))];
}

/**
 * Whether a field holds a 2FA secret, as this app, KeePassXC or KeePass's plugins write it
 * (`otp`, `TOTP Seed`, `TimeOtp-Secret-…`, `HmacOtp-Secret-…`), in any letter case: never shown.
 */
function isOtpField(field: string): boolean {
  const name = field.slice(2).toLowerCase();
  return (
    ['otp', 'unrecognized 2fa secret', 'totp seed'].includes(name) ||
    name.startsWith('timeotp-secret') ||
    name.startsWith('hmacotp-secret')
  );
}

/** Whether the user may see a field's two values: a text field, never a 2FA secret. */
export function canShow(field: string): boolean {
  return field.startsWith('s:') && !isOtpField(field);
}

/**
 * Whether the app shows `field` of `item` while `review` is open, as it decides: a field
 * {@link canShow} allows that differs in a conflict both computers changed.
 */
export function mayShow(review: Review, item: string, field: string): boolean {
  return (
    canShow(field) &&
    review.vault.conflicts.some(
      (conflict) =>
        conflict.id === item &&
        conflict.here === 'changed' &&
        conflict.there === 'changed' &&
        conflict.fields.includes(field),
    )
  );
}

/** The vault's deletions, by kind in the dialogs' order: each kind's label and names. */
export function deletionGroups(
  t: TFunction,
  deletions: VaultChange[],
): { kind: string; names: string[] }[] {
  return VAULT_KINDS.flatMap((kind) => {
    const names = deletions
      .filter((change) => kindKey(change.kind) === kind)
      .map((change) =>
        change.fromBin ? `${change.label} (${t('nearby.sync.vault.fromBin')})` : change.label,
      );
    return names.length > 0 ? [{ kind: t(`nearby.sync.vault.kinds.${kind}`), names }] : [];
  });
}

/** The fields of a conflict's two versions, key by key, with where they differ. */
export function conflictRows(
  conflict: Conflict,
): { key: string; mine: string | null; theirs: string | null; differs: boolean }[] {
  const keys: string[] = [];
  for (const field of [...(conflict.mine?.fields ?? []), ...(conflict.theirs?.fields ?? [])]) {
    if (!keys.some((key) => key.toLowerCase() === field.key.toLowerCase())) keys.push(field.key);
  }
  const value = (side: Conflict['mine'], key: string) =>
    side?.fields
      .find((field) => field.key.toLowerCase() === key.toLowerCase())
      ?.values.join(', ') ?? null;
  return keys.map((key) => {
    const mine = value(conflict.mine, key);
    const theirs = value(conflict.theirs, key);
    return { key, mine, theirs, differs: mine !== theirs };
  });
}

/** Where a server's password goes: `user@host`, with the port unless it is 22. */
export function serverAddress(server: Server): string {
  const port = server.port === 22 ? '' : `:${server.port}`;
  return `${server.user}@${server.hostName}${port}`;
}

/** A `host:port` the backend can try: a host and a port from 1 to 65535. */
export function isAddress(text: string): boolean {
  const match = /^(\[[0-9a-fA-F:.]+\]|[^\s:[\]]+):(\d{1,5})$/.exec(text.trim());
  if (!match) return false;
  const port = Number(match[2]);
  return port >= 1 && port <= 65_535;
}
