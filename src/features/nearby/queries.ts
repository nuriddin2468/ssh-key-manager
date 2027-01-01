// The Nearby status, contacts and the user's devices, kept current by the
// backend's events.

import { useQuery } from '@tanstack/react-query';
import { isTauri } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';
import { useEffect } from 'react';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { invalidateAll, queryClient, useVaultStatus } from '@/api/queries';
import type { LossQuestion } from '@/bindings/LossQuestion';
import type { NearbyStatus } from '@/bindings/NearbyStatus';
import type { Pairing } from '@/bindings/Pairing';
import type { SyncSummary } from '@/bindings/SyncSummary';
import { TOAST_ACTION_CLASSES } from '@/components/ui/toast';
import i18n from '@/i18n';
import { openLossQuestion } from './lossQuestion';
import { changedHere, summaryLine } from './model';
import { openSyncHistory } from './syncHistory';

/** Emitted by the backend with the whole status (see `nearby/mod.rs`). */
const CHANGED_EVENT = 'nearby-changed';
/** Emitted when a pairing added a contact. */
const CONTACTS_EVENT = 'nearby-contacts';
/** Emitted when the user's devices changed. */
const DEVICES_EVENT = 'nearby-devices';
/** Emitted when the sync history changed: a sync kept, or one undone (see `nearby/history.rs`). */
const HISTORY_EVENT = 'sync-history-changed';
/** Emitted with the questions about a lost device that came up (see `nearby/losses.rs`). */
const LOSS_EVENT = 'nearby-loss-asked';
/** The same events from the dev backend, as window events. */
export const MOCK_CHANGED_EVENT = 'sshkm-mock:nearby-changed';
export const MOCK_CONTACTS_EVENT = 'sshkm-mock:nearby-contacts';
export const MOCK_DEVICES_EVENT = 'sshkm-mock:nearby-devices';
export const MOCK_HISTORY_EVENT = 'sshkm-mock:sync-history-changed';
export const MOCK_LOSS_EVENT = 'sshkm-mock:nearby-loss-asked';

export const nearbyKeys = {
  status: ['nearby', 'status'] as const,
  contacts: ['nearby', 'contacts'] as const,
  devices: ['nearby', 'devices'] as const,
  /** Under `devices`, so the devices' event refreshes it too. */
  lost: ['nearby', 'devices', 'lost'] as const,
  /** As `lost`, like the next two: the others' keys and the devices removed are in the vault. */
  losses: ['nearby', 'devices', 'losses'] as const,
  lostKeys: (device: string) => ['nearby', 'devices', 'lostKeys', device] as const,
  removed: ['nearby', 'devices', 'removed'] as const,
  /** Under `devices` too: marking one lost may say that it has the folder. */
  vaultFolder: ['nearby', 'devices', 'vaultFolder'] as const,
  /** Under `devices` too: a sync leaves less that only this computer has. */
  startOver: ['nearby', 'devices', 'startOver'] as const,
  startedOver: ['nearby', 'startedOver'] as const,
  /** Under `devices` too: a sync may bring a new recovery key. */
  recovery: ['nearby', 'devices', 'recovery'] as const,
  vaultCloud: ['nearby', 'vaultCloud'] as const,
  firewall: ['nearby', 'firewall'] as const,
  history: ['nearby', 'history'] as const,
  record: (id: string) => ['nearby', 'history', id] as const,
  /**
   * An Undo's preview. Not under `history`, and left out of `invalidateAll`: the
   * backend keeps the preview for the Undo, and fetching it again plans anew.
   */
  undo: (id: string) => ['nearby', 'undo', id] as const,
};

export const useNearby = () => useQuery({ queryKey: nearbyKeys.status, queryFn: api.nearbyStatus });

/** The paired devices; they live in the vault, so only while it is unlocked. */
export function useContacts() {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.contacts,
    queryFn: api.nearbyContacts,
    enabled: unlocked,
  });
}

/** The user's devices, this computer among them; kept in the vault too. */
export function useMyDevices() {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.devices,
    queryFn: api.nearbyDevices,
    enabled: unlocked,
  });
}

/** The devices marked lost that this computer isn't done with yet. */
export function useLostDevices() {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.lost,
    queryFn: api.nearbyLostDevices,
    enabled: unlocked,
  });
}

/** The SSH keys of `device`, lost or about to be, and which of them the user's others need. */
export function useLostKeys(device: string) {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.lostKeys(device),
    queryFn: () => api.nearbyLostKeys(device),
    enabled: unlocked,
  });
}

/** The devices removed from the user's that can still be marked lost. */
export function useRemovedDevices() {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.removed,
    queryFn: api.nearbyRemovedDevices,
    enabled: unlocked,
  });
}

/** What starting over on this computer would take away; asked anew each time its dialog opens. */
export function useStartOverPreview() {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.startOver,
    queryFn: api.nearbyStartOverPreview,
    enabled: unlocked,
    gcTime: 0,
  });
}

/** What starting over did here, while this computer has no vault. */
export function useStartedOver() {
  const missing = useVaultStatus().data?.state === 'missing';
  return useQuery({
    queryKey: nearbyKeys.startedOver,
    queryFn: api.nearbyStartedOver,
    enabled: missing,
  });
}

/** Where the vault's file is, as far as who else may have it goes. */
export function useVaultFolder() {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.vaultFolder,
    queryFn: api.nearbyVaultFolder,
    enabled: unlocked,
  });
}

/** What the user's other devices say of a lost one, for this user to answer. */
export function useLossQuestions() {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.losses,
    queryFn: api.nearbyLossQuestions,
    enabled: unlocked,
  });
}

/** What there is to say of a recovery key made on another of the user's devices. */
export function useRecoveryNews() {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.recovery,
    queryFn: api.nearbyRecoveryNews,
    enabled: unlocked,
  });
}

/** The cloud service whose folder holds the vault, if one does: its entries then sync through it. */
export function useVaultCloud() {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.vaultCloud,
    queryFn: api.nearbyVaultCloud,
    enabled: unlocked,
  });
}

/** The syncs with the user's devices this computer keeps, newest first; only while the vault is unlocked. */
export function useSyncHistory(enabled = true) {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.history,
    queryFn: api.nearbyHistory,
    enabled: unlocked && enabled,
  });
}

/** One sync of the history, item by item. */
export function useSyncRecord(id: string | null) {
  const unlocked = useVaultStatus().data?.state === 'unlocked';
  return useQuery({
    queryKey: nearbyKeys.record(id ?? ''),
    queryFn: () => api.nearbyHistoryRecord(id ?? ''),
    enabled: unlocked && id !== null,
  });
}

/** A sync's toast keeps to three lines: a long summary is in the history. */
const SHORT_DESCRIPTION = '!line-clamp-3';

/** Steps after which the vault or `~/.ssh` changed. */
const CHANGES = new Set(['received', 'added', 'joined', 'synced']);

/** Puts a status the backend sent into the cache. */
export function setStatus(status: NearbyStatus): void {
  const before = queryClient.getQueryData<NearbyStatus>(nearbyKeys.status);
  queryClient.setQueryData(nearbyKeys.status, status);
  // A device came or went: its row says how automatic syncs with it went
  // only while it is here.
  if (before && !sameDevices(before.ownFound, status.ownFound))
    void queryClient.invalidateQueries({ queryKey: nearbyKeys.devices });
  const pairing = status.pairing;
  const step = pairing?.phase.type;
  const was = before?.pairing?.id === pairing?.id ? before?.pairing?.phase.type : undefined;
  if (!pairing || !step || step === was) return;
  const phase = pairing.phase;
  // An automatic sync that changed nothing here has nothing to show.
  const unchanged = pairing.auto && (phase.type !== 'synced' || !changedHere(phase.summary));
  // Something went into the vault or ~/.ssh: show it everywhere.
  if (CHANGES.has(step) && !unchanged) void invalidateAll();
  // A sync ended: the devices' rows say what waits and how syncs went.
  else if (pairing.kind === 'sync' && (step === 'synced' || step === 'failed'))
    void queryClient.invalidateQueries({ queryKey: nearbyKeys.devices });
  if (phase.type === 'synced') syncNotice(pairing, phase.summary);
}

/** Whether two lists of the user's devices found hold the same keys. */
function sameDevices(one: string[], other: string[]): boolean {
  if (one.length !== other.length) return false;
  const keys = new Set(one);
  return other.every((key) => keys.has(key));
}

/**
 * A word after a sync the user didn't watch: one another of their devices
 * started, or an automatic one that changed something here or left changes
 * waiting, while the window shows. "Undo…" opens its Undo when the history
 * keeps it.
 */
function syncNotice(pairing: Pairing, summary: SyncSummary): void {
  if (pairing.kind !== 'sync' || (pairing.outgoing && !pairing.auto)) return;
  const changed = changedHere(summary);
  const waiting = summary.deferred + summary.conflicts;
  if (pairing.auto && (document.visibilityState !== 'visible' || (!changed && waiting === 0)))
    return;
  // First what waits, as the device's row says it (a sync by hand reviews
  // it), then what changed: at most three lines, the rest in the history.
  const lines: string[] = waiting > 0 ? [i18n.t('nearby.devices.waits', { count: waiting })] : [];
  if (changed || !pairing.auto) lines.push(summaryLine(i18n.t, summary));
  // Nothing changed here: nothing to undo.
  const record = changed ? summary.record : null;
  toast.success(i18n.t('nearby.sync.notice', { peer: pairing.peer ?? '' }), {
    description: lines.join('; '),
    classNames: { ...TOAST_ACTION_CLASSES, description: SHORT_DESCRIPTION },
    ...(record
      ? {
          duration: 10_000,
          action: {
            label: i18n.t('nearby.sync.undoToast'),
            onClick: () => openSyncHistory({ record, undo: true }),
          },
        }
      : {}),
  });
}

/** Another device says one is lost: a word on any page, with "Answer…" for the question. */
export function lossNotice(questions: LossQuestion[]): void {
  for (const question of questions) {
    const { by, device } = question;
    toast.warning(i18n.t('nearby.loss.notice', { by: by.name, name: device.name }), {
      id: `loss ${device.key} ${by.key}`,
      description: i18n.t('nearby.loss.noticeText'),
      duration: 10_000,
      classNames: TOAST_ACTION_CLASSES,
      action: { label: i18n.t('nearby.loss.answer'), onClick: () => openLossQuestion(question) },
    });
  }
}

/** App-wide: follows the backend's events. Mounted once in the shell. */
export function useNearbyEvents(): void {
  useEffect(() => {
    const contacts = () => void queryClient.invalidateQueries({ queryKey: nearbyKeys.contacts });
    const devices = () => void queryClient.invalidateQueries({ queryKey: nearbyKeys.devices });
    const history = () => void queryClient.invalidateQueries({ queryKey: nearbyKeys.history });
    if (isTauri()) {
      const unlisten = [
        listen<NearbyStatus>(CHANGED_EVENT, (event) => setStatus(event.payload)),
        listen(CONTACTS_EVENT, contacts),
        listen(DEVICES_EVENT, devices),
        listen(HISTORY_EVENT, history),
        listen<LossQuestion[]>(LOSS_EVENT, (event) => lossNotice(event.payload)),
      ];
      return () => {
        for (const promise of unlisten) void promise.then((stop) => stop());
      };
    }
    if (!import.meta.env.DEV) return undefined;
    const changed = (event: Event) => setStatus((event as CustomEvent<NearbyStatus>).detail);
    const asked = (event: Event) => lossNotice((event as CustomEvent<LossQuestion[]>).detail);
    window.addEventListener(MOCK_CHANGED_EVENT, changed);
    window.addEventListener(MOCK_CONTACTS_EVENT, contacts);
    window.addEventListener(MOCK_DEVICES_EVENT, devices);
    window.addEventListener(MOCK_HISTORY_EVENT, history);
    window.addEventListener(MOCK_LOSS_EVENT, asked);
    return () => {
      window.removeEventListener(MOCK_CHANGED_EVENT, changed);
      window.removeEventListener(MOCK_CONTACTS_EVENT, contacts);
      window.removeEventListener(MOCK_DEVICES_EVENT, devices);
      window.removeEventListener(MOCK_HISTORY_EVENT, history);
      window.removeEventListener(MOCK_LOSS_EVENT, asked);
    };
  }, []);
}
