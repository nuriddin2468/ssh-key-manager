// Whether the sync history is open, app-wide: My devices opens it, and a
// sync's summary opens its Undo.

import { useSyncExternalStore } from 'react';

export interface SyncHistoryTarget {
  /** A sync to open at once, by its record's id. */
  record?: string;
  /** Straight to what undoing `record` would do. */
  undo?: boolean;
  /** Counts the openings, so each one starts afresh. */
  seq: number;
}

let target: SyncHistoryTarget | null = null;
let seq = 0;
const listeners = new Set<() => void>();

function set(next: SyncHistoryTarget | null): void {
  target = next;
  for (const listener of listeners) listener();
}

/** Opens the history: its list, or one sync (`record`), or that sync's Undo (`undo`). */
export function openSyncHistory(open: { record?: string; undo?: boolean } = {}): void {
  seq += 1;
  set({ ...open, seq });
}

export function closeSyncHistory(): void {
  set(null);
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** What the history was opened on; `null` while it is closed. */
export function useSyncHistoryTarget(): SyncHistoryTarget | null {
  return useSyncExternalStore(subscribe, () => target);
}
