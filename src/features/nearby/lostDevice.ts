// The lost device being dealt with, app-wide: My devices and its notices open
// it, and so does the answer to a question about a loss, on any page.

import { useSyncExternalStore } from 'react';

/** A device to mark lost, or one marked already. */
export interface DeviceToLose {
  /** Its device key. */
  key: string;
  name: string;
  phone: boolean;
  /** When it was marked lost; `null` before that. */
  lost: string | null;
}

let open: DeviceToLose | null = null;
const listeners = new Set<() => void>();

/** Opens the dialog about `device`; `null` closes it. */
export function openLostDevice(device: DeviceToLose | null): void {
  open = device;
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useOpenLostDevice(): DeviceToLose | null {
  return useSyncExternalStore(subscribe, () => open);
}
