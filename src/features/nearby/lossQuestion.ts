// The question about a lost device that is open, app-wide: My devices lists
// the questions, and a toast opens one from any page.

import { useSyncExternalStore } from 'react';
import type { LossQuestion } from '@/bindings/LossQuestion';

let open: LossQuestion | null = null;
const listeners = new Set<() => void>();

/** Opens `question`; `null` closes the one open. */
export function openLossQuestion(question: LossQuestion | null): void {
  open = question;
  for (const listener of listeners) listener();
}

function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useOpenLossQuestion(): LossQuestion | null {
  return useSyncExternalStore(subscribe, () => open);
}
