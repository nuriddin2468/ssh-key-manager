// Whether others of the user's computers have a key too: people copy one key
// pair to several, and taking it off a server would lock those out.

import { useQuery } from '@tanstack/react-query';
import { api } from '@/api/commands';
import type { KeyElsewhere } from './plan';

/** Asked anew before each removal. When it can't be told, for whatever reason, one may have it. */
export async function keyElsewhere(fingerprint: string | null): Promise<KeyElsewhere> {
  if (!fingerprint) return [];
  try {
    return await api.nearbyKeyAlsoOn(fingerprint);
  } catch {
    return 'locked';
  }
}

/** The same for showing; asked again when the user's devices change. */
export const useKeyElsewhere = (fingerprint: string | null): KeyElsewhere =>
  useQuery({
    queryKey: ['nearby', 'devices', 'keyElsewhere', fingerprint],
    queryFn: () => keyElsewhere(fingerprint),
  }).data ?? [];
