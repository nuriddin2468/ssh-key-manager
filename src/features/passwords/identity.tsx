// The user's yes to something done with the vault's devices: Touch ID or
// Windows Hello where there is one, else the master password (Linux's system
// dialog only unlocks: `confirms` is false).

import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useVaultStatus } from '@/api/queries';
import { toastError } from '@/api/useAppMutation';
import type { BiometricKind } from '@/bindings/BiometricKind';
import { TextField } from '@/components/ui/TextField';
import { AppError } from '@/lib/ipc';
import { useSecretCall } from './vault';

export interface Identity {
  /** How this computer asks, or `null` when only the master password does. */
  kind: BiometricKind | null;
  master: string;
  setMaster: (master: string) => void;
  /** The master password given last was not it. */
  wrong: boolean;
  /** Asked by the system, but not confirmed: the master password is the other way. */
  refused: boolean;
  pending: boolean;
  /**
   * Runs `run` with the master password typed, or `null` to be asked by the
   * system. `undefined` when the user didn't confirm it or `run` failed,
   * which it tells by itself.
   */
  confirm: <T>(
    run: (master: string | null) => Promise<T>,
    master?: string | null,
  ) => Promise<T | undefined>;
}

export function useIdentity(): Identity {
  const { t } = useTranslation();
  const device = useVaultStatus().data?.device;
  const kind = device?.confirms ? device.kind : null;
  const [master, setMaster] = useState('');
  const [wrong, setWrong] = useState(false);
  const [refused, setRefused] = useState(false);
  const { pending, call } = useSecretCall((run: () => Promise<unknown>) => run());

  return {
    kind,
    master,
    setMaster: (next) => {
      setMaster(next);
      setWrong(false);
    },
    wrong,
    refused,
    pending,
    confirm: async <T,>(
      run: (master: string | null) => Promise<T>,
      given: string | null = master || null,
    ) => {
      setWrong(false);
      try {
        return (await call(() => run(given))) as T;
      } catch (raw) {
        const error = AppError.from(raw);
        if (given === null) setRefused(true);
        if (error.code === 'wrong_passphrase') setWrong(true);
        else if (error.code !== 'cancelled') toastError(t, error);
        return undefined;
      }
    },
  };
}

/**
 * The master password in a dialog whose own button confirms: shown when the
 * system can't ask, or asked and got no yes.
 */
export function IdentityField({ identity }: { identity: Identity }) {
  const { t } = useTranslation();
  const field = useRef<HTMLDivElement>(null);
  const { wrong } = identity;
  // In a long dialog what is said under the field is below the fold.
  useEffect(() => {
    if (wrong) field.current?.scrollIntoView?.({ block: 'nearest' });
  }, [wrong]);
  if (identity.kind && !identity.refused) return null;
  return (
    <div ref={field} className="scroll-mb-8">
      <TextField
        label={identity.kind ? t('nearby.own.orMaster') : t('passwords.masterPassword')}
        type="password"
        autoComplete="current-password"
        value={identity.master}
        error={wrong ? t('nearby.own.wrongMaster') : undefined}
        onChange={(event) => identity.setMaster(event.target.value)}
      />
    </div>
  );
}

/** Whether the dialog's button can go ahead: the system asks, or a password is typed. */
export const canConfirm = (identity: Identity) => identity.kind !== null || identity.master !== '';
