import { Fingerprint, RectangleEllipsis, ScanFace } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { BiometricKind } from '@/bindings/BiometricKind';
import type { DeviceBlocker } from '@/bindings/DeviceBlocker';
import type { AppError } from '@/lib/ipc';

/** Product names, the same in every language. */
const METHOD_NAME = {
  touchId: 'Touch ID',
  windowsHello: 'Windows Hello',
} as const;

/**
 * What device unlock is called, wherever it shows. Touch ID and Windows Hello
 * are names that fit one sentence pattern; Linux's system password and
 * fingerprint are common nouns, with sentences of their own in each language.
 */
export interface DeviceWords {
  /** On a small button: "Touch ID", "System password". */
  label: string;
  /** The setting, and the main button: "Unlock with …". */
  unlockWith: string;
  /** What it guards against, under the setting. */
  hint: string;
  enableTitle: string;
  enableText: string;
  on: string;
  off: string;
  /** Unlocking found it no longer set up. */
  gone: string;
  /** The system can't show its prompt now, where unlocking. */
  unavailable: string;
  /** The same, where turning it on. */
  notNow: string;
  /** The prompt didn't confirm it's the user. */
  failed: string;
}

export function useDeviceWords(kind: BiometricKind): DeviceWords;
export function useDeviceWords(kind: BiometricKind | null): DeviceWords | null;
export function useDeviceWords(kind: BiometricKind | null): DeviceWords | null {
  const { t } = useTranslation();
  if (kind === null) return null;
  if (kind === 'touchId' || kind === 'windowsHello') {
    const method = METHOD_NAME[kind];
    return {
      label: method,
      unlockWith: t('passwords.unlockWithDevice', { method }),
      hint: t('passwords.deviceHint'),
      enableTitle: t('passwords.deviceEnableTitle', { method }),
      enableText: t('passwords.deviceEnableText', { method }),
      on: t('passwords.deviceOn', { method }),
      off: t('passwords.deviceOff', { method }),
      gone: t('passwords.deviceGone', { method }),
      unavailable: t('passwords.deviceUnavailable', { method }),
      notNow: t('passwords.deviceNotNow', { method }),
      failed: t('passwords.deviceFailed', { method }),
    };
  }
  const unlockWith = t(`passwords.linuxUnlock.unlockWith.${kind}`);
  return {
    label: t(`passwords.linuxUnlock.label.${kind}`),
    unlockWith,
    hint: t(`passwords.linuxUnlock.hint.${kind}`),
    enableTitle: unlockWith,
    enableText: t('passwords.linuxUnlock.enableText'),
    on: t(`passwords.linuxUnlock.on.${kind}`),
    off: t(`passwords.linuxUnlock.off.${kind}`),
    gone: t(`passwords.linuxUnlock.gone.${kind}`),
    unavailable: t(`passwords.linuxUnlock.unavailable.${kind}`),
    notNow: t('passwords.linuxUnlock.notNow'),
    failed: t('passwords.linuxUnlock.failed'),
  };
}

/**
 * What to say when device unlock failed, for the failures that are its own:
 * set up no more (`not_found`; the status is out of date then), not
 * available now, or the prompt didn't confirm the user. `null` for the rest,
 * and for a dismissed prompt, which is a choice.
 */
export function deviceProblem(words: DeviceWords, error: AppError): string | null {
  switch (error.code) {
    case 'not_found':
      return words.gone;
    case 'unsupported':
      return words.unavailable;
    case 'permission_denied':
      return words.failed;
    default:
      return null;
  }
}

/** Linux: why device unlock can't be turned on here, and what to do. */
export function useBlockerHint(blocker: DeviceBlocker | null): string | null {
  const { t } = useTranslation();
  return blocker ? t(`passwords.linuxUnlock.blocked.${blocker}`) : null;
}

const ICONS = {
  touchId: Fingerprint,
  windowsHello: ScanFace,
  systemPassword: RectangleEllipsis,
  fingerprint: Fingerprint,
} satisfies Record<BiometricKind, unknown>;

export function DeviceIcon({ kind, className }: { kind: BiometricKind; className?: string }) {
  const Icon = ICONS[kind];
  return <Icon aria-hidden="true" className={className} strokeWidth={1.9} />;
}
