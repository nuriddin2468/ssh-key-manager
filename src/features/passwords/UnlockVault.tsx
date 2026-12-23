import { FileKey, LockKeyhole } from 'lucide-react';
import { type FormEvent, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { invalidateAll } from '@/api/queries';
import type { BiometricKind } from '@/bindings/BiometricKind';
import type { DeviceUnlockStatus } from '@/bindings/DeviceUnlockStatus';
import type { VaultFiles } from '@/bindings/VaultFiles';
import { Button } from '@/components/ui/Button';
import { TextField } from '@/components/ui/TextField';
import { cn } from '@/lib/cn';
import {
  DeviceIcon,
  type DeviceProblem,
  deviceProblem,
  staleAfter,
  useDeviceWords,
  useShownProblem,
} from './device';
import { MasterPasswordFields, masterReady } from './MasterPasswordFields';
import { VaultCard } from './VaultCard';
import { requestSearchFocus, takeSearchFocusRequest, useVaultMutation } from './vault';

/**
 * The lock screen: the master password, or the recovery key and a new master
 * password. A KeePass file without a master password on this computer opens
 * with the recovery key or the file's own password. Where the master password
 * was right but the vault's files don't go together, the recovery key is all
 * it asks for.
 */
export function UnlockVault({ files, device }: { files: VaultFiles; device: DeviceUnlockStatus }) {
  const [recovering, setRecovering] = useState<{ master?: string } | null>(null);
  return recovering || !files.hasMasterPassword ? (
    <RecoverForm
      setup={!files.hasMasterPassword}
      known={recovering?.master}
      onBack={files.hasMasterPassword ? () => setRecovering(null) : undefined}
    />
  ) : (
    <UnlockForm
      deviceKind={device.enabled ? device.kind : null}
      onRecover={(master) => setRecovering({ master })}
    />
  );
}

function UnlockForm({
  deviceKind,
  onRecover,
}: {
  deviceKind: BiometricKind | null;
  /** With the master password, if that is known to be right. */
  onRecover: (master?: string) => void;
}) {
  const { t } = useTranslation();
  const [master, setMaster] = useState('');
  const [wrong, setWrong] = useState(false);
  // This password was right, but the vault's two files don't go together: said
  // next to the recovery key, which opens it all the same. Not of what was
  // typed while it was checked.
  const [right, setRight] = useState<string | null>(null);
  const mismatch = right !== null && right === master;
  // Kept here, not in the device button: when unlocking finds device unlock
  // gone, the button goes and the message stays, and the master password
  // field takes the focus.
  const [problem, setProblem] = useState<DeviceProblem | null>(null);
  const shown = useShownProblem(problem);
  const masterField = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (!deviceKind && problem) masterField.current?.focus();
  }, [deviceKind, problem]);

  const unlock = useVaultMutation(api.vaultUnlock, {
    onError: (error, checked) => {
      takeSearchFocusRequest();
      if (error.code === 'keys_mismatch') {
        setRight(checked);
        // Of device unlock being off the user has read by now.
        setProblem(null);
      } else if (error.code === 'wrong_passphrase') setWrong(true);
      else return false;
      return true;
    },
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!master || unlock.isPending) return;
    setRight(null);
    requestSearchFocus();
    unlock.mutate(master);
  };

  return (
    <VaultCard
      icon={<LockKeyhole className="size-[26px]" strokeWidth={1.9} />}
      title={t('passwords.lockedTitle')}
      text={t('passwords.lockedText')}
    >
      {deviceKind ? <DeviceUnlock kind={deviceKind} onProblem={setProblem} /> : null}
      {problem ? (
        // Close under the button while it is there.
        <p
          role="alert"
          className={cn('text-pretty text-[12.5px] text-warning', deviceKind && '-mt-2')}
        >
          {shown}
        </p>
      ) : null}
      {deviceKind ? (
        <div className="flex items-center gap-3 text-[12px] text-subtle">
          <span aria-hidden="true" className="h-px flex-1 bg-ink/[0.08]" />
          {t('passwords.orMaster')}
          <span aria-hidden="true" className="h-px flex-1 bg-ink/[0.08]" />
        </div>
      ) : null}
      <form onSubmit={submit} className="flex flex-col gap-4">
        <TextField
          ref={masterField}
          label={t('passwords.masterPassword')}
          type="password"
          autoComplete="current-password"
          value={master}
          onChange={(event) => {
            setMaster(event.target.value);
            setWrong(false);
            setRight(null);
          }}
          error={wrong ? t('passwords.wrongMaster') : undefined}
          autoFocus={!deviceKind}
        />
        <Button
          type="submit"
          variant={deviceKind ? 'secondary' : 'primary'}
          size="lg"
          className="w-full"
          loading={unlock.isPending}
          disabled={!master}
        >
          {t('passwords.unlock')}
        </Button>
      </form>
      {mismatch ? (
        <p role="alert" className="text-pretty text-center text-[12.5px] text-warning">
          {t('passwords.stillSyncing')}
        </p>
      ) : null}
      <Button
        variant="ghost"
        size="sm"
        className="self-center"
        onClick={() => onRecover(mismatch ? right : undefined)}
      >
        {t(mismatch ? 'passwords.recoverTitle' : 'passwords.forgot')}
      </Button>
    </VaultCard>
  );
}

/**
 * The primary way in when device unlock is set up here. What went wrong goes
 * to `onProblem`, `null` on a new try.
 */
function DeviceUnlock({
  kind,
  onProblem: setProblem,
}: {
  kind: BiometricKind;
  onProblem: (problem: DeviceProblem | null) => void;
}) {
  const words = useDeviceWords(kind);

  const unlock = useVaultMutation(api.vaultUnlockDevice, {
    onError: (error) => {
      takeSearchFocusRequest();
      // Dismissing the system prompt is a choice, not an error.
      if (error.code === 'cancelled') return true;
      const problem = deviceProblem(words, error);
      if (problem === null) return false;
      setProblem(problem);
      // Set up no more, or blocked now: the button goes, the message stays.
      if (staleAfter(error)) void invalidateAll();
      return true;
    },
  });

  return (
    <Button
      variant="primary"
      size="lg"
      className="w-full"
      icon={<DeviceIcon kind={kind} className="size-[18px]" />}
      loading={unlock.isPending}
      onClick={() => {
        setProblem(null);
        requestSearchFocus();
        unlock.mutate();
      }}
      autoFocus
    >
      {words.unlockWith}
    </Button>
  );
}

function RecoverForm({
  setup,
  known,
  onBack,
}: {
  setup: boolean;
  /** The master password, where it is right already: it stays. */
  known?: string;
  onBack?: () => void;
}) {
  const { t } = useTranslation();
  const [recoveryKey, setRecoveryKey] = useState('');
  const [master, setMaster] = useState('');
  const [repeat, setRepeat] = useState('');
  const [wrong, setWrong] = useState(false);

  const recover = useVaultMutation(
    (vars: { recoveryKey: string; master: string }) =>
      api.vaultRecover(vars.recoveryKey, vars.master),
    {
      onError: (error) => {
        takeSearchFocusRequest();
        if (error.code !== 'wrong_passphrase') return false;
        setWrong(true);
        return true;
      },
    },
  );

  const ready =
    recoveryKey.trim().length > 0 && (known !== undefined || masterReady(master, repeat));
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!ready || recover.isPending) return;
    requestSearchFocus();
    recover.mutate({ recoveryKey, master: known ?? master });
  };

  return (
    <VaultCard
      icon={<FileKey className="size-[26px]" strokeWidth={1.9} />}
      title={setup ? t('passwords.setupTitle') : t('passwords.recoverTitle')}
      text={t(
        setup
          ? 'passwords.setupText'
          : known === undefined
            ? 'passwords.recoverText'
            : 'passwords.recoverKnownText',
      )}
    >
      <form onSubmit={submit} className="flex flex-col gap-4">
        <TextField
          label={setup ? t('passwords.recoveryOrPassword') : t('passwords.recoveryKey')}
          // A KeePass password may be anything; a recovery key is shown as text to check it.
          type={setup ? 'password' : 'text'}
          mono={!setup}
          autoComplete="off"
          autoCapitalize="characters"
          placeholder={setup ? undefined : t('passwords.recoveryPlaceholder')}
          value={recoveryKey}
          onChange={(event) => {
            setRecoveryKey(event.target.value);
            setWrong(false);
          }}
          error={
            wrong
              ? setup
                ? t('passwords.wrongRecoveryOrPassword')
                : t('passwords.wrongRecovery')
              : undefined
          }
          autoFocus
        />
        {known === undefined ? (
          <MasterPasswordFields
            value={master}
            repeat={repeat}
            onChange={setMaster}
            onRepeatChange={setRepeat}
            replacing={!setup}
          />
        ) : null}
        <Button
          type="submit"
          variant="primary"
          size="lg"
          className="w-full"
          loading={recover.isPending}
          disabled={!ready}
        >
          {t(known === undefined ? 'passwords.recover' : 'passwords.unlock')}
        </Button>
      </form>
      {onBack ? (
        <Button variant="ghost" size="sm" className="self-center" onClick={onBack}>
          {t('passwords.backToUnlock')}
        </Button>
      ) : null}
    </VaultCard>
  );
}
