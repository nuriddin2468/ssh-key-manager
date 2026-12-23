import { FileKey, LockKeyhole } from 'lucide-react';
import { type FormEvent, useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { invalidateAll, useVaultStatus } from '@/api/queries';
import type { BiometricKind } from '@/bindings/BiometricKind';
import { Button } from '@/components/ui/Button';
import { Callout } from '@/components/ui/Callout';
import {
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  useDialogErrors,
} from '@/components/ui/Dialog';
import { TextField } from '@/components/ui/TextField';
import { Tile } from '@/components/ui/Tile';
import { cloudName } from '@/features/envs/files/model';
import { isBusy } from '@/features/nearby/model';
import { useMyDevices, useVaultCloud } from '@/features/nearby/queries';
import { AppError } from '@/lib/ipc';
import { platform } from '@/lib/platform';
import {
  DeviceIcon,
  type DeviceProblem,
  deviceProblem,
  staleAfter,
  useDeviceWords,
  useShownProblem,
} from './device';
import { MasterPasswordFields, masterReady } from './MasterPasswordFields';
import { RecoveryKeyPanel } from './RecoveryKeyPanel';
import {
  recoveryKeySaved,
  setPendingRecoveryKey,
  useSecretCall,
  useShowVaultError,
  useVaultMutation,
} from './vault';

/** Current master password, then a new one twice. */
export function ChangeMasterDialog({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [repeat, setRepeat] = useState('');
  const [wrong, setWrong] = useState(false);

  const change = useVaultMutation(
    (vars: { current: string; next: string }) => api.vaultChangeMaster(vars.current, vars.next),
    {
      success: () => t('passwords.masterChanged'),
      onSuccess: onDone,
      onError: (error) => {
        if (error.code !== 'wrong_passphrase') return false;
        setWrong(true);
        return true;
      },
    },
  );

  const ready = current.length > 0 && masterReady(next, repeat);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!ready || change.isPending) return;
    change.mutate({ current, next });
  };

  return (
    <DialogContent section="passwords" className="max-w-[460px]">
      <form onSubmit={submit} className="flex min-h-0 flex-col">
        <DialogHeader
          icon={
            <Tile tone="pink" size={44} glow>
              <LockKeyhole className="size-5" strokeWidth={2} />
            </Tile>
          }
          title={t('passwords.changeMasterTitle')}
          description={t('passwords.changeMasterText')}
        />
        <DialogBody>
          <TextField
            label={t('passwords.currentMaster')}
            type="password"
            autoComplete="current-password"
            value={current}
            onChange={(event) => {
              setCurrent(event.target.value);
              setWrong(false);
            }}
            error={wrong ? t('passwords.wrongMaster') : undefined}
          />
          <MasterPasswordFields
            value={next}
            repeat={repeat}
            onChange={setNext}
            onRepeatChange={setRepeat}
            replacing
          />
        </DialogBody>
        <DialogFooter>
          <Button size="lg" onClick={onDone}>
            {t('common.cancel')}
          </Button>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            loading={change.isPending}
            disabled={!ready}
          >
            {t('passwords.changeMasterTitle')}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}

/**
 * Turns on device unlock (Touch ID, Windows Hello, Linux's system dialog):
 * the master password, then one system prompt to show it works.
 */
export function DeviceUnlockDialog({ kind, onDone }: { kind: BiometricKind; onDone: () => void }) {
  const { t } = useTranslation();
  const words = useDeviceWords(kind);
  const [master, setMaster] = useState('');
  const [wrong, setWrong] = useState(false);
  const [problem, setProblem] = useState<DeviceProblem | null>(null);
  const shown = useShownProblem(problem);

  const enable = useVaultMutation((master: string) => api.vaultEnableDevice(master), {
    success: () => words.on,
    onSuccess: onDone,
    onError: (error) => {
      if (error.code === 'cancelled') return true;
      if (error.code === 'wrong_passphrase') {
        setWrong(true);
        return true;
      }
      const found = deviceProblem(words, error);
      if (found === null) return false;
      // Here the master password is already given: "not now" rather than
      // "use the master password", unless the status then says why.
      setProblem(found.unavailable ? { ...found, text: words.notNow } : found);
      if (staleAfter(error)) void invalidateAll();
      return true;
    },
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!master || enable.isPending) return;
    setProblem(null);
    enable.mutate(master);
  };

  return (
    <DialogContent section="passwords" className="max-w-[440px]">
      <form onSubmit={submit} className="flex min-h-0 flex-col">
        <DialogHeader
          icon={
            <Tile tone="pink" size={44} glow>
              <DeviceIcon kind={kind} className="size-5" />
            </Tile>
          }
          title={words.enableTitle}
          description={words.enableText}
        />
        <DialogBody>
          <TextField
            label={t('passwords.masterPassword')}
            type="password"
            autoComplete="current-password"
            value={master}
            onChange={(event) => {
              setMaster(event.target.value);
              setWrong(false);
            }}
            error={wrong ? t('passwords.wrongMaster') : undefined}
            autoFocus
          />
          <p className="text-[12.5px] text-muted">{words.hint}</p>
          {shown ? (
            <p role="alert" className="text-pretty text-[12.5px] text-warning">
              {shown}
            </p>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button size="lg" onClick={onDone}>
            {t('common.cancel')}
          </Button>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            loading={enable.isPending}
            disabled={!master}
          >
            {t('passwords.deviceEnableButton')}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}

const DEVICE_UNLOCK = { macos: 'Touch ID', windows: 'Windows Hello', linux: null } as const;

/**
 * Replaces the recovery key: the master password first, then the new key
 * shown once. The second step can't be dismissed until the key is saved, or
 * until the vault locks: the key leaves the screen with the rest of it, and
 * comes back after the next unlock, on the Passwords page, until it is
 * confirmed as saved.
 */
export function NewRecoveryKeyDialog({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation();
  const failure = useShowVaultError();
  const dialogErrors = useDialogErrors();
  const [master, setMaster] = useState('');
  const [wrong, setWrong] = useState(false);
  const [recoveryKey, setRecoveryKey] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const device = DEVICE_UNLOCK[platform];
  const state = useVaultStatus().data?.state;
  const locked = state !== undefined && state !== 'unlocked';
  // The other devices keep the old key, and nothing hands them the new one
  // yet, but for computers that open this same file from a cloud folder.
  const cutsOff = useMyDevices().data?.some((one) => !one.this) ?? false;
  const cloud = useVaultCloud().data ?? null;
  const cutsOffId = useId();

  useEffect(() => {
    if (!locked) return;
    setRecoveryKey(null);
    onDone();
  }, [locked, onDone]);

  // The new key stays out of TanStack's caches and is shown before anything refreshes.
  const create = useSecretCall(api.vaultNewRecoveryKey);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!master || create.pending) return;
    failure.clear();
    try {
      setRecoveryKey(await create.call(master));
      // A key from before, not yet confirmed as saved, opens nothing now.
      setPendingRecoveryKey(null);
      setMaster('');
      void invalidateAll();
    } catch (error) {
      if (AppError.from(error).code === 'wrong_passphrase') setWrong(true);
      else if (isBusy(error)) dialogErrors?.show({ text: t('passwords.newRecoveryBusy') });
      else failure.show(error);
    }
  };

  if (locked) return null;

  if (recoveryKey) {
    return (
      <DialogContent section="passwords" className="max-w-[500px]" dismissible={false}>
        <DialogHeader
          closable={false}
          icon={
            <Tile tone="pink" size={44} glow>
              <FileKey className="size-5" strokeWidth={2} />
            </Tile>
          }
          title={t('passwords.recoveryTitle')}
          description={t('passwords.recoveryText')}
        />
        <DialogBody>
          <RecoveryKeyPanel recoveryKey={recoveryKey} saved={saved} onSavedChange={setSaved} />
        </DialogBody>
        <DialogFooter>
          <Button
            variant="primary"
            size="lg"
            disabled={!saved}
            onClick={() => {
              recoveryKeySaved();
              onDone();
            }}
          >
            {t('passwords.newRecoveryDone')}
          </Button>
        </DialogFooter>
      </DialogContent>
    );
  }

  return (
    <DialogContent section="passwords" className="max-w-[460px]">
      <form onSubmit={submit} className="flex min-h-0 flex-col">
        <DialogHeader
          icon={
            <Tile tone="pink" size={44} glow>
              <FileKey className="size-5" strokeWidth={2} />
            </Tile>
          }
          title={t('passwords.newRecoveryTitle')}
          description={t('passwords.newRecoveryText')}
        />
        <DialogBody>
          {cutsOff ? (
            <Callout
              id={cutsOffId}
              role="status"
              tone="warning"
              title={t('passwords.newRecoveryDevicesTitle')}
            >
              {t('passwords.newRecoveryDevices')}
              {cloud
                ? ` ${t('passwords.newRecoveryDevicesCloud', { service: cloudName(t, cloud) })}`
                : null}
            </Callout>
          ) : null}
          <TextField
            label={t('passwords.masterPassword')}
            type="password"
            autoComplete="current-password"
            value={master}
            onChange={(event) => {
              setMaster(event.target.value);
              setWrong(false);
            }}
            error={wrong ? t('passwords.wrongMaster') : undefined}
            hint={device ? t('passwords.newRecoveryDevice', { method: device }) : undefined}
            aria-describedby={cutsOff ? cutsOffId : undefined}
          />
        </DialogBody>
        <DialogFooter>
          <Button size="lg" onClick={onDone}>
            {t('common.cancel')}
          </Button>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            loading={create.pending}
            disabled={!master}
          >
            {t('passwords.newRecoverySubmit')}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}
