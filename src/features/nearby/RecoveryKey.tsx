// A new recovery key made on another of the user's devices, on this computer
// (nearby/recovery.rs): it waits for the master password, which the next
// unlock with that gives anyway.

import { FileKey } from 'lucide-react';
import { type FormEvent, useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { invalidateAll, queryClient, useVaultStatus } from '@/api/queries';
import { Button } from '@/components/ui/Button';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  useDialogErrors,
} from '@/components/ui/Dialog';
import { TextField } from '@/components/ui/TextField';
import { Tile } from '@/components/ui/Tile';
import { TOAST_ACTION_CLASSES } from '@/components/ui/toast';
import { useDeviceWords } from '@/features/passwords/device';
import { useSecretCall, useShowVaultError } from '@/features/passwords/vault';
import { AppError } from '@/lib/ipc';
import { isBusy } from './model';
import { Notice } from './Notice';
import { nearbyKeys, useRecoveryNews } from './queries';

/** The recovery key that waits, on My devices: for whoever only unlocks with Touch ID. */
export function WaitingRecoveryKey() {
  const { t } = useTranslation();
  const waits = useRecoveryNews().data?.waits ?? false;
  const locked = useVaultStatus().data?.state === 'locked';
  const [asking, setAsking] = useState(false);
  const close = useCallback(() => setAsking(false), []);
  if (!waits || locked) return null;
  return (
    <>
      <Notice
        icon={
          <Tile tone="pink" size={34}>
            <FileKey className="size-4" strokeWidth={2} />
          </Tile>
        }
        title={t('nearby.recovery.waitsTitle')}
        text={t('nearby.recovery.waitsText')}
        action={t('nearby.recovery.use')}
        onAction={() => setAsking(true)}
      />
      <Dialog open={asking} onOpenChange={setAsking}>
        <UseRecoveryKey onDone={close} />
      </Dialog>
    </>
  );
}

function UseRecoveryKey({ onDone }: { onDone: () => void }) {
  const { t } = useTranslation();
  const failure = useShowVaultError();
  const dialogErrors = useDialogErrors();
  const [master, setMaster] = useState('');
  const [wrong, setWrong] = useState(false);
  const use = useSecretCall(api.nearbyUseRecoveryKey);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (!master || use.pending) return;
    failure.clear();
    try {
      await use.call(master);
      onDone();
      void invalidateAll();
    } catch (error) {
      if (AppError.from(error).code === 'wrong_passphrase') setWrong(true);
      else if (isBusy(error)) dialogErrors?.show({ text: t('passwords.newRecoveryBusy') });
      else failure.show(error);
    }
  };

  return (
    <DialogContent section="passwords" className="max-w-[440px]" dismissible={!use.pending}>
      <form onSubmit={submit} className="flex min-h-0 flex-col">
        <DialogHeader
          closable={!use.pending}
          icon={
            <Tile tone="pink" size={44} glow>
              <FileKey className="size-5" strokeWidth={2} />
            </Tile>
          }
          title={t('nearby.recovery.title')}
          description={t('nearby.recovery.text')}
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
        </DialogBody>
        <DialogFooter>
          <Button size="lg" disabled={use.pending} onClick={onDone}>
            {t('common.cancel')}
          </Button>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            loading={use.pending}
            disabled={!master}
          >
            {t('nearby.recovery.submit')}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}

/**
 * Says once, until the user has read it, that this computer's vault went over
 * to a recovery key made on another device; mounted once in the shell. It
 * happens at an unlock, wherever the user is then.
 */
export function useRecoverySwitch(): void {
  const { t } = useTranslation();
  const switched = useRecoveryNews().data?.switched ?? null;
  const device = useVaultStatus().data?.device;
  const words = useDeviceWords(device?.kind ?? null);
  const at = switched?.at;
  const from = switched?.from;
  // Off with the old key, and not turned on again since.
  const off = switched?.deviceUnlock && !device?.enabled ? words?.off : undefined;

  useEffect(() => {
    if (!at) return;
    const read = () =>
      void api
        .nearbyRecoveryRead()
        .catch(() => undefined)
        .finally(() => queryClient.invalidateQueries({ queryKey: nearbyKeys.recovery }));
    toast(t('nearby.recovery.switched'), {
      id: 'recovery-key-switched',
      description: [
        from && t('nearby.recovery.switchedFrom', { from }),
        t('nearby.recovery.switchedOld'),
        off,
      ]
        .filter(Boolean)
        .join(' '),
      duration: Number.POSITIVE_INFINITY,
      action: { label: t('nearby.recovery.read'), onClick: read },
      onDismiss: read,
      classNames: TOAST_ACTION_CLASSES,
    });
  }, [t, at, from, off]);
}
