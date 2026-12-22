import { AlertOctagon, CheckCircle2, HelpCircle, ShieldQuestion, XCircle } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { keys, queryClient } from '@/api/queries';
import { useAppMutation, useShowError } from '@/api/useAppMutation';
import type { HostKeyCheck } from '@/bindings/HostKeyCheck';
import type { KnownHostEntry } from '@/bindings/KnownHostEntry';
import { Button } from '@/components/ui/Button';
import { DialogBody, DialogContent, DialogFooter, DialogHeader } from '@/components/ui/Dialog';
import { TextField } from '@/components/ui/TextField';
import { Tile } from '@/components/ui/Tile';
import { cn } from '@/lib/cn';
import { type KnownHostsRemoval, removalOf } from './removal';

interface CheckHostKeyDialogProps {
  initialHost: string;
  /** `null` or left out: port 22. */
  initialPort?: number | null;
  /** Asks to remove the saved keys that no longer match. */
  onRemove: (removal: KnownHostsRemoval) => void;
  onDone: () => void;
}

const RESULT = {
  match: {
    Icon: CheckCircle2,
    box: 'border-ok/30 bg-ok/[0.08]',
    icon: 'text-ok',
    text: 'known.checkMatch',
  },
  changed: {
    Icon: AlertOctagon,
    box: 'border-critical-solid/30 bg-critical-solid/10',
    icon: 'text-critical',
    text: 'known.checkChanged',
  },
  unknown: {
    Icon: HelpCircle,
    box: 'border-info-solid/30 bg-info-solid/[0.09]',
    icon: 'text-info',
    text: 'known.checkUnknown',
  },
  failed: {
    Icon: XCircle,
    box: 'border-warning-solid/30 bg-warning-solid/[0.09]',
    icon: 'text-warning',
    text: 'known.checkFailed',
  },
} as const;

/** Compares the key a server offers now with the saved one (`ssh-keyscan`). */
export function CheckHostKeyDialog({
  initialHost,
  initialPort,
  onRemove,
  onDone,
}: CheckHostKeyDialogProps) {
  const { t } = useTranslation();
  const failure = useShowError();
  const [host, setHost] = useState(initialHost);
  const [port, setPort] = useState(initialPort ? String(initialPort) : '');
  const [result, setResult] = useState<HostKeyCheck | null>(null);
  const check = useAppMutation(
    (vars: { host: string; port: number | null }) => api.checkHostKey(vars.host, vars.port),
    { onSuccess: setResult },
  );

  // The check read the file at some revision; the lines are removed from the
  // file as it is now only if they still hold the same entries.
  const removeSaved = async (saved: KnownHostEntry[]) => {
    failure.clear();
    try {
      const file = await queryClient.fetchQuery({
        queryKey: keys.knownHosts,
        queryFn: api.knownHosts,
        staleTime: 0,
      });
      const removal = removalOf(file.view, saved);
      if (removal) {
        onRemove(removal);
        onDone();
      } else {
        toast.error(t('known.changedOnDisk'));
        setResult(null);
      }
    } catch (error) {
      failure.show(error);
    }
  };

  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (!host.trim() || check.isPending) return;
    setResult(null);
    check.mutate({ host: host.trim(), port: port ? Number(port) : null });
  };
  const view = result ? RESULT[result.status] : null;

  return (
    <DialogContent section="known" className="max-w-[540px]">
      <form onSubmit={submit} className="flex min-h-0 flex-col">
        <DialogHeader
          icon={
            <Tile tone="amber" size={44} glow>
              <ShieldQuestion className="size-5" strokeWidth={2} />
            </Tile>
          }
          title={t('known.checkTitle')}
          description={t('known.checkDescription')}
        />
        <DialogBody>
          <div className="grid grid-cols-[minmax(0,1fr)_110px] gap-3">
            <TextField
              label={t('known.checkHost')}
              mono
              value={host}
              onChange={(event) => setHost(event.target.value)}
              placeholder="github.com"
              autoFocus
            />
            <TextField
              label={t('known.checkPort')}
              mono
              inputMode="numeric"
              value={port}
              onChange={(event) => setPort(event.target.value.replace(/\D/g, ''))}
              placeholder="22"
            />
          </div>
          {result && view ? (
            <div
              role="status"
              className={cn('flex flex-col gap-2.5 rounded-xl border px-3.5 py-3', view.box)}
            >
              <span className="flex items-center gap-2 font-medium">
                <view.Icon aria-hidden="true" className={cn('size-4', view.icon)} strokeWidth={2} />
                {t(view.text, { reason: result.error ?? '' })}
              </span>
              {result.offered.length > 0 ? (
                <ul className="selectable flex flex-col gap-1 font-mono text-[11.5px] text-fg-2">
                  {result.offered.map((key) => (
                    <li key={key.fingerprint} className="truncate">
                      {key.keyType} {key.fingerprint}
                    </li>
                  ))}
                </ul>
              ) : null}
              {result.status === 'changed' ? (
                <Button
                  variant="danger"
                  className="field self-start border-critical-solid/40"
                  onClick={() => void removeSaved(result.saved)}
                >
                  {t('known.removeOld')}
                </Button>
              ) : null}
            </div>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button size="lg" onClick={onDone}>
            {t('common.close')}
          </Button>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            loading={check.isPending}
            disabled={!host.trim()}
          >
            {t('known.check')}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}
