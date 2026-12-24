// "Start over on this computer" (see SECURITY.md): its vault goes, and it is
// added to the user's devices as a new one. For a computer that was lost and
// turned up, one marked lost by mistake, or one to give away. The backend
// asks once more in a system dialog before anything is deleted.

import { FileDown, RotateCcw } from 'lucide-react';
import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { useVaultStatus } from '@/api/queries';
import { errorMessage, useAppMutation } from '@/api/useAppMutation';
import type { Elsewhere } from '@/bindings/Elsewhere';
import type { OnlyHere } from '@/bindings/OnlyHere';
import { Button } from '@/components/ui/Button';
import { Callout } from '@/components/ui/Callout';
import { DangerButton } from '@/components/ui/DangerButton';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
} from '@/components/ui/Dialog';
import { Spinner } from '@/components/ui/Spinner';
import { Tile } from '@/components/ui/Tile';
import { ExportDialog } from '@/features/passwords/files';
import { formatDate } from '@/lib/format';
import { useStartOverPreview } from './queries';

interface StartOverDialogProps {
  open: boolean;
  onClose: () => void;
}

export function StartOverDialog({ open, onClose }: StartOverDialogProps) {
  const vault = useVaultStatus().data?.state;
  const locked = vault !== undefined && vault !== 'unlocked';
  useEffect(() => {
    if (open && locked) onClose();
  }, [open, locked, onClose]);
  return (
    <Dialog open={open && !locked} onOpenChange={(next) => next || onClose()}>
      {open ? <Content onClose={onClose} /> : null}
    </Dialog>
  );
}

function Content({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation();
  const [saving, setSaving] = useState(false);
  const preview = useStartOverPreview();
  const start = useAppMutation(() => api.nearbyStartOver(), {
    // The app restarts: nothing more to show here.
    onError: (error) => {
      if (error.code === 'cancelled') return true;
      if (error.code !== 'conflict') return false;
      // The vault's file is in another place now, and what the dialog says of it is not so.
      toast.error(t('nearby.startOver.moved'));
      void preview.refetch();
      return true;
    },
  });
  const kept = preview.data?.kept ?? null;
  return (
    <>
      <DialogContent
        section="nearby"
        className="max-w-[520px]"
        dismissible={!start.isPending && !start.isSuccess}
      >
        <DialogHeader
          closable={!start.isPending && !start.isSuccess}
          icon={
            <Tile tone="rose" size={44} glow>
              <RotateCcw className="size-5" strokeWidth={2} />
            </Tile>
          }
          title={t('nearby.startOver.title')}
          description={t('nearby.startOver.text')}
        />
        <DialogBody>
          {preview.isPending ? (
            <div className="grid place-items-center py-6 text-subtle">
              <Spinner className="size-5" />
            </div>
          ) : preview.isError ? (
            <div className="flex flex-col items-start gap-2">
              <Callout tone="critical" role="alert" className="self-stretch">
                {errorMessage(t, preview.error)}
              </Callout>
              <Button size="sm" onClick={() => void preview.refetch()}>
                {t('common.retry')}
              </Button>
            </div>
          ) : (
            <>
              <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 text-[13px] leading-5">
                <dt className="font-medium text-critical">{t('nearby.startOver.goes')}</dt>
                <dd className="text-fg-2">
                  {t(kept ? 'nearby.startOver.goesKept' : 'nearby.startOver.goesText')}
                </dd>
                <dt className="font-medium">{t('nearby.startOver.stays')}</dt>
                <dd className="min-w-0 break-words text-fg-2">
                  {kept
                    ? t('nearby.startOver.staysKept', { path: kept })
                    : t('nearby.startOver.staysText')}
                </dd>
              </dl>
              {preview.data.onlyHere.length ? (
                <OnlyHereList
                  items={preview.data.onlyHere}
                  elsewhere={preview.data.elsewhere}
                  onSave={() => setSaving(true)}
                />
              ) : preview.data.elsewhere.length ? (
                <Callout tone="ok" title={t('nearby.startOver.allElsewhere')}>
                  <LastSync devices={preview.data.elsewhere} />
                </Callout>
              ) : null}
            </>
          )}
        </DialogBody>
        <DialogFooter>
          <Button size="lg" disabled={start.isPending || start.isSuccess} onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <DangerButton
            disabled={!preview.data}
            loading={start.isPending || start.isSuccess}
            onClick={() => start.mutate()}
          >
            {t('nearby.startOver.confirm')}
          </DangerButton>
        </DialogFooter>
      </DialogContent>
      <Dialog open={saving} onOpenChange={setSaving}>
        {saving ? <ExportDialog copyOnly onDone={() => setSaving(false)} /> : null}
      </Dialog>
    </>
  );
}

const KINDS = ['login', 'environment', 'shared', 'project', 'contact'] as const;

/** Which devices have the rest, and since when: only the user knows whether they still do. */
function LastSync({ devices }: { devices: readonly Elsewhere[] }) {
  const { t, i18n } = useTranslation();
  const names = devices.map(
    (device) => `${device.name} (${formatDate(device.synced, i18n.language)})`,
  );
  return t('nearby.startOver.lastSync', { devices: names.join(', ') });
}

interface OnlyHereListProps {
  items: readonly OnlyHere[];
  elsewhere: readonly Elsewhere[];
  onSave: () => void;
}

/** What of the vault only this computer has: it goes for good without a copy. */
function OnlyHereList({ items, elsewhere, onSave }: OnlyHereListProps) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <div className="flex flex-col gap-2">
      <Callout
        tone="warning"
        title={
          <span id={`${id}-title`}>{t('nearby.startOver.onlyHere', { count: items.length })}</span>
        }
      >
        {elsewhere.length ? <LastSync devices={elsewhere} /> : null}
      </Callout>
      <section
        aria-labelledby={`${id}-title`}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
        tabIndex={0}
        className="flex max-h-[200px] flex-col gap-2.5 overflow-y-auto rounded-xl border border-line-soft bg-shade/10 px-3.5 py-2.5 text-[12.5px] leading-[19px]"
      >
        {KINDS.map((kind) => {
          const ofKind = items.filter((item) => item.kind === kind);
          if (!ofKind.length) return null;
          return (
            <div key={kind}>
              <h3 className="font-medium text-fg-2">
                {t(`nearby.startOver.kind.${kind}`)} · {ofKind.length}
              </h3>
              <ul>
                {ofKind.map((item, index) => (
                  // biome-ignore lint/suspicious/noArrayIndexKey: two may have one title, and the list never changes
                  <li key={index} className="flex gap-1.5">
                    <span className="min-w-0 truncate">
                      {item.title || t('nearby.startOver.untitled')}
                    </span>
                    {item.changed ? (
                      <span className="shrink-0 text-subtle">
                        · {t('nearby.startOver.differs')}
                      </span>
                    ) : null}
                  </li>
                ))}
              </ul>
            </div>
          );
        })}
      </section>
      <Button
        size="sm"
        className="self-start"
        icon={<FileDown aria-hidden="true" className="size-3.5" strokeWidth={2} />}
        onClick={onSave}
      >
        {t('nearby.startOver.saveCopy')}
      </Button>
    </div>
  );
}
