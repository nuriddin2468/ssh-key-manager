// What My devices points out about the user's phones: a key this computer
// can put on its servers, and a phone marked lost whose key is still to come
// off them.

import { KeyRound, ShieldAlert } from 'lucide-react';
import { type ReactNode, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { queryClient } from '@/api/queries';
import type { LostPhone } from '@/bindings/LostPhone';
import { Button } from '@/components/ui/Button';
import { Tile } from '@/components/ui/Tile';
import { type PhoneOfMine, PhoneServersDialog } from './PhoneKeyDialogs';
import { nearbyKeys, useLostPhones } from './queries';

interface PhoneNoticesProps {
  /** Phones with a key this computer hasn't offered yet, or one that changed. */
  phones: readonly PhoneOfMine[];
  onOffer: (phone: PhoneOfMine) => void;
  onNotNow: (phone: PhoneOfMine) => void;
}

export function PhoneNotices({ phones, onOffer, onNotNow }: PhoneNoticesProps) {
  const { t } = useTranslation();
  const lost = useLostPhones().data ?? [];
  const [cleaning, setCleaning] = useState<LostPhone | null>(null);
  const handled = (loss: LostPhone) =>
    void api
      .nearbyLostHandled(loss.key, loss.lost)
      .finally(() => queryClient.invalidateQueries({ queryKey: nearbyKeys.lost }));

  if (!phones.length && !lost.length && !cleaning) return null;
  return (
    <div className="flex flex-col gap-2">
      {lost.map((phone) => (
        <Notice
          key={`lost-${phone.key}`}
          icon={
            <Tile tone="rose" size={34}>
              <ShieldAlert className="size-4" strokeWidth={2} />
            </Tile>
          }
          title={t('nearby.lostNotice.title', { name: phone.name })}
          text={t('nearby.lostNotice.text')}
          action={t('nearby.lostNotice.action')}
          onAction={() => setCleaning(phone)}
          dismiss={t('nearby.lostNotice.dismiss')}
          onDismiss={() => handled(phone)}
        />
      ))}
      {phones.map((phone) => {
        const changed = phone.keyState === 'changed';
        return (
          <Notice
            key={`offer-${phone.key}`}
            icon={
              <Tile tone={changed ? 'amber' : 'teal'} size={34}>
                <KeyRound className="size-4" strokeWidth={2} />
              </Tile>
            }
            title={
              changed
                ? t('nearby.keyNotice.changedTitle', { name: phone.name })
                : t('nearby.keyNotice.title', { name: phone.name })
            }
            text={
              changed
                ? t('nearby.keyNotice.changedText', { name: phone.name })
                : t('nearby.keyNotice.text', { name: phone.name })
            }
            action={changed ? t('nearby.keyNotice.compare') : t('nearby.phoneKey.menu')}
            onAction={() => onOffer(phone)}
            dismiss={t('nearby.phoneKey.notNow')}
            onDismiss={() => onNotNow(phone)}
          />
        );
      })}
      <PhoneServersDialog
        phone={cleaning}
        change="remove"
        onClose={() => {
          setCleaning(null);
          void queryClient.invalidateQueries({ queryKey: nearbyKeys.lost });
        }}
        onFinished={() => cleaning && handled(cleaning)}
      />
    </div>
  );
}

interface NoticeProps {
  icon: ReactNode;
  title: string;
  text: string;
  action: string;
  onAction: () => void;
  dismiss: string;
  onDismiss: () => void;
}

function Notice({ icon, title, text, action, onAction, dismiss, onDismiss }: NoticeProps) {
  const id = useId();
  return (
    <section
      aria-labelledby={`${id}-title`}
      aria-describedby={`${id}-text`}
      className="glass flex flex-wrap items-center gap-3 rounded-2xl px-4 py-3"
    >
      {icon}
      <span className="flex min-w-[220px] flex-1 flex-col gap-0.5">
        <h3 id={`${id}-title`} className="text-[13px] leading-5 font-semibold">
          {title}
        </h3>
        <p id={`${id}-text`} className="text-[12.5px] leading-[18px] text-subtle">
          {text}
        </p>
      </span>
      <span className="flex items-center gap-1.5">
        {/* Several notices have the same buttons: each says whose it is. */}
        <Button size="sm" variant="ghost" aria-describedby={`${id}-title`} onClick={onDismiss}>
          {dismiss}
        </Button>
        <Button size="sm" variant="soft" aria-describedby={`${id}-title`} onClick={onAction}>
          {action}
        </Button>
      </span>
    </section>
  );
}
