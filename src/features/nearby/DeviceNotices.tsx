// What My devices points out: a phone's key this computer can put on its
// servers, and a lost device that leaves something to do here.

import { KeyRound, ShieldAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { queryClient } from '@/api/queries';
import type { MyLostDevice } from '@/bindings/MyLostDevice';
import { Tile } from '@/components/ui/Tile';
import { openLostDevice } from './lostDevice';
import { Notice } from './Notice';
import type { PhoneOfMine } from './PhoneServersDialog';
import { nearbyKeys, useLostDevices } from './queries';

interface DeviceNoticesProps {
  /** Phones with a key this computer hasn't offered yet, or one that changed. */
  phones: readonly PhoneOfMine[];
  onOffer: (phone: PhoneOfMine) => void;
  onNotNow: (phone: PhoneOfMine) => void;
}

export function DeviceNotices({ phones, onOffer, onNotNow }: DeviceNoticesProps) {
  const { t } = useTranslation();
  const lost = useLostDevices().data ?? [];
  const handled = (loss: MyLostDevice) =>
    void api
      .nearbyLostHandled(loss.key, loss.lost)
      .finally(() => queryClient.invalidateQueries({ queryKey: nearbyKeys.lost }));

  if (!phones.length && !lost.length) return null;
  return (
    <div className="flex flex-col gap-2">
      {lost.map((device) => (
        <Notice
          key={`lost-${device.key}`}
          icon={
            <Tile tone="rose" size={34}>
              <ShieldAlert className="size-4" strokeWidth={2} />
            </Tile>
          }
          title={t('nearby.lost.doneTitle', { name: device.name })}
          text={t('nearby.lost.noticeText')}
          action={t('nearby.lost.continue')}
          onAction={() => openLostDevice(device)}
          dismiss={t('nearby.lost.skip')}
          onDismiss={() => handled(device)}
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
    </div>
  );
}
