// What starting over did on this computer, on My devices until it has a vault
// again or the user hides it.

import { RotateCcw } from 'lucide-react';
import { useEffect, useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { queryClient } from '@/api/queries';
import { useAppMutation } from '@/api/useAppMutation';
import { useRouter } from '@/app/router';
import { Button } from '@/components/ui/Button';
import { Callout } from '@/components/ui/Callout';
import { Tile } from '@/components/ui/Tile';
import { nearbyKeys, useStartedOver } from './queries';

/** Opens the page once, when starting over ended as the app started. */
export function useStartedOverPage(): void {
  const { navigate } = useRouter();
  const justNow = useStartedOver().data?.justNow ?? false;
  const shown = useRef(false);
  useEffect(() => {
    if (!justNow || shown.current) return;
    shown.current = true;
    navigate({ page: 'nearby' });
  }, [justNow, navigate]);
}

export function StartedOver() {
  const { t } = useTranslation();
  const { navigate } = useRouter();
  const done = useStartedOver().data;
  const hide = useAppMutation(() => api.nearbyStartedOverRead(), {
    onSuccess: () => queryClient.setQueryData(nearbyKeys.startedOver, null),
  });
  if (!done) return null;
  const lines = [
    done.kept ? t('nearby.startOver.kept', { path: done.kept }) : null,
    done.setAside ? t('nearby.startOver.setAside', { path: done.setAside }) : null,
    done.otherDevices ? t('nearby.startOver.oldRecord') : null,
    done.otherDevices ? t('nearby.startOver.newKey') : null,
  ].filter((line) => line !== null);
  return (
    <section
      aria-labelledby="nearby-started-over"
      className="glass flex flex-col gap-3 rounded-2xl px-4 py-3.5"
    >
      <div className="flex flex-wrap items-center gap-3">
        <Tile tone="teal" size={34}>
          <RotateCcw className="size-4" strokeWidth={2} />
        </Tile>
        <h2
          id="nearby-started-over"
          className="min-w-[220px] flex-1 text-[13px] leading-5 font-semibold"
        >
          {t('nearby.startOver.doneTitle')}
        </h2>
        <Button size="sm" variant="ghost" loading={hide.isPending} onClick={() => hide.mutate()}>
          {t('nearby.startOver.dismiss')}
        </Button>
      </div>
      {done.changedHosts.length ? (
        <Callout
          tone="warning"
          title={t('nearby.startOver.hosts', { count: done.changedHosts.length })}
        >
          <p>{t('nearby.startOver.hostsText')}</p>
          <section
            aria-label={t('nearby.startOver.hosts', { count: done.changedHosts.length })}
            // biome-ignore lint/a11y/noNoninteractiveTabindex: a scrollable region must be reachable by keyboard
            tabIndex={0}
            className="mt-1 max-h-[140px] overflow-y-auto"
          >
            <ul className="selectable font-mono text-[12px] break-words">
              {done.changedHosts.map((host) => (
                <li key={host}>{host}</li>
              ))}
            </ul>
          </section>
          <Button size="sm" className="mt-2" onClick={() => navigate({ page: 'hosts' })}>
            {t('nearby.sync.openHosts')}
          </Button>
        </Callout>
      ) : null}
      {done.left.length ? (
        <Callout tone="critical" title={t('nearby.startOver.left')}>
          <p>{t('nearby.startOver.leftText')}</p>
          <ul className="selectable mt-1 font-mono text-[12px] break-all">
            {done.left.map((path) => (
              <li key={path}>{path}</li>
            ))}
          </ul>
        </Callout>
      ) : null}
      {lines.length ? (
        <ul className="flex flex-col gap-1 text-[12.5px] leading-[18px] text-fg-2">
          {lines.map((line) => (
            <li key={line} className="selectable break-words">
              {line}
            </li>
          ))}
        </ul>
      ) : null}
    </section>
  );
}
