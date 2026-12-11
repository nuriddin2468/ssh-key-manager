import {
  Cloud,
  History,
  KeyRound,
  Laptop,
  MessageSquare,
  MoreHorizontal,
  RefreshCw,
  ShieldAlert,
  Smartphone,
  Trash2,
} from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { queryClient } from '@/api/queries';
import { useAppMutation } from '@/api/useAppMutation';
import { useRouter } from '@/app/router';
import type { MyDevice } from '@/bindings/MyDevice';
import type { NearbyStatus } from '@/bindings/NearbyStatus';
import { Button } from '@/components/ui/Button';
import { Checkbox } from '@/components/ui/Checkbox';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { IconButton } from '@/components/ui/IconButton';
import { Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from '@/components/ui/Menu';
import { Spinner } from '@/components/ui/Spinner';
import { SwitchRow } from '@/components/ui/Switch';
import { Tile } from '@/components/ui/Tile';
import { cloudName } from '@/features/envs/files/model';
import { formatRelative } from '@/lib/format';
import { AddPhoneDialog } from './AddPhoneDialog';
import { isActive } from './model';
import { PhoneLostDialog, type PhoneOfMine, PhoneServersDialog } from './PhoneKeyDialogs';
import { PhoneNotices } from './PhoneNotices';
import { nearbyKeys, setStatus, useMyDevices, useSyncHistory, useVaultCloud } from './queries';
import { openSyncHistory } from './syncHistory';

/**
 * The user's own computers and phones: they share the vault and sync hosts.
 * Each can be synced with while it is on this network, and removed; a
 * phone's key can go on this computer's servers, and come off them when the
 * phone is lost.
 */
export function MyDevices({ status }: { status: NearbyStatus | undefined }) {
  const { t, i18n } = useTranslation();
  const devices = useMyDevices();
  const cloud = useVaultCloud().data ?? null;
  const [toRemove, setToRemove] = useState<MyDevice | null>(null);
  const [deleteChat, setDeleteChat] = useState(true);
  const [addingPhone, setAddingPhone] = useState(false);
  const [keyFor, setKeyFor] = useState<PhoneOfMine | null>(null);
  const [lostFor, setLostFor] = useState<PhoneOfMine | null>(null);
  const { navigate } = useRouter();
  const refresh = () => void queryClient.invalidateQueries({ queryKey: nearbyKeys.devices });
  const offered = (phone: PhoneOfMine) => {
    if (phone.sshKey) {
      void api.nearbyKeyOffered(phone.key, phone.sshKey.fingerprint).finally(refresh);
    }
  };

  const sync = useAppMutation((key: string | null) => api.nearbySync(key));
  const reachable = useAppMutation((on: boolean) => api.nearbySetReachable(on), {
    onSuccess: setStatus,
  });
  const remove = useAppMutation(
    (device: MyDevice) => api.nearbyRemoveDevice(device.key, deleteChat),
    {
      success: (_, device) => t('nearby.devices.removed', { name: device.name }),
      onSuccess: () => setToRemove(null),
    },
  );

  const list = devices.data ?? [];
  const others = list.filter((device) => !device.this);
  // The syncs kept outlive a device removed: their history stays at hand.
  const hasHistory = (useSyncHistory().data?.length ?? 0) > 0;
  const found = new Set(status?.ownFound ?? []);
  const busy = isActive(status?.pairing) || sync.isPending;
  const anyFound = others.some((device) => found.has(device.key));

  return (
    <section aria-labelledby="nearby-mine" className="flex flex-col gap-2.5">
      <div className="flex flex-wrap items-center gap-2">
        {/* Wide enough for the title: the buttons wrap under it first. */}
        <div className="flex min-w-0 flex-1 basis-48 flex-wrap items-baseline gap-2">
          <h2 id="nearby-mine" className="text-[14px] leading-5 font-semibold">
            {t('nearby.devices.title')}
          </h2>
          <span className="text-[12.5px] text-subtle">{t('nearby.devices.hint')}</span>
        </div>
        <Button
          size="sm"
          variant="soft"
          disabled={busy}
          icon={<Smartphone aria-hidden="true" className="size-3.5" strokeWidth={2} />}
          onClick={() => setAddingPhone(true)}
        >
          {t('nearby.phone.add')}
        </Button>
        {others.length > 0 || hasHistory ? (
          <Button
            size="sm"
            variant="soft"
            data-sync-history-opener=""
            icon={<History aria-hidden="true" className="size-3.5" strokeWidth={2} />}
            onClick={() => openSyncHistory()}
          >
            {t('nearby.history.open')}
          </Button>
        ) : null}
        {others.length > 0 ? (
          <Button
            size="sm"
            variant="soft"
            disabled={!anyFound || busy}
            loading={sync.isPending}
            icon={<RefreshCw aria-hidden="true" className="size-3.5" strokeWidth={2} />}
            onClick={() => sync.mutate(null)}
          >
            {t('nearby.devices.syncAll')}
          </Button>
        ) : null}
      </div>

      <PhoneNotices
        phones={others.filter(
          (device) => device.keyState === 'new' || device.keyState === 'changed',
        )}
        onOffer={setKeyFor}
        onNotNow={offered}
      />

      {devices.isPending ? (
        <div className="grid place-items-center py-4 text-subtle">
          <Spinner className="size-5" />
        </div>
      ) : others.length > 0 ? (
        <ul className="glass flex flex-col overflow-hidden rounded-2xl">
          {list.map((device) => {
            const here = found.has(device.key);
            return (
              <li
                key={device.key}
                className="flex items-center gap-3 border-b border-line-soft px-4 py-3 last:border-b-0"
              >
                <Tile tone="orange" size={34}>
                  {device.phone ? (
                    <Smartphone
                      role="img"
                      aria-label={t('nearby.devices.phone')}
                      className="size-4"
                      strokeWidth={2}
                    />
                  ) : (
                    <Laptop className="size-4" strokeWidth={2} />
                  )}
                </Tile>
                <span className="flex min-w-0 flex-1 flex-col">
                  <span className="truncate font-medium">{device.name}</span>
                  <span className="flex flex-wrap items-center gap-x-1.5 text-[12px] text-subtle">
                    {device.this ? (
                      t('nearby.devices.this')
                    ) : (
                      <>
                        <span className="flex items-center gap-1.5">
                          <span
                            aria-hidden="true"
                            className={`size-1.5 rounded-full ${here ? 'bg-ok' : 'bg-ink/25'}`}
                          />
                          {here ? t('nearby.devices.here') : t('nearby.devices.away')}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span>
                          {device.lastSync
                            ? t('nearby.devices.synced', {
                                time: formatRelative(new Date(device.lastSync), i18n.language),
                              })
                            : t('nearby.devices.never')}
                        </span>
                        {device.learnedFrom ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>
                              {t('nearby.devices.learnedFrom', { name: device.learnedFrom })}
                            </span>
                          </>
                        ) : null}
                        {device.keyState === 'changed' || device.keyState === 'unchecked' ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span className="text-warning">{t('nearby.devices.keyChanged')}</span>
                          </>
                        ) : null}
                      </>
                    )}
                  </span>
                </span>
                {device.this ? null : (
                  <>
                    <Button
                      size="sm"
                      variant="soft"
                      disabled={!here || busy}
                      aria-label={t('nearby.devices.syncWith', { name: device.name })}
                      onClick={() => sync.mutate(device.key)}
                    >
                      {t('nearby.devices.sync')}
                    </Button>
                    <Button
                      size="sm"
                      variant="ghost"
                      icon={
                        <MessageSquare aria-hidden="true" className="size-3.5" strokeWidth={2} />
                      }
                      aria-label={t('nearby.chat.messageTo', { name: device.name })}
                      onClick={() =>
                        navigate({ page: 'nearby', tab: 'chats', chat: device.key, compose: true })
                      }
                    >
                      {t('nearby.chat.message')}
                    </Button>
                    <Menu>
                      <MenuTrigger asChild>
                        <IconButton
                          label={t('nearby.devices.more', { name: device.name })}
                          icon={<MoreHorizontal className="size-4" strokeWidth={2} />}
                        />
                      </MenuTrigger>
                      <MenuContent align="end">
                        {device.phone && device.sshKey ? (
                          <MenuItem
                            icon={<KeyRound className="size-4" strokeWidth={2} />}
                            onSelect={() => setKeyFor(device)}
                          >
                            {t('nearby.phoneKey.menu')}
                          </MenuItem>
                        ) : null}
                        {device.phone ? (
                          <>
                            <MenuItem
                              destructive
                              icon={<ShieldAlert className="size-4" strokeWidth={2} />}
                              onSelect={() => setLostFor(device)}
                            >
                              {t('nearby.phoneLost.menu')}
                            </MenuItem>
                            <MenuSeparator />
                          </>
                        ) : null}
                        <MenuItem
                          destructive
                          icon={<Trash2 className="size-4" strokeWidth={2} />}
                          onSelect={() => setToRemove(device)}
                        >
                          {t('nearby.devices.removeItem')}
                        </MenuItem>
                      </MenuContent>
                    </Menu>
                  </>
                )}
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="text-[12.5px] leading-[18px] text-subtle">{t('nearby.devices.empty')}</p>
      )}

      {others.length > 0 && cloud ? (
        <p className="flex gap-2 text-[12.5px] leading-[18px] text-subtle">
          <Cloud aria-hidden="true" className="mt-px size-3.5 shrink-0" strokeWidth={2} />
          {t('nearby.sync.vault.cloud', { service: cloudName(t, cloud) })}
        </p>
      ) : null}

      {others.length > 0 && !anyFound ? (
        <p className="text-[12.5px] leading-[18px] text-subtle">
          {t('nearby.devices.unreachable')}
        </p>
      ) : null}

      <div className="glass rounded-2xl px-1.5 py-1">
        <SwitchRow
          label={t('nearby.devices.reachable')}
          hint={t('nearby.devices.reachableHint')}
          checked={status?.reachable ?? true}
          disabled={reachable.isPending}
          onCheckedChange={(on) => reachable.mutate(on)}
        />
      </div>
      <p className="text-[12.5px] leading-[18px] text-subtle">{t('nearby.devices.what')}</p>

      <AddPhoneDialog open={addingPhone} onClose={() => setAddingPhone(false)} />
      <PhoneServersDialog
        phone={keyFor}
        change="add"
        onClose={() => {
          if (keyFor) offered(keyFor);
          setKeyFor(null);
        }}
      />
      <PhoneLostDialog
        phone={lostFor}
        onClose={() => {
          setLostFor(null);
          refresh();
        }}
      />

      <ConfirmDialog
        open={toRemove !== null}
        onOpenChange={(open) => open || setToRemove(null)}
        title={t('nearby.devices.removeTitle', { name: toRemove?.name ?? '' })}
        description={t('nearby.devices.removeText')}
        confirmLabel={t('nearby.devices.removeConfirm')}
        destructive
        busy={remove.isPending}
        onConfirm={() => toRemove && remove.mutate(toRemove)}
      >
        <Checkbox
          checked={deleteChat}
          onCheckedChange={setDeleteChat}
          label={t('nearby.chat.removeChat')}
        />
      </ConfirmDialog>
    </section>
  );
}
