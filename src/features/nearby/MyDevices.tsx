import type { TFunction } from 'i18next';
import {
  Check,
  ChevronDown,
  CircleAlert,
  CirclePause,
  Cloud,
  History,
  Inbox,
  Info,
  KeyRound,
  Laptop,
  type LucideIcon,
  MessageSquare,
  MoreHorizontal,
  RefreshCw,
  RotateCcw,
  ShieldAlert,
  Smartphone,
  Trash2,
} from 'lucide-react';
import { type ReactNode, useCallback, useId, useState } from 'react';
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
import { ComputerKeys } from './ComputerKeys';
import { DeviceNotices } from './DeviceNotices';
import { LossQuestions } from './LossQuestions';
import { openLostDevice } from './lostDevice';
import { autoFailure, blocksUser } from './model';
import { type PhoneOfMine, PhoneServersDialog } from './PhoneServersDialog';
import {
  nearbyKeys,
  setStatus,
  useMyDevices,
  useRemovedDevices,
  useSyncHistory,
  useVaultCloud,
} from './queries';
import { WaitingRecoveryKey } from './RecoveryKey';
import { StartOverDialog } from './StartOverDialog';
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
  const notesId = useId();
  const [toRemove, setToRemove] = useState<MyDevice | null>(null);
  const [deleteChat, setDeleteChat] = useState(true);
  const [addingPhone, setAddingPhone] = useState(false);
  const [startingOver, setStartingOver] = useState(false);
  const stayHere = useCallback(() => setStartingOver(false), []);
  const [keyFor, setKeyFor] = useState<PhoneOfMine | null>(null);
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
  const auto = useAppMutation((on: boolean) => api.nearbySetAuto(on), { onSuccess: setStatus });
  const remove = useAppMutation(
    (device: MyDevice) => api.nearbyRemoveDevice(device.key, deleteChat),
    {
      success: (_, device) => t('nearby.devices.removed', { name: device.name }),
      onSuccess: () => setToRemove(null),
    },
  );

  const mine = useAppMutation((key: string) => api.nearbyDevicesMine([key]), {
    onSuccess: refresh,
  });

  const list = devices.data ?? [];
  const others = list.filter((device) => !device.this);
  // The syncs kept outlive a device removed: their history stays at hand.
  const hasHistory = (useSyncHistory().data?.length ?? 0) > 0;
  const found = new Set(status?.ownFound ?? []);
  const busy = blocksUser(status?.pairing) || sync.isPending;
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
            loading={sync.isPending && sync.variables === null}
            icon={<RefreshCw aria-hidden="true" className="size-3.5" strokeWidth={2} />}
            onClick={() => sync.mutate(null)}
          >
            {t('nearby.devices.syncAll')}
          </Button>
        ) : null}
      </div>

      <LossQuestions />
      <WaitingRecoveryKey />
      <DeviceNotices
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
          {list.map((device, index) => {
            const here = found.has(device.key);
            const notes = (device.this ? [] : deviceNotes(t, device, here)).map((note) => ({
              ...note,
              id: `${notesId}-${index}-${note.key}`,
            }));
            const ids = notes.map((note) => note.id);
            // The row's Sync button says what its notes say: what it reviews, or that it teaches automatic sync.
            const described = ids.length > 0 ? ids.join(' ') : undefined;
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
                      <span>{t('nearby.devices.this')}</span>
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
                        {device.learned ? (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>
                              {t('nearby.devices.learnedFrom', { name: device.learned.from })}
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
                    {device.sshKeys ? (
                      <>
                        <span aria-hidden="true">·</span>
                        <ComputerKeys device={device} />
                      </>
                    ) : null}
                  </span>
                  {notes.length > 0 ? (
                    <span className="mt-0.5 flex flex-col gap-0.5">
                      {notes.map((note) => (
                        <DeviceNote
                          key={note.key}
                          id={note.id}
                          icon={note.icon}
                          warning={note.warning}
                        >
                          {note.text}
                        </DeviceNote>
                      ))}
                    </span>
                  ) : null}
                </span>
                {device.this ? (
                  <Menu>
                    <MenuTrigger asChild>
                      <IconButton
                        label={t('nearby.devices.more', { name: device.name })}
                        icon={<MoreHorizontal className="size-4" strokeWidth={2} />}
                      />
                    </MenuTrigger>
                    <MenuContent align="end">
                      <MenuItem
                        destructive
                        icon={<RotateCcw className="size-4" strokeWidth={2} />}
                        onSelect={() => setStartingOver(true)}
                      >
                        {t('nearby.startOver.menu')}
                      </MenuItem>
                    </MenuContent>
                  </Menu>
                ) : (
                  <>
                    {/* With changes waiting, the sync by hand that reviews them. */}
                    <Button
                      size="sm"
                      variant="soft"
                      disabled={!here || busy}
                      aria-label={t(
                        device.waits ? 'nearby.devices.reviewWith' : 'nearby.devices.syncWith',
                        { name: device.name },
                      )}
                      aria-describedby={described}
                      loading={sync.isPending && sync.variables === device.key}
                      onClick={() => sync.mutate(device.key)}
                    >
                      {device.waits ? t('nearby.devices.review') : t('nearby.devices.sync')}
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
                        {device.learned?.throughLost ? (
                          <MenuItem
                            icon={<Check className="size-4" strokeWidth={2} />}
                            onSelect={() => mine.mutate(device.key)}
                          >
                            {t('nearby.devices.mine')}
                          </MenuItem>
                        ) : null}
                        <MenuItem
                          destructive
                          icon={<ShieldAlert className="size-4" strokeWidth={2} />}
                          onSelect={() =>
                            openLostDevice({
                              key: device.key,
                              name: device.name,
                              phone: device.phone,
                              lost: null,
                            })
                          }
                        >
                          {t(lostMenu(device))}
                        </MenuItem>
                        <MenuSeparator />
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
        <>
          <p className="text-[12.5px] leading-[18px] text-subtle">{t('nearby.devices.empty')}</p>
          <Button
            size="sm"
            variant="ghost"
            className="-ml-3 self-start"
            onClick={() => setStartingOver(true)}
          >
            {t('nearby.startOver.menu')}
          </Button>
        </>
      )}

      <RemovedDevices />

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

      <div className="glass flex flex-col rounded-2xl px-1.5 py-1">
        <SwitchRow
          label={t('nearby.devices.reachable')}
          hint={t('nearby.devices.reachableHint')}
          checked={status?.reachable ?? true}
          disabled={reachable.isPending}
          onCheckedChange={(on) => reachable.mutate(on)}
        />
        <SwitchRow
          label={t('nearby.devices.auto')}
          hint={t('nearby.devices.autoHint')}
          checked={status?.auto ?? false}
          disabled={auto.isPending}
          onCheckedChange={(on) => auto.mutate(on)}
        />
      </div>
      <p className="text-[12.5px] leading-[18px] text-subtle">{t('nearby.devices.what')}</p>

      <AddPhoneDialog open={addingPhone} onClose={() => setAddingPhone(false)} />
      <StartOverDialog open={startingOver} onClose={stayHere} />
      <PhoneServersDialog
        phone={keyFor}
        onClose={() => {
          if (keyFor) offered(keyFor);
          setKeyFor(null);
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
        {toRemove ? (
          <p className="text-[12.5px] leading-[18px] text-subtle">
            {t('nearby.lost.insteadOfRemoving', { menu: t(lostMenu(toRemove)) })}
          </p>
        ) : null}
      </ConfirmDialog>
    </section>
  );
}

/** The menu item that marks `device` lost. */
const lostMenu = (device: { phone: boolean }) =>
  device.phone ? ('nearby.lost.menuPhone' as const) : ('nearby.lost.menuComputer' as const);

/** Devices the user removed: one that is lost after all can still be marked so. */
function RemovedDevices() {
  const { t } = useTranslation();
  const removed = useRemovedDevices().data ?? [];
  if (!removed.length) return null;
  return (
    <Menu>
      <MenuTrigger asChild>
        <Button size="sm" variant="ghost" className="-ml-3 self-start">
          {t('nearby.lost.removed')}
          <ChevronDown aria-hidden="true" className="size-3.5" strokeWidth={2} />
        </Button>
      </MenuTrigger>
      <MenuContent align="start">
        {removed.map((device) => (
          <MenuItem
            key={device.key}
            destructive
            icon={<ShieldAlert className="size-4" strokeWidth={2} />}
            onSelect={() => openLostDevice({ ...device, lost: null })}
          >
            {t('nearby.lost.removedItem', { name: device.name })}
          </MenuItem>
        ))}
      </MenuContent>
    </Menu>
  );
}

/** One line under a device's status: what waits for the user, and how automatic syncs go. */
function DeviceNote({
  id,
  icon: Icon,
  warning,
  children,
}: {
  id: string;
  icon: LucideIcon;
  warning?: boolean;
  children: ReactNode;
}) {
  return (
    <span
      id={id}
      className={`flex items-start gap-1.5 text-[12px] leading-[17px] ${warning ? 'text-warning' : 'text-subtle'}`}
    >
      <Icon aria-hidden="true" className="mt-px size-3.5 shrink-0" strokeWidth={2} />
      <span className="min-w-0">{children}</span>
    </span>
  );
}

/** A line under a device's status. */
interface Note {
  key: 'throughLost' | 'waits' | 'key' | 'auto';
  icon: LucideIcon;
  warning?: boolean;
  text: string;
}

/**
 * A device's notes: that it came through a lost one, the changes from it that
 * wait for the user, that it lacks the devices' new key, then what automatic
 * syncs with it say (only while they are on here). Tries that failed are told
 * only while the device is `here`.
 */
function deviceNotes(t: TFunction, device: MyDevice, here: boolean): Note[] {
  const notes: Note[] = [];
  if (device.learned?.throughLost) {
    notes.push({
      key: 'throughLost',
      icon: ShieldAlert,
      warning: true,
      text: t('nearby.devices.throughLost'),
    });
  }
  if (device.waits) {
    const count = device.waits.changes + device.waits.conflicts;
    notes.push({
      key: 'waits',
      icon: Inbox,
      warning: true,
      text: t('nearby.devices.waits', { count }),
    });
  }
  if (device.keyNote) {
    const old = device.keyNote === 'old';
    const text = {
      old: 'nearby.devices.keyOld',
      behind: here ? 'nearby.devices.keyBehindHere' : 'nearby.devices.keyBehind',
      recovery: 'nearby.devices.keyRecovery',
    } as const;
    notes.push({ key: 'key', icon: KeyRound, text: t(text[device.keyNote]) });
    // Its app needs updating: said already.
    if (old && device.auto?.type === 'old') return notes;
  }
  const auto = device.auto;
  if (auto?.type === 'failing' && here) {
    const reason = t(`nearby.devices.autoReason.${autoFailure(auto.reason)}`);
    notes.push({
      key: 'auto',
      icon: CircleAlert,
      warning: true,
      text: t('nearby.devices.autoFailed', { reason }),
    });
  } else if (auto?.type === 'off') {
    notes.push({ key: 'auto', icon: CirclePause, text: t('nearby.devices.autoOffThere') });
  } else if (auto?.type === 'old') {
    notes.push({ key: 'auto', icon: CirclePause, text: t('nearby.devices.autoOld') });
  } else if (auto?.type === 'learn') {
    notes.push({ key: 'auto', icon: Info, text: t('nearby.devices.autoLearn') });
  }
  return notes;
}
