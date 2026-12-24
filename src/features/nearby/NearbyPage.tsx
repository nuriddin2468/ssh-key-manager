import {
  Download,
  Eye,
  EyeOff,
  Laptop,
  Lock,
  MessageSquare,
  MoreHorizontal,
  Pencil,
  Plug,
  Radar,
  Smartphone,
  Trash2,
  UserPlus,
} from 'lucide-react';
import { type FormEvent, useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { useVaultStatus } from '@/api/queries';
import { useAppMutation } from '@/api/useAppMutation';
import { useDialogs } from '@/app/dialogs';
import { useRouter } from '@/app/router';
import type { Contact } from '@/bindings/Contact';
import { PageBody, Toolbar } from '@/components/layout/Toolbar';
import { Button } from '@/components/ui/Button';
import { Checkbox } from '@/components/ui/Checkbox';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
} from '@/components/ui/Dialog';
import { IconButton } from '@/components/ui/IconButton';
import { Menu, MenuContent, MenuItem, MenuTrigger } from '@/components/ui/Menu';
import { Spinner } from '@/components/ui/Spinner';
import { Tabs } from '@/components/ui/Tabs';
import { TextField } from '@/components/ui/TextField';
import { Tile } from '@/components/ui/Tile';
import { formatDate } from '@/lib/format';
import { AddPhoneDialog } from './AddPhoneDialog';
import { CHATS_PANEL, ChatsView } from './chat/ChatsView';
import { useChatList, useChatsOnline } from './chat/queries';
import { MyDevices } from './MyDevices';
import { blocksUser, clock, isAddress } from './model';
import { setStatus, useContacts, useNearby, useStartedOver } from './queries';
import { StartedOver } from './StartedOver';
import { useCountdown } from './useCountdown';

/**
 * Other copies of the app on the local network: this device's name and
 * visibility, the devices found, the user's own devices and the contacts
 * pairing made. A computer without a vault waits here to be given one.
 */
export function NearbyPage() {
  const { t, i18n } = useTranslation();
  const { route, navigate } = useRouter();
  const tab = route.page === 'nearby' ? (route.tab ?? 'computers') : 'computers';
  const chat = route.page === 'nearby' ? route.chat : undefined;
  const compose = route.page === 'nearby' && route.compose === true;
  const chats = useChatList();
  const unread = (chats.data?.chats ?? []).reduce((sum, item) => sum + item.unread, 0);
  // Online for chats while Nearby is open, on either tab.
  useChatsOnline();
  const dialogs = useDialogs();
  const status = useNearby();
  const contacts = useContacts();
  const vault = useVaultStatus().data?.state;
  const unlocked = vault === 'unlocked';
  const startedOver = useStartedOver().data;
  const [renaming, setRenaming] = useState(false);
  const [byAddress, setByAddress] = useState(false);
  const [toRemove, setToRemove] = useState<Contact | null>(null);
  const [deleteChat, setDeleteChat] = useState(true);
  const [fromPhone, setFromPhone] = useState(false);
  const left = useCountdown(status.data?.visibleUntil ?? null);

  // Look for others while the page is open.
  useEffect(() => {
    api
      .nearbySetLooking(true)
      .then(setStatus)
      .catch(() => undefined);
    return () => {
      api
        .nearbySetLooking(false)
        .then(setStatus)
        .catch(() => undefined);
    };
  }, []);

  const visibility = useAppMutation((on: boolean) => api.nearbySetVisible(on), {
    onSuccess: setStatus,
  });
  const join = useAppMutation((on: boolean) => api.nearbyJoin(on), { onSuccess: setStatus });
  const pair = useAppMutation((target: string) => api.nearbyPair(target), {
    // An address the backend won't reach: not one on this network.
    onError: (error, target) => {
      if (error.code !== 'invalid_input' || !isAddress(target)) return false;
      toast.error(t('nearby.address.notLocal'));
      return true;
    },
  });
  const addDevice = useAppMutation((target: string) => api.nearbyAddDevice(target));
  const remove = useAppMutation(
    (contact: Contact) => api.nearbyRemoveContact(contact.key, deleteChat),
    {
      success: (_, contact) => t('nearby.contacts.removed', { name: contact.name }),
      onSuccess: () => setToRemove(null),
    },
  );

  const data = status.data;
  const visible = left !== null && left > 0;
  const joining = visible && (data?.joining ?? false);
  const busy = blocksUser(data?.pairing) || pair.isPending || addDevice.isPending;
  const devices = data?.devices ?? [];

  return (
    <>
      <Toolbar title={t('nearby.title')} meta={t('nearby.meta')}>
        <Tabs
          label={t('nearby.tabs.label')}
          value={tab}
          onChange={(next) =>
            navigate(next === 'chats' ? { page: 'nearby', tab: 'chats', chat } : { page: 'nearby' })
          }
          panelId={(value) => (value === 'chats' ? CHATS_PANEL : COMPUTERS_PANEL)}
          tabs={[
            { value: 'computers', label: t('nearby.tabs.computers') },
            {
              value: 'chats',
              label: t('nearby.tabs.chats'),
              count: unread,
              countLabel: t('nearby.tabs.unread', { count: unread }),
            },
          ]}
        />
      </Toolbar>

      {tab === 'chats' ? (
        <PageBody className="overflow-hidden">
          <div id={CHATS_PANEL} role="tabpanel" className="flex min-h-0 flex-1 flex-col">
            <ChatsView chat={chat} compose={compose} />
          </div>
        </PageBody>
      ) : (
        <PageBody className="gap-[18px]">
          <div id={COMPUTERS_PANEL} role="tabpanel" className="contents">
            {vault === 'missing' ? <StartedOver /> : null}
            {vault !== undefined && !unlocked ? (
              <section className="flex flex-wrap items-center gap-3 rounded-2xl border border-warning-solid/30 bg-warning-solid/[0.08] px-4 py-3.5">
                <Lock aria-hidden="true" className="size-4 shrink-0 text-warning" strokeWidth={2} />
                <p className="min-w-[240px] flex-1 text-[13px] leading-5 text-fg-2">
                  {vault === 'locked'
                    ? t('nearby.vaultLocked')
                    : startedOver?.otherDevices
                      ? t('nearby.startOver.doneText')
                      : t('nearby.vaultMissing')}
                </p>
                {vault === 'missing' && !joining ? (
                  <Button
                    size="sm"
                    variant="primary"
                    loading={join.isPending}
                    icon={<Download aria-hidden="true" className="size-3.5" strokeWidth={2} />}
                    onClick={() => join.mutate(true)}
                  >
                    {t('nearby.getVault')}
                  </Button>
                ) : null}
                {vault === 'missing' && !joining ? (
                  <Button
                    size="sm"
                    icon={<Smartphone aria-hidden="true" className="size-3.5" strokeWidth={2} />}
                    onClick={() => setFromPhone(true)}
                  >
                    {t('nearby.phone.join.button')}
                  </Button>
                ) : null}
                {vault === 'locked' ? (
                  <Button
                    size="sm"
                    onClick={() => dialogs.unlockVault({ description: t('nearby.vaultLocked') })}
                  >
                    {t('passwords.unlock')}
                  </Button>
                ) : (
                  <Button size="sm" onClick={() => navigate({ page: 'passwords' })}>
                    {t('nearby.openPasswords')}
                  </Button>
                )}
              </section>
            ) : null}

            <section
              aria-labelledby="nearby-device"
              className="relative flex shrink-0 flex-wrap items-center gap-[18px] overflow-hidden rounded-[20px] banner px-6 py-5 [--banner-fade:60%]"
            >
              <Tile tone="orange" size={56} glow>
                <Laptop className="size-[26px]" strokeWidth={1.8} />
              </Tile>
              <div className="flex min-w-[240px] flex-1 flex-col gap-1">
                <span className="text-[12.5px] font-medium text-[var(--accent-text)]">
                  {t('nearby.thisDevice')}
                </span>
                {renaming && data ? (
                  <RenameForm initial={data.name} onDone={() => setRenaming(false)} />
                ) : (
                  <div className="flex min-w-0 items-center gap-1.5">
                    <h2
                      id="nearby-device"
                      className="truncate text-[22px] leading-7 font-semibold tracking-[-0.02em]"
                    >
                      {data?.name ?? ''}
                    </h2>
                    <IconButton
                      label={t('nearby.rename')}
                      icon={<Pencil className="size-[14px]" strokeWidth={2} />}
                      onClick={() => setRenaming(true)}
                    />
                  </div>
                )}
                <p className="text-[12.5px] leading-[18px] text-muted">
                  {joining ? (
                    t('nearby.join.waiting', { time: clock(left) })
                  ) : visible ? (
                    <>
                      {t('nearby.visibleFor', { time: clock(left) })}
                      {data?.address ? (
                        <>
                          {' · '}
                          <span className="selectable font-mono text-fg-2">{data.address}</span>
                        </>
                      ) : null}
                    </>
                  ) : data?.hiddenAfterAttempts ? (
                    <span className="text-warning">{t('nearby.hiddenAfterAttempts')}</span>
                  ) : (
                    t('nearby.hidden')
                  )}
                </p>
              </div>
              {joining ? (
                <Button size="lg" loading={join.isPending} onClick={() => join.mutate(false)}>
                  {t('nearby.join.stop')}
                </Button>
              ) : (
                <Button
                  size="lg"
                  variant={visible ? 'secondary' : 'primary'}
                  disabled={!unlocked && !visible}
                  loading={visibility.isPending}
                  icon={
                    visible ? (
                      <EyeOff aria-hidden="true" className="size-4" strokeWidth={2} />
                    ) : (
                      <Eye aria-hidden="true" className="size-4" strokeWidth={2} />
                    )
                  }
                  onClick={() => visibility.mutate(!visible)}
                >
                  {visible ? t('nearby.hide') : t('nearby.show')}
                </Button>
              )}
              {joining ? (
                <p className="w-full rounded-xl border border-[rgb(var(--accent-rgb)/0.2)] bg-shade/10 px-3.5 py-2.5 text-[13px] leading-5 text-fg-2">
                  {t('nearby.join.steps', { name: data?.name ?? '' })}
                </p>
              ) : null}
            </section>

            {unlocked ? <MyDevices status={data} /> : null}

            <section aria-labelledby="nearby-found" className="flex flex-col gap-2.5">
              <div className="flex flex-wrap items-baseline gap-2">
                <h2 id="nearby-found" className="text-[14px] leading-5 font-semibold">
                  {t('nearby.found')}
                </h2>
                <span className="text-[12.5px] text-subtle">{t('nearby.foundHint')}</span>
              </div>
              {devices.length > 0 ? (
                <ul className="glass flex flex-col overflow-hidden rounded-2xl">
                  {devices.map((device) => (
                    <li
                      key={device.id}
                      className="flex items-center gap-3 border-b border-line-soft px-4 py-3 last:border-b-0"
                    >
                      <Tile tone="slate" size={34}>
                        <Laptop className="size-4" strokeWidth={2} />
                      </Tile>
                      <span className="min-w-0 flex-1 truncate font-medium">{device.name}</span>
                      {device.joining ? (
                        <Button
                          size="sm"
                          variant="soft"
                          disabled={!unlocked || busy}
                          icon={
                            <UserPlus aria-hidden="true" className="size-3.5" strokeWidth={2} />
                          }
                          aria-label={t('nearby.devices.addWith', { name: device.name })}
                          loading={addDevice.isPending && addDevice.variables === device.id}
                          onClick={() => addDevice.mutate(device.id)}
                        >
                          {t('nearby.devices.add')}
                        </Button>
                      ) : (
                        <>
                          <Button
                            size="sm"
                            variant="soft"
                            disabled={!unlocked || busy}
                            icon={<Plug aria-hidden="true" className="size-3.5" strokeWidth={2} />}
                            aria-label={t('nearby.pairWith', { name: device.name })}
                            loading={pair.isPending && pair.variables === device.id}
                            onClick={() => pair.mutate(device.id)}
                          >
                            {t('nearby.pair')}
                          </Button>
                          <Menu>
                            <MenuTrigger asChild>
                              <IconButton
                                label={t('nearby.devices.more', { name: device.name })}
                                icon={<MoreHorizontal className="size-4" strokeWidth={2} />}
                                disabled={!unlocked || busy}
                              />
                            </MenuTrigger>
                            <MenuContent align="end">
                              <MenuItem
                                icon={<UserPlus className="size-4" strokeWidth={2} />}
                                onSelect={() => addDevice.mutate(device.id)}
                              >
                                {t('nearby.devices.add')}
                              </MenuItem>
                            </MenuContent>
                          </Menu>
                        </>
                      )}
                    </li>
                  ))}
                </ul>
              ) : (
                <div className="flex flex-col items-center gap-1.5 rounded-2xl border border-dashed border-ink/[0.14] px-4 py-6 text-center">
                  <span className="flex items-center gap-2 text-[13px] font-medium text-fg-2">
                    <Radar
                      aria-hidden="true"
                      className="size-4 text-[var(--accent-text)]"
                      strokeWidth={2}
                    />
                    {t('nearby.looking')}
                  </span>
                  <span className="max-w-[440px] text-[12.5px] leading-[18px] text-subtle">
                    {t('nearby.lookingHint')}
                  </span>
                </div>
              )}
              <Button
                variant="ghost"
                size="sm"
                className="self-start text-[var(--accent-text)]"
                disabled={!unlocked || busy}
                onClick={() => setByAddress(true)}
              >
                {t('nearby.byAddress')}
              </Button>
            </section>

            {unlocked ? (
              <section aria-labelledby="nearby-contacts" className="flex flex-col gap-2.5">
                <div className="flex flex-wrap items-baseline gap-2">
                  <h2 id="nearby-contacts" className="text-[14px] leading-5 font-semibold">
                    {t('nearby.contacts.title')}
                  </h2>
                  <span className="text-[12.5px] text-subtle">{t('nearby.contacts.hint')}</span>
                </div>
                {contacts.isPending ? (
                  <div className="grid place-items-center py-4 text-subtle">
                    <Spinner className="size-5" />
                  </div>
                ) : (contacts.data ?? []).length > 0 ? (
                  <ul className="glass flex flex-col overflow-hidden rounded-2xl">
                    {(contacts.data ?? []).map((contact) => (
                      <li
                        key={contact.key}
                        className="flex items-center gap-3 border-b border-line-soft px-4 py-3 last:border-b-0"
                      >
                        <Tile tone="orange" size={34}>
                          <Laptop className="size-4" strokeWidth={2} />
                        </Tile>
                        <span className="flex min-w-0 flex-1 flex-col">
                          <span className="truncate font-medium">{contact.name}</span>
                          <span className="text-[12px] text-subtle">
                            {t('nearby.contacts.paired', {
                              date: formatDate(contact.paired, i18n.language),
                            })}
                          </span>
                        </span>
                        <Button
                          size="sm"
                          variant="soft"
                          icon={
                            <MessageSquare
                              aria-hidden="true"
                              className="size-3.5"
                              strokeWidth={2}
                            />
                          }
                          aria-label={t('nearby.chat.messageTo', { name: contact.name })}
                          onClick={() =>
                            navigate({
                              page: 'nearby',
                              tab: 'chats',
                              chat: contact.key,
                              compose: true,
                            })
                          }
                        >
                          {t('nearby.chat.message')}
                        </Button>
                        <IconButton
                          label={t('nearby.contacts.remove', { name: contact.name })}
                          icon={<Trash2 className="size-[15px]" strokeWidth={1.9} />}
                          onClick={() => setToRemove(contact)}
                        />
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-[12.5px] text-subtle">{t('nearby.contacts.empty')}</p>
                )}
              </section>
            ) : null}

            <p className="mt-auto text-[12.5px] leading-[19px] text-subtle">{t('nearby.note')}</p>
          </div>
        </PageBody>
      )}

      <Dialog open={byAddress} onOpenChange={setByAddress}>
        {byAddress ? (
          <AddressDialog
            onConnect={(address) => {
              setByAddress(false);
              pair.mutate(address);
            }}
          />
        ) : null}
      </Dialog>
      <ConfirmDialog
        open={toRemove !== null}
        onOpenChange={(open) => open || setToRemove(null)}
        title={t('nearby.contacts.removeTitle', { name: toRemove?.name ?? '' })}
        description={t('nearby.contacts.removeText')}
        confirmLabel={t('nearby.contacts.removeConfirm')}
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
      <AddPhoneDialog join open={fromPhone} onClose={() => setFromPhone(false)} />
    </>
  );
}

const COMPUTERS_PANEL = 'nearby-panel-computers';

function RenameForm({ initial, onDone }: { initial: string; onDone: () => void }) {
  const { t } = useTranslation();
  const [name, setName] = useState(initial);
  const rename = useAppMutation((value: string) => api.nearbySetName(value), {
    onSuccess: (status) => {
      setStatus(status);
      onDone();
    },
  });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    if (name.trim()) rename.mutate(name);
  };
  return (
    <form onSubmit={submit} className="flex flex-wrap items-end gap-2">
      <TextField
        label={t('nearby.nameLabel')}
        value={name}
        maxLength={64}
        autoFocus
        onChange={(event) => setName(event.target.value)}
        onKeyDown={(event) => event.key === 'Escape' && onDone()}
        className="min-w-[220px] flex-1"
      />
      <Button onClick={onDone}>{t('common.cancel')}</Button>
      <Button type="submit" variant="primary" loading={rename.isPending} disabled={!name.trim()}>
        {t('common.save')}
      </Button>
    </form>
  );
}

function AddressDialog({ onConnect }: { onConnect: (address: string) => void }) {
  const { t } = useTranslation();
  const hintId = useId();
  const [address, setAddress] = useState('');
  const [tried, setTried] = useState(false);
  const valid = isAddress(address);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setTried(true);
    if (valid) onConnect(address.trim());
  };
  return (
    <DialogContent section="nearby" className="max-w-[440px]">
      <form onSubmit={submit} className="contents">
        <DialogHeader
          icon={
            <Tile tone="orange" size={44} glow>
              <Plug className="size-5" strokeWidth={2} />
            </Tile>
          }
          title={t('nearby.address.title')}
          description={t('nearby.address.description')}
        />
        <DialogBody>
          <TextField
            label={t('nearby.address.label')}
            placeholder="192.168.1.24:48213"
            mono
            value={address}
            aria-describedby={hintId}
            error={tried && !valid ? t('nearby.address.invalid') : undefined}
            onChange={(event) => setAddress(event.target.value)}
          />
          <p id={hintId} className="text-[12.5px] leading-[18px] text-subtle">
            {t('nearby.address.hint')}
          </p>
        </DialogBody>
        <DialogFooter>
          <Button type="submit" variant="primary" size="lg">
            {t('nearby.pair')}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}
