// "Phone lost" and "Computer lost" (see SECURITY.md): the device stops being
// one of the user's at once, and its SSH keys come off the servers ticked.
// Then what else to do, since it had the vault: here and, later, from My
// devices, until the user is done. Nothing changes on a server until their
// button.

import { useQuery } from '@tanstack/react-query';
import { ShieldAlert } from 'lucide-react';
import { type ReactNode, useCallback, useEffect, useId, useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { queryClient, useConfig, useKeys, useVaultStatus } from '@/api/queries';
import { errorMessage } from '@/api/useAppMutation';
import { useDialogs } from '@/app/dialogs';
import { useRouter } from '@/app/router';
import type { LostKey } from '@/bindings/LostKey';
import type { MyDevice } from '@/bindings/MyDevice';
import { Button } from '@/components/ui/Button';
import { Callout } from '@/components/ui/Callout';
import { Checkbox } from '@/components/ui/Checkbox';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
} from '@/components/ui/Dialog';
import { Spinner } from '@/components/ui/Spinner';
import { Tile } from '@/components/ui/Tile';
import { cloudName } from '@/features/envs/files/model';
import { Text } from '@/features/hosts/Feedback';
import { usableKeys } from '@/features/hosts/switchKey';
import { canConfirm, IdentityField, useIdentity } from '@/features/passwords/identity';
import { NewRecoveryKeyDialog } from '@/features/passwords/SecurityDialogs';
import { formatDate } from '@/lib/format';
import { FindLostKey, FocusedTitle } from './FindLostKey';
import { GitSites, LostKeyList, PART_TITLE, UntoldComputers } from './LostKeyList';
import { type DeviceToLose, openLostDevice, useOpenLostDevice } from './lostDevice';
import {
  chosenKeys,
  GIT_HOSTS,
  gitSites,
  isShared,
  mayHaveOthers,
  otherNames,
  type Picked,
  pickOf,
  startTicked,
  takenOff,
} from './lostKeys';
import { failedHosts } from './phoneKeys';
import {
  nearbyKeys,
  useContacts,
  useLostDevices,
  useLostKeys,
  useMyDevices,
  useVaultCloud,
  useVaultFolder,
} from './queries';
import {
  KeyCard,
  RunSummary,
  ServerChecklist,
  useServerChoices,
  useServerRun,
} from './ServerChecklist';
import { VaultFolderCheckbox, WithHint } from './VaultFolderCheckbox';

const NONE: ReadonlySet<string> = new Set();

/** The lost device being dealt with; mounted once in the shell. */
export function LostDeviceDialog() {
  const device = useOpenLostDevice();
  const locked = useVaultStatus().data?.state === 'locked';
  const close = () => openLostDevice(null);
  useEffect(() => {
    if (locked) openLostDevice(null);
  }, [locked]);
  return (
    <Dialog open={device !== null && !locked} onOpenChange={(next) => next || close()}>
      {device ? <Content key={device.key} device={device} onClose={close} /> : null}
    </Dialog>
  );
}

function Content({ device, onClose }: { device: DeviceToLose; onClose: () => void }) {
  const { t } = useTranslation();
  const { navigate } = useRouter();
  const dialogs = useDialogs();
  const id = useId();
  const identity = useIdentity();
  /** When it was marked lost: here a moment ago, or before. */
  const [lost, setLost] = useState(device.lost);
  const [finding, setFinding] = useState(false);
  const [renewing, setRenewing] = useState(false);
  const marked = lost !== null;

  const known = useLostKeys(device.key);
  const keys = known.data?.keys ?? [];
  const untold = known.data?.untold ?? [];
  const [picked, setPicked] = useState<ReadonlyMap<string, Picked>>(new Map());
  const [sure, setSure] = useState<ReadonlySet<string>>(new Set());
  const chosen = chosenKeys(keys, picked);
  /** Every computer that may use one of the keys is one the user is sure of. */
  const cleared = untold.every((computer) => sure.has(computer.key));
  const folder = useVaultFolder();

  const config = useConfig();
  const hosts = useServerChoices(device.phone);
  const { outcomes, running, run, reset } = useServerRun({ kind: 'shared' });
  /** The keys the last run took off. */
  const [ran, setRan] = useState<ReadonlySet<string>>(new Set());
  // A key ticked since the last run: the servers are chosen again, for all of them.
  const due = chosen.some((key) => !ran.has(key.fingerprint));
  const toRun = due && cleared ? hosts.chosen : [];
  const unfinished = failedHosts(outcomes);
  const failed = due ? [] : unfinished;
  // A computer that turned out to need the key may be why it failed.
  const retry = cleared && chosen.length ? failed : [];
  /** Once all went well the keys are gone; until then one that is in the way can be unticked. */
  const gone = running || !unfinished.length ? ran : NONE;
  const servers = useRef<HTMLElement>(null);
  // How each server goes stays in view: the list may be below the fold. The
  // button that started it is gone, and the focus with it.
  useEffect(() => {
    if (!running) return;
    servers.current?.scrollIntoView?.({ block: 'start' });
    if (document.activeElement === document.body) servers.current?.focus({ preventScroll: true });
  }, [running]);

  const others = (useMyDevices().data ?? []).filter(
    (other) => !other.this && other.key !== device.key,
  );
  /** Devices other ones brought, which this user never said are theirs. */
  const brought = marked
    ? []
    : others.filter((other) => other.learned !== null && !other.learned.mine);
  const [unknown, setUnknown] = useState<ReadonlySet<string>>(new Set());
  const askFolder = folder.data === 'elsewhere' && !device.phone && !marked;
  const [shared, setShared] = useState(false);

  /** The git services the user has dealt with, kept while the dialog is open. */
  const [gitDone, setGitDone] = useState<ReadonlySet<string>>(new Set());
  const loading =
    known.isPending || hosts.loading || (folder.isPending && !device.phone && !marked);
  /** Its keys or the servers can't be read: what is left to do isn't known. */
  const unread = known.isLoadingError || hosts.failed;
  const readAgain = () => {
    if (known.isLoadingError) void known.refetch();
    if (hosts.failed) void config.refetch();
  };
  const busy = identity.pending || running;

  const takeOff = async (aliases: readonly string[]) => {
    const fingerprints = chosen.map((key) => key.fingerprint);
    setRan(new Set(fingerprints));
    // Ticking one that another device may have is the user's word that it doesn't need it.
    const others = chosen.flatMap((key) => key.maybe.map((other) => other.key));
    // For other keys than last time, the servers done then are to do again.
    if (due) reset();
    await run(aliases, async (alias) =>
      takenOff(
        await api.nearbyTakeKeysOff(alias, otherNames(alias, config.data?.view.hosts ?? []), {
          device: device.key,
          fingerprints,
          sure: [...sure, ...others],
        }),
        chosen,
      ),
    );
    // Who else needs a key may have changed since it was shown.
    void queryClient.invalidateQueries({ queryKey: nearbyKeys.lostKeys(device.key) });
  };

  const markLost = async () => {
    const mine = brought.filter((other) => !unknown.has(other.key)).map((other) => other.key);
    const loss = await identity.confirm((master) =>
      api.nearbyMarkLost(device.key, [...unknown], askFolder && shared, master),
    );
    if (!loss) return;
    setLost(loss.lost);
    if (mine.length) void api.nearbyDevicesMine(mine).catch(() => undefined);
    if (toRun.length) await takeOff(toRun);
    void queryClient.invalidateQueries({ queryKey: nearbyKeys.devices });
  };

  const finish = async () => {
    if (lost !== null) await api.nearbyLostHandled(device.key, lost).catch(() => undefined);
    void queryClient.invalidateQueries({ queryKey: nearbyKeys.lost });
    onClose();
  };

  const renewed = useCallback(() => setRenewing(false), []);

  // This computer's own copy of a lost key, for the app to replace.
  const files = usableKeys(useKeys().data?.keys ?? []);
  const replace = (key: LostKey) => {
    const file = files.find((own) => own.fingerprint === key.fingerprint);
    return file ? () => dialogs.rotateKey(file) : null;
  };

  // A phone has one key; anything else to say of its keys needs the list.
  const phoneKey =
    device.phone && keys.length === 1 && !known.data?.more ? keys.find(startTicked) : undefined;
  /** Something is left that the user can still do here, or has to come back for. */
  const open =
    unread ||
    (due && (!cleared || toRun.length > 0)) ||
    unfinished.length > 0 ||
    keys.some(isShared);

  const back = () => setFinding(false);
  if (finding) {
    return (
      <DialogContent section="nearby" className="max-w-[560px]" onBack={back}>
        <FindLostKey device={device} known={keys} hosts={hosts.choices} onBack={back} />
      </DialogContent>
    );
  }
  return (
    <>
      <DialogContent section="nearby" className="max-w-[560px]" dismissible={!busy}>
        <DialogHeader
          closable={!busy}
          icon={
            <Tile tone="rose" size={44} glow>
              <ShieldAlert className="size-5" strokeWidth={2} />
            </Tile>
          }
          title={
            <FocusedTitle>
              {t(marked ? 'nearby.lost.doneTitle' : 'nearby.lost.title', { name: device.name })}
            </FocusedTitle>
          }
          description={marked ? undefined : t('nearby.lost.text')}
        />
        {/* Once marked it starts at the top again: with what is done, and what is left. */}
        <DialogBody key={marked ? 'marked' : 'asking'}>
          {loading ? (
            <div className="grid place-items-center py-6 text-subtle">
              <Spinner className="size-5" />
            </div>
          ) : (
            <>
              {unread ? (
                <div className="flex flex-col items-start gap-2">
                  <Callout tone="critical" role="alert" className="self-stretch">
                    {errorMessage(t, known.isLoadingError ? known.error : config.error)}
                  </Callout>
                  <Button size="sm" onClick={readAgain}>
                    {t('common.retry')}
                  </Button>
                </div>
              ) : null}
              {known.isLoadingError ? null : phoneKey ? (
                <KeyCard sshKey={phoneKey} />
              ) : (
                <section aria-labelledby={`${id}-keys`} className="flex flex-col gap-2">
                  {keys.length ? (
                    <>
                      <h3 id={`${id}-keys`} className={PART_TITLE}>
                        {t('nearby.lost.keys')}
                      </h3>
                      <LostKeyList
                        labelledBy={`${id}-keys`}
                        keys={keys}
                        chosen={new Set(chosen.map((key) => key.fingerprint))}
                        fixed={gone}
                        marked={marked}
                        onToggle={(key, on) =>
                          setPicked(new Map(picked).set(key.fingerprint, pickOf(key, on)))
                        }
                        replace={replace}
                      />
                    </>
                  ) : null}
                  <KeysUnknown
                    id={keys.length ? undefined : `${id}-keys`}
                    device={device}
                    told={known.data?.told ?? false}
                    some={keys.length > 0}
                    more={known.data?.more ?? false}
                    onFind={marked ? () => setFinding(true) : null}
                  />
                </section>
              )}
              {(due || failed.length) && untold.length ? (
                <UntoldComputers computers={untold} sure={sure} onChange={setSure} />
              ) : null}
              {hosts.failed ? null : (due && cleared) || (!due && outcomes) ? (
                hosts.choices.length ? (
                  <section
                    ref={servers}
                    tabIndex={-1}
                    aria-labelledby={`${id}-hosts`}
                    className="flex scroll-mt-3 flex-col gap-2 outline-none"
                  >
                    <h3 id={`${id}-hosts`} className={PART_TITLE}>
                      {t('nav.hosts')}
                    </h3>
                    {due ? (
                      <p className="text-[12px] leading-[18px] text-subtle">
                        {t('nearby.lost.hosts')}
                      </p>
                    ) : null}
                    <ServerChecklist
                      labelledBy={`${id}-hosts`}
                      choices={hosts.choices}
                      selected={hosts.selected}
                      onToggle={hosts.toggle}
                      outcomes={due ? null : outcomes}
                    />
                  </section>
                ) : (
                  <Text>{t('nearby.phoneKey.noHosts')}</Text>
                )
              ) : null}
            </>
          )}
          {brought.length ? (
            <BroughtDevices devices={brought} unknown={unknown} onChange={setUnknown} />
          ) : null}
          {askFolder ? (
            <VaultFolderCheckbox name={device.name} shared={shared} onChange={setShared} />
          ) : null}
          {marked ? (
            <>
              {device.phone || (known.data && !keys.length && !mayHaveOthers(known.data)) ? null : (
                <GitKeys done={gitDone} onChange={setGitDone} />
              )}
              <StillReached device={device} others={others} />
              <HadTheVault
                device={device}
                busy={busy}
                onPasswords={() => {
                  navigate({ page: 'passwords', since: lost });
                  onClose();
                }}
                onRecovery={() => setRenewing(true)}
              />
            </>
          ) : (
            <form
              className="empty:hidden"
              onSubmit={(event) => {
                event.preventDefault();
                if (!busy && !loading && canConfirm(identity)) void markLost();
              }}
            >
              <IdentityField identity={identity} />
            </form>
          )}
        </DialogBody>
        <DialogFooter>
          {marked ? (
            <>
              {outcomes && !due ? <RunSummary outcomes={outcomes} /> : null}
              {open || running ? (
                <Button size="lg" disabled={busy} onClick={onClose}>
                  {t('nearby.loss.later')}
                </Button>
              ) : null}
              {toRun.length ? (
                <DangerButton disabled={busy || loading} onClick={() => void takeOff(toRun)}>
                  {t('nearby.phoneKey.remove', { count: toRun.length })}
                </DangerButton>
              ) : retry.length && !running ? (
                <Button variant="primary" size="lg" onClick={() => void takeOff(retry)}>
                  {t('nearby.phoneKey.retry', { count: retry.length })}
                </Button>
              ) : open || running ? null : (
                <Button
                  variant="primary"
                  size="lg"
                  disabled={busy || loading}
                  onClick={() => void finish()}
                >
                  {t('nearby.phoneKey.done')}
                </Button>
              )}
            </>
          ) : (
            <>
              <Button size="lg" disabled={busy} onClick={onClose}>
                {t('common.cancel')}
              </Button>
              <DangerButton
                loading={identity.pending}
                disabled={busy || loading || !canConfirm(identity)}
                onClick={() => void markLost()}
              >
                {toRun.length
                  ? t('nearby.lost.confirmKeys', { count: toRun.length })
                  : t('nearby.lost.confirm')}
              </DangerButton>
            </>
          )}
        </DialogFooter>
      </DialogContent>
      <Dialog open={renewing} onOpenChange={setRenewing}>
        <NewRecoveryKeyDialog onDone={renewed} />
      </Dialog>
    </>
  );
}

function DangerButton(props: {
  loading?: boolean;
  disabled: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <Button variant="danger" size="lg" className="field border-critical-solid/40" {...props} />
  );
}

/** What isn't known of its keys, and how to find one once it is marked. */
function KeysUnknown({
  id,
  device,
  told,
  some,
  more,
  onFind,
}: {
  id: string | undefined;
  device: DeviceToLose;
  told: boolean;
  /** Keys are listed above. */
  some: boolean;
  more: boolean;
  onFind: (() => void) | null;
}) {
  const { t } = useTranslation();
  const name = device.name;
  if (told && !more) {
    const none = device.phone ? 'nearby.lost.noKey' : 'nearby.lost.noKeys';
    return some ? null : <Text id={id}>{t(none, { name })}</Text>;
  }
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5">
      <Text id={id}>
        {told ? t('nearby.lost.more') : t('nearby.lost.unknown', { name })}
        {some || onFind ? null : ` ${t('nearby.lost.unknownLater')}`}
      </Text>
      {onFind ? (
        <Button size="sm" onClick={onFind}>
          {t('nearby.lost.find')}
        </Button>
      ) : null}
    </div>
  );
}

/**
 * The devices syncs brought here, ticked as the user's: someone with the lost
 * device could have added one of their own.
 */
function BroughtDevices({
  devices,
  unknown,
  onChange,
}: {
  devices: readonly MyDevice[];
  unknown: ReadonlySet<string>;
  onChange: (unknown: ReadonlySet<string>) => void;
}) {
  const { t, i18n } = useTranslation();
  const id = useId();
  const toggle = (key: string, mine: boolean) => {
    const next = new Set(unknown);
    if (mine) next.delete(key);
    else next.add(key);
    onChange(next);
  };
  return (
    <fieldset aria-describedby={`${id}-hint`} className="flex min-w-0 flex-col gap-2">
      <legend className={`mb-0.5 ${PART_TITLE}`}>{t('nearby.lost.brought')}</legend>
      <p id={`${id}-hint`} className="text-[12px] leading-[18px] text-subtle">
        {t('nearby.lost.broughtHint')}
      </p>
      {devices.map((device) => (
        <Checkbox
          key={device.key}
          checked={!unknown.has(device.key)}
          onCheckedChange={(mine) => toggle(device.key, mine)}
          label={
            <WithHint
              hint={t('nearby.loss.cameFrom', {
                kind: t(device.phone ? 'nearby.devices.phone' : 'nearby.loss.computer'),
                from: device.learned?.from ?? '',
                date: formatDate(device.learned?.at, i18n.language),
              })}
            >
              {device.name}
            </WithHint>
          }
        />
      ))}
    </fieldset>
  );
}

/** The git services the user has, by this computer's config and what it has signed in to. */
function GitKeys({
  done,
  onChange,
}: {
  done: ReadonlySet<string>;
  onChange: (done: ReadonlySet<string>) => void;
}) {
  const config = useConfig();
  const known = useQuery({
    queryKey: ['nearby', 'gitHosts'],
    queryFn: async () => {
      const lines = await Promise.all(
        GIT_HOSTS.map(({ host }) => api.findKnownHosts(host, null).catch(() => [])),
      );
      return GIT_HOSTS.filter((_, index) => lines[index]?.length).map(({ service }) => service);
    },
  });
  const sites = useMemo(
    () => gitSites(config.data?.view.hosts ?? [], known.data ?? []),
    [config.data, known.data],
  );
  return config.isPending || known.isPending ? null : (
    <GitSites sites={sites} done={done} onChange={onChange} />
  );
}

/** Who hasn't heard of the loss, and the folder that still brings it the vault. */
function StillReached({ device, others }: { device: DeviceToLose; others: readonly MyDevice[] }) {
  const { t } = useTranslation();
  // Those that haven't heard lack the new key, but a vault in a folder the
  // lost one has too gets none, so there it is all of them.
  const cloud = useVaultCloud().data ?? null;
  const shared = useVaultFolder().data === 'shared';
  const lacksKey = (other: MyDevice) => other.keyNote !== null && other.keyNote !== 'recovery';
  const unheard = others.filter((other) => cloud !== null || shared || lacksKey(other));
  const name = device.name;
  return (
    <>
      {unheard.length ? (
        <Text>
          {t('nearby.lost.others', { names: unheard.map((other) => other.name).join(', ') })}
        </Text>
      ) : null}
      {device.phone ? null : cloud ? (
        <Text>{t('nearby.lost.leaveCloud', { name, service: cloudName(t, cloud) })}</Text>
      ) : shared ? (
        <Text>{t('nearby.lost.leaveFolder', { name })}</Text>
      ) : null}
    </>
  );
}

/** Whoever has it has a copy of the vault: what to change because of that. */
function HadTheVault({
  device,
  busy,
  onPasswords,
  onRecovery,
}: {
  device: DeviceToLose;
  busy: boolean;
  onPasswords: () => void;
  onRecovery: () => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  const contacts = useContacts().data?.length ?? 0;
  // The recovery key was made since, here or on another of the user's devices.
  const renewed =
    useLostDevices().data?.find((lost) => lost.key === device.key)?.recoveryRenewed ?? false;
  const line = 'text-[12.5px] leading-[18px] text-fg-2';
  /** What to do, and the button for it beside it while there is room. */
  const step = (text: string, action: string, onAction: () => void) => (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5">
      <p className={`min-w-[260px] flex-1 ${line}`}>{text}</p>
      <Button size="sm" disabled={busy} onClick={onAction}>
        {action}
      </Button>
    </div>
  );
  return (
    <section
      aria-labelledby={id}
      className="flex flex-col gap-2.5 rounded-xl border border-warning-solid/30 bg-warning-solid/[0.09] px-3.5 py-3"
    >
      <h3 id={id} className={PART_TITLE}>
        {t('nearby.lost.nextTitle', { name: device.name })}
      </h3>
      {step(t('nearby.lost.passwords'), t('nearby.lost.showPasswords'), onPasswords)}
      {renewed
        ? null
        : step(t('nearby.lost.recovery'), t('passwords.newRecoveryTitle'), onRecovery)}
      {device.phone ? null : <p className={line}>{t('nearby.lost.accounts')}</p>}
      {contacts ? <p className={line}>{t('nearby.lost.people')}</p> : null}
    </section>
  );
}
