// A phone's SSH key on this computer's servers (docs/mobile.md, step J):
// "Put its key on servers", taking a lost phone's key off them, and "Phone
// lost". Nothing changes on a server until the user's button.

import { KeyRound, ShieldAlert } from 'lucide-react';
import { useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { useConfig } from '@/api/queries';
import type { DeviceSshKey } from '@/bindings/DeviceSshKey';
import type { LostPhone } from '@/bindings/LostPhone';
import type { MyDevice } from '@/bindings/MyDevice';
import type { PhoneKeyState } from '@/bindings/PhoneKeyState';
import { Button } from '@/components/ui/Button';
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
import { Text } from '@/features/hosts/Feedback';
import { canConfirm, IdentityField, useIdentity } from '@/features/passwords/identity';
import { NewRecoveryKeyDialog } from '@/features/passwords/SecurityDialogs';
import { formatDate } from '@/lib/format';
import { type Change, type HostOutcome, serverChoices, settled, suggested } from './phoneKeys';
import { useVaultCloud } from './queries';
import { KeyCard, ServerChecklist, useServerKeyRun } from './ServerChecklist';

/** The phone a dialog is about. */
export interface PhoneOfMine {
  key: string;
  name: string;
  sshKey: DeviceSshKey | null;
  /** Where its key stands on this computer: a changed one is compared first. */
  keyState?: PhoneKeyState | null;
}

/** The hosts to choose from, ticked as suggested, and the choice. */
function useChoices() {
  const config = useConfig();
  const choices = useMemo(() => serverChoices(config.data?.view.hosts ?? []), [config.data]);
  const [picked, setPicked] = useState<Set<string> | null>(null);
  const selected = picked ?? suggested(choices);
  const toggle = (alias: string, on: boolean) => {
    const next = new Set(selected);
    if (on) next.add(alias);
    else next.delete(alias);
    setPicked(next);
  };
  return { loading: config.isPending, choices, selected, toggle };
}

/** How a run went, for the footer: how many hosts are done, of how many. */
function RunSummary({ outcomes }: { outcomes: Readonly<Record<string, HostOutcome>> }) {
  const { t } = useTranslation();
  const all = Object.values(outcomes);
  return (
    <span aria-live="polite" className="mr-auto text-[12px] text-subtle">
      {t('nearby.phoneKey.summary', { done: all.filter(settled).length, count: all.length })}
    </span>
  );
}

const failed = (outcomes: Readonly<Record<string, HostOutcome>> | null) =>
  Object.entries(outcomes ?? {})
    .filter(([, outcome]) => outcome.kind !== 'running' && !settled(outcome))
    .map(([alias]) => alias);

interface ServersDialogProps {
  phone: PhoneOfMine | null;
  /** `add` puts the key on servers; `remove` takes a lost phone's key off them. */
  change: Change;
  onClose: () => void;
  /** Every ticked host ended as it should: the key is on it, or off it. */
  onFinished?: () => void;
}

/** "Put its key on servers", or taking a lost phone's key off them. */
export function PhoneServersDialog({ phone, change, onClose, onFinished }: ServersDialogProps) {
  return (
    <Dialog open={phone !== null} onOpenChange={(open) => open || onClose()}>
      {phone?.sshKey ? (
        <ServersContent
          key={`${phone.key}-${change}`}
          phone={phone}
          sshKey={phone.sshKey}
          change={change}
          onClose={onClose}
          onFinished={onFinished}
        />
      ) : null}
    </Dialog>
  );
}

function ServersContent({
  phone,
  sshKey,
  change,
  onClose,
  onFinished,
}: ServersDialogProps & { phone: PhoneOfMine; sshKey: DeviceSshKey }) {
  const { t } = useTranslation();
  const labelId = useId();
  const { loading, choices, selected, toggle } = useChoices();
  const { outcomes, running, run } = useServerKeyRun(change);
  const [compared, setCompared] = useState(false);
  const count = selected.size;
  const retry = failed(outcomes);
  const adding = change === 'add';
  // Not the key this computer saw for the phone before: the user compares
  // it with the phone before it goes anywhere.
  const needsCompare = adding && (phone.keyState === 'changed' || phone.keyState === 'unchecked');

  const go = async (aliases: readonly string[]) => {
    const results = await run(aliases, { device: phone.key, sshKey, compared });
    if (results && Object.values(results).every(settled)) onFinished?.();
  };

  return (
    <DialogContent section="nearby" className="max-w-[560px]" dismissible={!running}>
      <DialogHeader
        closable={!running}
        icon={
          <Tile tone={adding ? 'teal' : 'rose'} size={44} glow>
            {adding ? (
              <KeyRound className="size-5" strokeWidth={2} />
            ) : (
              <ShieldAlert className="size-5" strokeWidth={2} />
            )}
          </Tile>
        }
        title={
          adding
            ? t('nearby.phoneKey.addTitle', { name: phone.name })
            : t('nearby.phoneKey.removeTitle', { name: phone.name })
        }
        description={
          adding
            ? t('nearby.phoneKey.addText', { name: phone.name })
            : t('nearby.phoneKey.removeText', { name: phone.name })
        }
      />
      <DialogBody>
        <KeyCard sshKey={sshKey} compare={adding} changed={needsCompare ? phone.name : undefined} />
        {needsCompare && !outcomes ? (
          <Checkbox
            checked={compared}
            onCheckedChange={setCompared}
            label={t('nearby.phoneKey.compared', { name: phone.name })}
          />
        ) : null}
        {loading ? (
          <div className="grid place-items-center py-6 text-subtle">
            <Spinner className="size-5" />
          </div>
        ) : choices.length ? (
          <>
            <Text id={labelId}>
              {adding ? t('nearby.phoneKey.addHosts') : t('nearby.phoneKey.removeHosts')}
            </Text>
            <ServerChecklist
              labelledBy={labelId}
              choices={choices}
              selected={selected}
              onToggle={toggle}
              outcomes={outcomes}
            />
          </>
        ) : (
          <Text>{t('nearby.phoneKey.noHosts')}</Text>
        )}
      </DialogBody>
      <DialogFooter>
        {outcomes ? (
          <>
            <RunSummary outcomes={outcomes} />
            {retry.length && !running ? (
              <Button size="lg" onClick={() => void go(retry)}>
                {t('nearby.phoneKey.retry', { count: retry.length })}
              </Button>
            ) : null}
            <Button variant="primary" size="lg" disabled={running} onClick={onClose}>
              {t('nearby.phoneKey.done')}
            </Button>
          </>
        ) : (
          <>
            <span aria-live="polite" className="mr-auto text-[12px] text-subtle">
              {t('nearby.phoneKey.selected', { count })}
            </span>
            <Button size="lg" onClick={onClose}>
              {t('nearby.phoneKey.notNow')}
            </Button>
            <Button
              variant="primary"
              size="lg"
              disabled={!count || loading || (needsCompare && !compared)}
              onClick={() =>
                void go(choices.filter((c) => selected.has(c.alias)).map((c) => c.alias))
              }
            >
              {adding
                ? t('nearby.phoneKey.add', { count })
                : t('nearby.phoneKey.remove', { count })}
            </Button>
          </>
        )}
      </DialogFooter>
    </DialogContent>
  );
}

interface LostDialogProps {
  phone: PhoneOfMine | null;
  /** The user's devices but this computer. */
  others: readonly MyDevice[];
  onClose: () => void;
}

/**
 * "Phone lost": the phone stops being one of the user's devices at once,
 * and its key comes off the servers ticked, where this computer gets in by
 * its own key. Then what else to do: the phone had the vault.
 */
export function PhoneLostDialog({ phone, others, onClose }: LostDialogProps) {
  return (
    <Dialog open={phone !== null} onOpenChange={(open) => open || onClose()}>
      {phone ? (
        <LostContent
          key={phone.key}
          phone={phone}
          others={others.filter((device) => device.key !== phone.key)}
          onClose={onClose}
        />
      ) : null}
    </Dialog>
  );
}

/**
 * The devices syncs brought here, ticked as the user's: someone with the lost
 * phone could have added one of their own.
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
      <legend className="mb-0.5 text-[13px] font-semibold text-fg">
        {t('nearby.phoneLost.brought')}
      </legend>
      <p id={`${id}-hint`} className="text-[12px] leading-[18px] text-subtle">
        {t('nearby.phoneLost.broughtHint')}
      </p>
      {devices.map((device) => (
        <Checkbox
          key={device.key}
          checked={!unknown.has(device.key)}
          onCheckedChange={(mine) => toggle(device.key, mine)}
          label={
            <span className="flex min-w-0 flex-col">
              <span className="truncate">{device.name}</span>
              <span className="text-[12px] leading-[17px] font-normal text-subtle">
                {t('nearby.loss.cameFrom', {
                  kind: t(device.phone ? 'nearby.devices.phone' : 'nearby.loss.computer'),
                  from: device.learned?.from ?? '',
                  date: formatDate(device.learned?.at, i18n.language),
                })}
              </span>
            </span>
          }
        />
      ))}
    </fieldset>
  );
}

function LostContent({
  phone,
  others,
  onClose,
}: {
  phone: PhoneOfMine;
  others: readonly MyDevice[];
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const labelId = useId();
  const { loading, choices, selected, toggle } = useChoices();
  const { outcomes, running, run } = useServerKeyRun('remove');
  const identity = useIdentity();
  /** Devices other ones brought, which this user never said are theirs. */
  const [brought] = useState(() =>
    others.filter((device) => device.learned !== null && !device.learned.mine),
  );
  const [unknown, setUnknown] = useState<ReadonlySet<string>>(new Set());
  /** The loss as recorded, with the key to take off (a sync may have changed it). */
  const [lost, setLost] = useState<LostPhone | null>(null);
  const [recovery, setRecovery] = useState(false);
  const marked = lost !== null;
  const retry = failed(outcomes);
  const busy = identity.pending || running;
  // Those that haven't heard of it yet: they lack the new key, but a vault in
  // a cloud folder gets none, so there it is all of them.
  const cloud = useVaultCloud().data ?? null;
  const unheard = others.filter((device) => cloud !== null || device.keyNote !== null);
  const hosts = phone.sshKey ? choices.filter((c) => selected.has(c.alias)) : [];
  const handled = (loss: LostPhone) =>
    api.nearbyLostHandled(loss.key, loss.lost).catch(() => undefined);

  const removeFrom = async (loss: LostPhone, aliases: readonly string[]) => {
    if (!loss.sshKey) return;
    const results = await run(aliases, { device: loss.key, sshKey: loss.sshKey });
    // Every host done: nothing left for this computer to offer about it.
    if (results && Object.values(results).every(settled)) await handled(loss);
  };

  const markLost = async () => {
    const known = brought.filter((device) => !unknown.has(device.key)).map((device) => device.key);
    const loss = await identity.confirm((master) =>
      api.nearbyMarkLost(phone.key, [...unknown], master),
    );
    if (!loss) return;
    setLost(loss);
    if (known.length) void api.nearbyDevicesMine(known).catch(() => undefined);
    if (!loss.sshKey) await handled(loss);
    else if (hosts.length)
      await removeFrom(
        loss,
        hosts.map((host) => host.alias),
      );
    // A key no host was chosen for: done here if the user saw the list,
    // else My devices offers it.
    else if (phone.sshKey) await handled(loss);
  };

  if (recovery) return <NewRecoveryKeyDialog onDone={onClose} />;

  return (
    <DialogContent section="nearby" className="max-w-[560px]" dismissible={!busy}>
      <DialogHeader
        closable={!busy}
        icon={
          <Tile tone="rose" size={44} glow>
            <ShieldAlert className="size-5" strokeWidth={2} />
          </Tile>
        }
        title={
          marked
            ? t('nearby.phoneLost.doneTitle', { name: phone.name })
            : t('nearby.phoneLost.title', { name: phone.name })
        }
        description={marked ? undefined : t('nearby.phoneLost.text', { name: phone.name })}
      />
      <DialogBody>
        {phone.sshKey ? (
          <>
            {marked ? null : <KeyCard sshKey={phone.sshKey} />}
            {loading ? (
              <div className="grid place-items-center py-6 text-subtle">
                <Spinner className="size-5" />
              </div>
            ) : choices.length ? (
              <>
                <Text id={labelId}>{t('nearby.phoneKey.removeHosts')}</Text>
                <ServerChecklist
                  labelledBy={labelId}
                  choices={choices}
                  selected={selected}
                  onToggle={toggle}
                  outcomes={marked ? outcomes : null}
                />
              </>
            ) : (
              <Text>{t('nearby.phoneKey.noHosts')}</Text>
            )}
          </>
        ) : (
          <Text>{t('nearby.phoneLost.noKey', { name: phone.name })}</Text>
        )}
        {marked || !brought.length ? null : (
          <BroughtDevices devices={brought} unknown={unknown} onChange={setUnknown} />
        )}
        {marked ? null : (
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (!busy && !loading && canConfirm(identity)) void markLost();
            }}
          >
            <IdentityField identity={identity} />
          </form>
        )}
        {marked && unheard.length ? (
          <Text>
            {t('nearby.phoneLost.others', {
              names: unheard.map((device) => device.name).join(', '),
            })}
          </Text>
        ) : null}
        {marked ? (
          <section
            aria-labelledby={`${labelId}-next`}
            className="flex flex-col gap-2 rounded-xl border border-warning-solid/30 bg-warning-solid/[0.09] px-3.5 py-3"
          >
            <h3 id={`${labelId}-next`} className="text-[13px] font-semibold text-fg">
              {t('nearby.phoneLost.nextTitle', { name: phone.name })}
            </h3>
            <p className="text-[12.5px] leading-[18px] text-fg-2">
              {t('nearby.phoneLost.passwords', { name: phone.name })}
            </p>
            <p className="text-[12.5px] leading-[18px] text-fg-2">
              {t('nearby.phoneLost.recovery')}
            </p>
            <Button
              size="sm"
              className="self-start"
              disabled={busy}
              onClick={() => setRecovery(true)}
            >
              {t('passwords.newRecoveryTitle')}
            </Button>
          </section>
        ) : null}
      </DialogBody>
      <DialogFooter>
        {marked ? (
          <>
            {outcomes ? <RunSummary outcomes={outcomes} /> : null}
            {retry.length && !running ? (
              <Button size="lg" onClick={() => lost && void removeFrom(lost, retry)}>
                {t('nearby.phoneKey.retry', { count: retry.length })}
              </Button>
            ) : null}
            <Button variant="primary" size="lg" disabled={busy} onClick={onClose}>
              {t('nearby.phoneKey.done')}
            </Button>
          </>
        ) : (
          <>
            <Button size="lg" disabled={busy} onClick={onClose}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="danger"
              size="lg"
              className="field border-critical-solid/40"
              loading={identity.pending}
              disabled={busy || loading || !canConfirm(identity)}
              onClick={() => void markLost()}
            >
              {hosts.length
                ? t('nearby.phoneLost.confirmKey', { count: hosts.length })
                : t('nearby.phoneLost.confirm')}
            </Button>
          </>
        )}
      </DialogFooter>
    </DialogContent>
  );
}
