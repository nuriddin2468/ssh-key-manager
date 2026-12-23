// The hosts a device's key goes onto or comes off, ticked, and how each one
// went: shared by "Put its key on servers" and "Phone lost" or "Computer lost".

import { AlertTriangle, CheckCircle2, XCircle } from 'lucide-react';
import { useMemo, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useConfig } from '@/api/queries';
import type { DeviceSshKey } from '@/bindings/DeviceSshKey';
import { Badge } from '@/components/ui/Badge';
import { CheckboxControl } from '@/components/ui/Checkbox';
import { Spinner } from '@/components/ui/Spinner';
import { loginMessage } from '@/features/hosts/login';
import { keyTypeBadge } from '@/features/keys/model';
import { cn } from '@/lib/cn';
import { AppError } from '@/lib/ipc';
import {
  failedHosts,
  type HostOutcome,
  type ServerChoice,
  serverChoices,
  settled,
  suggested,
} from './phoneKeys';

/**
 * The key a dialog is about: its type and fingerprint; `compare` adds where
 * the phone shows it, to check before adding it.
 */
export function KeyCard({
  sshKey,
  compare = false,
  changed,
}: {
  sshKey: Pick<DeviceSshKey, 'publicKey' | 'fingerprint'>;
  compare?: boolean;
  /** The phone's name, when this isn't the key this computer saw for it before. */
  changed?: string;
}) {
  const { t } = useTranslation();
  const type = keyTypeBadge(sshKey.publicKey.split(' ')[0] ?? '');
  return (
    <div
      className={cn(
        'flex flex-col gap-1 rounded-[14px] px-3.5 py-3',
        changed ? 'border border-warning-solid/30 bg-warning-solid/[0.09]' : 'glass',
      )}
    >
      {changed ? (
        <span className="flex items-start gap-1.5 text-[12.5px] leading-[18px] font-medium text-warning">
          <AlertTriangle
            aria-hidden="true"
            className="mt-0.5 size-3.5 shrink-0"
            strokeWidth={2.25}
          />
          {t('nearby.phoneKey.changed', { name: changed })}
        </span>
      ) : null}
      <span className="text-[12px] font-medium text-subtle">
        {t('nearby.phoneKey.key', { type })}
      </span>
      <span className="font-mono text-[12.5px] break-all text-fg">{sshKey.fingerprint}</span>
      {compare ? (
        <span className="text-[12px] leading-[17px] text-subtle">
          {t('nearby.phoneKey.compare')}
        </span>
      ) : null}
    </div>
  );
}

/**
 * The hosts to choose from, and the choice: for a `phone`, the ones it can
 * connect to are ticked at first, else all.
 */
export function useServerChoices(phone: boolean) {
  const config = useConfig();
  const choices = useMemo(() => {
    const all = serverChoices(config.data?.view.hosts ?? []);
    return phone ? all : all.map((choice) => ({ ...choice, phoneCannot: null }));
  }, [config.data, phone]);
  const [picked, setPicked] = useState<Set<string> | null>(null);
  const selected = picked ?? suggested(choices);
  const toggle = (alias: string, on: boolean) => {
    const next = new Set(selected);
    if (on) next.add(alias);
    else next.delete(alias);
    setPicked(next);
  };
  const chosen = choices.filter((choice) => selected.has(choice.alias)).map(({ alias }) => alias);
  return {
    loading: config.isPending,
    failed: config.isLoadingError,
    choices,
    selected,
    chosen,
    toggle,
  };
}

interface ChecklistProps {
  labelledBy: string;
  choices: readonly ServerChoice[];
  selected: ReadonlySet<string>;
  onToggle: (alias: string, on: boolean) => void;
  /** How each host went, once the run began; the boxes are then fixed. */
  outcomes: Readonly<Record<string, HostOutcome>> | null;
}

/** The hosts, with a box each; after a run, what happened on each. */
export function ServerChecklist({
  labelledBy,
  choices,
  selected,
  onToggle,
  outcomes,
}: ChecklistProps) {
  const { t } = useTranslation();
  // One of an earlier run that isn't chosen any more is there too: it isn't done.
  const shown = outcomes ? choices.filter((choice) => outcomes[choice.alias]) : choices;
  return (
    <ul
      aria-labelledby={labelledBy}
      aria-live={outcomes ? 'polite' : undefined}
      className="glass flex max-h-[300px] flex-col gap-0.5 overflow-y-auto rounded-[14px] p-1.5"
    >
      {shown.map((choice) => {
        const id = `key-host-${choice.alias}`;
        const outcome = outcomes?.[choice.alias];
        const checked = outcomes !== null || selected.has(choice.alias);
        const describedBy = [
          choice.phoneCannot ? `${id}-badge` : '',
          choice.via ? `${id}-via` : '',
          outcome ? `${id}-outcome` : '',
        ]
          .filter(Boolean)
          .join(' ');
        return (
          <li key={choice.alias}>
            <label
              htmlFor={id}
              className={cn(
                'flex w-full items-start gap-[11px] rounded-[10px] px-2.5 py-2',
                outcomes ? 'cursor-default' : 'cursor-pointer',
                checked ? 'bg-ink/[0.04]' : 'hover:bg-fill-subtle',
              )}
            >
              <CheckboxControl
                id={id}
                checked={checked}
                disabled={outcomes !== null}
                onCheckedChange={(next) => onToggle(choice.alias, next === true)}
                aria-labelledby={`${id}-name`}
                aria-describedby={describedBy || undefined}
                className="mt-[3px]"
              />
              <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                <span className="flex flex-wrap items-center gap-1.5">
                  <span id={`${id}-name`} className="truncate font-mono text-[13px] font-medium">
                    {choice.alias}
                  </span>
                  {choice.phoneCannot ? (
                    <span id={`${id}-badge`} className="contents">
                      <Badge tone="warning">
                        {t('nearby.phoneKey.phoneCannot', { directive: choice.phoneCannot })}
                      </Badge>
                    </span>
                  ) : null}
                </span>
                {choice.via ? (
                  <span id={`${id}-via`} className="text-[12px] text-subtle">
                    {t('rotation.hosts.via', { host: choice.via })}
                  </span>
                ) : null}
                {outcome ? <OutcomeLine id={`${id}-outcome`} outcome={outcome} /> : null}
              </span>
            </label>
          </li>
        );
      })}
    </ul>
  );
}

/** Nothing went wrong: the app left the host as it was, for the user's sake. */
const LEFT_AS_IT_WAS = new Set<HostOutcome['kind']>([
  'notOwnKey',
  'lostKey',
  'unknownKey',
  'shared',
]);

function OutcomeLine({ id, outcome }: { id: string; outcome: HostOutcome }) {
  const { t } = useTranslation();
  if (outcome.kind === 'running') {
    return (
      <span id={id} className="flex items-center gap-1.5 text-[12px] text-subtle">
        <Spinner className="size-3.5" />
        {t('nearby.phoneKey.running')}
      </span>
    );
  }
  if (settled(outcome)) {
    return (
      <span id={id} className="flex items-center gap-1.5 text-[12px] text-ok">
        <CheckCircle2 aria-hidden="true" className="size-3.5 shrink-0" strokeWidth={2.25} />
        {t(`nearby.phoneKey.outcome.${outcome.kind as 'added' | 'present' | 'removed' | 'absent'}`)}
      </span>
    );
  }
  const warning = LEFT_AS_IT_WAS.has(outcome.kind);
  const Icon = warning ? AlertTriangle : XCircle;
  return (
    <span
      id={id}
      className={cn(
        'flex items-start gap-1.5 text-[12px] leading-[17px]',
        warning ? 'text-warning' : 'text-critical',
      )}
    >
      <Icon aria-hidden="true" className="mt-px size-3.5 shrink-0" strokeWidth={2.25} />
      <span className="min-w-0 break-words">
        <FailureText outcome={outcome} />
      </span>
    </span>
  );
}

/** A host that didn't change, in words. */
export function FailureText({ outcome }: { outcome: HostOutcome }) {
  const { t } = useTranslation();
  switch (outcome.kind) {
    case 'notOwnKey':
      return <>{t('nearby.phoneKey.outcome.notOwnKey')}</>;
    case 'login': {
      const message = loginMessage(outcome.run, 'install');
      const values = { alias: '', account: '', key: '', ...message.values };
      const said = lastLine(outcome.run.output);
      return (
        <>
          {message.title === 'failed'
            ? t('hosts.testFailed')
            : message.title === 'signedIn'
              ? t('hosts.testOk')
              : t(`hosts.vault.result.${message.title}`, values)}
          {said ? ` ${said}` : null}
        </>
      );
    }
    case 'server':
      return <>{t('nearby.phoneKey.outcome.server', { output: lastLine(outcome.output) })}</>;
    case 'keyChanged':
      return <>{t('nearby.phoneKey.outcome.keyChanged')}</>;
    case 'lostKey':
      return <>{t('nearby.phoneKey.outcome.lostKey', { host: outcome.host, key: outcome.key })}</>;
    case 'unknownKey':
      return <>{t('nearby.phoneKey.outcome.unknownKey', { host: outcome.host })}</>;
    case 'left':
      return <>{t('nearby.phoneKey.outcome.left')}</>;
    case 'shared':
      return <>{t('nearby.phoneKey.outcome.shared')}</>;
    case 'error':
      return <>{outcome.message}</>;
    default:
      return null;
  }
}

const lastLine = (text: string) =>
  text
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .at(-1) ?? '';

/**
 * Changes each host in turn with `perform`, and keeps how each went. A
 * `conflict` it fails with means that what the user saw has changed.
 */
export function useServerRun(conflict: HostOutcome) {
  const [outcomes, setOutcomes] = useState<Record<string, HostOutcome> | null>(null);
  const [running, setRunning] = useState(false);
  const busy = useRef(false);

  const run = async (
    aliases: readonly string[],
    perform: (alias: string) => Promise<HostOutcome>,
  ) => {
    if (busy.current) return;
    busy.current = true;
    setRunning(true);
    setOutcomes((before) => ({
      ...before,
      ...Object.fromEntries(aliases.map((alias) => [alias, { kind: 'running' } as const])),
    }));
    try {
      for (const alias of aliases) {
        let outcome: HostOutcome;
        try {
          outcome = await perform(alias);
        } catch (cause) {
          const error = AppError.from(cause);
          outcome =
            error.code === 'conflict' ? conflict : { kind: 'error', message: error.message };
        }
        setOutcomes((before) => ({ ...before, [alias]: outcome }));
      }
    } finally {
      busy.current = false;
      setRunning(false);
    }
  };

  /** Forgets how the hosts went, but not those with something left to do. */
  const reset = () =>
    setOutcomes((before) => {
      const left = failedHosts(before);
      return left.length
        ? Object.fromEntries(Object.entries(before ?? {}).filter(([alias]) => left.includes(alias)))
        : null;
    });

  return { outcomes, running, run, reset };
}

/** How a run went, for the footer: how many hosts are done, of how many. */
export function RunSummary({ outcomes }: { outcomes: Readonly<Record<string, HostOutcome>> }) {
  const { t } = useTranslation();
  const all = Object.values(outcomes);
  return (
    <span aria-live="polite" className="mr-auto text-[12px] text-subtle">
      {t('nearby.phoneKey.summary', { done: all.filter(settled).length, count: all.length })}
    </span>
  );
}
