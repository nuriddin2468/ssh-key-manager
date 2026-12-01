// The hosts a phone's key goes onto or comes off, ticked, and how each one
// went: shared by "Put its key on servers" and "Phone lost".

import { AlertTriangle, CheckCircle2, XCircle } from 'lucide-react';
import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import type { DeviceSshKey } from '@/bindings/DeviceSshKey';
import { Badge } from '@/components/ui/Badge';
import { CheckboxControl } from '@/components/ui/Checkbox';
import { Spinner } from '@/components/ui/Spinner';
import { loginMessage } from '@/features/hosts/login';
import { keyTypeBadge } from '@/features/keys/model';
import { cn } from '@/lib/cn';
import { AppError } from '@/lib/ipc';
import { type Change, type HostOutcome, outcomeOf, type ServerChoice, settled } from './phoneKeys';

/**
 * The key a dialog is about: its type and fingerprint; `compare` adds where
 * the phone shows it, to check before adding it.
 */
export function KeyCard({
  sshKey,
  compare = false,
  changed,
}: {
  sshKey: DeviceSshKey;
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
  const shown = outcomes ? choices.filter((choice) => selected.has(choice.alias)) : choices;
  return (
    <ul
      aria-labelledby={labelledBy}
      aria-live={outcomes ? 'polite' : undefined}
      className="glass flex max-h-[300px] flex-col gap-0.5 overflow-y-auto rounded-[14px] p-1.5"
    >
      {shown.map((choice) => {
        const id = `phone-key-host-${choice.alias}`;
        const outcome = outcomes?.[choice.alias];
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
                selected.has(choice.alias) ? 'bg-ink/[0.04]' : 'hover:bg-fill-subtle',
              )}
            >
              <CheckboxControl
                id={id}
                checked={selected.has(choice.alias)}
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
  const warning = outcome.kind === 'notOwnKey';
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
function FailureText({ outcome }: { outcome: HostOutcome }) {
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

/** The key a run puts on servers or takes off them. */
export interface RunKey {
  /** The phone's device key: a phone's key goes on as its record carries it. */
  device: string;
  sshKey: DeviceSshKey;
  /** The user compared it with the phone (a changed key needs that). */
  compared?: boolean;
}

/**
 * Adds the key to, or takes it off, each host in turn. Adding signs in as
 * the host does with the vault's saved password and code, and the backend
 * reads the key from the phone's record; taking off signs in by this
 * computer's own key alone, so a host it would only get into some other way
 * is left as it is.
 */
export function useServerKeyRun(change: Change) {
  const [outcomes, setOutcomes] = useState<Record<string, HostOutcome> | null>(null);
  const [running, setRunning] = useState(false);
  const busy = useRef(false);

  const run = async (aliases: readonly string[], key: RunKey) => {
    if (busy.current) return;
    busy.current = true;
    setRunning(true);
    setOutcomes((before) => ({
      ...before,
      ...Object.fromEntries(aliases.map((alias) => [alias, { kind: 'running' } as const])),
    }));
    const results: Record<string, HostOutcome> = {};
    try {
      for (const alias of aliases) {
        let outcome: HostOutcome;
        try {
          const result =
            change === 'add'
              ? await api.vaultServerKeys(alias, {
                  type: 'addPhoneKey',
                  device: key.device,
                  fingerprint: key.sshKey.fingerprint,
                  compared: key.compared ?? false,
                })
              : await api.vaultServerKeys(
                  alias,
                  { type: 'remove', publicKey: key.sshKey.publicKey },
                  true,
                );
          outcome = outcomeOf(change, result);
        } catch (cause) {
          const error = AppError.from(cause);
          outcome =
            error.code === 'conflict'
              ? { kind: 'keyChanged' }
              : { kind: 'error', message: error.message };
        }
        results[alias] = outcome;
        setOutcomes((before) => ({ ...before, [alias]: outcome }));
      }
    } finally {
      busy.current = false;
      setRunning(false);
    }
    return results;
  };

  return { outcomes, running, run };
}
