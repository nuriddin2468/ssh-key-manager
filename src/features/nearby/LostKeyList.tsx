// A lost device's SSH keys in its dialog: which to take off servers, whose
// computers may still use one, and the git services to take them off by hand.

import { isTauri } from '@tauri-apps/api/core';
import { openUrl } from '@tauri-apps/plugin-opener';
import { ExternalLink } from 'lucide-react';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';

import type { LostKey } from '@/bindings/LostKey';
import type { OtherDevice } from '@/bindings/OtherDevice';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Checkbox, CheckboxControl } from '@/components/ui/Checkbox';
import { keyTypeBadge } from '@/features/keys/model';
import { cn } from '@/lib/cn';
import { type GitSite, isShared } from './lostKeys';

/** The heading of a part of the dialog. */
export const PART_TITLE = 'text-[13px] font-semibold text-fg';
const HINT = 'text-[12px] leading-[17px] text-subtle';

/** Names joined as the user's language joins them: "Mac mini and Desktop". */
function useNames() {
  const { i18n } = useTranslation();
  return (names: readonly string[]) =>
    new Intl.ListFormat(i18n.language, { type: 'conjunction' }).format(names);
}

/**
 * The keys, a box for each that can go. One that another computer of the
 * user's has stays, with why; `replace` says how, for one of this computer's.
 */
export function LostKeyList({
  labelledBy,
  keys,
  chosen,
  fixed,
  marked,
  onToggle,
  replace,
}: {
  labelledBy: string;
  keys: readonly LostKey[];
  chosen: ReadonlySet<string>;
  /** Keys a run took, or is taking, off servers: no box, it is done. */
  fixed: ReadonlySet<string>;
  marked: boolean;
  onToggle: (key: LostKey, on: boolean) => void;
  /** Starts replacing a key of this computer's; `null` when the app can't. */
  replace: (key: LostKey) => (() => void) | null;
}) {
  const { t } = useTranslation();
  const names = useNames();
  const reason = (key: LostKey) => {
    if (key.here) return t(marked ? 'nearby.lost.sharedHere' : 'nearby.lost.staysHere');
    if (key.also.length) {
      return t(marked ? 'nearby.lost.shared' : 'nearby.lost.stays', { names: names(key.also) });
    }
    if (key.maybe.length) {
      const unnamed = t('nearby.lost.unnamed');
      return t('nearby.lost.maybe', {
        names: names(key.maybe.map((other) => other.name || unnamed)),
      });
    }
    if (key.agent) return t('nearby.lost.agentKey');
    return key.hardware ? t('nearby.lost.hardwareKey') : null;
  };
  return (
    <ul
      aria-labelledby={labelledBy}
      className="glass flex max-h-[300px] flex-col gap-0.5 overflow-y-auto rounded-[14px] p-1.5"
    >
      {keys.map((key) => {
        const id = `${labelledBy}-${key.fingerprint}`;
        const type = keyTypeBadge(key.publicKey.split(' ')[0] ?? '');
        const box = !isShared(key) && !fixed.has(key.fingerprint);
        const why = fixed.has(key.fingerprint) ? null : reason(key);
        const onReplace = marked && key.here ? replace(key) : null;
        const reasonLine = why ? (
          <span
            className={cn(
              'text-[12px] leading-[17px]',
              isShared(key) || key.maybe.length ? 'text-warning' : 'text-subtle',
            )}
          >
            {why}
          </span>
        ) : null;
        return (
          <li
            key={key.fingerprint}
            className="flex items-start gap-[11px] rounded-[10px] px-2.5 py-2"
          >
            {box ? (
              <CheckboxControl
                id={id}
                checked={chosen.has(key.fingerprint)}
                onCheckedChange={(next) => onToggle(key, next === true)}
                aria-labelledby={`${id}-name`}
                aria-describedby={`${id}-about`}
                className="mt-[3px]"
              />
            ) : (
              <span aria-hidden="true" className="size-[18px] shrink-0" />
            )}
            <div className="flex min-w-0 flex-1 flex-col gap-0.5">
              <label
                htmlFor={box ? id : undefined}
                className={cn('flex min-w-0 flex-col gap-0.5', box && 'cursor-pointer')}
              >
                <span className="flex items-center gap-1.5">
                  <span
                    id={`${id}-name`}
                    className={cn('truncate text-[13px] font-medium', key.name && 'font-mono')}
                  >
                    {key.name ??
                      (key.agent
                        ? t('nearby.computerKeys.agent')
                        : t('nearby.phoneKey.key', { type }))}
                  </span>
                  {key.name || key.agent ? <Badge>{type}</Badge> : null}
                </span>
                <span id={`${id}-about`} className="flex flex-col gap-0.5">
                  <span className="selectable font-mono text-[11.5px] leading-[16px] break-all text-subtle">
                    {key.fingerprint}
                  </span>
                  {onReplace ? null : reasonLine}
                </span>
              </label>
              {onReplace ? (
                <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1">
                  {reasonLine}
                  <Button
                    size="sm"
                    variant="soft"
                    aria-describedby={`${id}-name`}
                    onClick={onReplace}
                  >
                    {t('nearby.lost.replace')}
                  </Button>
                </div>
              ) : null}
            </div>
          </li>
        );
      })}
    </ul>
  );
}

/**
 * The user's computers that haven't said which keys they have: one of the
 * lost keys may be theirs too, and only the user knows.
 */
export function UntoldComputers({
  computers,
  sure,
  onChange,
}: {
  computers: readonly OtherDevice[];
  sure: ReadonlySet<string>;
  onChange: (sure: ReadonlySet<string>) => void;
}) {
  const { t } = useTranslation();
  const id = useId();
  return (
    <fieldset aria-describedby={`${id}-hint`} className="flex min-w-0 flex-col gap-2">
      <legend className={cn('mb-0.5', PART_TITLE)}>{t('nearby.lost.untold')}</legend>
      <p id={`${id}-hint`} className={HINT}>
        {t('nearby.lost.untoldHint')}
      </p>
      {computers.map((computer) => (
        <Checkbox
          key={computer.key}
          checked={sure.has(computer.key)}
          onCheckedChange={(on) => {
            const next = new Set(sure);
            if (on) next.add(computer.key);
            else next.delete(computer.key);
            onChange(next);
          }}
          label={t('nearby.lost.untoldOther', { name: computer.name })}
        />
      ))}
    </fieldset>
  );
}

/** Opens a page of the user's in the browser. */
async function openPage(url: string) {
  if (isTauri()) await openUrl(url);
  else window.open(url, '_blank', 'noopener,noreferrer');
}

/** The git services a key comes off on their website, ticked as the user does. */
export function GitSites({
  sites,
  done,
  onChange,
}: {
  sites: readonly GitSite[];
  done: ReadonlySet<string>;
  onChange: (done: ReadonlySet<string>) => void;
}) {
  const { t } = useTranslation();
  if (!sites.length)
    return <p className="text-[13px] leading-5 text-fg-2">{t('nearby.lost.gitNone')}</p>;
  return (
    <fieldset className="flex min-w-0 flex-col gap-1">
      <legend className={cn('mb-1', PART_TITLE)}>{t('nearby.lost.git')}</legend>
      {sites.map(({ name, url }) => (
        <div key={name} className="flex min-h-[30px] items-center gap-2">
          <Checkbox
            className="min-w-0 flex-1"
            checked={done.has(name)}
            onCheckedChange={(on) => {
              const next = new Set(done);
              if (on) next.add(name);
              else next.delete(name);
              onChange(next);
            }}
            aria-label={t('nearby.lost.gitDone', { service: name })}
            label={<span className="block truncate">{name}</span>}
          />
          {url ? (
            <Button
              size="sm"
              variant="soft"
              icon={<ExternalLink aria-hidden="true" className="size-3.5" strokeWidth={2} />}
              aria-label={t('nearby.lost.gitOpenOn', { service: name })}
              onClick={() => void openPage(url)}
            >
              {t('nearby.lost.gitOpen')}
            </Button>
          ) : null}
        </div>
      ))}
    </fieldset>
  );
}
