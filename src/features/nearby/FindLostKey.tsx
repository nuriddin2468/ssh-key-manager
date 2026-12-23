// "Find its key": a lost computer that never told its SSH keys, or not all of
// them. The user looks on a server it signed in to, or pastes a public key.

import { KeyRound } from 'lucide-react';
import { useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { queryClient, useAgent, useKeys } from '@/api/queries';
import { useAppMutation } from '@/api/useAppMutation';
import type { AuthorizedKey } from '@/bindings/AuthorizedKey';
import type { LostKey } from '@/bindings/LostKey';
import type { ServerKeys } from '@/bindings/ServerKeys';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { DialogBody, DialogFooter, DialogHeader } from '@/components/ui/Dialog';
import { Select } from '@/components/ui/Select';
import { Spinner } from '@/components/ui/Spinner';
import { TextField } from '@/components/ui/TextField';
import { Tile } from '@/components/ui/Tile';
import { ErrorBox, Live, Text } from '@/features/hosts/Feedback';
import { LoginResult } from '@/features/hosts/LoginResult';
import { entryName, type OwnKeys, ownKeyName } from '@/features/hosts/serverKeys';
import { useUnlockFix } from '@/features/hosts/useUnlockFix';
import { algorithmBadge } from '@/features/keys/model';
import { shortFingerprint } from '@/lib/format';
import type { DeviceToLose } from './lostDevice';
import { parsePublicKey } from './lostKeys';
import type { ServerChoice } from './phoneKeys';
import { nearbyKeys, useMyDevices } from './queries';

const focusOnMount = (element: HTMLElement | null) => element?.focus();

/**
 * A step's title, which has the focus as it comes up: a screen reader says it,
 * and what is above the first field stays in view.
 */
export function FocusedTitle({ children }: { children: string }) {
  return (
    <span
      key={children}
      ref={focusOnMount}
      data-first-focus=""
      tabIndex={-1}
      className="outline-none"
    >
      {children}
    </span>
  );
}

interface FindLostKeyProps {
  device: DeviceToLose;
  /** The keys of its that are known already. */
  known: readonly LostKey[];
  hosts: readonly ServerChoice[];
  onBack: () => void;
}

/** A step of the lost device's dialog. */
export function FindLostKey({ device, known, hosts, onBack }: FindLostKeyProps) {
  const { t } = useTranslation();
  const keys = useKeys();
  const agent = useAgent();
  const own: OwnKeys = { keys: keys.data?.keys ?? [], agent: agent.data?.identities ?? [] };
  const devices = useMyDevices().data ?? [];
  const [alias, setAlias] = useState(hosts[0]?.alias ?? '');
  const [seen, setSeen] = useState<{ alias: string; result: ServerKeys } | null>(null);
  const [pasted, setPasted] = useState('');
  const [bad, setBad] = useState(false);
  const done = useRef<HTMLDivElement>(null);

  const look = useAppMutation((host: string) => api.vaultServerKeys(host, { type: 'list' }), {
    onSuccess: (result, host) => setSeen({ alias: host, result }),
  });
  const unlockFix = useUnlockFix(() => look.mutate(alias));
  const take = useAppMutation(
    (key: { publicKey: string; name: string | null; pasted?: boolean }) =>
      api.nearbyLostKeyFound(device.key, key.publicKey, key.name),
    {
      onSuccess: (found, key) => {
        queryClient.setQueryData(nearbyKeys.lostKeys(device.key), found);
        if (key.pasted) setPasted('');
        // The button pressed is gone, and one key is mostly all there is to find.
        done.current?.querySelector('button')?.focus();
      },
      onError: (error, key) => {
        if (!key.pasted || error.code !== 'invalid_input') return false;
        setBad(true);
        return true;
      },
    },
  );

  /** Which of the user's other devices said that the key is theirs. */
  const owner = (entry: AuthorizedKey) =>
    devices.find(
      (other) =>
        !other.this &&
        other.key !== device.key &&
        (other.sshKey?.fingerprint === entry.fingerprint ||
          other.sshKeys?.keys.some((key) => key.fingerprint === entry.fingerprint)),
    );
  // This computer's own keys, and one that signs others' certificates, aren't the lost one's to take off.
  const entries = (seen?.result.file.keys ?? []).filter(
    (entry) => !entry.certAuthority && ownKeyName(entry, own) === null,
  );
  const isKnown = (fingerprint: string) => known.some((key) => key.fingerprint === fingerprint);

  return (
    <>
      <DialogHeader
        icon={
          <Tile tone="rose" size={44} glow>
            <KeyRound className="size-5" strokeWidth={2} />
          </Tile>
        }
        title={<FocusedTitle>{t('nearby.lost.findTitle', { name: device.name })}</FocusedTitle>}
        description={t('nearby.lost.findText')}
      />
      <DialogBody>
        {hosts.length ? (
          <form
            className="flex items-end gap-2"
            onSubmit={(event) => {
              event.preventDefault();
              if (alias && !look.isPending) look.mutate(alias);
            }}
          >
            <Select
              className="flex-1"
              label={t('nearby.lost.server')}
              mono
              value={alias}
              onValueChange={(next) => {
                setAlias(next);
                setSeen(null);
              }}
              options={hosts.map((host) => ({ value: host.alias, label: host.alias }))}
            />
            {/* Not disabled while it looks: it would lose the focus. */}
            <Button
              type="submit"
              className="h-9"
              aria-busy={look.isPending || undefined}
              icon={look.isPending ? <Spinner className="size-4" /> : null}
            >
              {t('nearby.lost.look')}
            </Button>
          </form>
        ) : null}
        <Live>
          {seen && !seen.result.read ? (
            <LoginResult
              run={seen.result}
              context="vaultTest"
              alias={seen.alias}
              vaultLocked={false}
              onAction={unlockFix(seen.result)}
            />
          ) : seen && !seen.result.ok ? (
            <ErrorBox>{seen.result.output}</ErrorBox>
          ) : seen && entries.length === 0 ? (
            <Text>{t('nearby.lost.lookNone', { alias: seen.alias })}</Text>
          ) : null}
        </Live>
        {seen && entries.length ? (
          <ul
            aria-label={t('hosts.serverKeys.listLabel', { alias: seen.alias })}
            className="glass flex max-h-[260px] flex-col gap-0.5 overflow-y-auto rounded-[14px] p-1.5"
          >
            {entries.map((entry) => {
              const other = owner(entry);
              const name = entryName(entry);
              return (
                <li key={entry.line} className="flex items-center gap-3 px-2.5 py-2">
                  <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                    <span className="flex flex-wrap items-center gap-1.5">
                      <span title={name} className="truncate font-mono text-[13px] font-medium">
                        {name}
                      </span>
                      <Badge mono>{algorithmBadge(entry)}</Badge>
                      {other ? <Badge tone="accent">{other.name}</Badge> : null}
                    </span>
                    <span
                      title={entry.fingerprint}
                      className="truncate font-mono text-[11.5px] text-subtle"
                    >
                      {shortFingerprint(entry.fingerprint)}
                    </span>
                  </span>
                  {isKnown(entry.fingerprint) ? (
                    <Badge>{t('nearby.lost.taken')}</Badge>
                  ) : other?.phone ? null : (
                    <Button
                      size="sm"
                      variant="soft"
                      aria-label={t('nearby.lost.itsKeyNamed', { key: name, name: device.name })}
                      loading={take.isPending && take.variables.publicKey === entry.publicKey}
                      disabled={take.isPending}
                      onClick={() =>
                        take.mutate({ publicKey: entry.publicKey, name: entry.comment || null })
                      }
                    >
                      {t('nearby.lost.itsKey')}
                    </Button>
                  )}
                </li>
              );
            })}
          </ul>
        ) : null}
        <form
          className="flex items-start gap-2"
          onSubmit={(event) => {
            event.preventDefault();
            const key = parsePublicKey(pasted);
            if (key) take.mutate({ ...key, pasted: true });
            else setBad(true);
          }}
        >
          <TextField
            className="flex-1"
            label={t('nearby.lost.paste')}
            mono
            placeholder="ssh-ed25519 AAAA…"
            autoComplete="off"
            spellCheck={false}
            value={pasted}
            error={bad ? t('nearby.lost.pasteBad') : undefined}
            onChange={(event) => {
              setPasted(event.target.value);
              setBad(false);
            }}
          />
          <Button
            type="submit"
            className="mt-[26px] h-9"
            loading={take.isPending && take.variables.pasted}
            disabled={!pasted.trim() || take.isPending}
          >
            {t('nearby.lost.add')}
          </Button>
        </form>
      </DialogBody>
      <DialogFooter>
        <div ref={done} className="contents">
          <Button variant="primary" size="lg" onClick={onBack}>
            {t('nearby.phoneKey.done')}
          </Button>
        </div>
      </DialogFooter>
    </>
  );
}
