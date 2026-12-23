// "Put its key on servers" (docs/mobile.md, step J): a phone's SSH key on
// this computer's servers. Nothing changes on a server until the user's
// button.

import { KeyRound } from 'lucide-react';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import type { DeviceSshKey } from '@/bindings/DeviceSshKey';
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
import { failedHosts, outcomeOf } from './phoneKeys';
import {
  KeyCard,
  RunSummary,
  ServerChecklist,
  useServerChoices,
  useServerRun,
} from './ServerChecklist';

/** The phone a dialog is about. */
export interface PhoneOfMine {
  key: string;
  name: string;
  sshKey: DeviceSshKey | null;
  /** Where its key stands on this computer: a changed one is compared first. */
  keyState?: PhoneKeyState | null;
}

export function PhoneServersDialog({
  phone,
  onClose,
}: {
  phone: PhoneOfMine | null;
  onClose: () => void;
}) {
  return (
    <Dialog open={phone !== null} onOpenChange={(open) => open || onClose()}>
      {phone?.sshKey ? (
        <Content key={phone.key} phone={phone} sshKey={phone.sshKey} onClose={onClose} />
      ) : null}
    </Dialog>
  );
}

function Content({
  phone,
  sshKey,
  onClose,
}: {
  phone: PhoneOfMine;
  sshKey: DeviceSshKey;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const labelId = useId();
  const { loading, choices, selected, chosen, toggle } = useServerChoices(true);
  const { outcomes, running, run } = useServerRun({ kind: 'keyChanged' });
  const [compared, setCompared] = useState(false);
  const count = chosen.length;
  const retry = failedHosts(outcomes);
  // Not the key this computer saw for the phone before: the user compares
  // it with the phone before it goes anywhere.
  const needsCompare = phone.keyState === 'changed' || phone.keyState === 'unchecked';

  // It signs in as the host does, with the vault's saved password and code,
  // and the backend reads the key from the phone's record.
  const add = (aliases: readonly string[]) =>
    run(aliases, async (alias) =>
      outcomeOf(
        'add',
        await api.vaultServerKeys(alias, {
          type: 'addPhoneKey',
          device: phone.key,
          fingerprint: sshKey.fingerprint,
          compared,
        }),
      ),
    );

  return (
    <DialogContent section="nearby" className="max-w-[560px]" dismissible={!running}>
      <DialogHeader
        closable={!running}
        icon={
          <Tile tone="teal" size={44} glow>
            <KeyRound className="size-5" strokeWidth={2} />
          </Tile>
        }
        title={t('nearby.phoneKey.addTitle', { name: phone.name })}
        description={t('nearby.phoneKey.addText', { name: phone.name })}
      />
      <DialogBody>
        <KeyCard sshKey={sshKey} compare changed={needsCompare ? phone.name : undefined} />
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
            <Text id={labelId}>{t('nearby.phoneKey.addHosts')}</Text>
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
              <Button size="lg" onClick={() => void add(retry)}>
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
              onClick={() => void add(chosen)}
            >
              {t('nearby.phoneKey.add', { count })}
            </Button>
          </>
        )}
      </DialogFooter>
    </DialogContent>
  );
}
