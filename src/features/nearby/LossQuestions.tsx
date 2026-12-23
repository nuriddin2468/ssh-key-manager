// Another of the user's devices says that one is lost. This user is asked
// once which one really is, before this computer takes it
// (nearby/losses.rs): only they know.

import { ShieldAlert } from 'lucide-react';
import { useEffect, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { queryClient, useVaultStatus } from '@/api/queries';
import type { DeviceKnown } from '@/bindings/DeviceKnown';
import type { LossAnswer } from '@/bindings/LossAnswer';
import type { LossQuestion } from '@/bindings/LossQuestion';
import { Button } from '@/components/ui/Button';
import { ChoiceCards } from '@/components/ui/ChoiceCards';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
} from '@/components/ui/Dialog';
import { Tile } from '@/components/ui/Tile';
import { canConfirm, IdentityField, useIdentity } from '@/features/passwords/identity';
import { formatDate } from '@/lib/format';
import { AppError } from '@/lib/ipc';
import { openLossQuestion, useOpenLossQuestion } from './lossQuestion';
import { openLostDevice } from './lostDevice';
import { Notice } from './Notice';
import { nearbyKeys, useLossQuestions, useVaultFolder } from './queries';
import { VaultFolderCheckbox } from './VaultFolderCheckbox';

/** The questions that wait, on My devices. */
export function LossQuestions() {
  const { t } = useTranslation();
  const questions = useLossQuestions().data ?? [];
  if (!questions.length) return null;
  return (
    <div className="flex flex-col gap-2">
      {questions.map((question) => (
        <Notice
          key={`${question.device.key} ${question.by.key}`}
          icon={
            <Tile tone="rose" size={34}>
              <ShieldAlert className="size-4" strokeWidth={2} />
            </Tile>
          }
          title={t('nearby.loss.notice', { by: question.by.name, name: question.device.name })}
          text={t('nearby.loss.noticeText')}
          action={t('nearby.loss.answer')}
          onAction={() => openLossQuestion(question)}
        />
      ))}
    </div>
  );
}

/** The question being answered; mounted once in the shell. */
export function LossQuestionDialog() {
  const question = useOpenLossQuestion();
  const locked = useVaultStatus().data?.state === 'locked';
  const close = () => openLossQuestion(null);
  useEffect(() => {
    if (locked) openLossQuestion(null);
  }, [locked]);
  return (
    <Dialog open={question !== null && !locked} onOpenChange={(next) => next || close()}>
      {question ? (
        <QuestionContent
          key={`${question.device.key} ${question.by.key}`}
          question={question}
          onClose={close}
        />
      ) : null}
    </Dialog>
  );
}

/** How this computer knows a device: what tells it from one that only took its name. */
function useOrigin() {
  const { t, i18n } = useTranslation();
  return (device: DeviceKnown) => {
    const values = {
      kind: t(device.phone ? 'nearby.devices.phone' : 'nearby.loss.computer'),
      from: device.from ?? '',
      date: formatDate(device.since, i18n.language),
    };
    const origin = device.from
      ? t('nearby.loss.cameFrom', values)
      : t(device.addedHere ? 'nearby.loss.addedHere' : 'nearby.loss.inVault', values);
    return device.firstName
      ? t('nearby.loss.firstName', { origin, name: device.firstName })
      : origin;
  };
}

/** The first answer has the focus, which doesn't pick it: not the close button and its tooltip. */
function focusFirst(form: HTMLFormElement | null) {
  form?.querySelector<HTMLElement>('[role="radio"]')?.focus();
}

function QuestionContent({ question, onClose }: { question: LossQuestion; onClose: () => void }) {
  const { t } = useTranslation();
  const { device, by } = question;
  const origin = useOrigin();
  const effectId = useId();
  const identity = useIdentity();
  const [answer, setAnswer] = useState<LossAnswer | ''>('');
  const lost = answer === 'device' ? device : answer === 'by' ? by : null;
  const folder = useVaultFolder();
  const computer = lost !== null && !lost.phone;
  const askFolder = folder.data === 'elsewhere' && computer;
  const [shared, setShared] = useState(false);

  const send = async (master: string | null) => {
    if (!answer) return undefined;
    try {
      await api.nearbyAnswerLoss(device.key, by.key, answer, askFolder && shared, master);
      return 'answered';
    } catch (raw) {
      // Answered already, or one of the two is gone meanwhile.
      if (AppError.from(raw).code === 'not_found') return 'gone';
      throw raw;
    }
  };
  const submit = async () => {
    const sent = await identity.confirm(send, lost ? undefined : null);
    if (!sent) return;
    if (sent === 'gone') toast.warning(t('nearby.loss.gone'));
    void queryClient.invalidateQueries({ queryKey: nearbyKeys.devices });
    onClose();
    if (sent !== 'answered' || !lost) return;
    // What to do next, where something is: its keys on servers, the passwords.
    const left = await api.nearbyLostDevices().catch(() => []);
    const next = left.find((marked) => marked.key === lost.key);
    if (next) openLostDevice(next);
    else toast.success(t('nearby.loss.marked', { name: lost.name }));
  };

  return (
    <DialogContent section="nearby" className="max-w-[460px]" dismissible={!identity.pending}>
      <form
        ref={focusFirst}
        className="contents"
        onSubmit={(event) => {
          event.preventDefault();
          void submit();
        }}
      >
        <DialogHeader
          closable={!identity.pending}
          icon={
            <Tile tone="rose" size={44} glow>
              <ShieldAlert className="size-5" strokeWidth={2} />
            </Tile>
          }
          title={t('nearby.loss.title', { name: device.name })}
          description={t('nearby.loss.text', { by: by.name })}
        />
        <DialogBody>
          <ChoiceCards<LossAnswer | ''>
            legend={t('nearby.loss.which')}
            legendHidden
            columns={1}
            value={answer}
            onValueChange={setAnswer}
            options={[
              {
                value: 'device',
                title: t('nearby.loss.isLost', { name: device.name }),
                hint: origin(device),
              },
              { value: 'by', title: t('nearby.loss.isLost', { name: by.name }), hint: origin(by) },
              {
                value: 'neither',
                title: t('nearby.loss.neither'),
                hint: t('nearby.loss.neitherHint'),
              },
            ]}
          />
          {lost ? (
            <>
              <p id={effectId} className="text-[12.5px] leading-[18px] text-fg-2">
                {t('nearby.loss.effect', { name: lost.name })}
              </p>
              {askFolder ? (
                <VaultFolderCheckbox name={lost.name} shared={shared} onChange={setShared} />
              ) : null}
              <IdentityField identity={identity} />
            </>
          ) : null}
        </DialogBody>
        <DialogFooter>
          <Button size="lg" disabled={identity.pending} onClick={onClose}>
            {t('nearby.loss.later')}
          </Button>
          <Button
            type="submit"
            variant={lost ? 'danger' : 'primary'}
            size="lg"
            className={lost ? 'field border-critical-solid/40' : undefined}
            aria-describedby={lost ? effectId : undefined}
            loading={identity.pending}
            disabled={
              !answer ||
              identity.pending ||
              (computer && folder.isPending) ||
              (lost !== null && !canConfirm(identity))
            }
          >
            {lost
              ? t('nearby.loss.mark', { name: lost.name })
              : t(answer ? 'nearby.loss.keep' : 'nearby.loss.send')}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}
