// The sync history: the syncs with the user's devices this computer keeps,
// one of them item by item, and its Undo. App-wide: My devices opens the
// list, a sync's summary opens its Undo.

import { useQuery } from '@tanstack/react-query';
import type { TFunction } from 'i18next';
import { AlertTriangle, History, KeyRound, RefreshCw, Undo2 } from 'lucide-react';
import { type ReactNode, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { invalidateAll } from '@/api/queries';
import { errorMessage } from '@/api/useAppMutation';
import type { SyncHistoryItem } from '@/bindings/SyncHistoryItem';
import type { SyncHistoryRecord } from '@/bindings/SyncHistoryRecord';
import type { SyncHistoryVaultItem } from '@/bindings/SyncHistoryVaultItem';
import type { SyncUndone } from '@/bindings/SyncUndone';
import type { SyncUndoPreview } from '@/bindings/SyncUndoPreview';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Callout } from '@/components/ui/Callout';
import { ChoiceCards } from '@/components/ui/ChoiceCards';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
  useDialogErrors,
} from '@/components/ui/Dialog';
import { EmptyState } from '@/components/ui/EmptyState';
import { Spinner } from '@/components/ui/Spinner';
import { Tile } from '@/components/ui/Tile';
import { formatDateTime, formatRelative, shortFingerprint } from '@/lib/format';
import { AppError } from '@/lib/ipc';
import {
  fieldLabels,
  hostUndoText,
  isBusy,
  kindKey,
  recordLines,
  thereLines,
  touchText,
  undoneLines,
  undoText,
  VAULT_KINDS,
} from './model';
import { nearbyKeys, useSyncHistory, useSyncRecord } from './queries';
import { HostConflictTable, HostTitle, ItemTitle, KindIcon } from './SyncItems';
import { closeSyncHistory, type SyncHistoryTarget, useSyncHistoryTarget } from './syncHistory';

type View =
  | { type: 'list' }
  | { type: 'record'; id: string }
  | { type: 'preview'; id: string }
  | { type: 'done'; id: string; peer: string; done: SyncUndone };

type Choice = 'keep' | 'putBack' | '';

/**
 * A failed history command in words: a sync or Undo under way, the sync undone
 * already, a preview gone stale, or else.
 */
function failureText(t: TFunction, error: unknown): string {
  if (isBusy(error)) return t('nearby.history.busy');
  if (undoneAlready(error)) return t('nearby.history.undoneAlready');
  if (AppError.from(error).code === 'conflict') return t('nearby.history.stale');
  return errorMessage(t, error);
}

/** Refused because the whole sync was undone already: trying again can't help. */
function undoneAlready(error: unknown): boolean {
  return AppError.from(error).code === 'already_exists';
}

/** Where the focus goes on close when what opened the dialog is gone (a sync's summary). */
function opener(): HTMLElement | null {
  return document.querySelector<HTMLElement>('[data-sync-history-opener]');
}

/** Mounted once in the shell; opened by `openSyncHistory`. */
export function SyncHistoryDialog() {
  const target = useSyncHistoryTarget();
  // What was open stays while the dialog animates out.
  const shown = useRef<SyncHistoryTarget | null>(null);
  if (target) shown.current = target;
  const current = target ?? shown.current;
  if (!current) return null;
  return (
    <Dialog
      open={target !== null}
      onOpenChange={(open) => {
        if (open) return;
        // A preview kept for the Undo goes with the dialog.
        void api.nearbyUndoClose().catch(() => undefined);
        closeSyncHistory();
      }}
    >
      <Views key={current.seq} target={current} />
    </Dialog>
  );
}

function Views({ target }: { target: SyncHistoryTarget }) {
  const [view, setView] = useState<View>(() =>
    target.record
      ? { type: target.undo ? 'preview' : 'record', id: target.record }
      : { type: 'list' },
  );
  const [undoing, setUndoing] = useState(false);
  // The sync last opened: back in the list, the focus goes to its row.
  const from = useRef<string | null>(target.record ?? null);
  const leavePreview = (next: View) => {
    void api.nearbyUndoClose().catch(() => undefined);
    setView(next);
  };
  // Escape goes back a step; in the list and after an Undo it closes.
  const back =
    view.type === 'record'
      ? () => setView({ type: 'list' })
      : view.type === 'preview'
        ? () => leavePreview({ type: 'record', id: view.id })
        : undefined;

  return (
    <DialogContent
      section="nearby"
      className="max-w-[600px]"
      dismissible={!undoing}
      onBack={back}
      returnTo={opener}
    >
      {view.type === 'list' ? (
        <List
          from={from.current}
          onOpen={(id) => {
            from.current = id;
            setView({ type: 'record', id });
          }}
        />
      ) : view.type === 'record' ? (
        <Record
          id={view.id}
          onBack={() => setView({ type: 'list' })}
          onUndo={() => setView({ type: 'preview', id: view.id })}
        />
      ) : view.type === 'preview' ? (
        <Preview
          id={view.id}
          onBack={() => leavePreview({ type: 'record', id: view.id })}
          onUndoing={setUndoing}
          onDone={(peer, done) => setView({ type: 'done', id: view.id, peer, done })}
        />
      ) : (
        <Done peer={view.peer} done={view.done} onList={() => setView({ type: 'list' })} />
      )}
    </DialogContent>
  );
}

function Header({
  title,
  description,
  closable = true,
}: {
  title: string;
  description?: ReactNode;
  closable?: boolean;
}) {
  return (
    <DialogHeader
      closable={closable}
      icon={
        <Tile tone="orange" size={44} glow>
          <History className="size-5" strokeWidth={2} />
        </Tile>
      }
      title={title}
      description={description}
    />
  );
}

/**
 * The first thing in a view after the first: focused, so the change is heard;
 * again once what it waited for (`ready`) came, as the element keyed on it.
 */
function useFocusFirst<T extends HTMLElement>(ready = true) {
  const first = useRef<T>(null);
  // biome-ignore lint/correctness/useExhaustiveDependencies: refocus when `ready` turns
  useEffect(() => first.current?.focus(), [ready]);
  return first;
}

function Loading({ label }: { label?: string }) {
  return (
    <p
      role="status"
      className="flex items-center justify-center gap-2.5 py-8 text-[13px] text-subtle"
    >
      <Spinner className="size-4" />
      {label ?? null}
    </p>
  );
}

function List({ from, onOpen }: { from: string | null; onOpen: (id: string) => void }) {
  const { t, i18n } = useTranslation();
  const history = useSyncHistory();
  const items = history.data ?? [];
  // The focus goes to the sync last opened, else the newest: not to the header's
  // close button, whose tooltip would cover the description.
  const focused = from ?? items.find((item) => !item.unreadable)?.id;
  const back = useRef<HTMLButtonElement>(null);
  const loaded = history.data !== undefined;
  useEffect(() => {
    if (loaded) back.current?.focus();
  }, [loaded]);
  return (
    <>
      <Header title={t('nearby.history.title')} description={t('nearby.history.description')} />
      <DialogBody>
        {history.isPending ? (
          <Loading label={t('common.loading')} />
        ) : history.isError ? (
          <Callout tone="critical" role="alert">
            {failureText(t, history.error)}
          </Callout>
        ) : items.length === 0 ? (
          <EmptyState
            icon={<History aria-hidden="true" className="size-6 text-subtle" strokeWidth={1.75} />}
            title={t('nearby.history.empty')}
            description={t('nearby.history.emptyText')}
          />
        ) : (
          <ul className="glass flex flex-col overflow-hidden rounded-2xl">
            {items.map((item) => (
              <li key={item.id} className="border-b border-line-soft last:border-b-0">
                {item.unreadable ? (
                  <UnreadableRow item={item} locale={i18n.language} />
                ) : (
                  <button
                    ref={item.id === focused ? back : undefined}
                    type="button"
                    onClick={() => onOpen(item.id)}
                    className="flex w-full items-start gap-3 px-4 py-3 text-left outline-none hover:bg-ink/[0.04] focus-visible:bg-ink/[0.04] focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus-rgb)/var(--ring-alpha))] focus-visible:ring-inset"
                  >
                    <Tile tone="orange" size={34}>
                      {item.undone ? (
                        <Undo2 className="size-4" strokeWidth={2} />
                      ) : (
                        <RefreshCw className="size-4" strokeWidth={2} />
                      )}
                    </Tile>
                    <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                      <span className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-medium">{item.peerName}</span>
                        {item.undone ? <Badge>{t('nearby.history.undone')}</Badge> : null}
                        {item.undoneInPart ? (
                          <Badge>{t('nearby.history.undoneInPart')}</Badge>
                        ) : null}
                      </span>
                      <span className="text-[12px] text-subtle">
                        {when(t, item, i18n.language)}
                      </span>
                      {/* Two lines at most: the sync opened says it all. */}
                      <span className="line-clamp-2 text-[12.5px] text-fg-2">
                        {changesLine(t, item)}
                      </span>
                    </span>
                  </button>
                )}
              </li>
            ))}
          </ul>
        )}
      </DialogBody>
      <DialogFooter>
        <Button size="lg" variant="primary" onClick={closeSyncHistory}>
          {t('common.close')}
        </Button>
      </DialogFooter>
    </>
  );
}

/** "11 Dec 2026, 14:05 · Started here", or "· Automatic" for a sync nobody started. */
function when(t: TFunction, item: SyncHistoryItem, locale: string): string {
  const who = item.auto
    ? t('nearby.history.automatic')
    : item.initiator
      ? t('nearby.history.startedHere')
      : t('nearby.history.startedThere');
  return t('nearby.history.when', { date: formatDateTime(item.at, locale), who });
}

function changesLine(t: TFunction, item: SyncHistoryItem): string {
  const lines = item.counts ? recordLines(t, item.counts) : [];
  return lines.length > 0 ? lines.join('; ') : t('nearby.history.nothingHere');
}

function UnreadableRow({ item, locale }: { item: SyncHistoryItem; locale: string }) {
  const { t } = useTranslation();
  return (
    <div className="flex items-start gap-3 px-4 py-3">
      <Tile tone="slate" size={34}>
        <AlertTriangle className="size-4" strokeWidth={2} />
      </Tile>
      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span className="font-medium">{t('nearby.history.unreadable')}</span>
        <span className="text-[12px] text-subtle">{formatDateTime(item.at, locale)}</span>
        <span className="text-[12.5px] text-fg-2">{t('nearby.history.unreadableText')}</span>
      </span>
    </div>
  );
}

function Record({ id, onBack, onUndo }: { id: string; onBack: () => void; onUndo: () => void }) {
  const { t, i18n } = useTranslation();
  const record = useSyncRecord(id);
  const ready = !record.isPending;
  const first = useFocusFirst<HTMLParagraphElement>(ready);
  const data = record.data;
  const title = data
    ? t('nearby.sync.titleDone', { peer: data.peerName })
    : t('nearby.history.title');
  return (
    <>
      <Header title={title} description={data ? when(t, data, i18n.language) : undefined} />
      <DialogBody>
        <p key={String(ready)} ref={first} tabIndex={-1} className="sr-only">
          {ready ? title : t('common.loading')}
        </p>
        {record.isPending ? (
          <Loading />
        ) : record.isError ? (
          <Callout tone="critical" role="alert">
            {failureText(t, record.error)}
          </Callout>
        ) : (
          <div className="flex flex-col gap-4">
            {record.data.undoneInPart ? (
              <Callout tone="info">
                {t('nearby.history.undoneInPartText', {
                  time: formatRelative(new Date(record.data.undoneInPart), i18n.language),
                })}
              </Callout>
            ) : null}
            <RecordBody record={record.data} />
          </div>
        )}
      </DialogBody>
      <DialogFooter>
        {data && !data.undoable ? (
          <p id="sync-undo-why" className="mr-auto self-center text-[12px] text-subtle">
            {data.undone
              ? t('nearby.history.undoneAt', {
                  time: formatRelative(new Date(data.undone), i18n.language),
                })
              : t('nearby.history.nothingToUndo')}
          </p>
        ) : null}
        <Button size="lg" onClick={onBack}>
          {t('nearby.history.allSyncs')}
        </Button>
        <Button
          size="lg"
          variant="primary"
          disabled={!data?.undoable}
          aria-describedby={data && !data.undoable ? 'sync-undo-why' : undefined}
          icon={<Undo2 aria-hidden="true" className="size-4" strokeWidth={2} />}
          onClick={onUndo}
        >
          {t('nearby.history.undo')}
        </Button>
      </DialogFooter>
    </>
  );
}

function RecordBody({ record }: { record: SyncHistoryRecord }) {
  const { t } = useTranslation();
  const peer = record.peerName;
  const counts = record.counts;
  const changed = counts ? recordLines(t, counts) : [];
  const here = changed.length > 0 ? changed : [t('nearby.sync.nothingToChange')];
  const there = counts ? thereLines(t, counts.there) : null;
  return (
    <div className="flex flex-col gap-4">
      {counts ? (
        <div className="glass flex flex-col gap-2 rounded-xl p-3 text-[12.5px]">
          <Side name={t('nearby.sync.thisComputer')} lines={here} />
          <Side name={peer} lines={there ?? [t('nearby.sync.thereUnknown', { peer })]} />
        </div>
      ) : null}
      {record.hosts.length > 0 ? (
        <Section id="record-hosts" title={t('nearby.sync.vault.kinds.hosts')}>
          {record.hosts.map((host) => (
            <Row key={host.id} title={<HostTitle id={host.id} />}>
              {touchText(t, host.op, host.fields)}
            </Row>
          ))}
        </Section>
      ) : null}
      {record.keys.length > 0 ? (
        <Section id="record-keys" title={t('nearby.history.keys')}>
          {record.keys.map((key) => (
            <Row
              key={`${key.host}:${key.port}:${key.fingerprint}`}
              title={<KeyTitle host={key.host} port={key.port} />}
            >
              <span className="font-mono">
                {key.keyType} {shortFingerprint(key.fingerprint)}
              </span>
            </Row>
          ))}
        </Section>
      ) : null}
      {VAULT_KINDS.map((kind) => {
        const items = record.items.filter((item) => kindKey(item.kind) === kind);
        return items.length > 0 ? (
          <Section key={kind} id={`record-${kind}`} title={t(`nearby.sync.vault.kinds.${kind}`)}>
            {items.map((item) => (
              <VaultRow key={item.id} item={item}>
                {touchText(t, item.op, fieldLabels(t, item.fields, item.kind))}
              </VaultRow>
            ))}
          </Section>
        ) : null;
      })}
      {record.conflicts.length > 0 ? (
        <Section id="record-conflicts" title={t('nearby.sync.conflicts')}>
          {record.conflicts.map((conflict) => (
            <Row
              key={conflict.id}
              title={
                conflict.kind ? (
                  <span className="flex items-start gap-2">
                    <KindIcon kind={conflict.kind} />
                    <ItemTitle kind={conflict.kind} title={label(t, conflict.label)} />
                  </span>
                ) : (
                  <HostTitle id={conflict.id} />
                )
              }
            >
              {t(`nearby.history.settled.${conflict.settled}`, { peer })}
            </Row>
          ))}
        </Section>
      ) : null}
    </div>
  );
}

function Side({ name, lines }: { name: string; lines: string[] }) {
  return (
    <div className="flex flex-col">
      <span className="font-medium">{name}</span>
      {lines.map((line) => (
        <span key={line} className="text-fg-2">
          {line}
        </span>
      ))}
    </div>
  );
}

function label(t: TFunction, text: string): string {
  return text || t('nearby.history.untitled');
}

function Section({
  id,
  title,
  hint,
  children,
}: {
  id: string;
  title: string;
  hint?: string;
  children: ReactNode;
}) {
  return (
    <section aria-labelledby={id} className="flex flex-col gap-2">
      <div className="flex flex-col">
        <h3 id={id} className="text-[13px] font-semibold">
          {title}
        </h3>
        {hint ? <span className="text-[12px] text-subtle">{hint}</span> : null}
      </div>
      <ul className="glass flex flex-col overflow-hidden rounded-xl">{children}</ul>
    </section>
  );
}

function Row({ title, children }: { title: ReactNode; children: ReactNode }) {
  return (
    <li className="flex flex-col gap-0.5 border-b border-line-soft px-3 py-2 last:border-b-0">
      {title}
      <span className="pl-[22px] text-[12px] text-subtle">{children}</span>
    </li>
  );
}

function VaultRow({ item, children }: { item: SyncHistoryVaultItem; children: ReactNode }) {
  const { t } = useTranslation();
  return (
    <Row
      title={
        <span className="flex items-start gap-2">
          <KindIcon kind={item.kind} />
          <ItemTitle kind={item.kind} title={label(t, item.label)} />
        </span>
      }
    >
      {children}
    </Row>
  );
}

function KeyTitle({ host, port }: { host: string; port: number }) {
  const { t } = useTranslation();
  return (
    <span className="flex items-start gap-2">
      <KeyRound
        aria-hidden="true"
        className="mt-0.5 size-3.5 shrink-0 text-subtle"
        strokeWidth={2}
      />
      <span className="selectable font-mono text-[13px] font-medium break-all">
        <span className="sr-only">{t('nearby.history.key')}: </span>
        {port === 22 ? host : `${host}:${port}`}
      </span>
    </span>
  );
}

function Preview({
  id,
  onBack,
  onUndoing,
  onDone,
}: {
  id: string;
  onBack: () => void;
  onUndoing: (undoing: boolean) => void;
  onDone: (peer: string, done: SyncUndone) => void;
}) {
  const { t } = useTranslation();
  const errors = useDialogErrors();
  const [submitting, setSubmitting] = useState(false);
  const [hostChoices, setHostChoices] = useState<Record<string, Choice>>({});
  const [vaultChoices, setVaultChoices] = useState<Record<string, Choice>>({});
  // The backend keeps the preview for the Undo: it is fetched once, and again only when
  // asked (after an Undo refused because things changed). History events leave it be.
  const preview = useQuery({
    queryKey: nearbyKeys.undo(id),
    queryFn: () => api.nearbyUndoPreview(id),
    enabled: !submitting,
    staleTime: Number.POSITIVE_INFINITY,
    gcTime: 0,
    retry: false,
    refetchOnWindowFocus: false,
  });
  // A new plan has new items and values: choices made on the last one don't carry over.
  const [planned, setPlanned] = useState(preview.dataUpdatedAt);
  if (preview.dataUpdatedAt !== planned) {
    setPlanned(preview.dataUpdatedAt);
    setHostChoices({});
    setVaultChoices({});
  }
  // What an Undo failed with goes with this step.
  const errorsRef = useRef(errors);
  errorsRef.current = errors;
  useEffect(() => () => errorsRef.current?.clear(), []);
  const ready = preview.data !== undefined || preview.isError;
  const first = useFocusFirst<HTMLParagraphElement>(ready);
  const data = preview.data;
  const title = data
    ? t('nearby.history.preview.title', { peer: data.peerName })
    : t('nearby.history.title');

  const undo = async () => {
    if (!data) return;
    const putBack = (choices: Record<string, Choice>) =>
      Object.entries(choices)
        .filter(([, choice]) => choice === 'putBack')
        .map(([item]) => item);
    errors?.clear();
    setSubmitting(true);
    onUndoing(true);
    try {
      const done = await api.nearbyUndo(id, {
        hosts: putBack(hostChoices),
        vault: putBack(vaultChoices),
      });
      onDone(data.peerName, done);
    } catch (error) {
      errors?.show({ text: failureText(t, error) });
      setSubmitting(false);
      if (!isBusy(error)) void preview.refetch();
    } finally {
      onUndoing(false);
    }
  };

  // Why the Undo button is off, for its description.
  const why = preview.isError ? 'undo-error' : data && !hasWork(data) ? 'undo-nothing' : undefined;

  return (
    <>
      <Header
        title={title}
        description={t('nearby.history.preview.intro')}
        closable={!submitting}
      />
      <DialogBody>
        <p key={String(ready)} ref={first} tabIndex={-1} className="sr-only">
          {ready ? title : t('nearby.history.opening')}
        </p>
        {preview.isPending || (preview.isFetching && !data) ? (
          <Loading label={t('nearby.history.opening')} />
        ) : preview.isError ? (
          <div className="flex flex-col items-start gap-2">
            <Callout id="undo-error" tone="critical" role="alert" className="self-stretch">
              {failureText(t, preview.error)}
            </Callout>
            {undoneAlready(preview.error) ? null : (
              <Button size="sm" onClick={() => void preview.refetch()}>
                {t('common.retry')}
              </Button>
            )}
          </div>
        ) : data ? (
          <PreviewBody
            preview={data}
            hostChoices={hostChoices}
            vaultChoices={vaultChoices}
            onHost={(item, choice) => setHostChoices((all) => ({ ...all, [item]: choice }))}
            onVault={(item, choice) => setVaultChoices((all) => ({ ...all, [item]: choice }))}
          />
        ) : null}
      </DialogBody>
      <DialogFooter>
        <Button size="lg" disabled={submitting} onClick={onBack}>
          {t('nearby.history.back')}
        </Button>
        <Button
          size="lg"
          variant="primary"
          disabled={!data || !hasWork(data) || preview.isError || preview.isFetching}
          aria-describedby={why}
          loading={submitting}
          icon={<Undo2 aria-hidden="true" className="size-4" strokeWidth={2} />}
          onClick={() => void undo()}
        >
          {t('nearby.history.preview.confirm')}
        </Button>
      </DialogFooter>
    </>
  );
}

/** Whether the Undo has anything to do or ask. */
function hasWork(preview: SyncUndoPreview): boolean {
  return (
    preview.hosts.length +
      preview.keys.length +
      preview.vault.length +
      preview.hostConflicts.length +
      preview.vaultConflicts.length >
    0
  );
}

function PreviewBody({
  preview,
  hostChoices,
  vaultChoices,
  onHost,
  onVault,
}: {
  preview: SyncUndoPreview;
  hostChoices: Record<string, Choice>;
  vaultChoices: Record<string, Choice>;
  onHost: (item: string, choice: Choice) => void;
  onVault: (item: string, choice: Choice) => void;
}) {
  const { t } = useTranslation();
  const returns = new Map(preview.returns.map((back) => [back.id, back]));
  const goesBack = preview.hosts.length + preview.keys.length + preview.vault.length > 0;
  const since = preview.hostConflicts.length + preview.vaultConflicts.length > 0;
  const options = [
    { value: 'keep' as const, title: t('nearby.history.preview.keep') },
    { value: 'putBack' as const, title: t('nearby.history.preview.putBack') },
  ];
  return (
    <div className="flex flex-col gap-4">
      {preview.vaultOff ? (
        <Callout tone="info">{t(`nearby.history.preview.off.${preview.vaultOff}`)}</Callout>
      ) : null}
      {!hasWork(preview) ? (
        <Callout id="undo-nothing" tone="info">
          {t(
            preview.settled
              ? 'nearby.history.preview.nothingSettled'
              : 'nearby.history.preview.nothing',
          )}
        </Callout>
      ) : null}

      {goesBack ? (
        <Section id="undo-back" title={t('nearby.history.preview.goesBack')}>
          {preview.hosts.map((host) => (
            <Row key={host.id} title={<HostTitle id={host.id} />}>
              {hostUndoText(t, host.op)}
            </Row>
          ))}
          {preview.keys.map((key) => (
            <Row
              key={`${key.host}:${key.port}:${key.fingerprint}`}
              title={<KeyTitle host={key.host} port={key.port} />}
            >
              {t('nearby.history.preview.does.key')}
            </Row>
          ))}
          {preview.vault.map((change) => {
            const back = returns.get(change.id);
            return (
              <Row
                key={change.id}
                title={
                  <span className="flex items-start gap-2">
                    <KindIcon kind={change.kind} />
                    <ItemTitle kind={change.kind} title={label(t, change.label)} />
                  </span>
                }
              >
                {undoText(t, change)}
                {back && back.projects.length > 0 ? (
                  <>
                    {' · '}
                    {t('nearby.history.preview.backIn', { projects: back.projects.join(', ') })}
                  </>
                ) : null}
                {back && back.lost.length > 0 ? (
                  <>
                    {' · '}
                    <span className="text-warning">
                      {t('nearby.history.preview.backInPersonal', {
                        projects: back.lost.join(', '),
                      })}
                    </span>
                  </>
                ) : null}
              </Row>
            );
          })}
        </Section>
      ) : null}

      {since ? (
        <section aria-labelledby="undo-since" className="flex flex-col gap-2">
          <div className="flex flex-col">
            <h3 id="undo-since" className="text-[13px] font-semibold">
              {t('nearby.history.preview.since')}
            </h3>
            <span className="text-[12px] text-subtle">{t('nearby.history.preview.sinceHint')}</span>
          </div>
          {preview.hostConflicts.map((conflict) => (
            <div key={conflict.id} className="glass flex flex-col gap-2.5 rounded-xl p-3">
              <HostTitle id={conflict.id} />
              <HostConflictTable
                conflict={conflict}
                mineLabel={t('nearby.history.preview.now')}
                theirsLabel={t('nearby.history.preview.before')}
              />
              <ChoiceCards<Choice>
                legend={conflict.id}
                legendHidden
                columns={2}
                value={hostChoices[conflict.id] ?? ''}
                onValueChange={(choice) => onHost(conflict.id, choice)}
                options={options}
              />
            </div>
          ))}
          {preview.vaultConflicts.map((conflict) => {
            const title = label(t, conflict.label);
            const labels = fieldLabels(t, conflict.fields, conflict.kind);
            return (
              <div key={conflict.id} className="glass flex flex-col gap-2.5 rounded-xl p-3">
                <div className="flex items-start gap-2">
                  <KindIcon kind={conflict.kind} />
                  <div className="flex min-w-0 flex-col">
                    <ItemTitle kind={conflict.kind} title={title} />
                    {conflict.here === 'deleted' ? (
                      <span className="text-[12px] text-subtle">
                        {t('nearby.history.deletedSince')}
                      </span>
                    ) : null}
                  </div>
                </div>
                {labels.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-1.5 text-[12px] text-subtle">
                    <span>{t('nearby.sync.vault.differs')}</span>
                    {labels.map((field) => (
                      <Badge key={field} mono>
                        {field}
                      </Badge>
                    ))}
                  </div>
                ) : null}
                <ChoiceCards<Choice>
                  legend={title}
                  legendHidden
                  columns={2}
                  value={vaultChoices[conflict.id] ?? ''}
                  onValueChange={(choice) => onVault(conflict.id, choice)}
                  options={options}
                />
              </div>
            );
          })}
        </section>
      ) : null}

      {preview.unavailable.length > 0 ? (
        <Section
          id="undo-cant"
          title={t('nearby.history.preview.cant')}
          hint={t('nearby.history.preview.unavailable')}
        >
          {preview.unavailable.map((item) => (
            <VaultRow key={item.id} item={item}>
              {touchText(t, item.op, fieldLabels(t, item.fields, item.kind))}
            </VaultRow>
          ))}
        </Section>
      ) : null}
    </div>
  );
}

function Done({ peer, done, onList }: { peer: string; done: SyncUndone; onList: () => void }) {
  const { t } = useTranslation();
  const first = useFocusFirst<HTMLDivElement>();
  // The vault, hosts and server keys changed: show it everywhere, now the preview is gone.
  useEffect(() => void invalidateAll(), []);
  const lines = undoneLines(t, done);
  const names = (list: string[]) => list.map((name) => label(t, name)).join(', ');
  // "Nothing was changed" only when nothing failed or was left either: those say why.
  const left =
    done.failed.length + done.skipped.length > 0 ||
    done.vaultLeft ||
    done.hostsLeft ||
    done.keysLeft;
  return (
    <>
      <Header title={t('nearby.history.preview.title', { peer })} />
      <DialogBody>
        <div ref={first} tabIndex={-1} role="status" className="flex flex-col gap-2.5 outline-none">
          {lines.length > 0 ? (
            <Callout
              tone="ok"
              title={t(done.partly ? 'nearby.history.done.partly' : 'nearby.history.done.text')}
            >
              {lines.map((line) => (
                <span key={line} className="block">
                  {line}
                </span>
              ))}
            </Callout>
          ) : left ? null : (
            <Callout tone="info">{t('nearby.history.done.nothing')}</Callout>
          )}
          {done.vaultLeft ? (
            <Callout tone="critical">{t('nearby.history.done.vaultLeft')}</Callout>
          ) : null}
          {done.failed.length > 0 ? (
            <Callout tone="critical">
              {t('nearby.history.done.failed', { names: names(done.failed) })}
            </Callout>
          ) : null}
          {done.skipped.length > 0 ? (
            <Callout tone="warning">
              {t('nearby.history.done.skipped', { names: names(done.skipped) })}
            </Callout>
          ) : null}
          {done.hostsLeft ? (
            <Callout tone="warning">{t('nearby.history.done.hostsLeft')}</Callout>
          ) : null}
          {done.keysLeft ? (
            <Callout tone="warning">{t('nearby.history.done.keysLeft')}</Callout>
          ) : null}
          {done.notBack.map((back) => (
            <Callout key={`${back.item}:${back.project}`} tone="info">
              {t('nearby.history.done.notBack', {
                item: label(t, back.item),
                project: back.project,
              })}
            </Callout>
          ))}
          {done.kept > 0 ? <Callout tone="info">{t('nearby.history.done.kept')}</Callout> : null}
        </div>
      </DialogBody>
      <DialogFooter>
        <Button size="lg" onClick={onList}>
          {t('nearby.history.allSyncs')}
        </Button>
        <Button size="lg" variant="primary" onClick={closeSyncHistory}>
          {t('nearby.pairing.done')}
        </Button>
      </DialogFooter>
    </>
  );
}
