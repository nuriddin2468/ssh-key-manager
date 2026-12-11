// How a sync names the items it touches: the sync's review and summary, and
// the sync history with its Undo.

import { Braces, Folder, KeyRound, Link2, Server } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { Conflict } from '@/bindings/Conflict';
import type { SyncItemKind } from '@/bindings/SyncItemKind';
import { conflictRows } from './model';

/** The icon of a kind of the vault's items. */
export function KindIcon({ kind }: { kind: SyncItemKind }) {
  const icons = { login: KeyRound, environment: Braces, shared: Link2, folder: Folder };
  const Icon = icons[kind];
  return (
    <Icon aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-subtle" strokeWidth={2} />
  );
}

/** A host's alias as a conflict or a risky change shows it, with the icon items have. */
export function HostTitle({ id }: { id: string }) {
  const { t } = useTranslation();
  return (
    <div className="flex items-start gap-2">
      <Server aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-subtle" strokeWidth={2} />
      <span className="selectable font-mono text-[13px] font-medium break-all">
        <span className="sr-only">{t('nearby.sync.vault.kind.host')}: </span>
        {id}
      </span>
    </div>
  );
}

/** An item's title, with its kind for screen readers (sighted users have the icon). */
export function ItemTitle({ kind, title }: { kind: SyncItemKind; title: string }) {
  const { t } = useTranslation();
  return (
    <span className="selectable text-[13px] font-medium break-words">
      <span className="sr-only">{t(`nearby.sync.vault.kind.${kind}`)}: </span>
      {title}
    </span>
  );
}

/**
 * A host both sides changed: the options that differ, side by side under
 * `mineLabel` and `theirsLabel` ("This computer" and the other device in a
 * sync; "Now" and "Before the sync" in an Undo).
 */
export function HostConflictTable({
  conflict,
  mineLabel,
  theirsLabel,
}: {
  conflict: Conflict;
  mineLabel: string;
  theirsLabel: string;
}) {
  const { t } = useTranslation();
  return (
    <table aria-label={conflict.id} className="w-full table-fixed text-[12px]">
      <thead>
        <tr className="text-left text-subtle">
          <th scope="col" className="w-[34%] pb-1 font-medium" />
          <th scope="col" className="pb-1 font-medium">
            {mineLabel}
          </th>
          <th scope="col" className="pb-1 font-medium">
            {theirsLabel}
          </th>
        </tr>
      </thead>
      <tbody>
        {conflict.mine === null || conflict.theirs === null ? (
          <tr>
            <td />
            <td className="text-fg-2">{conflict.mine === null ? t('nearby.sync.deleted') : '—'}</td>
            <td className="text-fg-2">
              {conflict.theirs === null ? t('nearby.sync.deleted') : '—'}
            </td>
          </tr>
        ) : null}
        {conflictRows(conflict)
          .filter((row) => row.differs)
          .map((row) => (
            <tr key={row.key} className="align-top">
              <th scope="row" className="py-0.5 pr-2 text-left font-mono font-normal text-subtle">
                {row.key}
              </th>
              <td className="selectable py-0.5 pr-2 font-mono break-all text-fg-2">
                {row.mine ?? '—'}
              </td>
              <td className="selectable py-0.5 font-mono break-all text-fg-2">
                {row.theirs ?? '—'}
              </td>
            </tr>
          ))}
      </tbody>
    </table>
  );
}
