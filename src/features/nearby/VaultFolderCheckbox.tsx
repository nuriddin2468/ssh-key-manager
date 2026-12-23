import type { ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Checkbox } from '@/components/ui/Checkbox';

/** A checkbox's label with a line under it. */
export function WithHint({ hint, children }: { hint: string; children: ReactNode }) {
  return (
    <span className="flex min-w-0 flex-col">
      <span className="break-words">{children}</span>
      <span className="text-[12px] leading-[17px] font-normal text-subtle">{hint}</span>
    </span>
  );
}

/**
 * Whether the lost computer `name` has the vault's folder too, which only the
 * user knows: a key renewed there would reach it.
 */
export function VaultFolderCheckbox({
  name,
  shared,
  onChange,
}: {
  name: string;
  shared: boolean;
  onChange: (shared: boolean) => void;
}) {
  const { t } = useTranslation();
  return (
    <Checkbox
      checked={shared}
      onCheckedChange={onChange}
      label={
        <WithHint hint={t('nearby.lost.folderHint')}>{t('nearby.lost.folder', { name })}</WithHint>
      }
    />
  );
}
