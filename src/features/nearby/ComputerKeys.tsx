// The SSH keys a computer told the user's other devices it has: how many, in
// its row of My devices, and which, in a popover. Public halves only.

import { KeyRound } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import type { MyDevice } from '@/bindings/MyDevice';
import { Badge } from '@/components/ui/Badge';
import { Popover, PopoverTrigger, PreviewPopover } from '@/components/ui/Popover';
import { Tile } from '@/components/ui/Tile';
import { keyTypeBadge } from '@/features/keys/model';

/**
 * How many SSH keys `device` told it has; opens the list. Nothing for a
 * phone, or a computer that hasn't told: its app needs the new version.
 */
export function ComputerKeys({ device }: { device: MyDevice }) {
  const { t } = useTranslation();
  if (!device.sshKeys) return null;
  const { keys, more } = device.sshKeys;
  if (keys.length === 0 && !more) return <span>{t('nearby.computerKeys.none')}</span>;
  const label =
    keys.length > 0
      ? t('nearby.computerKeys.count', { count: keys.length })
      : t('nearby.computerKeys.title');
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          aria-label={t('nearby.computerKeys.open', { keys: label, name: device.name })}
          className="-my-0.5 rounded py-0.5 underline decoration-ink/30 underline-offset-2 outline-none hover:text-fg focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus-rgb)/var(--ring-alpha))] data-[state=open]:text-fg"
        >
          {label}
        </button>
      </PopoverTrigger>
      <PreviewPopover
        plain
        icon={
          <Tile tone="orange" size={34}>
            <KeyRound className="size-4" strokeWidth={2} />
          </Tile>
        }
        title={t('nearby.computerKeys.title')}
        subtitle={device.name}
      >
        {keys.length > 0 ? (
          <ul className="flex flex-col gap-2.5">
            {keys.map((key) => (
              <li key={key.fingerprint} className="flex flex-col gap-0.5">
                <span className="flex items-center gap-2">
                  {key.name ? (
                    <span className="min-w-0 flex-1 truncate font-mono">{key.name}</span>
                  ) : (
                    <span className="min-w-0 flex-1 truncate">
                      {t('nearby.computerKeys.agent')}
                    </span>
                  )}
                  <Badge>{keyTypeBadge(key.publicKey.split(' ')[0] ?? '')}</Badge>
                </span>
                <span className="selectable font-mono text-[11.5px] leading-[16px] break-all text-subtle">
                  {key.fingerprint}
                </span>
              </li>
            ))}
          </ul>
        ) : null}
        {more ? <p className="leading-[18px] text-fg-2">{t('nearby.computerKeys.more')}</p> : null}
        <p className="leading-[18px] text-subtle">
          {device.this
            ? t('nearby.computerKeys.here')
            : t('nearby.computerKeys.there', { name: device.name })}
        </p>
      </PreviewPopover>
    </Popover>
  );
}
