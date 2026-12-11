import { CheckCircle2, Info, type LucideIcon, TriangleAlert, XCircle } from 'lucide-react';
import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';

// Tints from the -solid colours, text in the plain ones (app.css).
const TONES = {
  ok: { box: 'border-ok-solid/30 bg-ok-solid/[0.09]', icon: 'text-ok', Icon: CheckCircle2 },
  info: { box: 'border-info-solid/30 bg-info-solid/[0.09]', icon: 'text-info', Icon: Info },
  warning: {
    box: 'border-warning-solid/30 bg-warning-solid/[0.09]',
    icon: 'text-warning',
    Icon: TriangleAlert,
  },
  critical: {
    box: 'border-critical-solid/30 bg-critical-solid/10',
    icon: 'text-critical',
    Icon: XCircle,
  },
} as const;

export type CalloutTone = keyof typeof TONES;

interface CalloutProps {
  tone: CalloutTone;
  /** A more specific icon than the tone's own. */
  icon?: LucideIcon;
  title?: ReactNode;
  children?: ReactNode;
  className?: string;
  id?: string;
  /** `alert` for a failure that appears in place of what was loading, `status` for a result. */
  role?: 'alert' | 'status';
}

/**
 * A message inside a page or dialog: what happened or what to know, in the
 * colour of how it went. The icon is decoration: the words say it all.
 */
export function Callout({ tone, icon, title, children, className, id, role }: CalloutProps) {
  const style = TONES[tone];
  const Icon = icon ?? style.Icon;
  return (
    <div
      id={id}
      role={role}
      className={cn('flex gap-2.5 rounded-xl border px-3.5 py-3', style.box, className)}
    >
      <Icon
        aria-hidden="true"
        className={cn('mt-0.5 size-4 shrink-0', style.icon)}
        strokeWidth={2}
      />
      <div className="flex min-w-0 flex-col gap-0.5">
        {title ? <p className="font-semibold text-fg">{title}</p> : null}
        {children ? <div className="text-[12.5px] leading-[19px] text-fg-2">{children}</div> : null}
      </div>
    </div>
  );
}
