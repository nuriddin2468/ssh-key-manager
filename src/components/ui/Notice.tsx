import { AlertTriangle, CheckCircle2, Info, XCircle } from 'lucide-react';
import type { ReactNode } from 'react';
import { cn } from '@/lib/cn';

const tones = {
  ok: { box: 'border-ok/30 bg-ok/[0.08]', icon: 'text-ok', Icon: CheckCircle2 },
  info: { box: 'border-info-solid/30 bg-info-solid/10', icon: 'text-info', Icon: Info },
  warning: {
    box: 'border-warning-solid/30 bg-warning-solid/[0.09]',
    icon: 'text-warning',
    Icon: AlertTriangle,
  },
  critical: {
    box: 'border-critical-solid/30 bg-critical-solid/10',
    icon: 'text-critical',
    Icon: XCircle,
  },
} as const;

export type NoticeTone = keyof typeof tones;

interface NoticeProps {
  tone: NoticeTone;
  /** A line in medium weight above the text. */
  title?: ReactNode;
  children?: ReactNode;
  className?: string;
  /** `alert` for a failure that appears in place of what was loading, so it is heard. */
  role?: 'alert' | 'status';
}

/**
 * A message inside a page or dialog: what happened or what to know, in the
 * colour of how it went. The icon is decoration: the text says it all.
 */
export function Notice({ tone, title, children, className, role }: NoticeProps) {
  const { box, icon, Icon } = tones[tone];
  return (
    <div role={role} className={cn('flex gap-2.5 rounded-xl border px-3 py-2.5', box, className)}>
      <Icon aria-hidden="true" className={cn('mt-0.5 size-4 shrink-0', icon)} strokeWidth={2} />
      <div className="flex min-w-0 flex-col gap-0.5">
        {title ? <span className="font-medium">{title}</span> : null}
        {children ? <div className="text-[12.5px] leading-[18px] text-fg-2">{children}</div> : null}
      </div>
    </div>
  );
}
