import { type ReactNode, useId } from 'react';
import { Button } from '@/components/ui/Button';

interface NoticeProps {
  icon: ReactNode;
  title: string;
  text: string;
  action: string;
  onAction: () => void;
  /** Without one it stays until what it says is dealt with. */
  dismiss?: string;
  onDismiss?: () => void;
}

/** Something My devices points out, with what to do about it. */
export function Notice({ icon, title, text, action, onAction, dismiss, onDismiss }: NoticeProps) {
  const id = useId();
  return (
    <section
      aria-labelledby={`${id}-title`}
      aria-describedby={`${id}-text`}
      className="glass flex flex-wrap items-center gap-3 rounded-2xl px-4 py-3"
    >
      {icon}
      <span className="flex min-w-[220px] flex-1 flex-col gap-0.5">
        <h3 id={`${id}-title`} className="text-[13px] leading-5 font-semibold">
          {title}
        </h3>
        <p id={`${id}-text`} className="text-[12.5px] leading-[18px] text-subtle">
          {text}
        </p>
      </span>
      <span className="flex items-center gap-1.5">
        {/* Several notices have the same buttons: each says whose it is. */}
        {dismiss ? (
          <Button size="sm" variant="ghost" aria-describedby={`${id}-title`} onClick={onDismiss}>
            {dismiss}
          </Button>
        ) : null}
        <Button size="sm" variant="soft" aria-describedby={`${id}-title`} onClick={onAction}>
          {action}
        </Button>
      </span>
    </section>
  );
}
