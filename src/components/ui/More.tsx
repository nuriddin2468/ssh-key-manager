import { ChevronDown } from 'lucide-react';
import { type ReactNode, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { cn } from '@/lib/cn';

/**
 * "More" after a hint: how it works inside, for whoever asks. The hint alone
 * has to be enough to decide, so a warning never goes in here.
 */
export function More({ about, children }: { about: string; children: ReactNode }) {
  const { t } = useTranslation();
  const id = useId();
  const [open, setOpen] = useState(false);
  return (
    <>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={open ? id : undefined}
        aria-label={t('common.moreAbout', { about })}
        onClick={() => setOpen(!open)}
        className="-my-0.5 inline-flex items-center gap-0.5 rounded py-0.5 text-[var(--accent-text)] decoration-current/40 underline-offset-[3px] outline-none hover:underline focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus-rgb)/var(--ring-alpha))]"
      >
        {t('common.more')}
        <ChevronDown
          aria-hidden="true"
          className={cn('size-3 transition-transform', open && 'rotate-180')}
          strokeWidth={2}
        />
      </button>
      {open ? (
        <span id={id} className="mt-1 block">
          {children}
        </span>
      ) : null}
    </>
  );
}
