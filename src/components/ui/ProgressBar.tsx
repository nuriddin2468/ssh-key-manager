import { type ReactNode, useId } from 'react';

/** How far something is, in percent, under the words that say what. */
export function ProgressBar({ value, children }: { value: number; children: ReactNode }) {
  const labelId = useId();
  return (
    <div className="flex flex-col gap-2 py-2">
      <span id={labelId} className="text-[13px] text-fg-2">
        {children}
      </span>
      <div
        role="progressbar"
        aria-valuemin={0}
        aria-valuemax={100}
        aria-valuenow={value}
        aria-labelledby={labelId}
        className="h-1.5 overflow-hidden rounded-full bg-ink/[0.08]"
      >
        <div
          className="h-full rounded-full bg-[var(--accent-2)] transition-[width] duration-200"
          style={{ width: `${value}%` }}
        />
      </div>
    </div>
  );
}
