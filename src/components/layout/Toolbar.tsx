import type { ReactNode, Ref } from 'react';
import { cn } from '@/lib/cn';

interface ToolbarProps {
  /** Before the title, e.g. the way back to a project. */
  leading?: ReactNode;
  title?: ReactNode;
  meta?: ReactNode;
  children?: ReactNode;
  className?: string;
}

/**
 * The 52 px unified toolbar at the top of every page. It doubles as the
 * window's drag area, like a native title bar.
 */
export function Toolbar({ leading, title, meta, children, className }: ToolbarProps) {
  return (
    <header
      data-tauri-drag-region
      className={cn(
        'flex min-h-[52px] shrink-0 flex-wrap items-center gap-2.5 border-b border-line-soft bg-surface/55 pr-5 pl-6',
        className,
      )}
    >
      {leading}
      {title ? (
        <h1
          data-tauri-drag-region
          className="text-[15px] leading-5 font-semibold tracking-[-0.01em]"
        >
          {title}
        </h1>
      ) : null}
      {meta ? (
        <span data-tauri-drag-region className="text-[12.5px] text-subtle">
          {meta}
        </span>
      ) : null}
      <span data-tauri-drag-region className="flex-1" />
      {children}
    </header>
  );
}

/** Scrollable page content under the toolbar. */
export function PageBody({
  ref,
  className,
  children,
}: {
  ref?: Ref<HTMLDivElement>;
  className?: string;
  children: ReactNode;
}) {
  return (
    <div
      ref={ref}
      className={cn('flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto px-6 pt-4 pb-6', className)}
    >
      {children}
    </div>
  );
}
