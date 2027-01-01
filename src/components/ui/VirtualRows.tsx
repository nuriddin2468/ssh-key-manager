import { defaultRangeExtractor, useVirtualizer } from '@tanstack/react-virtual';
import { type ReactNode, useLayoutEffect, useRef, useState } from 'react';

interface VirtualRowsProps<T> {
  items: T[];
  rowKey: (item: T) => string | number;
  /** About how tall a row is; each is measured once it shows. */
  estimate: number;
  gap?: number;
  /** What scrolls the rows, once it is there: keep it in state, not a ref. */
  scroller: HTMLElement | null;
  /**
   * The index of a row that stays while scrolled out of view, with the ones
   * next to it: the selected one, so that it keeps the focus and the arrow
   * keys go on from it. -1 for none.
   */
  keep?: number;
  children: (item: T, index: number) => ReactNode;
}

/**
 * The rows of a list that may be long: only the ones in view, and a few
 * around them, are on the page.
 */
export function VirtualRows<T>({
  items,
  rowKey,
  estimate,
  gap = 0,
  scroller,
  keep = -1,
  children,
}: VirtualRowsProps<T>) {
  const list = useRef<HTMLDivElement>(null);
  // How far down what scrolls the list begins.
  const [margin, setMargin] = useState(0);
  // After every render, as what is above the list may have changed its height.
  useLayoutEffect(() => {
    if (!scroller || !list.current) return;
    const top = list.current.getBoundingClientRect().top - scroller.getBoundingClientRect().top;
    setMargin(Math.round(top + scroller.scrollTop));
  });

  const rows = useVirtualizer({
    count: items.length,
    getScrollElement: () => scroller,
    estimateSize: () => estimate,
    getItemKey: (index) => {
      const item = items[index];
      return item === undefined ? index : rowKey(item);
    },
    gap,
    overscan: 10,
    scrollMargin: margin,
    rangeExtractor: (range) => {
      const shown = new Set(defaultRangeExtractor(range));
      if (keep >= 0) {
        for (const index of [keep - 1, keep, keep + 1]) {
          if (index >= 0 && index < range.count) shown.add(index);
        }
      }
      return [...shown].sort((a, b) => a - b);
    },
  });

  return (
    <div ref={list} className="relative" style={{ height: rows.getTotalSize() }}>
      {rows.getVirtualItems().map((row) => {
        const item = items[row.index];
        return item === undefined ? null : (
          <div
            key={row.key}
            ref={rows.measureElement}
            data-index={row.index}
            className="absolute inset-x-0 top-0"
            style={{ transform: `translateY(${row.start - margin}px)` }}
          >
            {children(item, row.index)}
          </div>
        );
      })}
    </div>
  );
}
