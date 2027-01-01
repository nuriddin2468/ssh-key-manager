import { act, fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { beforeEach, expect, it, vi } from 'vitest';
import { mockLayout } from '@/test/layout';
import { VirtualRows } from './VirtualRows';

const ITEMS = Array.from({ length: 1000 }, (_, index) => `Row ${index}`);

function List({ items = ITEMS, keep }: { items?: string[]; keep?: number }) {
  const [scroller, setScroller] = useState<HTMLElement | null>(null);
  return (
    <div ref={setScroller} data-testid="scroller">
      <VirtualRows
        items={items}
        rowKey={(item) => item}
        estimate={50}
        scroller={scroller}
        keep={keep}
      >
        {(item) => <button type="button">{item}</button>}
      </VirtualRows>
    </div>
  );
}

const scrollTo = (top: number) =>
  act(() => {
    const scroller = screen.getByTestId('scroller');
    scroller.scrollTop = top;
    fireEvent.scroll(scroller);
  });

beforeEach(() => {
  mockLayout();
  // The list moves up as its scroller scrolls.
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const scroller = this.closest('[data-testid="scroller"]');
    return new DOMRect(0, scroller && scroller !== this ? -scroller.scrollTop : 0, 400, 600);
  });
});

it('has only the rows in view on the page, and others once scrolled to', () => {
  render(<List />);
  expect(screen.getByText('Row 0')).toBeInTheDocument();
  expect(screen.getAllByRole('button').length).toBeLessThan(40);
  scrollTo(25_000);
  expect(screen.getByText('Row 500')).toBeInTheDocument();
  expect(screen.queryByText('Row 0')).not.toBeInTheDocument();
  expect(screen.getAllByRole('button').length).toBeLessThan(40);
});

it('keeps the selected row and its neighbours while they are out of view', () => {
  render(<List keep={3} />);
  const selected = screen.getByText('Row 3');
  selected.focus();
  scrollTo(25_000);
  expect(selected).toHaveFocus();
  for (const near of ['Row 2', 'Row 4']) expect(screen.getByText(near)).toBeInTheDocument();
  expect(screen.queryByText('Row 20')).not.toBeInTheDocument();
});

it('shows a short list whole, and none for an empty one', () => {
  const { rerender } = render(<List items={ITEMS.slice(0, 5)} keep={4} />);
  expect(screen.getAllByRole('button')).toHaveLength(5);
  rerender(<List items={[]} keep={-1} />);
  expect(screen.queryByRole('button')).not.toBeInTheDocument();
});
