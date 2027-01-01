import { vi } from 'vitest';

/** jsdom lays nothing out: a virtual list gets a view of 600 px, and rows of 50. */
export function mockLayout(): void {
  vi.spyOn(Element.prototype, 'clientHeight', 'get').mockReturnValue(600);
  vi.spyOn(HTMLElement.prototype, 'offsetHeight', 'get').mockReturnValue(50);
}
