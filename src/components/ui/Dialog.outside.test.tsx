import { render } from '@testing-library/react';
import { type ComponentProps, createElement, forwardRef } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Dialog, DialogContent } from './Dialog';
import { TooltipProvider } from './Tooltip';

// Radix doesn't see clicks outside in jsdom, so the props DialogContent
// gives Radix's content are taken here and called as Radix would.
type ContentProps = ComponentProps<typeof import('radix-ui').Dialog.Content>;
const seen = vi.hoisted(() => ({ props: null as ContentProps | null }));
vi.mock('radix-ui', async (original) => {
  const radix = await original<typeof import('radix-ui')>();
  const Content = forwardRef<HTMLDivElement, ContentProps>((props, ref) => {
    seen.props = props;
    return createElement(radix.Dialog.Content, { ...props, ref });
  });
  return { ...radix, Dialog: { ...radix.Dialog, Content } };
});

function show(dismissible = true) {
  render(
    <TooltipProvider>
      <Dialog open>
        <DialogContent section="envs" dismissible={dismissible}>
          <p>Body</p>
        </DialogContent>
      </Dialog>
    </TooltipProvider>,
  );
}

/** A cancelable event from `target`, handed to the content's `onInteractOutside` as Radix does. */
function outsideFrom(target: Element): Event {
  const event = new CustomEvent('dismissableLayer.pointerDownOutside', { cancelable: true });
  target.addEventListener(event.type, (e) => seen.props?.onInteractOutside?.(e as never), {
    once: true,
  });
  target.dispatchEvent(event);
  return event;
}

function toaster(): Element {
  const list = document.createElement('ol');
  list.setAttribute('data-sonner-toaster', '');
  const toast = document.createElement('li');
  toast.setAttribute('data-sonner-toast', '');
  list.append(toast);
  document.body.append(list);
  return toast;
}

afterEach(() => {
  for (const list of document.querySelectorAll('[data-sonner-toaster]')) list.remove();
});

describe('a click outside a dialog', () => {
  it('on a toast keeps the dialog open', () => {
    show();
    expect(outsideFrom(toaster()).defaultPrevented).toBe(true);
  });

  it('anywhere else closes it', () => {
    show();
    expect(outsideFrom(document.body).defaultPrevented).toBe(false);
  });

  it('never closes a dialog that must be finished', () => {
    show(false);
    expect(outsideFrom(document.body).defaultPrevented).toBe(true);
  });
});
