import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { type FormEvent, useRef, useState } from 'react';
import { Toaster, toast } from 'sonner';
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { useAppMutation, useShowError } from '@/api/useAppMutation';
import { stubPointer } from '@/features/envs/testing';
import { useVaultMutation } from '@/features/passwords/vault';
import { ConfirmDialog } from './ConfirmDialog';
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogHeader, fromToast } from './Dialog';
import { Menu, MenuContent, MenuItem, MenuTrigger } from './Menu';
import { TextField } from './TextField';
import { TooltipProvider } from './Tooltip';

type SaveHook = typeof useAppMutation<undefined, unknown>;

/**
 * A dialog's form: Notes first, then Name, which must be filled in, saved
 * with `useSave` (`useAppMutation` or `useVaultMutation`).
 */
function SaveForm({
  run,
  useSave = useAppMutation,
}: {
  run: () => Promise<unknown>;
  useSave?: SaveHook;
}) {
  const save = useSave(run);
  const [notes, setNotes] = useState('');
  const [name, setName] = useState('');
  const [touched, setTouched] = useState(false);
  const submit = (event: FormEvent) => {
    event.preventDefault();
    setTouched(true);
    if (name) save.mutate(undefined);
  };
  return (
    <DialogContent section="envs">
      <form onSubmit={submit} className="flex min-h-0 flex-col">
        <DialogHeader title="Save it" />
        <DialogBody>
          <TextField label="Notes" value={notes} onChange={(e) => setNotes(e.target.value)} />
          <TextField
            label="Name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            error={touched && !name ? 'Name it' : undefined}
          />
        </DialogBody>
        <DialogFooter>
          <button type="submit">Save</button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}

function show(run: () => Promise<unknown>, useSave?: SaveHook) {
  const onOpenChange = vi.fn();
  render(
    <QueryClientProvider client={new QueryClient()}>
      <TooltipProvider>
        <Toaster />
        <Dialog open onOpenChange={onOpenChange}>
          <SaveForm run={run} useSave={useSave} />
        </Dialog>
      </TooltipProvider>
    </QueryClientProvider>,
  );
  return onOpenChange;
}

beforeAll(() => {
  stubPointer();
  // Sonner holds the pointer on a toast, to swipe it away.
  const proto = window.HTMLElement.prototype as unknown as Record<string, unknown>;
  proto.setPointerCapture ??= () => undefined;
});
afterEach(() => {
  vi.restoreAllMocks();
  toast.dismiss();
});

/** Says a failure, outside any dialog's footer. */
function Probe() {
  const failure = useShowError();
  return (
    <button type="button" onClick={() => failure.show({ code: 'io', message: 'gone' })}>
      Fail
    </button>
  );
}

/**
 * A dialog with a direct call (Generate, not a submit) that says its
 * failure through `useShowError`, and a submit that does nothing else.
 */
function DirectCall({ run }: { run: () => Promise<unknown> }) {
  const failure = useShowError();
  const generate = async () => {
    failure.clear();
    try {
      await run();
    } catch (error) {
      failure.show(error);
    }
  };
  return (
    <DialogContent section="envs">
      <form onSubmit={(event) => event.preventDefault()} className="flex min-h-0 flex-col">
        <DialogHeader title="Generate" />
        <DialogBody>
          <button type="button" onClick={() => void generate()}>
            Generate
          </button>
        </DialogBody>
        <DialogFooter>
          <button type="submit">Save</button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}

/** A dialog whose save is started by a button, not a submit: only `onMutate` clears. */
function ButtonSave({ run, useSave }: { run: () => Promise<unknown>; useSave: SaveHook }) {
  const save = useSave(run);
  return (
    <DialogContent section="envs">
      <DialogHeader title="Save" />
      <DialogBody>
        <button type="button" onClick={() => save.mutate(undefined)}>
          Save now
        </button>
      </DialogBody>
      <DialogFooter>
        <span />
      </DialogFooter>
    </DialogContent>
  );
}

function showDirect(run: () => Promise<unknown>) {
  render(
    <TooltipProvider>
      <Dialog open>
        <DirectCall run={run} />
      </Dialog>
    </TooltipProvider>,
  );
  return screen.getByRole('dialog');
}

describe('a dialog and toasts', () => {
  // Radix doesn't see clicks outside in jsdom: the browser preview checks
  // the click itself; this, that a toast's events count as the toast's.
  it('takes an event from a toast as not outside the dialog', async () => {
    render(<Toaster />);
    act(() => void toast('Copied'));
    const inToast = new Event('pointerdown', { bubbles: true });
    (await screen.findByText('Copied')).dispatchEvent(inToast);
    expect(fromToast(inToast)).toBe(true);

    const elsewhere = new Event('pointerdown', { bubbles: true });
    document.body.dispatchEvent(elsewhere);
    expect(fromToast(elsewhere)).toBe(false);
  });
});

describe('a failed save in a dialog', () => {
  it('is said above the buttons, keeps the dialog open, and goes on the next try', async () => {
    const error = vi.spyOn(toast, 'error');
    const run = vi.fn().mockRejectedValueOnce({ code: 'io', message: 'disk full' });
    const onOpenChange = show(run);
    fireEvent.change(screen.getByRole('textbox', { name: 'Name' }), { target: { value: 'dev' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    const dialog = screen.getByRole('dialog');
    expect(await within(dialog).findByText('The file could not be read or written.')).toBeVisible();
    expect(within(dialog).getByText('disk full')).toBeInTheDocument();
    expect(error).not.toHaveBeenCalled();
    expect(onOpenChange).not.toHaveBeenCalled();

    run.mockResolvedValueOnce(undefined);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await vi.waitFor(() => expect(run).toHaveBeenCalledTimes(2));
    expect(within(dialog).queryByText('disk full')).toBeNull();
  });

  it('brings a field the form refused into focus', async () => {
    const run = vi.fn();
    show(run);
    await vi.waitFor(() => expect(screen.getByRole('textbox', { name: 'Notes' })).toHaveFocus());
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    const name = screen.getByRole('textbox', { name: 'Name' });
    await vi.waitFor(() => expect(name).toHaveFocus());
    expect(name).toHaveAttribute('aria-invalid', 'true');
    expect(run).not.toHaveBeenCalled();
  });

  it('is a toast when no dialog is on screen to say it', async () => {
    const error = vi.spyOn(toast, 'error');
    render(
      <Dialog open={false}>
        <Probe />
      </Dialog>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Fail' }));
    expect(error).toHaveBeenCalledWith('The file could not be read or written.', {
      description: 'gone',
    });
  });

  it('goes with useVaultMutation too on the next try', async () => {
    const run = vi.fn().mockRejectedValueOnce({ code: 'io', message: 'disk full' });
    show(run, useVaultMutation);
    fireEvent.change(screen.getByRole('textbox', { name: 'Name' }), { target: { value: 'dev' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    const dialog = screen.getByRole('dialog');
    expect(await within(dialog).findByText('disk full')).toBeInTheDocument();

    run.mockResolvedValueOnce(undefined);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await vi.waitFor(() => expect(run).toHaveBeenCalledTimes(2));
    expect(within(dialog).queryByRole('alert')).toBeNull();
  });

  it('leaves a locked vault to its own handling, not to the dialog', async () => {
    const error = vi.spyOn(toast, 'error');
    const run = vi.fn().mockRejectedValue({ code: 'vault_locked', message: 'locked' });
    show(run, useVaultMutation);
    fireEvent.change(screen.getByRole('textbox', { name: 'Name' }), { target: { value: 'dev' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    await vi.waitFor(() =>
      expect(error).toHaveBeenCalledWith('The vault is locked. Unlock it and try again.'),
    );
    expect(within(screen.getByRole('dialog')).queryByRole('alert')).toBeNull();
  });
});

describe('a direct call in a dialog', () => {
  it('takes back what it failed with when it is tried again and works', async () => {
    const run = vi.fn().mockRejectedValueOnce({ code: 'io', message: 'no generator' });
    const dialog = showDirect(run);
    fireEvent.click(screen.getByRole('button', { name: 'Generate' }));
    expect(await within(dialog).findByText('no generator')).toBeInTheDocument();

    run.mockResolvedValueOnce(undefined);
    fireEvent.click(screen.getByRole('button', { name: 'Generate' }));
    await vi.waitFor(() => expect(run).toHaveBeenCalledTimes(2));
    await vi.waitFor(() => expect(within(dialog).queryByRole('alert')).toBeNull());
  });

  it('loses what it failed with on a submit, a new try', async () => {
    const dialog = showDirect(() => Promise.reject({ code: 'io', message: 'no generator' }));
    fireEvent.click(screen.getByRole('button', { name: 'Generate' }));
    expect(await within(dialog).findByText('no generator')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(within(dialog).queryByRole('alert')).toBeNull();
  });
});

describe('a save started by a button', () => {
  for (const [name, useSave] of [
    ['useAppMutation', useAppMutation],
    ['useVaultMutation', useVaultMutation],
  ] as const) {
    it(`takes back what it failed with when it works (${name})`, async () => {
      const run = vi.fn().mockRejectedValueOnce({ code: 'io', message: 'disk full' });
      render(
        <QueryClientProvider client={new QueryClient()}>
          <TooltipProvider>
            <Dialog open>
              <ButtonSave run={run} useSave={useSave as SaveHook} />
            </Dialog>
          </TooltipProvider>
        </QueryClientProvider>,
      );
      const dialog = screen.getByRole('dialog');
      fireEvent.click(screen.getByRole('button', { name: 'Save now' }));
      expect(await within(dialog).findByText('disk full')).toBeInTheDocument();
      run.mockResolvedValueOnce(undefined);
      fireEvent.click(screen.getByRole('button', { name: 'Save now' }));
      await vi.waitFor(() => expect(run).toHaveBeenCalledTimes(2));
      await vi.waitFor(() => expect(within(dialog).queryByRole('alert')).toBeNull());
    });
  }
});

/** A dialog whose second field, not its first, takes the focus with `autoFocus`. */
function NameDialog({ onDone, returnTo }: { onDone: () => void; returnTo?: () => HTMLElement }) {
  return (
    <DialogContent section="envs" returnTo={returnTo}>
      <DialogHeader title="Name it" />
      <DialogBody>
        <TextField label="Notes" />
        <TextField label="Name" autoFocus />
      </DialogBody>
      <DialogFooter>
        <button type="button" onClick={onDone}>
          Cancel
        </button>
      </DialogFooter>
    </DialogContent>
  );
}

/** Opens `NameDialog` from a button, which can go meanwhile, or from a menu. */
function Page({ gone = false }: { gone?: boolean }) {
  const [open, setOpen] = useState(false);
  const [confirming, setConfirming] = useState(false);
  const other = useRef<HTMLButtonElement>(null);
  return (
    <TooltipProvider>
      {gone ? null : (
        <button type="button" onClick={() => setOpen(true)}>
          Open
        </button>
      )}
      <button ref={other} type="button">
        Other
      </button>
      <Menu>
        <MenuTrigger>More</MenuTrigger>
        <MenuContent>
          <MenuItem onSelect={() => setOpen(true)}>Rename</MenuItem>
          <MenuItem onSelect={() => setConfirming(true)}>Delete</MenuItem>
        </MenuContent>
      </Menu>
      <Dialog open={open} onOpenChange={setOpen}>
        {open ? (
          <NameDialog
            onDone={() => setOpen(false)}
            returnTo={() => other.current as HTMLButtonElement}
          />
        ) : null}
      </Dialog>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title="Delete it?"
        description="It goes."
        confirmLabel="Delete it"
        onConfirm={() => setConfirming(false)}
      />
    </TooltipProvider>
  );
}

/** A page button opening a dialog whose button opens a second in its place. */
function Chained({ autoFocus = false }: { autoFocus?: boolean }) {
  const [open, setOpen] = useState<'first' | 'second' | null>(null);
  const close = (next: boolean) => {
    if (!next) setOpen(null);
  };
  return (
    <TooltipProvider>
      <button type="button" onClick={() => setOpen('first')}>
        Open
      </button>
      <Dialog open={open === 'first'} onOpenChange={close}>
        <DialogContent section="envs">
          <DialogHeader title="First" />
          <DialogBody>
            <button type="button" onClick={() => setOpen('second')}>
              Next
            </button>
          </DialogBody>
        </DialogContent>
      </Dialog>
      <Dialog open={open === 'second'} onOpenChange={close}>
        <DialogContent section="envs">
          <DialogHeader title="Second" />
          <DialogBody>
            <TextField label="Name" autoFocus={autoFocus} />
          </DialogBody>
        </DialogContent>
      </Dialog>
    </TooltipProvider>
  );
}

/** A dialog that opens a second over itself, and stays. */
function Nested() {
  const [open, setOpen] = useState(false);
  const [naming, setNaming] = useState(false);
  return (
    <TooltipProvider>
      <button type="button" onClick={() => setOpen(true)}>
        Open
      </button>
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent section="envs">
          <DialogHeader title="Outer" />
          <DialogBody>
            <TextField label="Address" autoFocus />
            <button type="button" onClick={() => setNaming(true)}>
              Name
            </button>
          </DialogBody>
          <Dialog open={naming} onOpenChange={setNaming}>
            <NameDialog onDone={() => setNaming(false)} />
          </Dialog>
        </DialogContent>
      </Dialog>
    </TooltipProvider>
  );
}

/** Radix moves the focus a moment (a timer) after a dialog or a menu goes. */
const settle = () => act(() => new Promise((resolve) => setTimeout(resolve, 20)));

const button = (name: string) => screen.getByRole('button', { name });

/** Focuses the button `name` and presses it, as the keyboard does. */
function press(name: string): HTMLElement {
  const element = button(name);
  element.focus();
  fireEvent.click(element);
  return element;
}

/** Opens the menu More and picks `name` with the keyboard. */
async function pick(name: string): Promise<HTMLElement> {
  const more = button('More');
  more.focus();
  fireEvent.keyDown(more, { key: 'Enter' });
  const item = await screen.findByRole('menuitem', { name });
  item.focus();
  fireEvent.keyDown(item, { key: 'Enter' });
  return more;
}

const focused = () => document.activeElement as HTMLElement;

const pressEscape = () =>
  fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });

describe('Dialog focus', () => {
  beforeEach(() => {
    if (document.activeElement instanceof HTMLElement) document.activeElement.blur();
  });

  it('goes back to what had focus before the first dialog, when the second’s opener is gone', async () => {
    render(<Chained />);
    const open = press('Open');
    fireEvent.click(await screen.findByRole('button', { name: 'Next' }));
    const second = await screen.findByRole('dialog', { name: 'Second' });
    fireEvent.click(within(second).getByRole('button', { name: 'Close' }));
    // Radix gives focus back a moment after the dialog goes.
    await vi.waitFor(() => expect(open).toHaveFocus());
  });

  for (const [how, close] of [
    ['Escape', pressEscape],
    ['the close button', () => fireEvent.click(button('Close'))],
    ['Cancel', () => fireEvent.click(button('Cancel'))],
  ] as const) {
    it(`goes back to the opener from a field with autoFocus, closed with ${how}`, async () => {
      render(<Page />);
      const open = press('Open');
      await settle();
      expect(screen.getByRole('textbox', { name: 'Name' })).toHaveFocus();
      close();
      await settle();
      expect(screen.queryByRole('dialog')).toBeNull();
      expect(open).toHaveFocus();
    });
  }

  it('goes to returnTo when the opener is gone, from a field with autoFocus', async () => {
    const { rerender } = render(<Page />);
    press('Open');
    await settle();
    rerender(<Page gone />);
    pressEscape();
    await settle();
    expect(button('Other')).toHaveFocus();
  });

  it('goes back to the button of the menu it was opened from', async () => {
    render(<Page />);
    const more = await pick('Rename');
    await settle();
    expect(screen.getByRole('dialog')).toContainElement(focused());
    pressEscape();
    await settle();
    expect(more).toHaveFocus();
  });

  it('goes back to the button of the menu a confirmation was opened from', async () => {
    render(<Page />);
    const more = await pick('Delete');
    await settle();
    expect(button('Cancel')).toHaveFocus();
    pressEscape();
    await settle();
    expect(more).toHaveFocus();
  });

  it('stays in a second dialog’s autoFocus field when the first closes, then goes back', async () => {
    render(<Chained autoFocus />);
    const open = press('Open');
    press('Next');
    await settle();
    expect(screen.getByRole('textbox', { name: 'Name' })).toHaveFocus();
    pressEscape();
    await settle();
    expect(open).toHaveFocus();
  });

  it('goes back through dialogs opened over each other, one at a time', async () => {
    render(<Nested />);
    const open = press('Open');
    await settle();
    const name = press('Name');
    await settle();
    expect(screen.getByRole('dialog', { name: 'Name it' })).toContainElement(focused());
    pressEscape();
    await settle();
    expect(name).toHaveFocus();
    pressEscape();
    await settle();
    expect(open).toHaveFocus();
  });

  it('doesn’t go to what opened an earlier dialog, when nothing had it', async () => {
    render(<Page />);
    const open = press('Open');
    await settle();
    pressEscape();
    await settle();
    expect(open).toHaveFocus();
    open.blur();
    fireEvent.click(open);
    await settle();
    pressEscape();
    await settle();
    expect(open).not.toHaveFocus();
  });
});
