import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import { Dialog } from '@/components/ui/Dialog';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { CheckHostKeyDialog } from './CheckHostKeyDialog';

function Page({ port }: { port: number | null }) {
  const [open, setOpen] = useState(false);
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <button type="button" onClick={() => setOpen(true)}>
          Terminal
        </button>
        <Dialog open={open} onOpenChange={setOpen}>
          {open ? (
            <CheckHostKeyDialog
              initialHost="10.0.0.5"
              initialPort={port}
              onRemove={vi.fn()}
              onDone={() => setOpen(false)}
            />
          ) : null}
        </Dialog>
      </TooltipProvider>
    </QueryClientProvider>
  );
}

describe('CheckHostKeyDialog', () => {
  it('starts with the server and the port it was opened for', async () => {
    render(<Page port={2222} />);
    await userEvent.click(screen.getByRole('button', { name: 'Terminal' }));
    expect(screen.getByRole('textbox', { name: 'Server' })).toHaveValue('10.0.0.5');
    expect(screen.getByRole('textbox', { name: 'Port' })).toHaveValue('2222');
  });

  it('takes the focus into its first field, and gives it back on close', async () => {
    render(<Page port={null} />);
    const opener = screen.getByRole('button', { name: 'Terminal' });
    await userEvent.click(opener);
    expect(screen.getByRole('textbox', { name: 'Server' })).toHaveFocus();
    expect(screen.getByRole('textbox', { name: 'Port' })).toHaveValue('');
    await userEvent.keyboard('{Escape}');
    expect(opener).toHaveFocus();
  });
});
