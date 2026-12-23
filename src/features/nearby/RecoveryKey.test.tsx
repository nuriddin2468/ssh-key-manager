import { QueryClientProvider } from '@tanstack/react-query';
import { render, renderHook, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import type { ReactNode } from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import type { RecoveryNews } from '@/bindings/RecoveryNews';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { useRecoverySwitch, WaitingRecoveryKey } from './RecoveryKey';

const api = vi.hoisted(() => ({
  vaultStatus: vi.fn(),
  nearbyRecoveryNews: vi.fn(),
  nearbyRecoveryRead: vi.fn(),
  nearbyUseRecoveryKey: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
const toast = vi.hoisted(() => vi.fn());
vi.mock('sonner', async (original) => ({ ...(await original<object>()), toast }));

let news: RecoveryNews;

function wrapper({ children }: { children: ReactNode }) {
  return (
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>{children}</TooltipProvider>
    </QueryClientProvider>
  );
}

const device = (enabled: boolean) => ({
  state: 'unlocked',
  device: { kind: 'touchId', confirms: true, enabled },
});

beforeEach(() => {
  vi.clearAllMocks();
  queryClient.clear();
  news = { waits: false, switched: null };
  api.nearbyRecoveryNews.mockImplementation(async () => news);
  api.nearbyRecoveryRead.mockImplementation(async () => {
    news = { ...news, switched: null };
  });
  api.vaultStatus.mockResolvedValue(device(false));
});

describe('a recovery key that waits', () => {
  it('is used after the master password', async () => {
    news = { waits: true, switched: null };
    api.nearbyUseRecoveryKey
      .mockRejectedValueOnce({ code: 'wrong_passphrase', message: '' })
      .mockRejectedValueOnce({ code: 'busy', message: '' })
      .mockImplementation(async () => {
        news = { waits: false, switched: null };
      });
    const user = userEvent.setup();
    render(<WaitingRecoveryKey />, { wrapper });
    const notice = await screen.findByRole('region', { name: 'A new recovery key is waiting' });
    await user.click(within(notice).getByRole('button', { name: 'Use it…' }));
    const dialog = await screen.findByRole('dialog', { name: 'Use the new recovery key?' });
    const master = within(dialog).getByLabelText('Master password');
    const submit = within(dialog).getByRole('button', { name: 'Use new key' });
    expect(submit).toBeDisabled();

    await user.type(master, 'wrong{Enter}');
    await waitFor(() => expect(master).toBeInvalid());
    await user.clear(master);
    await user.type(master, 'master');
    await user.click(submit);
    expect(await within(dialog).findByText(/Try again when it ends/)).toBeInTheDocument();
    await user.click(submit);
    expect(api.nearbyUseRecoveryKey).toHaveBeenLastCalledWith('master');
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    await waitFor(() => expect(notice).not.toBeInTheDocument());
  });

  it('says nothing when none does', async () => {
    const { container } = render(<WaitingRecoveryKey />, { wrapper });
    await waitFor(() => expect(api.nearbyRecoveryNews).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});

describe('a recovery key from another device in use', () => {
  const switched = { from: 'Mac mini', at: '2026-12-23T10:00:00Z', deviceUnlock: true };

  it('is said once, with what went off, until the user has read it', async () => {
    news = { waits: false, switched };
    const { rerender } = renderHook(useRecoverySwitch, { wrapper });
    await waitFor(() => expect(toast).toHaveBeenCalled());
    const [title, options] = toast.mock.lastCall ?? [];
    expect(title).toBe('This computer uses the new recovery key');
    expect(options.description).toBe(
      'It was made on Mac mini. The old one no longer opens this vault. Touch ID is off.',
    );
    expect(options.duration).toBe(Number.POSITIVE_INFINITY);
    const shown = toast.mock.calls.length;
    rerender();
    expect(toast).toHaveBeenCalledTimes(shown);
    options.action.onClick();
    await waitFor(() => expect(api.nearbyRecoveryRead).toHaveBeenCalledOnce());
    await waitFor(() => expect(api.nearbyRecoveryNews).toHaveBeenCalledTimes(2));
  });

  it('leaves device unlock out once it is on again', async () => {
    api.vaultStatus.mockResolvedValue(device(true));
    news = { waits: false, switched: { ...switched, from: '' } };
    renderHook(useRecoverySwitch, { wrapper });
    await waitFor(() => expect(toast).toHaveBeenCalled());
    expect(toast.mock.lastCall?.[1].description).toBe('The old one no longer opens this vault.');
  });
});
