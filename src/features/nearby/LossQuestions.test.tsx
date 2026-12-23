import { QueryClientProvider } from '@tanstack/react-query';
import { act, render, renderHook, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { keys, queryClient } from '@/api/queries';
import type { LossQuestion } from '@/bindings/LossQuestion';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { LossQuestionDialog, LossQuestions } from './LossQuestions';
import { openLossQuestion } from './lossQuestion';
import { openLostDevice, useOpenLostDevice } from './lostDevice';

const api = vi.hoisted(() => ({
  vaultStatus: vi.fn(),
  nearbyLossQuestions: vi.fn(),
  nearbyAnswerLoss: vi.fn(),
  nearbyVaultFolder: vi.fn(),
  nearbyLostDevices: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
const toast = vi.hoisted(() => ({ error: vi.fn(), success: vi.fn(), warning: vi.fn() }));
vi.mock('sonner', async (original) => ({ ...(await original<object>()), toast }));

// Radix measures radio items; jsdom has no ResizeObserver.
globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
};

const QUESTION: LossQuestion = {
  device: {
    key: 'YWly',
    name: 'MacBook Air',
    firstName: null,
    phone: false,
    since: '2026-10-02T08:00:00Z',
    from: null,
    addedHere: true,
  },
  by: {
    key: 'ZGVzaw==',
    name: 'Desktop',
    firstName: 'Old laptop',
    phone: false,
    since: '2026-12-01T08:00:00Z',
    from: 'iMac',
    addedHere: false,
  },
  lost: '2026-12-22T19:00:00Z',
};

async function open() {
  const user = userEvent.setup();
  render(
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <LossQuestions />
        <LossQuestionDialog />
      </TooltipProvider>
    </QueryClientProvider>,
  );
  const notice = await screen.findByRole('region', { name: 'Desktop says MacBook Air is lost' });
  await user.click(within(notice).getByRole('button', { name: 'Answer…' }));
  return { user, dialog: await screen.findByRole('dialog', { name: 'Is MacBook Air lost?' }) };
}

beforeEach(() => {
  vi.clearAllMocks();
  queryClient.clear();
  openLossQuestion(null);
  api.vaultStatus.mockResolvedValue({
    state: 'unlocked',
    device: { kind: 'touchId', confirms: true },
  });
  api.nearbyLossQuestions.mockResolvedValue([QUESTION]);
  api.nearbyAnswerLoss.mockResolvedValue(undefined);
  api.nearbyVaultFolder.mockResolvedValue('own');
  api.nearbyLostDevices.mockResolvedValue([]);
  openLostDevice(null);
});

describe('LossQuestions', () => {
  it('tells each device by how it came here, and marks the one chosen lost', async () => {
    const { user, dialog } = await open();
    expect(within(dialog).getByText('Computer · added here on Oct 2, 2026')).toBeInTheDocument();
    expect(
      within(dialog).getByText('Computer · added through iMac on Dec 1, 2026 as “Old laptop”'),
    ).toBeInTheDocument();
    // Nothing is chosen for the user.
    expect(within(dialog).getByRole('button', { name: 'Answer' })).toBeDisabled();

    await user.click(within(dialog).getByRole('radio', { name: /Desktop is lost/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Mark Desktop as lost' }));
    expect(api.nearbyAnswerLoss).toHaveBeenCalledWith('YWly', 'ZGVzaw==', 'by', false, null);
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    // Nothing of its is left to do here.
    await waitFor(() => expect(toast.success).toHaveBeenCalledWith('Desktop is marked lost.'));
  });

  it('asks whether the lost computer has the vault’s folder, then opens what is left to do', async () => {
    api.nearbyVaultFolder.mockResolvedValue('elsewhere');
    const lost = { key: 'ZGVzaw==', name: 'Desktop', phone: false, lost: '2026-12-22T19:00:00Z' };
    api.nearbyLostDevices.mockResolvedValue([lost]);
    const opened = renderHook(() => useOpenLostDevice());
    const { user, dialog } = await open();
    const folder = () =>
      within(dialog).queryByRole('checkbox', { name: /has this vault’s folder too/ });
    // Not before one is lost: it isn't clear which.
    expect(folder()).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('radio', { name: /Desktop is lost/ }));
    await user.click(folder() as HTMLElement);
    await user.click(within(dialog).getByRole('button', { name: 'Mark Desktop as lost' }));
    expect(api.nearbyAnswerLoss).toHaveBeenCalledWith('YWly', 'ZGVzaw==', 'by', true, null);
    await waitFor(() => expect(opened.result.current).toEqual(lost));
    expect(toast.success).not.toHaveBeenCalled();
  });

  it('says of a device that only came with the vault that it did', async () => {
    api.nearbyLossQuestions.mockResolvedValue([
      { ...QUESTION, device: { ...QUESTION.device, addedHere: false } },
    ]);
    const { dialog } = await open();
    expect(
      within(dialog).getByText('Computer · added to the vault on Oct 2, 2026'),
    ).toBeInTheDocument();
  });

  it('keeps both without asking who the user is', async () => {
    api.vaultStatus.mockResolvedValue({
      state: 'unlocked',
      device: { kind: 'systemPassword', confirms: false },
    });
    const { user, dialog } = await open();
    // The first answer has the focus, and none is picked.
    const first = within(dialog).getByRole('radio', { name: /MacBook Air is lost/ });
    expect(first).toHaveFocus();
    expect(first).not.toBeChecked();
    await user.click(first);
    const mark = within(dialog).getByRole('button', { name: 'Mark MacBook Air as lost' });
    expect(within(dialog).getByLabelText('Master password')).toBeInTheDocument();
    expect(mark).toBeDisabled();

    await user.click(within(dialog).getByRole('radio', { name: /Neither is lost/ }));
    expect(within(dialog).queryByLabelText('Master password')).not.toBeInTheDocument();
    await user.click(within(dialog).getByRole('button', { name: 'Keep both' }));
    expect(api.nearbyAnswerLoss).toHaveBeenCalledWith('YWly', 'ZGVzaw==', 'neither', false, null);
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(toast.success).not.toHaveBeenCalled();
  });

  it('closes, and says so, when the question is settled already', async () => {
    api.nearbyAnswerLoss.mockRejectedValue({ code: 'not_found', message: '' });
    const { user, dialog } = await open();
    await user.click(within(dialog).getByRole('radio', { name: /MacBook Air is lost/ }));
    await user.click(within(dialog).getByRole('button', { name: 'Mark MacBook Air as lost' }));
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    expect(toast.warning).toHaveBeenCalledWith('This question is closed already.');
    expect(toast.success).not.toHaveBeenCalled();
    expect(toast.error).not.toHaveBeenCalled();
  });

  it('closes when the vault locks', async () => {
    const { dialog } = await open();
    queryClient.setQueryData(keys.vaultStatus, { state: 'locked' });
    await waitFor(() => expect(dialog).not.toBeInTheDocument());
    // "Answer…" in the message, which may outlast the lock.
    act(() => openLossQuestion(QUESTION));
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
  });
});
