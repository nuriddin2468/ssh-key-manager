import { QueryClientProvider } from '@tanstack/react-query';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import { RouterProvider } from '@/app/router';
import type { EntrySummary } from '@/bindings/EntrySummary';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { mockLayout } from '@/test/layout';
import { VaultBrowser } from './VaultBrowser';

const api = vi.hoisted(() => ({
  vaultStatus: vi.fn(),
  vaultEntries: vi.fn(),
  vaultUnchangedSince: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
vi.mock('@/app/useAppEvents', () => ({ useFindShortcut: () => undefined }));
vi.mock('./EntryPane', () => ({ EntryPane: () => null }));
vi.mock('./files', () => ({ ExportDialog: () => null, ImportDialog: () => null }));
vi.mock('@/features/projects/BackToProject', () => ({ BackToProject: () => null }));
vi.mock('@/features/projects/ProjectMenu', () => ({
  ProjectDots: () => null,
  RowProjectButton: () => null,
}));

const entry = (id: string, title: string, rest: Partial<EntrySummary> = {}): EntrySummary => ({
  id,
  title,
  username: '',
  url: '',
  kind: 'login',
  host: null,
  keyFingerprint: null,
  hasPassword: true,
  hasOtp: false,
  group: null,
  inTrash: false,
  created: null,
  modified: null,
  ...rest,
});

const ui = (props: { entryId?: string; since?: string }) => (
  <QueryClientProvider client={queryClient}>
    <RouterProvider>
      <TooltipProvider>
        <VaultBrowser {...props} />
      </TooltipProvider>
    </RouterProvider>
  </QueryClientProvider>
);

beforeEach(() => {
  vi.clearAllMocks();
  mockLayout();
  queryClient.clear();
  api.vaultStatus.mockResolvedValue({ state: 'unlocked' });
  api.vaultEntries.mockResolvedValue([
    entry('1', 'Bank'),
    entry('2', 'Mail'),
    entry('3', 'Forum'),
    entry('4', 'Old shop', { inTrash: true }),
  ]);
  api.vaultUnchangedSince.mockResolvedValue(['1', '3', '4']);
});

const SINCE = '2026-12-23T10:00:00Z';
const CHIP = /Not changed since Dec 23, 2026/;

it('lists the passwords not changed since a device was lost, for as long as the page is open', async () => {
  const user = userEvent.setup();
  const { rerender } = render(ui({ since: SINCE }));
  const chip = await screen.findByRole('button', { name: CHIP });
  expect(chip).toHaveAttribute('aria-pressed', 'true');
  expect(api.vaultUnchangedSince).toHaveBeenCalledWith(SINCE);
  expect(await screen.findByText('Bank')).toBeInTheDocument();
  expect(screen.getByText('Forum')).toBeInTheDocument();
  // One changed since, and one in the bin, are not to be changed.
  expect(screen.queryByText('Mail')).not.toBeInTheDocument();
  expect(screen.queryByText('Old shop')).not.toBeInTheDocument();
  expect(chip).toHaveTextContent('2');

  // Choosing one goes to its own address, without `since`: the list stays.
  rerender(ui({ entryId: '3' }));
  await waitFor(() => expect(chip).toHaveAttribute('aria-pressed', 'true'));
  expect(screen.queryByText('Mail')).not.toBeInTheDocument();

  // The other lists are a click away, and so is this one.
  await user.click(screen.getByRole('button', { name: /^All/ }));
  expect(screen.getByText('Mail')).toBeInTheDocument();
  await user.click(chip);
  expect(screen.queryByText('Mail')).not.toBeInTheDocument();
});

it('shows an entry opened from elsewhere, though its password changed', async () => {
  const { rerender } = render(ui({ since: SINCE }));
  await screen.findByText('Bank');
  rerender(ui({ entryId: '2' }));
  expect(await screen.findByText('Mail')).toBeInTheDocument();
});

it('asks for no such list without a lost device', async () => {
  render(ui({}));
  expect(await screen.findByText('Mail')).toBeInTheDocument();
  expect(screen.queryByRole('button', { name: CHIP })).not.toBeInTheDocument();
  expect(api.vaultUnchangedSince).not.toHaveBeenCalled();
});
