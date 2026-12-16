import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { DialogsProvider, useDialogs } from './dialogs';
import { RouterProvider } from './router';

// Every command answers `undefined` unless a test says otherwise.
const api = vi.hoisted(() => {
  const fns: Record<string, ReturnType<typeof vi.fn>> = {};
  return new Proxy(fns, {
    get: (target, name: string) => {
      target[name] ??= vi.fn().mockResolvedValue(undefined);
      return target[name];
    },
  }) as Record<
    'vaultStatus' | 'projectsList' | 'importKey' | 'projectsSetMembers',
    ReturnType<typeof vi.fn>
  >;
});
vi.mock('@/api/commands', () => ({ api }));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), info: vi.fn() }));
vi.mock('sonner', () => ({ toast }));

const SHOP = {
  id: 'p1',
  name: 'Shop',
  color: 'teal',
  folders: [],
  hosts: [],
  keys: [],
  environments: [],
  logins: [],
  hostsFile: [],
  parts: [],
  modified: '',
};

function ImportButton() {
  const dialogs = useDialogs();
  return (
    <button type="button" onClick={() => void dialogs.importKey()}>
      Import
    </button>
  );
}

afterEach(() => vi.clearAllMocks());

function show() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <RouterProvider initial={{ page: 'keys', back: 'p1' }}>
        <TooltipProvider>
          <DialogsProvider>
            <ImportButton />
          </DialogsProvider>
        </TooltipProvider>
      </RouterProvider>
    </QueryClientProvider>,
  );
}

describe('Import key', () => {
  it('from a project’s section, puts the key into that project with Undo', async () => {
    api.vaultStatus.mockResolvedValue({ state: 'unlocked', files: { exists: true } });
    api.projectsList.mockResolvedValue([SHOP]);
    api.importKey.mockResolvedValue({ id: 'k1', name: 'id_work', fingerprint: 'SHA256:work' });
    api.projectsSetMembers.mockImplementation(async (changes) => changes);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    render(
      <QueryClientProvider client={client}>
        <RouterProvider initial={{ page: 'keys', back: 'p1' }}>
          <TooltipProvider>
            <DialogsProvider>
              <ImportButton />
            </DialogsProvider>
          </TooltipProvider>
        </RouterProvider>
      </QueryClientProvider>,
    );
    await vi.waitFor(() => expect(api.projectsList).toHaveBeenCalled());
    await new Promise((done) => setTimeout(done, 30));
    fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    await vi.waitFor(() =>
      expect(api.projectsSetMembers).toHaveBeenCalledWith([
        { project: 'p1', member: { type: 'key', fingerprint: 'SHA256:work' }, included: true },
      ]),
    );
    await vi.waitFor(() =>
      expect(toast.success).toHaveBeenCalledWith(
        'Added to Shop',
        expect.objectContaining({ action: expect.objectContaining({ label: 'Undo' }) }),
      ),
    );
  });

  it('with the vault locked, asks to unlock and says the key is imported', async () => {
    api.vaultStatus.mockResolvedValue({
      state: 'unlocked',
      files: { exists: true, hasMasterPassword: true },
      device: { enabled: false },
    });
    api.projectsList.mockResolvedValue([SHOP]);
    api.importKey.mockResolvedValue({ id: 'k1', name: 'id_work', fingerprint: 'SHA256:work' });
    api.projectsSetMembers.mockRejectedValue({ code: 'vault_locked', message: 'locked' });
    show();
    await vi.waitFor(() => expect(api.projectsList).toHaveBeenCalled());
    await new Promise((done) => setTimeout(done, 30));
    fireEvent.click(screen.getByRole('button', { name: 'Import' }));
    expect(
      await screen.findByText('id_work is saved. Unlock the vault to add it to Shop.'),
    ).toBeInTheDocument();
  });
});
