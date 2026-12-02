import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import { toast } from 'sonner';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { RouterProvider } from '@/app/router';
import type { Diagnosis } from '@/bindings/Diagnosis';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { NO_FACTS } from './model';
import { WhyItFailed } from './WhyItFailed';

const api = vi.hoisted(() => ({
  environment: vi.fn(),
  hostsFile: vi.fn(),
  diagnoseFixPermissions: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
vi.mock('@/app/dialogs', () => ({ useDialogs: () => ({ unlockVault: vi.fn() }) }));

const badPermissions: Diagnosis = {
  cause: { kind: 'badPermissions', path: '/Users/me/.ssh/id_ed25519', file: 'privateKey' },
  hop: null,
  lines: [],
};

function show() {
  api.environment.mockResolvedValue({ paths: { home: '/Users/me' } });
  api.hostsFile.mockResolvedValue({ view: { entries: [] }, revision: 'r', readOnly: false });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <TooltipProvider>
        <RouterProvider initial={{ page: 'hosts' }}>
          <WhyItFailed diagnosis={badPermissions} alias="prod" facts={NO_FACTS} onFix={{}} />
        </RouterProvider>
      </TooltipProvider>
    </QueryClientProvider>,
  );
}

afterEach(() => vi.restoreAllMocks());

describe('fixing a key file’s permissions', () => {
  it('says in the panel, with Open Audit, when the audit offers no fix', async () => {
    const info = vi.spyOn(toast, 'info');
    api.diagnoseFixPermissions.mockResolvedValue(false);
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Fix permissions' }));
    expect(await screen.findByText('The audit offers no fix for this file.')).toBeInTheDocument();
    // In the panel, so it works inside a dialog, whose toasts' buttons wait.
    expect(screen.getByRole('button', { name: 'Open Audit' })).toBeInTheDocument();
    expect(info).not.toHaveBeenCalled();
  });

  it('says it fixed them in a toast', async () => {
    const success = vi.spyOn(toast, 'success');
    api.diagnoseFixPermissions.mockResolvedValue(true);
    show();
    fireEvent.click(screen.getByRole('button', { name: 'Fix permissions' }));
    await vi.waitFor(() => expect(success).toHaveBeenCalled());
    expect(screen.queryByRole('button', { name: 'Open Audit' })).toBeNull();
  });
});
