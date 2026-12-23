import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeAll, describe, expect, it, vi } from 'vitest';
import { RouterProvider } from '@/app/router';
import type { BrowserStatus } from '@/bindings/BrowserStatus';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { stubPointer } from '@/features/envs/testing';
import { BrowserAutofillSection } from './BrowserAutofillSection';

const api = vi.hoisted(() => ({
  browserStatus: vi.fn(),
  browserSetAskBeforeFill: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
const toast = vi.hoisted(() => ({ error: vi.fn(), success: vi.fn() }));
vi.mock('sonner', async (original) => ({ ...(await original<object>()), toast }));
vi.mock('@/app/dialogs', () => ({ useDialogs: () => ({ unlockVault: vi.fn() }) }));

function status(extra: Partial<BrowserStatus> = {}): BrowserStatus {
  return {
    enabled: true,
    listening: true,
    problem: null,
    browsers: [{ name: 'Firefox', registered: false }],
    paired: [],
    askBeforeFill: 'eachLogin',
    pairing: null,
    ...extra,
  };
}

function show(value: BrowserStatus) {
  api.browserStatus.mockResolvedValue(value);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <TooltipProvider>
        <RouterProvider>
          <BrowserAutofillSection />
        </RouterProvider>
      </TooltipProvider>
    </QueryClientProvider>,
  );
}

beforeAll(stubPointer);

describe('browser autofill settings', () => {
  it('offers to set up a browser that is not', async () => {
    show(status());
    expect(await screen.findByText('Firefox · not set up')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Set up again' })).toBeInTheDocument();
  });

  it('explains why a copy in a temporary folder is not set up', async () => {
    show(status({ temporaryLocation: '/tmp/.mount_SSH KeAbC123/usr/bin/sshkm-app' }));
    expect(
      await screen.findByText(/running from a temporary folder \(\/tmp\/\.mount_SSH KeAbC123/),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Set up again' })).not.toBeInTheDocument();
  });

  it('asks to move a copy on a disk image to Applications', async () => {
    show(
      status({
        mountedLocation: '/Volumes/SSH Key Manager/SSH Key Manager.app/Contents/MacOS/sshkm-app',
      }),
    );
    expect(
      await screen.findByText(
        /disk image.*\(\/Volumes\/SSH Key Manager\/.*Move the app to the Applications folder/,
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Set up again' })).not.toBeInTheDocument();
  });

  it('shows how often the app asks before a fill, and what that means', async () => {
    show(status());
    const select = await screen.findByRole('combobox', { name: 'Ask before filling' });
    expect(select).toHaveTextContent('Each new login and site');
    expect(select).toHaveAccessibleDescription(
      /Asks once per login and site, for the password and 2FA code together/,
    );
  });

  it('asks the app to change it; the app confirms asking less itself', async () => {
    api.browserSetAskBeforeFill.mockResolvedValue(status({ askBeforeFill: 'never' }));
    show(status());
    fireEvent.keyDown(await screen.findByRole('combobox', { name: 'Ask before filling' }), {
      key: 'ArrowDown',
    });
    fireEvent.click(await screen.findByRole('option', { name: 'Never' }));
    await waitFor(() => expect(api.browserSetAskBeforeFill).toHaveBeenCalledWith('never'));
  });

  it('says nothing when the user says no in the system dialog, and shows the saved level', async () => {
    let decline: (error: unknown) => void = () => {};
    api.browserSetAskBeforeFill.mockReset();
    api.browserSetAskBeforeFill.mockReturnValue(
      new Promise((_, reject) => {
        decline = reject;
      }),
    );
    show(status());
    const select = await screen.findByRole('combobox', { name: 'Ask before filling' });
    fireEvent.keyDown(select, { key: 'ArrowDown' });
    fireEvent.click(await screen.findByRole('option', { name: 'Never' }));
    // While the app asks, the pick shows and the field says it is busy.
    await waitFor(() => expect(select).toHaveAttribute('aria-busy', 'true'));
    expect(select).toHaveTextContent('Never');
    // Another pick meanwhile asks nothing more.
    fireEvent.keyDown(select, { key: 'ArrowDown' });
    fireEvent.click(await screen.findByRole('option', { name: 'Once after each unlock' }));
    expect(api.browserSetAskBeforeFill).toHaveBeenCalledTimes(1);

    // The command fails as a declined confirmation does.
    decline({ code: 'cancelled', message: 'not approved' });
    await waitFor(() => expect(select).toHaveTextContent('Each new login and site'));
    expect(select).not.toHaveAttribute('aria-busy');
    expect(select).toHaveAccessibleDescription(
      /Asks once per login and site, for the password and 2FA code together/,
    );
    expect(toast.error).not.toHaveBeenCalled();
  });

  it('hides it while the vault is locked', async () => {
    show(status({ paired: null, askBeforeFill: null }));
    expect(
      await screen.findByText(
        'Unlock the vault to see connected browsers and choose how often to ask before filling.',
      ),
    ).toBeInTheDocument();
    expect(screen.queryByRole('combobox', { name: 'Ask before filling' })).not.toBeInTheDocument();
  });
});
