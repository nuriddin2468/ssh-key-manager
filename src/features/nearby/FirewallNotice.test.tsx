import { QueryClientProvider } from '@tanstack/react-query';
import { act, render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { FirewallNotice } from './FirewallNotice';
import { nearbyKeys } from './queries';

const api = vi.hoisted(() => ({ nearbyFirewall: vi.fn() }));
vi.mock('@/api/commands', () => ({ api }));
vi.mock('@/lib/platform', async (original) => ({
  ...(await original<object>()),
  platform: 'linux',
}));
const clipboard = vi.hoisted(() => ({ copyText: vi.fn(() => Promise.resolve()) }));
vi.mock('@/lib/clipboard', () => clipboard);

const COMMAND = "sudo ufw allow 28340:28359/tcp comment 'SSH Key Manager'";

function show(hideable: boolean) {
  return render(
    <QueryClientProvider client={queryClient}>
      <TooltipProvider>
        <FirewallNotice hideable={hideable} />
      </TooltipProvider>
    </QueryClientProvider>,
  );
}

describe('FirewallNotice', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    queryClient.clear();
    localStorage.clear();
    api.nearbyFirewall.mockResolvedValue({ command: COMMAND });
  });

  it('gives the command to copy, and goes once a rule lets the devices in', async () => {
    show(false);
    expect(await screen.findByText(COMMAND)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Hide' })).not.toBeInTheDocument();
    await userEvent.click(screen.getByRole('button', { name: 'Copy command' }));
    expect(clipboard.copyText).toHaveBeenCalledWith(COMMAND);

    api.nearbyFirewall.mockResolvedValue(null);
    await act(() => queryClient.invalidateQueries({ queryKey: nearbyKeys.firewall }));
    await waitFor(() => expect(screen.queryByText(COMMAND)).not.toBeInTheDocument());
  });

  it('stays hidden on the page, but still shows where a phone is added', async () => {
    const page = show(true);
    await userEvent.click(await screen.findByRole('button', { name: 'Hide' }));
    expect(screen.queryByText(COMMAND)).not.toBeInTheDocument();
    page.unmount();

    show(true).unmount();
    expect(screen.queryByText(COMMAND)).not.toBeInTheDocument();
    show(false);
    expect(await screen.findByText(COMMAND)).toBeInTheDocument();
  });

  it('shows nothing without a firewall in the way', async () => {
    api.nearbyFirewall.mockResolvedValue(null);
    const { container } = show(false);
    await waitFor(() => expect(api.nearbyFirewall).toHaveBeenCalled());
    expect(container).toBeEmptyDOMElement();
  });
});
