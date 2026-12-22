import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { describe, expect, it, vi } from 'vitest';
import { newTab, type Tab } from './model';
import { KeyChangedBanner } from './SessionView';

function show(keyWarning: Tab['keyWarning']) {
  const onCompare = vi.fn();
  const onDismiss = vi.fn();
  const tab: Tab = { ...newTab('zsh', { shell: null }), keyWarning };
  const { container } = render(
    <KeyChangedBanner tab={tab} onCompare={onCompare} onDismiss={onDismiss} />,
  );
  return { container, onCompare, onDismiss };
}

describe('KeyChangedBanner', () => {
  it('shows nothing until a server’s key changed', () => {
    expect(show(null).container).toBeEmptyDOMElement();
  });

  it('names the server, and its port when it isn’t 22', () => {
    show({ host: '192.168.81.125', port: null, fingerprint: null });
    show({ host: '10.0.0.5', port: 2222, fingerprint: 'SHA256:Wcoo7' });
    const [plain, onPort] = screen.getAllByRole('status');
    expect(plain).toHaveTextContent('192.168.81.125’s key has changed, so ssh didn’t connect.');
    expect(onPort).toHaveTextContent('[10.0.0.5]:2222’s key has changed, so ssh didn’t connect.');
  });

  it('offers to compare the key, or to hide', async () => {
    const { onCompare, onDismiss } = show({ host: 'web', port: null, fingerprint: null });
    await userEvent.click(screen.getByRole('button', { name: 'Compare in Server keys' }));
    expect(onCompare).toHaveBeenCalledOnce();
    expect(onDismiss).not.toHaveBeenCalled();
    await userEvent.click(screen.getByRole('button', { name: 'Hide' }));
    expect(onDismiss).toHaveBeenCalledOnce();
  });
});
