import { fireEvent, screen } from '@testing-library/react';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { ALL, renderIn, SITE, stubPointer } from '@/features/envs/testing';
import { AddMembersDialog } from './AddMembersDialog';

const api = vi.hoisted(() => ({
  envsSetPart: vi.fn(),
  projectsSetMembers: vi.fn(),
  projectsSuggestions: vi.fn(),
  config: vi.fn(),
  listKeys: vi.fn(),
  environment: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
vi.mock('@/app/dialogs', () => ({ useDialogs: () => ({ unlockVault: vi.fn() }) }));
const toast = vi.hoisted(() => ({ success: vi.fn(), error: vi.fn(), info: vi.fn() }));
vi.mock('sonner', () => ({ toast }));

beforeAll(stubPointer);
afterEach(() => vi.clearAllMocks());

describe('adding Personal’s environments to a project of one part', () => {
  it('names its part first, then adds them', async () => {
    api.envsSetPart.mockResolvedValue(undefined);
    api.projectsSetMembers.mockImplementation(async (changes) => changes);
    const onDone = vi.fn();
    renderIn(
      <AddMembersDialog
        project={{ ...SITE, environments: ['e1', 'e2'] }}
        kind="environments"
        library={{ envs: ALL }}
        onDone={onDone}
      />,
    );
    fireEvent.click(screen.getByRole('checkbox', { name: /local/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Add 1 item' }));

    expect(screen.getByText('Site gets a second part')).toBeInTheDocument();
    fireEvent.change(screen.getByRole('textbox', { name: 'Part of its other environments' }), {
      target: { value: 'scripts' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Name it and continue' }));
    // The part it brings can't be the name.
    expect(screen.getByRole('alert')).toHaveTextContent('Use a name other than scripts.');

    fireEvent.change(screen.getByRole('textbox', { name: 'Part of its other environments' }), {
      target: { value: 'site' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Name it and continue' }));
    await vi.waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(api.envsSetPart).toHaveBeenCalledWith(['e1', 'e2', 'e9'], 'site');
    // One change for all of them.
    expect(api.projectsSetMembers).toHaveBeenCalledWith([
      { project: 'p-site', member: { type: 'environment', id: 'm1' }, included: true },
    ]);
  });
});

describe('adding servers to a project', () => {
  it('takes their keys along in the same change, and says so with Undo', async () => {
    api.environment.mockResolvedValue({ paths: { home: '/home/me' } });
    api.listKeys.mockResolvedValue({
      keys: [
        { id: 'k', name: 'id_web', fingerprint: 'SHA256:web', privatePath: '/home/me/.ssh/id_web' },
      ],
    });
    const web = {
      id: 1,
      kind: 'host',
      patterns: ['web'],
      criteria: null,
      options: [],
      hostName: null,
      user: null,
      port: null,
      identityFiles: ['~/.ssh/id_web'],
      proxyJump: null,
      isWildcard: false,
      lineStart: 0,
      lineEnd: 0,
    };
    api.config.mockResolvedValue({
      view: { hosts: [web], includes: [], revision: 'r' },
      usage: [],
    });
    api.projectsSetMembers.mockImplementation(async (changes) => changes);
    const onDone = vi.fn();
    renderIn(
      <AddMembersDialog
        project={{
          ...SITE,
          hosts: [],
          keys: [],
          logins: [],
          environments: [],
          folders: [],
          hostsFile: [],
        }}
        kind="hosts"
        library={{ hosts: [web as never] }}
        onDone={onDone}
      />,
    );
    await vi.waitFor(() => expect(api.listKeys).toHaveBeenCalled());
    await new Promise((resolve) => setTimeout(resolve, 50));
    fireEvent.click(screen.getByRole('checkbox', { name: /web/ }));
    fireEvent.click(screen.getByRole('button', { name: 'Add 1 item' }));
    await vi.waitFor(() => expect(onDone).toHaveBeenCalled());
    expect(api.projectsSetMembers).toHaveBeenCalledWith([
      { project: 'p-site', member: { type: 'host', alias: 'web' }, included: true },
      { project: 'p-site', member: { type: 'key', fingerprint: 'SHA256:web' }, included: true },
    ]);
    const [, options] = toast.success.mock.calls[0] ?? [];
    expect(options?.description).toBe('Key id_web was added too: web needs it to connect.');
  });
});
