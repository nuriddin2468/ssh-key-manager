import { QueryClientProvider } from '@tanstack/react-query';
import { act, renderHook } from '@testing-library/react';
import type { ReactNode } from 'react';
import { toast } from 'sonner';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { queryClient } from '@/api/queries';
import type { HostEntry } from '@/bindings/HostEntry';
import type { KeyView } from '@/bindings/KeyView';
import type { Project } from '@/bindings/Project';
import { joiningInto, useFollowLinks, useJoinMade, useReplaceKey, useSetMember } from './actions';

const api = vi.hoisted(() => ({
  projectsSetMembers: vi.fn(),
  projectsList: vi.fn(),
  vaultStatus: vi.fn(),
  config: vi.fn(),
  listKeys: vi.fn(),
  environment: vi.fn(),
}));
vi.mock('@/api/commands', () => ({ api }));
const dialogs = vi.hoisted(() => ({ unlockVault: vi.fn() }));
vi.mock('@/app/dialogs', () => ({ useDialogs: () => dialogs }));
vi.mock('sonner', () => ({ toast: { success: vi.fn(), info: vi.fn(), error: vi.fn() } }));

const project = (id: string, name: string, more: Partial<Project> = {}): Project => ({
  id,
  name,
  color: 'teal',
  folders: [],
  hosts: [],
  keys: [],
  environments: [],
  logins: [],
  hostsFile: [],
  parts: [],
  modified: '',
  ...more,
});
const shop = project('p1', 'Shop', { hosts: ['prod-api'] });
const lab = project('p2', 'Lab', { hosts: ['prod-api'], keys: ['SHA256:old'] });

const host = (id: number, alias: string, more: Partial<HostEntry> = {}): HostEntry => ({
  id,
  kind: 'host',
  patterns: [alias],
  criteria: null,
  options: [],
  hostName: null,
  user: null,
  port: null,
  identityFiles: [],
  proxyJump: null,
  isWildcard: false,
  lineStart: 0,
  lineEnd: 0,
  ...more,
});
const key = (name: string, fingerprint: string): KeyView =>
  ({ id: name, name, fingerprint, privatePath: `/home/me/.ssh/${name}` }) as KeyView;

const wrapper = ({ children }: { children: ReactNode }) => (
  <QueryClientProvider client={queryClient}>{children}</QueryClientProvider>
);

/** The library the hooks read: two projects, a server with a key and a jump server. */
function answer() {
  api.vaultStatus.mockResolvedValue({ state: 'unlocked', files: { exists: true } });
  api.projectsList.mockResolvedValue([lab, shop]);
  api.environment.mockResolvedValue({ paths: { home: '/home/me' } });
  api.listKeys.mockResolvedValue({
    keys: [key('id_shop', 'SHA256:shop'), key('id_jump', 'SHA256:jump')],
  });
  api.config.mockResolvedValue({
    view: {
      hosts: [
        host(1, 'prod-api', { identityFiles: ['~/.ssh/id_shop'], proxyJump: 'deploy@bastion:22' }),
        host(2, 'bastion', { identityFiles: ['~/.ssh/id_jump'] }),
      ],
      includes: [],
      revision: 'r1',
    },
    usage: [],
  });
}

/** Renders `hook` once the projects, config and keys it reads are loaded. */
async function ready<T>(hook: () => T) {
  answer();
  const rendered = renderHook(hook, { wrapper });
  await vi.waitFor(() => {
    const active = queryClient.getQueryCache().findAll({ type: 'active' });
    expect(active.every((q) => q.state.status === 'success')).toBe(true);
  });
  await new Promise((done) => setTimeout(done, 10));
  rendered.rerender();
  return rendered;
}

afterEach(() => {
  vi.clearAllMocks();
  queryClient.clear();
});

describe('what a dialog made, joining the project chosen for it', () => {
  it('joins with what it needs, as one change', async () => {
    api.projectsSetMembers.mockResolvedValue([]);
    const { result } = await ready(() => useJoinMade());
    act(() =>
      result.current.mutate(
        joiningInto(
          shop,
          [
            { type: 'key', fingerprint: 'SHA256:shop' },
            { type: 'host', alias: 'prod-api' },
          ],
          'id_shop',
        ),
      ),
    );
    await vi.waitFor(() => expect(api.projectsSetMembers).toHaveBeenCalledTimes(1));
    // Shop holds prod-api already: only the key changes.
    expect(api.projectsSetMembers).toHaveBeenCalledWith([
      { project: 'p1', member: { type: 'key', fingerprint: 'SHA256:shop' }, included: true },
    ]);
  });

  it('asks to unlock when the vault locked meanwhile, then joins', async () => {
    api.projectsSetMembers
      .mockRejectedValueOnce({ code: 'vault_locked', message: 'locked' })
      .mockResolvedValue([]);
    dialogs.unlockVault.mockImplementation(({ onUnlocked }) => onUnlocked());
    const { result } = await ready(() => useJoinMade());
    act(() =>
      result.current.mutate(joiningInto(shop, [{ type: 'host', alias: 'bastion' }], 'bastion')),
    );
    await vi.waitFor(() => expect(api.projectsSetMembers).toHaveBeenCalledTimes(2));
    expect(dialogs.unlockVault).toHaveBeenCalledWith(
      expect.objectContaining({
        description: 'bastion is saved. Unlock the vault to add it to Shop.',
      }),
    );
  });
});

describe('a server added to a project', () => {
  it('takes its key and jump server along, and the toast can undo all of it', async () => {
    const empty = project('p3', 'Home');
    const made = [
      { project: 'p3', member: { type: 'host', alias: 'prod-api' }, included: true },
      { project: 'p3', member: { type: 'key', fingerprint: 'SHA256:shop' }, included: true },
      { project: 'p3', member: { type: 'host', alias: 'bastion' }, included: true },
      { project: 'p3', member: { type: 'key', fingerprint: 'SHA256:jump' }, included: true },
    ];
    api.projectsSetMembers.mockResolvedValue(made);
    const { result } = await ready(() => useSetMember());
    act(() =>
      result.current.mutate({
        project: empty,
        member: { type: 'host', alias: 'prod-api' },
        included: true,
      }),
    );
    await vi.waitFor(() => expect(toast.success).toHaveBeenCalled());
    expect(api.projectsSetMembers).toHaveBeenCalledWith(made);
    const [title, options] = vi.mocked(toast.success).mock.calls[0] ?? [];
    expect(title).toBe('Added to Home');
    expect(options?.description).toBe(
      'Key id_shop, jump server bastion, and key id_jump were added too: prod-api needs them to connect.',
    );
    api.projectsSetMembers.mockResolvedValue([]);
    const action = options?.action as unknown as { onClick: () => void };
    action.onClick();
    expect(api.projectsSetMembers).toHaveBeenLastCalledWith(
      [...made].reverse().map((change) => ({ ...change, included: false })),
    );
  });

  it('takes nothing along when it comes out', async () => {
    const change = { project: 'p1', member: { type: 'host', alias: 'prod-api' }, included: false };
    api.projectsSetMembers.mockResolvedValue([change]);
    const { result } = await ready(() => useSetMember());
    act(() =>
      result.current.mutate({
        project: shop,
        member: { type: 'host', alias: 'prod-api' },
        included: false,
      }),
    );
    await vi.waitFor(() => expect(toast.success).toHaveBeenCalled());
    expect(api.projectsSetMembers).toHaveBeenCalledWith([change]);
    expect(vi.mocked(toast.success).mock.calls[0]?.[1]?.description).toBeUndefined();
  });
});

describe('a server’s links changed', () => {
  const needs = [{ member: { type: 'key' as const, fingerprint: 'SHA256:new' }, name: 'id_new' }];

  it('puts its new key into every project that has the server, with an Undo', async () => {
    const made = [
      { project: 'p2', member: needs[0]?.member, included: true },
      { project: 'p1', member: needs[0]?.member, included: true },
    ];
    api.projectsSetMembers.mockResolvedValue(made);
    const { result } = await ready(() => useFollowLinks());
    act(() => result.current.mutate({ servers: ['prod-api'], aliases: ['prod-api'], needs }));
    await vi.waitFor(() => expect(toast.success).toHaveBeenCalled());
    expect(api.projectsSetMembers).toHaveBeenCalledWith(made);
    const [title, options] = vi.mocked(toast.success).mock.calls[0] ?? [];
    expect(title).toBe('Key id_new added to Lab and Shop');
    expect(options?.description).toBe('Needed to connect to prod-api.');
  });

  it('changes nothing for a server in no project', async () => {
    const { result } = await ready(() => useFollowLinks());
    act(() => result.current.mutate({ servers: ['other'], aliases: ['other'], needs }));
    await new Promise((done) => setTimeout(done, 20));
    expect(api.projectsSetMembers).not.toHaveBeenCalled();
    expect(toast.success).not.toHaveBeenCalled();
  });

  it('offers to unlock a locked vault in its toast, and adds what the server needs then', async () => {
    // prod-api signs in with id_shop (the config's): still needed at Unlock.
    const shopKey = [
      { member: { type: 'key' as const, fingerprint: 'SHA256:shop' }, name: 'id_shop' },
    ];
    api.projectsSetMembers
      .mockRejectedValueOnce({ code: 'vault_locked', message: 'locked' })
      .mockResolvedValue([]);
    dialogs.unlockVault.mockImplementation(({ onUnlocked }) => onUnlocked());
    const { result } = await ready(() => useFollowLinks());
    act(() =>
      result.current.mutate({ servers: ['prod-api'], aliases: ['prod-api'], needs: shopKey }),
    );
    await vi.waitFor(() => expect(toast.info).toHaveBeenCalled());
    const [title, options] = vi.mocked(toast.info).mock.calls[0] ?? [];
    expect(title).toBe('Key id_shop isn’t in Lab and Shop yet');
    expect(options?.description).toBe('Unlock the vault to add it: prod-api needs it to connect.');
    expect(dialogs.unlockVault).not.toHaveBeenCalled();
    (options as unknown as { action: { onClick: () => void } }).action.onClick();
    await vi.waitFor(() => expect(api.projectsSetMembers).toHaveBeenCalledTimes(2));
    expect(api.projectsSetMembers).toHaveBeenLastCalledWith([
      { project: 'p2', member: shopKey[0]?.member, included: true },
      { project: 'p1', member: shopKey[0]?.member, included: true },
    ]);
  });

  it('adds nothing at Unlock that the server no longer needs', async () => {
    api.projectsSetMembers.mockRejectedValueOnce({ code: 'vault_locked', message: 'locked' });
    dialogs.unlockVault.mockImplementation(({ onUnlocked }) => onUnlocked());
    const { result } = await ready(() => useFollowLinks());
    // id_new was its key a moment ago; the config says id_shop now.
    act(() => result.current.mutate({ servers: ['prod-api'], aliases: ['prod-api'], needs }));
    await vi.waitFor(() => expect(toast.info).toHaveBeenCalled());
    const [, options] = vi.mocked(toast.info).mock.calls[0] ?? [];
    (options as unknown as { action: { onClick: () => void } }).action.onClick();
    await new Promise((done) => setTimeout(done, 50));
    expect(api.projectsSetMembers).toHaveBeenCalledTimes(1);
  });
});

describe('a locked vault’s follow, Unlock chosen after its dialog closed', () => {
  it('adds what the server needs by then, found by any of its names', async () => {
    const k3 = { member: { type: 'key' as const, fingerprint: 'SHA256:k3' }, name: 'id_k3' };
    api.projectsSetMembers
      .mockRejectedValueOnce({ code: 'vault_locked', message: 'locked' })
      .mockResolvedValue([]);
    dialogs.unlockVault.mockImplementation(({ onUnlocked }) => onUnlocked());
    const { result, unmount } = await ready(() => useFollowLinks());
    act(() =>
      result.current.mutate({
        servers: ['prod-api'],
        aliases: ['prod-api', 'prod'],
        needs: [k3],
      }),
    );
    await vi.waitFor(() => expect(toast.info).toHaveBeenCalled());
    // The dialog that asked is gone; meanwhile prod-api is renamed prod and
    // signs in with id_k3.
    unmount();
    api.listKeys.mockResolvedValue({ keys: [key('id_k3', 'SHA256:k3')] });
    api.config.mockResolvedValue({
      view: {
        hosts: [host(1, 'prod', { identityFiles: ['~/.ssh/id_k3'] })],
        includes: [],
        revision: 'r2',
      },
      usage: [],
    });
    api.projectsList.mockResolvedValue([
      { ...lab, hosts: ['prod'] },
      { ...shop, hosts: ['prod'] },
    ]);
    queryClient.invalidateQueries();
    const [, options] = vi.mocked(toast.info).mock.calls[0] ?? [];
    (options as unknown as { action: { onClick: () => void } }).action.onClick();
    await vi.waitFor(() => expect(api.projectsSetMembers).toHaveBeenCalledTimes(2));
    expect(api.projectsSetMembers).toHaveBeenLastCalledWith([
      { project: 'p2', member: k3.member, included: true },
      { project: 'p1', member: k3.member, included: true },
    ]);
  });
});

describe('a join that fails', () => {
  it('says the project was deleted, without Try again', async () => {
    api.projectsSetMembers.mockRejectedValue({ code: 'not_found', message: 'project p1' });
    const { result } = await ready(() => useJoinMade());
    act(() =>
      result.current.mutate(joiningInto(shop, [{ type: 'host', alias: 'bastion' }], 'bastion')),
    );
    await vi.waitFor(() => expect(toast.error).toHaveBeenCalled());
    const [title, options] = vi.mocked(toast.error).mock.calls[0] ?? [];
    expect(title).toBe('bastion is saved, but wasn’t added to Shop');
    expect(options?.description).toBe('The project was deleted in the meantime.');
    expect(options?.action).toBeUndefined();
  });

  it('leaves out a server no longer there, and says a project deleted meanwhile', async () => {
    api.projectsSetMembers.mockResolvedValue([]);
    const { result } = await ready(() => useJoinMade());
    api.projectsList.mockResolvedValue([lab]);
    act(() =>
      result.current.mutate({
        changes: [
          { project: 'p1', member: { type: 'host', alias: 'bastion' }, included: true },
          { project: 'p2', member: { type: 'host', alias: 'bastion' }, included: true },
          { project: 'p2', member: { type: 'host', alias: 'gone' }, included: true },
        ],
        name: 'bastion',
        projects: [
          { id: 'p1', name: 'Shop' },
          { id: 'p2', name: 'Lab' },
        ],
      }),
    );
    await vi.waitFor(() => expect(api.projectsSetMembers).toHaveBeenCalled());
    expect(api.projectsSetMembers).toHaveBeenCalledWith([
      { project: 'p2', member: { type: 'host', alias: 'bastion' }, included: true },
    ]);
    // Shop, deleted while bastion was being made: said, without Try again.
    await vi.waitFor(() => expect(toast.error).toHaveBeenCalled());
    const [title, options] = vi.mocked(toast.error).mock.calls[0] ?? [];
    expect(title).toBe('bastion is saved, but wasn’t added to Shop');
    expect(options?.description).toBe('The project was deleted in the meantime.');
    expect(options?.action).toBeUndefined();
  });

  it('says a full project, or one of several, without Try again', async () => {
    api.projectsSetMembers.mockRejectedValue({
      code: 'invalid_input',
      message: 'the project is too large',
    });
    const { result } = await ready(() => useJoinMade());
    act(() =>
      result.current.mutate({
        changes: [
          { project: 'p2', member: { type: 'hostsFile', name: 'api.test' }, included: true },
        ],
        name: 'api.test',
        projects: [
          { id: 'p1', name: 'Shop' },
          { id: 'p2', name: 'Lab' },
        ],
      }),
    );
    await vi.waitFor(() => expect(toast.error).toHaveBeenCalled());
    const [, options] = vi.mocked(toast.error).mock.calls[0] ?? [];
    expect(options?.description).toBe(
      'One of these projects is full: a project holds up to 1,000 of each kind.',
    );
    expect(options?.action).toBeUndefined();
  });

  it('offers Try again for another failure, which tries again', async () => {
    api.projectsSetMembers
      .mockRejectedValueOnce({ code: 'io', message: 'disk' })
      .mockResolvedValue([]);
    const { result } = await ready(() => useJoinMade());
    act(() =>
      result.current.mutate(joiningInto(shop, [{ type: 'host', alias: 'bastion' }], 'bastion')),
    );
    await vi.waitFor(() => expect(toast.error).toHaveBeenCalled());
    const [, options] = vi.mocked(toast.error).mock.calls[0] ?? [];
    (options as unknown as { action: { onClick: () => void } }).action.onClick();
    await vi.waitFor(() => expect(api.projectsSetMembers).toHaveBeenCalledTimes(2));
  });
});

describe('Undo', () => {
  const made = [{ project: 'p3', member: { type: 'host', alias: 'web' }, included: true }];
  const undoOf = async () => {
    api.projectsSetMembers.mockResolvedValueOnce(made);
    const { result } = await ready(() => useSetMember());
    act(() =>
      result.current.mutate({
        project: { ...shop, id: 'p3', hosts: [] },
        member: { type: 'host', alias: 'web' },
        included: true,
      }),
    );
    await vi.waitFor(() => expect(toast.success).toHaveBeenCalled());
    const [, options] = vi.mocked(toast.success).mock.calls[0] ?? [];
    return (options as unknown as { action: { onClick: () => void } }).action.onClick;
  };

  it('with the vault locked since, asks to unlock and then undoes', async () => {
    const click = await undoOf();
    api.projectsSetMembers
      .mockRejectedValueOnce({ code: 'vault_locked', message: 'locked' })
      .mockResolvedValue([]);
    dialogs.unlockVault.mockImplementation(({ onUnlocked }) => onUnlocked());
    click();
    await vi.waitFor(() => expect(api.projectsSetMembers).toHaveBeenCalledTimes(3));
    expect(api.projectsSetMembers).toHaveBeenLastCalledWith([{ ...made[0], included: false }]);
  });

  it('says a failure', async () => {
    const click = await undoOf();
    api.projectsSetMembers.mockRejectedValueOnce({ code: 'io', message: 'disk' });
    click();
    await vi.waitFor(() => expect(toast.error).toHaveBeenCalled());
  });
});

describe('a rotated key', () => {
  it('takes the old key’s place in its projects once the old one is gone', async () => {
    const old = { type: 'key' as const, fingerprint: 'SHA256:old' };
    const next = { type: 'key' as const, fingerprint: 'SHA256:next' };
    api.projectsSetMembers.mockResolvedValue([
      { project: 'p2', member: next, included: true },
      { project: 'p2', member: old, included: false },
    ]);
    const { result } = await ready(() => useReplaceKey());
    act(() =>
      result.current.mutate({
        old: { fingerprint: 'SHA256:old', name: 'id_old' },
        next: { fingerprint: 'SHA256:next', name: 'id_next' },
        removeOld: true,
        announce: true,
      }),
    );
    await vi.waitFor(() => expect(toast.success).toHaveBeenCalled());
    expect(api.projectsSetMembers).toHaveBeenCalledWith([
      { project: 'p2', member: next, included: true },
      { project: 'p2', member: old, included: false },
    ]);
    expect(vi.mocked(toast.success).mock.calls[0]?.[0]).toBe(
      'Key id_next took id_old’s place in Lab.',
    );
  });
});
