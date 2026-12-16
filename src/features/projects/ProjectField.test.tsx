import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';
import { type Route, RouterProvider } from '@/app/router';
import type { HostEntry } from '@/bindings/HostEntry';
import type { Project } from '@/bindings/Project';
import { Dialog } from '@/components/ui/Dialog';
import { TooltipProvider } from '@/components/ui/Tooltip';
import { stubPointer } from '@/features/envs/testing';
import { AddHostDialog } from '@/features/hosts/AddHostDialog';
import { EMPTY_FORM } from '@/features/hosts/model';
import { GenerateKeyDialog } from '@/features/keys/GenerateKeyDialog';
import { EntryEditor } from '@/features/passwords/EntryEditor';
import { PERSONAL, startingProject } from './ProjectField';

// Every command answers `undefined` unless a test says otherwise.
const api = vi.hoisted(() => {
  const fns: Record<string, ReturnType<typeof vi.fn>> = {};
  return new Proxy(fns, {
    get: (target, name: string) => {
      target[name] ??= vi.fn().mockResolvedValue(undefined);
      return target[name];
    },
  }) as Record<
    | 'vaultStatus'
    | 'projectsList'
    | 'environment'
    | 'listKeys'
    | 'config'
    | 'agent'
    | 'projectsSetMembers'
    | 'saveHost'
    | 'vaultAdd'
    | 'generateKey',
    ReturnType<typeof vi.fn>
  >;
});
vi.mock('@/api/commands', () => ({ api }));
const dialogs = vi.hoisted(() => ({ unlockVault: vi.fn() }));
vi.mock('@/app/dialogs', () => ({ useDialogs: () => dialogs }));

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
const SHOP = project('p1', 'Shop', { hosts: ['prod-api'] });
const LAB = project('p2', 'Lab');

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

function answer(projects: Project[] = [LAB, SHOP]) {
  api.vaultStatus.mockResolvedValue({ state: 'unlocked', files: { exists: true } });
  api.projectsList.mockResolvedValue(projects);
  api.environment.mockResolvedValue({ paths: { home: '/home/me' }, defaultComment: 'me@mac' });
  api.listKeys.mockResolvedValue({
    keys: [
      {
        id: 'k1',
        name: 'id_shop',
        fingerprint: 'SHA256:shop',
        privatePath: '/home/me/.ssh/id_shop',
        publicPath: '/home/me/.ssh/id_shop.pub',
        algorithm: 'ed25519',
        keyType: 'ssh-ed25519',
        bits: null,
        comment: '',
        usedBy: [],
      },
    ],
  });
  api.config.mockResolvedValue({
    view: { hosts: [host(1, 'prod-api'), host(2, 'bastion')], includes: [], revision: 'r1' },
    usage: [],
  });
  api.agent.mockResolvedValue({ status: { available: false } });
  api.projectsSetMembers.mockResolvedValue([]);
}

function show(children: ReactNode, route: Route = { page: 'projects' }) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <RouterProvider initial={route}>
        <TooltipProvider>
          <Dialog open>{children}</Dialog>
        </TooltipProvider>
      </RouterProvider>
    </QueryClientProvider>,
  );
}

const field = () => screen.findByRole('combobox', { name: 'Project' });

beforeAll(stubPointer);
afterEach(() => vi.clearAllMocks());

describe('where a new thing starts', () => {
  const projects = [SHOP];
  it('is the project the user is in, else Personal', () => {
    expect(startingProject({ page: 'project', id: 'p1' }, projects)).toBe('p1');
    expect(startingProject({ page: 'hosts', back: 'p1' }, projects)).toBe('p1');
    expect(startingProject({ page: 'hosts', back: 'personal' }, projects)).toBe(PERSONAL);
    expect(startingProject({ page: 'hosts' }, projects)).toBe(PERSONAL);
    // A project that's gone, and none at all.
    expect(startingProject({ page: 'project', id: 'gone' }, projects)).toBe(PERSONAL);
    expect(startingProject(undefined, projects)).toBe(PERSONAL);
    // A dialog opened for a project starts there.
    expect(startingProject({ page: 'hosts' }, projects, 'p1')).toBe('p1');
  });
});

describe('Add server', () => {
  it('starts in the project the user came from, and says what goes in with the server', async () => {
    answer();
    // Saved, the server is in the config the join reads.
    api.saveHost.mockImplementation(async () => {
      api.config.mockResolvedValue({
        view: {
          hosts: [host(1, 'prod-api'), host(2, 'bastion'), host(3, 'shop-web')],
          includes: [],
          revision: 'r2',
        },
        usage: [],
      });
      return { id: 3 };
    });
    show(
      <AddHostDialog
        onDone={() => undefined}
        initial={{
          ...EMPTY_FORM,
          patterns: 'shop-web',
          method: 'key',
          identityFile: '~/.ssh/id_shop',
          proxyJump: 'bastion',
        }}
      />,
      { page: 'hosts', back: 'p1' },
    );
    expect(await field()).toHaveTextContent('Shop');
    expect(
      await screen.findByText(
        'Key id_shop and jump server bastion are added to Shop too: this server needs them to connect.',
      ),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Add server' }));
    await vi.waitFor(() => expect(api.projectsSetMembers).toHaveBeenCalled());
    expect(api.projectsSetMembers).toHaveBeenCalledWith([
      { project: 'p1', member: { type: 'host', alias: 'shop-web' }, included: true },
      { project: 'p1', member: { type: 'key', fingerprint: 'SHA256:shop' }, included: true },
      { project: 'p1', member: { type: 'host', alias: 'bastion' }, included: true },
    ]);
  });

  it('joins nothing in Personal, and has no field without projects', async () => {
    answer([]);
    api.saveHost.mockResolvedValue({ id: 3 });
    show(<AddHostDialog onDone={() => undefined} initial={{ ...EMPTY_FORM, patterns: 'x' }} />);
    await screen.findByRole('button', { name: 'Add server' });
    expect(screen.queryByRole('combobox', { name: 'Project' })).toBeNull();
    // Saving waits for the config to be read.
    await vi.waitFor(() => {
      fireEvent.click(screen.getByRole('button', { name: 'Add server' }));
      expect(api.saveHost).toHaveBeenCalled();
    });
    expect(api.projectsSetMembers).not.toHaveBeenCalled();
  });
});

describe('New entry', () => {
  it('puts a new login into the project chosen, in the same call', async () => {
    answer();
    api.vaultAdd.mockResolvedValue({ id: 'e9', title: 'Shop admin' });
    const onDone = vi.fn();
    show(<EntryEditor entry={null} project="p1" onDone={onDone} />);
    expect(await field()).toHaveTextContent('Shop');
    fireEvent.change(screen.getByRole('textbox', { name: 'Title' }), {
      target: { value: 'Shop admin' },
    });
    fireEvent.click(screen.getByRole('button', { name: 'Add entry' }));
    await vi.waitFor(() => expect(onDone).toHaveBeenCalledWith('e9', 'p1'));
    expect(api.vaultAdd).toHaveBeenCalledWith(expect.objectContaining({ kind: 'login' }), 'p1');
  });

  it('puts a server’s password where its server is, with no project of its own', async () => {
    answer();
    api.vaultAdd.mockResolvedValue({ id: 'e9', title: 'prod-api' });
    show(<EntryEditor entry={null} project="p1" onDone={() => undefined} />);
    await field();
    fireEvent.click(screen.getByRole('radio', { name: /SSH server/ }));
    expect(screen.queryByRole('combobox', { name: 'Project' })).toBeNull();
    expect(screen.getByText('Same as its server’s.')).toBeInTheDocument();
  });
});

describe('Generate key', () => {
  it('won’t add a server under a name another one has', async () => {
    answer();
    show(<GenerateKeyDialog onDone={() => undefined} />);
    fireEvent.click(await screen.findByRole('switch', { name: /Add a server/ }));
    fireEvent.change(screen.getByRole('textbox', { name: 'Name' }), {
      target: { value: 'prod-api' },
    });
    expect(await screen.findByText(/prod-api/, { selector: '[id$="-error"], p' })).toBeTruthy();
    expect(screen.getByRole('button', { name: 'Generate key' })).toBeDisabled();
  });

  it('puts the key and its new server into the project in one change', async () => {
    answer();
    const nas = {
      id: 'k9',
      name: 'id_nas',
      fingerprint: 'SHA256:nas',
      privatePath: '/home/me/.ssh/id_nas',
    };
    // Made, the key and its server are in the lists the join reads.
    api.generateKey.mockImplementation(async () => {
      api.listKeys.mockResolvedValue({ keys: [nas] });
      api.config.mockResolvedValue({
        view: { hosts: [host(1, 'prod-api'), host(4, 'nas-backup')], includes: [], revision: 'r2' },
        usage: [],
      });
      return nas;
    });
    const onCreated = vi.fn();
    show(<GenerateKeyDialog onDone={() => undefined} onCreated={onCreated} />, {
      page: 'project',
      id: 'p1',
    });
    expect(await field()).toHaveTextContent('Shop');
    fireEvent.click(await screen.findByRole('switch', { name: /Add a server/ }));
    fireEvent.change(screen.getByRole('textbox', { name: 'Name' }), {
      target: { value: 'nas-backup' },
    });
    expect(
      await screen.findByText('The key and server nas-backup are both added to this project.'),
    ).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Generate key' }));
    await vi.waitFor(() => expect(api.projectsSetMembers).toHaveBeenCalled());
    expect(api.projectsSetMembers).toHaveBeenCalledWith([
      { project: 'p1', member: { type: 'key', fingerprint: 'SHA256:nas' }, included: true },
      { project: 'p1', member: { type: 'host', alias: 'nas-backup' }, included: true },
    ]);
    expect(onCreated).toHaveBeenCalledWith(
      expect.objectContaining({ id: 'k9' }),
      'nas-backup',
      'p1',
    );
  });

  it('has no Project field for a key made for a server that exists', async () => {
    answer();
    show(<GenerateKeyDialog onDone={() => undefined} forServer />);
    await screen.findByRole('button', { name: 'Generate key' });
    expect(screen.queryByRole('switch', { name: /Add a server/ })).toBeNull();
    expect(screen.queryByRole('combobox', { name: 'Project' })).toBeNull();
  });
});
