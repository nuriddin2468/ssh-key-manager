// Projects for `pnpm dev` (see backend.ts): a few that tie the sample hosts,
// keys, environments, logins and folders together, as the real backend keeps
// them in the vault. While the mock vault is locked the list shows without
// logins and changes fail, as with the copy the backend keeps for then.
// Suggestions: a few Git folders, one of them for the existing Shop, and
// what a folder picked to look into finds.

import type { EntryDetail } from '@/bindings/EntryDetail';
import type { EntryInput } from '@/bindings/EntryInput';
import type { FolderPlace } from '@/bindings/FolderPlace';
import type { MemberChange } from '@/bindings/MemberChange';
import type { PartPlace } from '@/bindings/PartPlace';
import type { Project } from '@/bindings/Project';
import type { ProjectColor } from '@/bindings/ProjectColor';
import type { ProjectFolder } from '@/bindings/ProjectFolder';
import type { ProjectInput } from '@/bindings/ProjectInput';
import type { ProjectMember } from '@/bindings/ProjectMember';
import type { ProjectSuggestion } from '@/bindings/ProjectSuggestion';
import type { TerminalEvent } from '@/bindings/TerminalEvent';
import { holds } from '@/features/projects/model';
import {
  mockEnvOwner,
  mockEnvsInGroup,
  mockEnvVars,
  mockOwnedEnvs,
  mockProjectEnvs,
  onMockPartFolder,
  onMockPartMoved,
  type ProjectEnv,
  setMockEnvOwner,
  withMockRename,
} from './envs';
import { findShell, openLocalShell } from './terminal';
import {
  isMockEntry,
  isMockSiteLogin,
  isMockVaultUnlocked,
  mockEntryId,
  vaultHandlers,
} from './vault';

type Handler = (args: Record<string, unknown>) => unknown;

const fail = (code: string, message: string) => Promise.reject({ code, message });
const now = () => `${new Date().toISOString().slice(0, 19)}Z`;
const NAME_CHARS = /[\p{Cc};,:]/u;

/** Logins by entry title, resolved once the mock vault has its ids. */
interface MockProject extends Omit<Project, 'logins'> {
  /** Every folder it held, to let one taken out come back. */
  heldFolders: Set<string>;
  loginTitles: string[];
  logins: string[];
}

function project(
  id: string,
  name: string,
  color: ProjectColor,
  members: Partial<
    Pick<MockProject, 'folders' | 'hosts' | 'keys' | 'environments' | 'hostsFile' | 'parts'>
  >,
  loginTitles: string[],
): MockProject {
  return {
    id,
    name,
    color,
    folders: [],
    hosts: [],
    keys: [],
    environments: [],
    hostsFile: [],
    parts: [],
    ...members,
    loginTitles,
    logins: [],
    heldFolders: new Set(members.folders ?? []),
    modified: '2026-11-02T09:30:00Z',
  };
}

const projects: MockProject[] = [
  project(
    '0b6e1c52-6a3f-4c1e-9d55-1f2a3b4c5d01',
    'Shop',
    'blue',
    {
      folders: ['~/code/shop-api', '~/code/shop-web'],
      hosts: ['bastion', 'prod-api', 'staging-api'],
      keys: ['SHA256:Qm7Tz2LkP9wX4cVb1NrY8sHd3FgJ6aE0uKoBiWq5ZxR'],
      environments: ['shop-api', 'shop-web', 'shop-jobs'],
      // The second isn't in the sample hosts file: it shows as missing.
      hostsFile: ['staging-api.internal', 'shop-cdn.internal', 'shop.test'],
      // A monorepo: the API and the jobs in folders of their own, so a
      // terminal at its root asks which environment.
      parts: [
        { part: 'shop-api', folder: '~/code/shop-api', path: 'apps/api' },
        { part: 'shop-jobs', folder: '~/code/shop-api', path: 'apps/worker' },
        { part: 'shop-web', folder: '~/code/shop-web', path: '' },
      ],
    },
    ['AWS console', 'prod-api'],
  ),
  project(
    '0b6e1c52-6a3f-4c1e-9d55-1f2a3b4c5d02',
    'Marketing site',
    'violet',
    {
      folders: ['~/code/marketing-site'],
      hosts: ['github.com'],
      keys: ['SHA256:k3XbV9qL2mT8sRw4YzN1cJ6hD0fGpA5uE7oIiKjBnHw'],
      environments: ['marketing-site'],
    },
    ['GitHub'],
  ),
  project(
    '0b6e1c52-6a3f-4c1e-9d55-1f2a3b4c5d03',
    'Home lab',
    'amber',
    { hosts: ['legacy-nas', 'old-vpn'] },
    ['Router admin', 'legacy-nas'],
  ),
];
// `?projects=none` starts with no projects, as on the first run.
if (new URLSearchParams(window.location.search).get('projects') === 'none') projects.length = 0;
// The step from groups to projects: the environments in a group a project
// named are its own, by id (as `tidy_projects` does on unlock).
for (const p of projects) {
  for (const group of p.environments) {
    for (const id of mockEnvsInGroup(group)) setMockEnvOwner(id, p.id);
  }
  p.environments = [];
}

/** A project's name, for labels of its environments. */
export const mockProjectName = (id: string): string | undefined =>
  projects.find((p) => p.id === id)?.name;

/** Resolves the sample logins' ids the first time the list is read. */
function resolveLogins() {
  for (const p of projects) {
    if (p.loginTitles.length === 0) continue;
    const ids = p.loginTitles.map(mockEntryId).filter((id): id is string => Boolean(id));
    if (ids.length > 0) {
      p.logins = [...new Set([...p.logins, ...ids])];
      p.loginTitles = [];
    }
  }
}

/** Folders the preview pretends aren't on this computer. */
const MISSING_FOLDERS = new Set(['~/code/shop-web']);

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const parentOf = (path: string) => (path.includes('/') ? path.slice(0, path.lastIndexOf('/')) : '');
const below = (path: string, under: string) =>
  path !== '' && (under === '' || path.startsWith(`${under}/`));
const missingHere = (place: ProjectFolder) =>
  MISSING_FOLDERS.has(place.folder) || place.path.split('/').includes('gone');

/**
 * Where the project's parts work, as `places` does: the folder set, else
 * where a local stage's first file is, else the project's first folder.
 * While locked, only the folders set, without environments.
 */
function mockPlaces(p: MockProject, unlocked: boolean): FolderPlace[] {
  const held = (folder: string) => p.folders.includes(folder);
  const first = p.folders[0];
  const root = first === undefined ? undefined : { folder: first, path: '' };
  const parts: [string, ProjectEnv[]][] = [];
  if (unlocked) {
    for (const env of mockProjectEnvs(p.id)) {
      const group = parts.find(([part]) => same(part, env.part));
      if (group) group[1].push(env);
      else parts.push([env.part, [env]]);
    }
  } else {
    for (const part of p.parts) if (held(part.folder)) parts.push([part.part, []]);
  }
  const spots = (envs: ProjectEnv[]) => {
    const out: ProjectFolder[] = [];
    for (const file of envs.flatMap((env) => env.files)) {
      if (!held(file.folder)) continue;
      const spot = { folder: file.folder, path: parentOf(file.path) };
      if (!out.some((s) => s.folder === spot.folder && s.path === spot.path)) out.push(spot);
    }
    return out;
  };
  const placed: { at: ProjectFolder; part: PartPlace }[] = [];
  for (const [part, list] of parts) {
    const set = p.parts.find((x) => same(x.part, part) && held(x.folder));
    const isLocal = (env: ProjectEnv) => Number(env.name.toLowerCase() === 'local');
    const locals = list
      .filter((env) => env.kind === 'local')
      .sort((a, b) => isLocal(b) - isLocal(a));
    const fromFile = spots(locals)[0];
    const at = set ? { folder: set.folder, path: set.path } : (fromFile ?? root);
    if (!at) continue;
    placed.push({
      at,
      part: {
        part,
        source: set ? 'set' : fromFile ? 'file' : 'project',
        environments: list.map((env) => env.id),
        local: locals[0]?.id ?? null,
        automatic: fromFile ?? root ?? null,
        automaticFromFile: fromFile !== undefined,
        suggested: spots([...locals, ...list.filter((env) => env.kind !== 'local')]),
      },
    });
  }
  return p.folders.flatMap((folder) => {
    const inside = placed.filter((x) => x.at.folder === folder);
    const paths = [...new Set(inside.map((x) => x.at.path).filter(Boolean))].sort();
    return ['', ...paths].map((path): FolderPlace => {
      const here = inside.filter((x) => x.at.path === path).map((x) => x.part);
      let terminal = here.flatMap((x) => x.local ?? []);
      if (terminal.length === 0) {
        terminal = inside.filter((x) => below(x.at.path, path)).flatMap((x) => x.part.local ?? []);
      }
      return { folder, path, parts: here, terminal, missing: missingHere({ folder, path }) };
    });
  });
}

/** The place the page names, among the project's, or the failure the backend gives. */
function placeOf(p: MockProject, args: Record<string, unknown>): FolderPlace | Promise<never> {
  const folder = String(args.folder);
  const path = String(args.path ?? '');
  const place = mockPlaces(p, isMockVaultUnlocked()).find(
    (x) => x.folder === folder && x.path === path,
  );
  if (!place) return fail('invalid_input', 'not one of the project’s folders');
  if (place.missing) return fail('not_found', `${folder}/${path} on this computer`);
  return place;
}

/** Sets (or with `null` takes out) the folder of a part, checked as the backend does. */
function setPartFolder(
  p: MockProject,
  part: string,
  to: ProjectFolder | null,
): Promise<never> | undefined {
  const name = part.trim();
  if (name.includes('/')) return fail('invalid_input', 'a part can’t have /');
  if (to) {
    if (!p.folders.includes(to.folder)) {
      return fail('invalid_input', 'not one of the project’s folders');
    }
    const names = to.path === '' ? [] : to.path.split(/[\\/]/);
    const bad = (x: string) =>
      ['', '.', '..'].includes(x) ||
      x.toLowerCase() === '.git' ||
      x.trim() !== x ||
      x.includes(':');
    if (names.some(bad)) {
      return fail('invalid_input', `not a folder in a project's folder: ${to.path}`);
    }
    if (missingHere(to)) return fail('not_found', `${to.folder}/${to.path} on this computer`);
  }
  p.parts = p.parts.filter((x) => !same(x.part, name));
  if (to) p.parts.push({ part: name, folder: to.folder, path: to.path.replace(/\\/g, '/') });
  p.modified = now();
  return undefined;
}

// What an environment's dialog chose for its part's folder.
onMockPartFolder((id, part, choice) => {
  const p = editable(id);
  if (p instanceof Promise) return p;
  return setPartFolder(
    p,
    part,
    choice.type === 'folder' ? { folder: choice.folder, path: choice.path } : null,
  );
});

// A part left without environments gives its folder to the new one, as
// `set_environment_part` does.
onMockPartMoved((id, from, to) => {
  const p = projects.find((x) => x.id === id);
  const current = p?.parts.find((x) => same(x.part, from));
  if (!p || !current || same(from, to)) return;
  p.parts = p.parts.filter((x) => !same(x.part, from));
  if (!p.parts.some((x) => same(x.part, to))) p.parts.push({ ...current, part: to });
});

function view(p: MockProject, unlocked: boolean): Project {
  const { loginTitles: _, heldFolders: _held, ...rest } = p;
  return {
    ...rest,
    environments: mockOwnedEnvs(p.id),
    // A server's password or a key's passphrase shows with its server or key.
    logins: unlocked ? p.logins.filter(isMockSiteLogin) : [],
    // A part's folder counts while the project holds the folder it's in.
    parts: p.parts.filter((part) => p.folders.includes(part.folder)),
  };
}

/** Moves renamed hosts in the projects that hold them, as `save_host` does. */
export function followHostRenames(before: string[], after: string[]) {
  if (!isMockVaultUnlocked()) return;
  before.forEach((old, index) => {
    const next = after[index];
    if (!next || next === old || after.includes(old) || before.includes(next)) return;
    for (const p of projects) {
      const at = p.hosts.indexOf(old);
      if (at < 0) continue;
      p.hosts.splice(at, 1);
      if (!p.hosts.includes(next)) p.hosts.push(next);
      p.modified = now();
    }
  });
}

function checkName(text: unknown): string | Promise<never> {
  const name = String(text ?? '').trim();
  if (!name) return fail('invalid_input', 'a project needs a name');
  if ([...name].length > 64) {
    return fail('invalid_input', 'project names are at most 64 characters');
  }
  if (NAME_CHARS.test(name)) {
    return fail('invalid_input', "project names can't have `;`, `,`, `:` or control characters");
  }
  return name;
}

function taken(name: string, except?: string) {
  return projects.some((p) => p.id !== except && p.name.toLowerCase() === name.toLowerCase());
}

/** The unlocked vault's project `id`, or the failure a locked vault or a gone one gives. */
function editable(id: unknown): MockProject | Promise<never> {
  if (!isMockVaultUnlocked()) return fail('vault_locked', 'the vault is locked');
  resolveLogins();
  return projects.find((p) => p.id === id) ?? fail('not_found', `project ${id}`);
}

function setMember(
  p: MockProject,
  member: ProjectMember,
  included: boolean,
): Promise<never> | undefined {
  const toggle = (list: string[], value: string) => {
    const at = list.indexOf(value);
    if (included && at < 0) list.push(value);
    if (!included && at >= 0) list.splice(at, 1);
  };
  switch (member.type) {
    case 'host':
      if (!member.alias.trim() || /[\s*?]/.test(member.alias)) {
        return fail('invalid_input', `not a host alias: ${member.alias}`);
      }
      toggle(p.hosts, member.alias.trim());
      break;
    case 'key':
      if (!/^SHA256:[A-Za-z0-9+/=]{1,64}$/.test(member.fingerprint.trim())) {
        return fail('invalid_input', 'not a SHA256 key fingerprint');
      }
      toggle(p.keys, member.fingerprint.trim());
      break;
    case 'environment':
      // In one project: going in here, it leaves the one it was in.
      if (included) setMockEnvOwner(member.id, p.id);
      else if (mockEnvOwner(member.id) === p.id) setMockEnvOwner(member.id, null);
      break;
    case 'folder':
      toggle(p.folders, member.path);
      p.heldFolders.add(member.path);
      break;
    case 'login':
      if (!isMockEntry(member.id)) return fail('not_found', `entry ${member.id}`);
      if (included && !isMockSiteLogin(member.id)) {
        return fail(
          'invalid_input',
          "a server's password or a key's passphrase goes where its server or key is",
        );
      }
      toggle(p.logins, member.id);
      break;
    case 'hostsFile':
      if (!/^[a-z0-9_-]+(\.[a-z0-9_-]+)*$/.test(member.name)) {
        return fail('invalid_input', `not a host name in lower case: ${member.name}`);
      }
      toggle(p.hostsFile, member.name);
      break;
  }
  p.modified = now();
  return undefined;
}

let nextFolder = 1;

const suggestion = (
  key: string,
  name: string,
  reasons: ProjectSuggestion['reasons'],
  members: Partial<
    Pick<ProjectSuggestion, 'folders' | 'hosts' | 'keys' | 'environments' | 'hostsFile'>
  >,
): ProjectSuggestion => ({
  key,
  name,
  color: 'teal',
  existing: null,
  reasons,
  folders: [],
  hosts: [],
  keys: [],
  environments: [],
  logins: [],
  hostsFile: [],
  ...members,
});

const candidates: ProjectSuggestion[] = [
  suggestion(
    'billing-service',
    'billing-service',
    [{ type: 'gitFolder', folder: '~/code/billing-service' }],
    {
      folders: ['~/code/billing-service'],
      keys: ['SHA256:u9Fh2KdL7pQ3zX8mV1bN6rT4wY0sGcJ5aE2iOkHjUyB'],
      // Personal's environments with the part `billing`.
      environments: mockEnvsInGroup('billing'),
    },
  ),
  suggestion(
    'shop',
    'shop',
    [
      { type: 'gitFolder', folder: '~/code/shop-admin' },
      { type: 'hostsFile', host: 'prod-api' },
    ],
    { folders: ['~/code/shop-admin'], hostsFile: ['prod-db.internal'] },
  ),
  suggestion('dotfiles', 'dotfiles', [{ type: 'gitFolder', folder: '~/dotfiles' }], {
    folders: ['~/dotfiles'],
  }),
  // Adds to Marketing site, of one part, Personal's `scripts`: its second
  // part, so the first is named before.
  suggestion(
    'marketing site',
    'marketing-site',
    [{ type: 'gitFolder', folder: '~/code/marketing-site-scripts' }],
    {
      folders: ['~/code/marketing-site-scripts'],
      environments: mockEnvsInGroup('scripts'),
    },
  ),
];
/** Found once the user picks a folder to look into. */
const inPickedFolder = suggestion(
  'client-portal',
  'client-portal',
  [{ type: 'gitFolder', folder: '~/work/client-portal' }],
  { folders: ['~/work/client-portal'] },
);
const dismissed = new Set<string>();
/** Members left out when a suggestion was accepted, by its key: not offered again. */
const leftOut = new Map<string, Set<string>>();

/** A member as one string, as the backend's records key them. */
function memberKey(m: ProjectMember): string {
  switch (m.type) {
    case 'host':
      return `host:${m.alias}`;
    case 'key':
      return `key:${m.fingerprint}`;
    case 'login':
      return `login:${m.id}`;
    case 'environment':
      return `envid:${m.id}`;
    case 'folder':
      return `folder:${m.path}`;
    case 'hostsFile':
      return `hostsfile:${m.name}`;
  }
}

function memberList(s: ProjectSuggestion): ProjectMember[] {
  return [
    ...s.hosts.map((alias): ProjectMember => ({ type: 'host', alias })),
    ...s.keys.map((fingerprint): ProjectMember => ({ type: 'key', fingerprint })),
    ...s.environments.map((id): ProjectMember => ({ type: 'environment', id })),
    ...s.folders.map((path): ProjectMember => ({ type: 'folder', path })),
    ...s.logins.map((id): ProjectMember => ({ type: 'login', id })),
    ...s.hostsFile.map((name): ProjectMember => ({ type: 'hostsFile', name })),
  ];
}
let offered: ProjectSuggestion[] = [];

const COLORS: ProjectColor[] = [
  'teal',
  'blue',
  'indigo',
  'violet',
  'pink',
  'red',
  'orange',
  'amber',
  'green',
  'slate',
];

function nextColor(taken: ProjectColor[]): ProjectColor {
  const counts = COLORS.map((c) => taken.filter((t) => t === c).length);
  return COLORS[counts.indexOf(Math.min(...counts))] ?? 'teal';
}

/** What the backend's `suggest` gives for the candidates: taken members and dismissals left out. */
function suggestions(): ProjectSuggestion[] {
  const held = new Set(
    projects
      .flatMap((p) =>
        memberList({ ...p, key: '', existing: null, reasons: [], name: p.name, color: p.color }),
      )
      .map(memberKey),
  );
  const colors = projects.map((p) => p.color);
  offered = candidates
    .filter((c) => !dismissed.has(c.key))
    .map((c) => {
      const existing = projects.find((p) => p.name.toLowerCase() === c.key);
      const declined = leftOut.get(c.key) ?? new Set<string>();
      const keep = (m: ProjectMember) => !held.has(memberKey(m)) && !declined.has(memberKey(m));
      const kept = memberList(c).filter(keep);
      const s: ProjectSuggestion = {
        ...c,
        hosts: kept.flatMap((m) => (m.type === 'host' ? [m.alias] : [])),
        keys: kept.flatMap((m) => (m.type === 'key' ? [m.fingerprint] : [])),
        environments: kept.flatMap((m) => (m.type === 'environment' ? [m.id] : [])),
        folders: kept.flatMap((m) => (m.type === 'folder' ? [m.path] : [])),
        logins: kept.flatMap((m) => (m.type === 'login' ? [m.id] : [])),
        hostsFile: kept.flatMap((m) => (m.type === 'hostsFile' ? [m.name] : [])),
      };
      if (existing) {
        s.existing = existing.id;
        s.name = existing.name;
        s.color = existing.color;
      } else {
        s.color = nextColor(colors);
        colors.push(s.color);
      }
      return s;
    })
    .filter((s) => memberList(s).length > 0);
  return offered;
}

/** Makes `s` a project named as `input`, or adds to the one it names. */
function acceptSuggestion(s: ProjectSuggestion, input: unknown, members: unknown) {
  const chosen = members as ProjectMember[];
  const offeredKeys = new Set(memberList(s).map(memberKey));
  // Every member is checked before anything changes, as the backend does.
  for (const m of chosen) {
    if (!offeredKeys.has(memberKey(m))) {
      return fail('invalid_input', 'not part of the suggestion');
    }
    if (m.type === 'login' && !isMockEntry(m.id)) return fail('not_found', `entry ${m.id}`);
  }
  let target = s.existing ? projects.find((p) => p.id === s.existing) : undefined;
  if (!target) {
    const { name: text, color } = input as ProjectInput;
    const name = checkName(text);
    if (typeof name !== 'string') return name;
    if (taken(name)) return fail('already_exists', name);
    target = project(crypto.randomUUID(), name, color, {}, []);
    projects.push(target);
  }
  for (const m of chosen) {
    setMember(target, m, true);
    if (m.type === 'folder') target.heldFolders.add(m.path);
  }
  target.modified = now();
  const chosenKeys = new Set(chosen.map(memberKey));
  const declined = leftOut.get(s.key) ?? new Set<string>();
  for (const k of offeredKeys) if (!chosenKeys.has(k)) declined.add(k);
  leftOut.set(s.key, declined);
  offered = offered.filter((o) => o.key !== s.key);
  return view(target, true);
}

export const projectsHandlers: Record<string, Handler> = {
  projects_list: () => {
    const unlocked = isMockVaultUnlocked();
    if (unlocked) resolveLogins();
    return projects
      .map((p) => view(p, unlocked))
      .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
  },
  projects_create: ({ input }) => {
    if (!isMockVaultUnlocked()) return fail('vault_locked', 'the vault is locked');
    const { name: text, color } = input as ProjectInput;
    const name = checkName(text);
    if (typeof name !== 'string') return name;
    if (taken(name)) return fail('already_exists', name);
    const created = project(crypto.randomUUID(), name, color, {}, []);
    created.modified = now();
    projects.push(created);
    return view(created, true);
  },
  projects_update: ({ id, input }) => {
    const p = editable(id);
    if (p instanceof Promise) return p;
    const { name: text, color } = input as ProjectInput;
    const name = checkName(text);
    if (typeof name !== 'string') return name;
    if (taken(name, p.id)) return fail('already_exists', name);
    p.name = name;
    p.color = color;
    p.modified = now();
    return view(p, true);
  },
  projects_delete: ({ id }) => {
    const p = editable(id);
    if (p instanceof Promise) return p;
    projects.splice(projects.indexOf(p), 1);
  },
  projects_set_member: ({ id, member, included }) => {
    const m = member as ProjectMember;
    const p = editable(id);
    if (p instanceof Promise) return p;
    // Only a folder the project held comes back here (an Undo).
    if (included && m.type === 'folder' && !p.heldFolders.has(m.path)) {
      return fail('invalid_input', 'choose the folder in the folder dialog');
    }
    return setMember(p, m, Boolean(included)) ?? view(p, true);
  },
  // Several changes as one, all or none; says which changed something.
  projects_set_members: ({ changes }) => {
    const list = changes as MemberChange[];
    const made: MemberChange[] = [];
    for (const change of list) {
      const p = editable(change.project);
      const failed =
        p instanceof Promise
          ? p
          : change.included &&
              change.member.type === 'folder' &&
              !p.heldFolders.has(change.member.path)
            ? fail('invalid_input', 'choose the folder in the folder dialog')
            : undefined;
      const changed =
        !(p instanceof Promise) && holds(view(p, true), change.member) !== change.included;
      const error =
        failed ?? (p instanceof Promise ? p : setMember(p, change.member, change.included));
      if (error) {
        for (const done of made.reverse()) {
          const back = projects.find((x) => x.id === done.project);
          if (back) setMember(back, done.member, !done.included);
        }
        return error;
      }
      if (changed) made.push(change);
    }
    return made;
  },
  // A new login made for a project goes into it in the same change.
  vault_add: async (args) => {
    const into = (args.project as string | null | undefined) ?? null;
    const input = args.input as EntryInput;
    if (into !== null) {
      if (input.kind !== 'login') {
        return fail(
          'invalid_input',
          "a server's password or a key's passphrase goes where its server or key is",
        );
      }
      const p = editable(into);
      if (p instanceof Promise) return p;
    }
    const detail = (await vaultHandlers.vault_add?.(args)) as EntryDetail;
    const p = projects.find((x) => x.id === into);
    if (p) setMember(p, { type: 'login', id: detail.id }, true);
    return detail;
  },
  projects_suggestions: () => {
    if (!isMockVaultUnlocked()) return fail('vault_locked', 'the vault is locked');
    resolveLogins();
    return suggestions();
  },
  projects_accept_suggestion: ({ key, input, members, rename }) => {
    if (!isMockVaultUnlocked()) return fail('vault_locked', 'the vault is locked');
    const s = offered.find((o) => o.key === key);
    if (!s) return fail('not_found', 'the suggestion; look for suggestions again');
    // The part is named first, in the same change, as the backend does.
    return withMockRename(rename, async () => acceptSuggestion(s, input, members));
  },
  projects_dismiss_suggestion: ({ key }) => {
    dismissed.add(String(key));
    offered = offered.filter((o) => o.key !== key);
  },
  projects_restore_suggestions: () => {
    dismissed.clear();
    leftOut.clear();
  },
  // Stands in for the folder dialog: the picked folder holds one more project.
  projects_suggest_in_folder: () => {
    if (!isMockVaultUnlocked()) return fail('vault_locked', 'the vault is locked');
    if (!candidates.includes(inPickedFolder)) candidates.push(inPickedFolder);
    return suggestions();
  },
  // Stands in for Finder: checks the folder as the backend does.
  projects_reveal_folder: (args) => {
    const p = projects.find((x) => x.id === args.id);
    if (!p) return fail('not_found', `project ${args.id}`);
    const place = placeOf(p, args);
    return place instanceof Promise ? place : null;
  },
  projects_missing_folders: ({ id }) =>
    (projects.find((x) => x.id === id)?.folders ?? []).filter((f) => MISSING_FOLDERS.has(f)),
  projects_places: ({ id }) => {
    const p = projects.find((x) => x.id === id);
    if (!p) return fail('not_found', `project ${id}`);
    return mockPlaces(p, isMockVaultUnlocked());
  },
  projects_set_part_folder: ({ id, part, folder }) => {
    const p = editable(id);
    if (p instanceof Promise) return p;
    const failed = setPartFolder(p, String(part ?? ''), folder as ProjectFolder | null);
    return failed ?? view(p, true);
  },
  // Stands in for the system folder dialog: a folder in the project's first one.
  projects_pick_part_folder: ({ id }) => {
    const p = editable(id);
    if (p instanceof Promise) return p;
    const folder = p.folders.find((f) => !MISSING_FOLDERS.has(f));
    return folder ? { folder, path: 'packages/shared' } : null;
  },
  projects_open_terminal: (args) => {
    const p = projects.find((x) => x.id === args.id);
    if (!p) return fail('not_found', `project ${args.id}`);
    const env = args.env == null ? null : String(args.env);
    if (env && !isMockVaultUnlocked()) return fail('vault_locked', 'the vault is locked');
    const place = placeOf(p, args);
    if (place instanceof Promise) return place;
    if (env && !place.terminal.includes(env)) {
      return fail('invalid_input', 'not an environment for a terminal in this folder');
    }
    const found = findShell(args.shell);
    if (!found) return fail('not_found', 'this shell isn’t on this computer anymore');
    const name = (place.path || place.folder).split('/').pop() ?? place.folder;
    return openLocalShell(
      `${p.name} · ${name}`,
      found,
      env ? (mockEnvVars(env) ?? []) : [],
      args.events as (message: ArrayBuffer | TerminalEvent) => void,
    );
  },
  // Stands in for the system folder dialog: picks a new folder under ~/code.
  projects_add_folder: ({ id }) => {
    const p = editable(id);
    if (p instanceof Promise) return p;
    p.folders.push(`~/code/new-folder-${nextFolder}`);
    p.heldFolders.add(`~/code/new-folder-${nextFolder}`);
    nextFolder += 1;
    p.modified = now();
    return view(p, true);
  },
};
