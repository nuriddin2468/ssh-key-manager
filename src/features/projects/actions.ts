import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { invalidateAll, keys, queryClient, useConfig } from '@/api/queries';
import { errorMessage } from '@/api/useAppMutation';
import { useDialogs } from '@/app/dialogs';
import type { MemberChange } from '@/bindings/MemberChange';
import type { Project } from '@/bindings/Project';
import type { ProjectMember } from '@/bindings/ProjectMember';
import type { VaultStatus } from '@/bindings/VaultStatus';
import { TOAST_ACTION_CLASSES } from '@/components/ui/toast';
import { refreshFileReports } from '@/features/envs/files/queries';
import { useKeyFinder } from '@/features/hosts/HostFields';
import { keyForFile } from '@/features/hosts/keyFor';
import {
  handleVaultError,
  markLocked,
  toastVaultError,
  useVaultMutation,
} from '@/features/passwords/vault';
import { AppError } from '@/lib/ipc';
import {
  hostBlock,
  joins,
  type KeyFinder,
  linksOf,
  type Need,
  serverNeeds,
  undoOf,
} from './follow';
import { holds, memberKey } from './model';
import { needList, useListFormat } from './ProjectField';
import { refreshSuggestions, useProjects } from './queries';

/** A toast with Undo: long enough to reach the button, styled as the app's. */
export const UNDO_TOAST = { duration: 10_000, classNames: TOAST_ACTION_CLASSES } as const;
/** A toast that asks for something (Unlock): missed, nothing happens, so longer. */
const ASK_TOAST = { duration: 15_000, classNames: TOAST_ACTION_CLASSES } as const;

interface MemberChangeAsked {
  project: Project;
  member: ProjectMember;
  included: boolean;
  /** What the user calls it: asked to unlock, the prompt says it is saved. */
  name?: string;
}

/**
 * Undo for a toast: puts back what `made` did. A vault that locked since
 * asks to unlock first; a failure says so. A change into a project that is
 * gone since leaves nothing to undo there (the backend skips it).
 */
export function useUndoMade() {
  const { t } = useTranslation();
  const dialogs = useDialogs();
  const run = (made: readonly MemberChange[], folder = false) => {
    api
      .projectsSetMembers(undoOf(made))
      .then(() => {
        void invalidateAll();
        void refreshSuggestions();
        if (folder) void refreshFileReports();
      })
      .catch((error: unknown) => {
        const appError = AppError.from(error);
        if (appError.code === 'vault_locked') {
          markLocked();
          dialogs.unlockVault({
            description: t('projects.unlockToChange'),
            onUnlocked: () => run(made, folder),
          });
          return;
        }
        toastVaultError(t, appError);
      });
  };
  return run;
}

/** The names of the projects `changes` go into, those that still exist. */
function projectNames(changes: readonly MemberChange[], projects: readonly Project[]): string[] {
  return [...new Set(changes.map((change) => change.project))].flatMap((id) => {
    const name = projects.find((project) => project.id === id)?.name;
    return name ? [name] : [];
  });
}

/**
 * What a server of `~/.ssh/config` needs to connect, by its alias, as the
 * config and keys are loaded now ([`serverNeeds`]).
 */
export function useServerNeeds(): (alias: string) => Need[] {
  const hosts = useConfig().data?.view.hosts ?? [];
  const keyFor = useKeyFinder();
  return (alias) => {
    const block = hostBlock(hosts, alias);
    return block ? serverNeeds(linksOf(block), hosts, keyFor, alias) : [];
  };
}

/**
 * Puts an item into a project or takes it out, with a toast that can undo
 * it. A server going in takes what it needs to connect along (its key, its
 * jump server), and the toast says so; taking it out leaves those. A new
 * folder goes in through the folder dialog (`projectsAddFolder`); here only
 * one the project held comes back. With the vault locked, it asks to unlock
 * and goes on.
 */
export function useSetMember() {
  const { t } = useTranslation();
  const list = useListFormat();
  const dialogs = useDialogs();
  const needsOf = useServerNeeds();
  const undo = useUndoMade();
  const setMember = useVaultMutation(
    async ({ project, member, included }: MemberChangeAsked) => {
      const along =
        included && member.type === 'host'
          ? needsOf(member.alias).filter((need) => !holds(project, need.member))
          : [];
      const made = await api.projectsSetMembers([
        { project: project.id, member, included },
        ...joins(
          [project],
          along.map((need) => need.member),
        ),
      ]);
      const changed = new Set(made.map((change) => memberKey(change.member)));
      return { made, along: along.filter((need) => changed.has(memberKey(need.member))) };
    },
    {
      onSuccess: ({ made, along }, { project, member, included }) => {
        void refreshSuggestions();
        // A folder's `.env` files come or go with it on the project's page.
        const folder = member.type === 'folder';
        if (folder) void refreshFileReports();
        const message = included
          ? t('projects.added', { name: project.name })
          : t('projects.removed', { name: project.name });
        const description =
          along.length > 0 && member.type === 'host'
            ? t('projects.attach.alsoAdded', {
                count: plural(along.length),
                what: needList(t, list, along, true),
                server: member.alias,
              })
            : undefined;
        // Undo puts back exactly what changed, a folder too: the project
        // held it, so it may come back.
        toast.success(message, {
          ...UNDO_TOAST,
          description,
          action:
            made.length > 0
              ? { label: t('projects.undo'), onClick: () => undo(made, folder) }
              : undefined,
        });
      },
      onError: (error, asked) => {
        if (error.code !== 'vault_locked') return false;
        markLocked();
        dialogs.unlockVault({
          description: asked.name
            ? t('projects.unlockToJoin', {
                name: asked.name,
                project: t('projects.attach.projects', { count: 1, list: asked.project.name }),
              })
            : t('projects.unlockToChange'),
          onUnlocked: () => setMember.mutate(asked),
        });
        return true;
      },
    },
  );
  return setMember;
}

/**
 * A count for grammatical number: Russian picks its forms by the number's
 * last digits (21 is "one"), but "added" agrees with how many things there
 * are, one or several.
 */
export function plural(count: number): number {
  return count === 1 ? 1 : 2;
}

/**
 * What a dialog made, joining the projects chosen for it: the changes (into
 * one project, or several: a hosts file change's new entries), `name`, what
 * the user calls what was made, and the projects' names as they were then
 * (one deleted meanwhile is still named).
 */
export interface Joining {
  changes: MemberChange[];
  name: string;
  projects: { id: string; name: string }[];
}

/** `members` into `into`, those it doesn't hold yet. */
export function joiningInto(into: Project, members: ProjectMember[], name: string): Joining {
  return {
    changes: joins([into], members),
    name,
    projects: [{ id: into.id, name: into.name }],
  };
}

/** The config, keys and environment as they are now, fetched again when stale. */
async function library() {
  const [config, keyList, environment] = await Promise.all([
    queryClient.fetchQuery({ queryKey: keys.config, queryFn: api.config }),
    queryClient.fetchQuery({ queryKey: keys.keys, queryFn: api.listKeys }),
    queryClient.ensureQueryData({ queryKey: keys.environment, queryFn: api.environment }),
  ]);
  const keyFor: KeyFinder = (file, block) =>
    keyForFile(file, keyList.keys, config.usage, environment.paths.home, block);
  return { hosts: config.view.hosts, keys: keyList.keys, keyFor };
}

/**
 * `changes` split by what can be made now: not into a project deleted
 * meanwhile (`gone`, by id), nor of a server or key no longer there (the
 * backend doesn't know which exist; the library is read only when the
 * changes name one).
 */
async function stillPossible(
  changes: readonly MemberChange[],
): Promise<{ possible: MemberChange[]; gone: string[] }> {
  const items = changes.some((c) => c.member.type === 'host' || c.member.type === 'key');
  const [projects, now] = await Promise.all([api.projectsList(), items ? library() : null]);
  const live = new Set(projects.map((project) => project.id));
  const gone = [...new Set(changes.map((c) => c.project))].filter((id) => !live.has(id));
  const possible = changes.filter((change) => {
    if (!live.has(change.project)) return false;
    if (change.member.type === 'host') {
      // Any block that lists the name: one that lists a wildcard too
      // (`Host web *.corp`) is still that server.
      const alias = change.member.alias.toLowerCase();
      return (
        now?.hosts.some(
          (h) => h.kind === 'host' && h.patterns.some((p) => p.toLowerCase() === alias),
        ) ?? false
      );
    }
    if (change.member.type === 'key') {
      const fingerprint = change.member.fingerprint;
      return now?.keys.some((key) => key.fingerprint === fingerprint) ?? false;
    }
    return true;
  });
  return { possible, gone };
}

/** A join's failure that trying again won't fix: a project full, or its record too large. */
function isFull(error: { code: string; message: string }): boolean {
  return error.code === 'unsupported' || /at most|too large/.test(error.message);
}

/**
 * Puts what a dialog just made into the projects chosen in its Project
 * field, with what it needs, as one change; the dialog's own toast says it
 * was made, its field where. What can't go in now is left out: a server or
 * key gone quietly, a project deleted meanwhile said. The vault may have
 * locked while the dialog was open (New server and Generate key don't use
 * it): then it asks to unlock, and goes on. A failure says what was saved
 * and what wasn't; Try again where trying again can help.
 */
export function useJoinMade() {
  const { t } = useTranslation();
  const list = useListFormat();
  const dialogs = useDialogs();
  const phrase = (names: readonly string[]) =>
    t('projects.attach.projects', { count: plural(names.length), list: list([...names]) });
  const into = ({ projects }: Joining) => phrase(projects.map((project) => project.name));
  const titleOf = (joining: Joining, names?: readonly string[]) =>
    t('projects.attach.notJoined', {
      name: joining.name,
      projects: names ? phrase(names) : into(joining),
    });
  const join = useVaultMutation(
    async ({ changes }: Joining) => {
      const { possible, gone } = await stillPossible(changes);
      const made = possible.length > 0 ? await api.projectsSetMembers(possible) : [];
      return { made, gone };
    },
    {
      onSuccess: ({ gone }, joining) => {
        void refreshSuggestions();
        if (gone.length === 0) return;
        // Deleted while the item was being made: said, not left out quietly.
        const names = joining.projects
          .filter((project) => gone.includes(project.id))
          .map((project) => project.name);
        toast.error(titleOf(joining, names), {
          ...ASK_TOAST,
          description: t('projects.attach.joinGone'),
        });
      },
      onError: (error, joining) => {
        if (error.code === 'vault_locked') {
          markLocked();
          dialogs.unlockVault({
            description: joining.name
              ? t('projects.unlockToJoin', { name: joining.name, project: into(joining) })
              : t('projects.unlockToChange'),
            onUnlocked: () => join.mutate(joining),
          });
          return true;
        }
        const retry = { label: t('common.retry'), onClick: () => join.mutate(joining) };
        if (error.code === 'not_found') {
          toast.error(titleOf(joining), {
            ...ASK_TOAST,
            description: t('projects.attach.joinGone'),
          });
        } else if (isFull(error)) {
          const [only] = joining.projects;
          toast.error(titleOf(joining), {
            ...ASK_TOAST,
            description:
              joining.projects.length === 1 && only
                ? t('projects.attach.joinFull', { project: only.name })
                : t('projects.attach.joinFullSome'),
          });
        } else if (error.code === 'conflict' || error.code === 'cancelled') {
          // Said as any vault change says it (a conflict reads the vault
          // again), and that the item isn't in the project yet.
          handleVaultError(t, error);
          toast.error(titleOf(joining), { ...ASK_TOAST, action: retry });
        } else {
          toast.error(titleOf(joining), {
            ...ASK_TOAST,
            description: errorMessage(t, error),
            action: retry,
          });
        }
        return true;
      },
    },
  );
  return join;
}

/** Servers whose links changed: what they need now that they didn't before. */
export interface Followed {
  /** The servers by the names the user knows them by now, for the toast. */
  servers: string[];
  /** Every name projects may hold them by: before a rename too. */
  aliases: string[];
  needs: Need[];
}

/** What the servers named `aliases` need now, by the config read fresh. */
async function currentNeeds(aliases: readonly string[]): Promise<Need[]> {
  const now = await library();
  return aliases.flatMap((alias) => {
    const block = hostBlock(now.hosts, alias);
    return block ? serverNeeds(linksOf(block), now.hosts, now.keyFor, alias) : [];
  });
}

/**
 * A server's key or jump server changed (the editor, Install key on the
 * server, a rotation): what it needs now joins the projects that hold the
 * server, with a toast that says so and can undo it. Nothing when the
 * server is in no project, or they hold all of it already. With the vault
 * locked, a toast offers to unlock it; Unlock then adds what the server
 * still needs by then, read afresh (the dialog that asked may be closed).
 */
export function useFollowLinks() {
  const { t } = useTranslation();
  const list = useListFormat();
  const dialogs = useDialogs();
  const shown = useProjects().data ?? [];
  const undo = useUndoMade();
  const plan = ({ aliases, needs }: Followed, projects: readonly Project[]) =>
    joins(
      projects.filter((project) =>
        aliases.some((alias) => holds(project, { type: 'host', alias })),
      ),
      needs.map((need) => need.member),
    );
  // "Key id_shop" and "Shop and Lab", for what `changes` put in.
  const describe = (
    changes: readonly MemberChange[],
    needs: readonly Need[],
    projects: readonly Project[],
  ) => {
    const changed = new Set(changes.map((change) => memberKey(change.member)));
    const joined = needs.filter((need) => changed.has(memberKey(need.member)));
    const names = projectNames(changes, projects);
    return {
      count: plural(joined.length),
      what: needList(t, list, joined, true),
      projects: t('projects.attach.projects', { count: plural(names.length), list: list(names) }),
    };
  };
  const follow = useVaultMutation(
    async (followed: Followed) => {
      // The projects as they are now: the dialog that asked may be gone.
      const projects = await api.projectsList();
      const changes = plan(followed, projects);
      const made = changes.length > 0 ? await api.projectsSetMembers(changes) : [];
      return { made, projects };
    },
    {
      onSuccess: ({ made, projects }, { servers, needs }) => {
        if (made.length === 0) return;
        void refreshSuggestions();
        const said = describe(made, needs, projects);
        toast.success(t('projects.attach.added', said), {
          ...UNDO_TOAST,
          description: t('projects.attach.needed', { count: said.count, server: list(servers) }),
          action: { label: t('projects.undo'), onClick: () => undo(made) },
        });
      },
      onError: (error, followed) => {
        if (error.code !== 'vault_locked') return false;
        markLocked();
        const said = describe(plan(followed, shown), followed.needs, shown);
        // What the servers need when the user comes back to it: a key
        // changed again meanwhile isn't added; a server renamed still is.
        const again = async () => {
          const now = new Set(
            (await currentNeeds(followed.aliases)).map((need) => memberKey(need.member)),
          );
          follow.mutate({
            ...followed,
            needs: followed.needs.filter((need) => now.has(memberKey(need.member))),
          });
        };
        toast.info(t('projects.attach.notAdded', said), {
          ...ASK_TOAST,
          description: t('projects.attach.unlockToAdd', {
            count: said.count,
            server: list(followed.servers),
          }),
          action: {
            label: t('projects.unlock'),
            onClick: () => {
              const status = queryClient.getQueryData<VaultStatus>(keys.vaultStatus);
              if (status?.state === 'unlocked') void again();
              else dialogs.unlockVault({ onUnlocked: () => void again() });
            },
          },
        });
        return true;
      },
    },
  );
  return follow;
}

/** A key rotation: the new key takes the old one's place in its projects. */
export interface Replacing {
  old: { fingerprint: string; name: string };
  next: { fingerprint: string; name: string };
  /** The old key is gone (in the bin): it leaves the projects too. */
  removeOld: boolean;
  /** Says so in a toast, when anything changed. */
  announce: boolean;
}

/**
 * Puts a rotation's new key into every project that holds the old one,
 * and once the old key is gone takes it out of them, as one change. With
 * the vault locked, it asks to unlock first.
 */
export function useReplaceKey() {
  const { t } = useTranslation();
  const list = useListFormat();
  const dialogs = useDialogs();
  const projects = useProjects().data ?? [];
  const replace = useVaultMutation(
    async ({ old, next, removeOld }: Replacing) => {
      const oldMember: ProjectMember = { type: 'key', fingerprint: old.fingerprint };
      const into = projects.filter((project) => holds(project, oldMember));
      const changes: MemberChange[] = [
        ...joins(into, [{ type: 'key', fingerprint: next.fingerprint }]),
        ...(removeOld
          ? into.map((project) => ({ project: project.id, member: oldMember, included: false }))
          : []),
      ];
      const made = changes.length > 0 ? await api.projectsSetMembers(changes) : [];
      return { made, into };
    },
    {
      onSuccess: ({ made, into }, { old, next, removeOld, announce }) => {
        if (made.length === 0) return;
        void refreshSuggestions();
        if (!announce || !removeOld) return;
        toast.success(
          t('projects.attach.replaced', {
            count: plural(into.length),
            new: next.name,
            old: old.name,
            projects: list(into.map((project) => project.name)),
          }),
        );
      },
      onError: (error, replacing) => {
        if (error.code !== 'vault_locked') return false;
        markLocked();
        dialogs.unlockVault({
          description: t('projects.unlockToChange'),
          onUnlocked: () => replace.mutate(replacing),
        });
        return true;
      },
    },
  );
  return replace;
}
