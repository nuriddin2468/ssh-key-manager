import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { invalidateAll, useConfig } from '@/api/queries';
import { errorMessage } from '@/api/useAppMutation';
import { useDialogs } from '@/app/dialogs';
import type { MemberChange } from '@/bindings/MemberChange';
import type { Project } from '@/bindings/Project';
import type { ProjectMember } from '@/bindings/ProjectMember';
import { TOAST_ACTION_CLASSES } from '@/components/ui/toast';
import { refreshFileReports } from '@/features/envs/files/queries';
import { useKeyFinder } from '@/features/hosts/HostFields';
import { markLocked, useVaultMutation } from '@/features/passwords/vault';
import { hostBlock, joins, linksOf, type Need, serverNeeds, undoOf } from './follow';
import { holds, memberKey } from './model';
import { needList, useListFormat } from './ProjectField';
import { refreshSuggestions, useProjects } from './queries';

interface MemberChangeAsked {
  project: Project;
  member: ProjectMember;
  included: boolean;
}

/** Puts back what a change made. */
function undo(made: readonly MemberChange[], folder = false) {
  return api.projectsSetMembers(undoOf(made)).then(() => {
    void invalidateAll();
    if (folder) void refreshFileReports();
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
 * one the project held comes back.
 */
export function useSetMember() {
  const { t } = useTranslation();
  const list = useListFormat();
  const needsOf = useServerNeeds();
  return useVaultMutation(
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
                count: along.length,
                what: needList(t, list, along, false),
                server: member.alias,
              })
            : undefined;
        // Undo puts back exactly what changed, a folder too: the project
        // held it, so it may come back.
        toast.success(message, {
          description,
          action:
            made.length > 0
              ? { label: t('projects.undo'), onClick: () => void undo(made, folder) }
              : undefined,
        });
      },
    },
  );
}

/**
 * What a dialog made, joining the projects chosen for it: the changes (into
 * one project, or several: a hosts file change's new entries), and `name`,
 * what the user calls what was made.
 */
export interface Joining {
  changes: MemberChange[];
  name: string;
}

/** `members` into `into`, those it doesn't hold yet. */
export function joiningInto(into: Project, members: ProjectMember[], name: string): Joining {
  return { changes: joins([into], members), name };
}

/**
 * Puts what a dialog just made into the projects chosen in its Project
 * field, with what it needs, as one change; the dialog's own toast says it
 * was made, its field where. The vault may have locked while the dialog was
 * open (New server and Generate key don't use it): then it asks to unlock,
 * and goes on. Another failure says what was saved and what wasn't, with
 * Try again.
 */
export function useJoinMade() {
  const { t } = useTranslation();
  const list = useListFormat();
  const dialogs = useDialogs();
  const projects = useProjects().data ?? [];
  const namesOf = ({ changes }: Joining) =>
    list(
      [...new Set(changes.map((change) => change.project))].map(
        (id) => projects.find((project) => project.id === id)?.name ?? '',
      ),
    );
  const join = useVaultMutation(
    ({ changes }: Joining) =>
      changes.length > 0 ? api.projectsSetMembers(changes) : Promise.resolve([]),
    {
      onSuccess: () => void refreshSuggestions(),
      onError: (error, joining) => {
        if (error.code === 'vault_locked') {
          markLocked();
          dialogs.unlockVault({
            description: joining.name
              ? t('projects.unlockToJoin', { name: joining.name, project: namesOf(joining) })
              : t('projects.unlockToChange'),
            onUnlocked: () => join.mutate(joining),
          });
          return true;
        }
        toast.error(
          t('projects.attach.notJoined', { name: joining.name, project: namesOf(joining) }),
          {
            description: errorMessage(t, error),
            duration: 15_000,
            classNames: TOAST_ACTION_CLASSES,
            action: { label: t('common.retry'), onClick: () => join.mutate(joining) },
          },
        );
        return true;
      },
    },
  );
  return join;
}

/** A server whose links changed: what it needs now that it didn't before. */
export interface Followed {
  /** Its alias now. */
  server: string;
  /** The aliases projects may hold it by: before a rename too. */
  aliases: string[];
  needs: Need[];
}

/**
 * A server's key or jump server changed (the editor, Install key on the
 * server, a new key made for it): what it needs now joins the projects
 * that hold the server, with a toast that says so and can undo it. Nothing
 * when the server is in no project, or they hold all of it already. With
 * the vault locked, the toast offers to unlock it and add them then.
 */
export function useFollowLinks() {
  const { t } = useTranslation();
  const list = useListFormat();
  const dialogs = useDialogs();
  const projects = useProjects().data ?? [];
  const plan = ({ aliases, needs }: Followed) =>
    joins(
      projects.filter((project) =>
        aliases.some((alias) => holds(project, { type: 'host', alias })),
      ),
      needs.map((need) => need.member),
    );
  // "Key id_shop" and "Shop and Lab", for what `changes` put in.
  const describe = (changes: readonly MemberChange[], needs: readonly Need[]) => {
    const changed = new Set(changes.map((change) => memberKey(change.member)));
    const joined = needs.filter((need) => changed.has(memberKey(need.member)));
    const names = [...new Set(changes.map((change) => change.project))].map(
      (id) => projects.find((project) => project.id === id)?.name ?? '',
    );
    return {
      count: joined.length,
      what: needList(t, list, joined, true),
      projects: t('projects.attach.projects', { count: names.length, list: list(names) }),
    };
  };
  const follow = useVaultMutation(
    async (followed: Followed) => {
      const changes = plan(followed);
      return changes.length > 0 ? api.projectsSetMembers(changes) : [];
    },
    {
      onSuccess: (made, { server, needs }) => {
        if (made.length === 0) return;
        void refreshSuggestions();
        const said = describe(made, needs);
        toast.success(t('projects.attach.added', said), {
          description: t('projects.attach.needed', { count: said.count, server }),
          action: { label: t('projects.undo'), onClick: () => void undo(made) },
        });
      },
      onError: (error, followed) => {
        if (error.code !== 'vault_locked') return false;
        markLocked();
        toast.info(t('projects.attach.notAdded', describe(plan(followed), followed.needs)), {
          description: t('projects.unlockToChange'),
          action: {
            label: t('projects.unlock'),
            onClick: () => dialogs.unlockVault({ onUnlocked: () => follow.mutate(followed) }),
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
            count: into.length,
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
