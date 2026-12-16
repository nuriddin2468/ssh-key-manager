import { KeyRound, Network, RectangleEllipsis, Search, Server, Variable } from 'lucide-react';
import { RadioGroup } from 'radix-ui';
import { type ReactNode, useId, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import type { PartRename } from '@/bindings/PartRename';
import type { Project } from '@/bindings/Project';
import type { ProjectMember } from '@/bindings/ProjectMember';
import { Button } from '@/components/ui/Button';
import { Checkbox } from '@/components/ui/Checkbox';
import { DialogBody, DialogContent, DialogFooter, DialogHeader } from '@/components/ui/Dialog';
import { FirstPartField, useFirstPart } from '@/features/envs/FirstPart';
import { secondPart } from '@/features/envs/model';
import { isValidName, listsSystemName, normalizeName } from '@/features/hostsFile/model';
import { useVaultMutation } from '@/features/passwords/vault';
import { cn } from '@/lib/cn';
import { plural, UNDO_TOAST, useServerNeeds, useUndoMade } from './actions';
import { joins } from './follow';
import { holds, memberKey as keyOf, type Library } from './model';
import { needList, useListFormat } from './ProjectField';
import { ProjectTile } from './ProjectTile';
import { refreshSuggestions } from './queries';

/** What the Add menu adds: a kind of the library, or a folder (in a system dialog). */
export type MemberKind = 'hosts' | 'keys' | 'logins' | 'environments' | 'hostsFile' | 'folder';

interface Choice {
  member: ProjectMember;
  title: string;
  subtitle: string;
  mono: boolean;
}

/** The library's items of `kind` that the project doesn't hold. */
function choices(kind: MemberKind, project: Project, library: Library): Choice[] {
  const out: Choice[] = [];
  if (kind === 'hosts') {
    for (const host of library.hosts ?? []) {
      if (host.kind !== 'host' || host.isWildcard) continue;
      const alias = host.patterns.find((p) => !p.startsWith('!'));
      if (!alias) continue;
      const member: ProjectMember = { type: 'host', alias };
      if (holds(project, member)) continue;
      out.push({
        member,
        title: alias,
        subtitle: `${host.user ? `${host.user}@` : ''}${host.hostName ?? alias}`,
        mono: true,
      });
    }
  } else if (kind === 'keys') {
    for (const key of library.keys ?? []) {
      if (!key.fingerprint) continue;
      const member: ProjectMember = { type: 'key', fingerprint: key.fingerprint };
      if (holds(project, member)) continue;
      out.push({ member, title: key.name, subtitle: key.comment || key.fingerprint, mono: true });
    }
  } else if (kind === 'logins') {
    // Website logins: a server's password and a key's passphrase go where those are.
    for (const entry of library.entries ?? []) {
      if (entry.inTrash || entry.kind !== 'login') continue;
      const member: ProjectMember = { type: 'login', id: entry.id };
      if (holds(project, member)) continue;
      out.push({
        member,
        title: entry.title,
        subtitle: [entry.username, entry.url.replace(/^https?:\/\//, '')]
          .filter(Boolean)
          .join(' · '),
        mono: false,
      });
    }
  } else if (kind === 'environments') {
    // Personal's environments: one in another project moves from there.
    for (const env of library.envs ?? []) {
      if (env.inTrash || env.project !== null) continue;
      const member: ProjectMember = { type: 'environment', id: env.id };
      if (holds(project, member)) continue;
      out.push({ member, title: env.name, subtitle: env.part, mono: true });
    }
  } else if (kind === 'hostsFile') {
    // Names, not lines; block lists aren't offered, nor lines that list a
    // system name (`127.0.0.1 localhost app.test`): those can't be switched.
    const seen = new Set<string>();
    for (const entry of library.hostsFile ?? []) {
      if (entry.kind === 'blocked' || listsSystemName(entry)) continue;
      for (const written of entry.names) {
        const name = normalizeName(written);
        if (seen.has(name) || !isValidName(name)) continue;
        seen.add(name);
        const member: ProjectMember = { type: 'hostsFile', name };
        if (holds(project, member)) continue;
        out.push({ member, title: name, subtitle: `→ ${entry.address}`, mono: true });
      }
    }
  }
  return out;
}

const KINDS: { kind: Exclude<MemberKind, 'folder'>; icon: ReactNode }[] = [
  { kind: 'hosts', icon: <Server className="size-3.5" strokeWidth={2} /> },
  { kind: 'keys', icon: <KeyRound className="size-3.5" strokeWidth={2} /> },
  { kind: 'logins', icon: <RectangleEllipsis className="size-3.5" strokeWidth={2} /> },
  { kind: 'environments', icon: <Variable className="size-3.5" strokeWidth={2} /> },
  { kind: 'hostsFile', icon: <Network className="size-3.5" strokeWidth={2} /> },
];

/** Adds items of the library to a project: one kind at a time, ticked in a list. */
export function AddMembersDialog({
  project,
  kind: initial,
  library,
  onDone,
}: {
  project: Project;
  kind: Exclude<MemberKind, 'folder'>;
  library: Library;
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const list = useListFormat();
  const [kind, setKind] = useState(initial);
  const [query, setQuery] = useState('');
  const [picked, setPicked] = useState<Map<string, ProjectMember>>(new Map());
  const stepId = useId();
  const all = useMemo(() => choices(kind, project, library), [kind, project, library]);
  const needle = query.trim().toLowerCase();
  const shown = needle
    ? all.filter((c) => `${c.title} ${c.subtitle}`.toLowerCase().includes(needle))
    : all;

  const firstPart = useFirstPart();
  const naming = firstPart.naming;
  // Environments keep their parts: those may give the project its second,
  // whose first is named before.
  const envs = library.envs ?? [];
  const coming = envs.filter((env) =>
    [...picked.values()].some((member) => member.type === 'environment' && member.id === env.id),
  );
  const first =
    coming.length > 0
      ? secondPart(
          envs,
          project.id,
          coming.map((env) => env.part),
          coming.map((env) => env.id),
        )
      : null;

  // One change for all of them, with what the servers need to connect
  // (their keys and jump servers); the part is named first.
  const needsOf = useServerNeeds();
  const undo = useUndoMade();
  const add = useVaultMutation(
    async ({ members, rename }: { members: ProjectMember[]; rename: PartRename | null }) => {
      if (rename) await api.envsSetPart(rename.ids, rename.part);
      const picked = new Set(members.map(keyOf));
      const servers = members.flatMap((member) => (member.type === 'host' ? [member.alias] : []));
      const along = [
        ...new Map(
          servers
            .flatMap((alias) => needsOf(alias))
            .filter((need) => !holds(project, need.member) && !picked.has(keyOf(need.member)))
            .map((need) => [keyOf(need.member), need]),
        ).values(),
      ];
      const made = await api.projectsSetMembers(
        joins([project], [...members, ...along.map((need) => need.member)]),
      );
      const changed = new Set(made.map((change) => keyOf(change.member)));
      return {
        count: members.length,
        made,
        servers,
        along: along.filter((need) => changed.has(keyOf(need.member))),
      };
    },
    {
      onSuccess: ({ count, made, servers, along }) => {
        void refreshSuggestions();
        const [only] = servers;
        toast.success(t('projects.addedMany', { count, name: project.name }), {
          ...UNDO_TOAST,
          description:
            along.length === 0
              ? undefined
              : servers.length === 1 && only
                ? t('projects.attach.alsoAdded', {
                    count: plural(along.length),
                    what: needList(t, list, along, true),
                    server: only,
                  })
                : t('projects.attach.alsoAddedServers', {
                    count: plural(along.length),
                    what: needList(t, list, along, true),
                  }),
          action:
            made.length > 0 ? { label: t('projects.undo'), onClick: () => undo(made) } : undefined,
        });
        onDone();
      },
    },
  );

  const go = () => {
    const members = [...picked.values()];
    if (add.isPending || members.length === 0) return;
    if (naming) {
      if (firstPart.confirm()) add.mutate({ members, rename: firstPart.rename });
      return;
    }
    if (first) {
      firstPart.ask(first);
      return;
    }
    add.mutate({ members, rename: null });
  };

  const toggle = (choice: Choice) => {
    setPicked((current) => {
      const next = new Map(current);
      const key = keyOf(choice.member);
      if (next.has(key)) next.delete(key);
      else next.set(key, choice.member);
      return next;
    });
  };

  return (
    <DialogContent
      section="project"
      className="max-w-[560px]"
      onBack={naming ? firstPart.back : undefined}
    >
      <DialogHeader
        icon={<ProjectTile project={project} size={44} />}
        title={
          naming
            ? t('envs.firstPart.title', { project: project.name })
            : t('projects.addTitle', { name: project.name })
        }
        description={naming ? t('envs.firstPart.text') : t('projects.addDescription')}
      />
      {naming ? (
        <form
          id={stepId}
          className="contents"
          onSubmit={(event) => {
            event.preventDefault();
            go();
          }}
        >
          <DialogBody>
            <FirstPartField state={firstPart} />
          </DialogBody>
        </form>
      ) : (
        <DialogBody className="gap-3">
          <RadioGroup.Root
            value={kind}
            onValueChange={(next) => {
              setKind(next as Exclude<MemberKind, 'folder'>);
              setQuery('');
            }}
            aria-label={t('projects.addKinds')}
            orientation="horizontal"
            loop
            className="flex flex-wrap gap-1.5"
          >
            {KINDS.map((item) => (
              <RadioGroup.Item
                key={item.kind}
                value={item.kind}
                className={cn(
                  'pressable inline-flex h-8 items-center gap-1.5 rounded-full border px-3 text-[12.5px] outline-none focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus-rgb)/var(--ring-alpha))]',
                  'border-line-strong bg-ink/[0.04] text-fg-2 hover:bg-ink/[0.08]',
                  'data-[state=checked]:border-[rgb(var(--accent-rgb)/0.5)] data-[state=checked]:bg-[rgb(var(--accent-rgb)/0.14)] data-[state=checked]:text-[var(--accent-text)]',
                )}
              >
                {item.icon}
                {t(`projects.cards.${item.kind}`)}
              </RadioGroup.Item>
            ))}
          </RadioGroup.Root>
          <label className="field flex h-9 items-center gap-2 rounded-[10px] px-2.5">
            <Search aria-hidden="true" className="size-3.5 text-subtle" strokeWidth={2} />
            <span className="sr-only">{t('projects.addSearch')}</span>
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder={t('projects.addSearch')}
              className="h-full min-w-0 flex-1 bg-transparent outline-none placeholder:text-subtle"
            />
          </label>
          <ul
            aria-label={t(`projects.cards.${kind}`)}
            className="flex max-h-[320px] min-h-[120px] flex-col overflow-y-auto rounded-xl border border-line-soft"
          >
            {shown.length === 0 ? (
              <li className="grid flex-1 place-items-center p-6 text-center text-[13px] text-subtle">
                {all.length === 0 ? t('projects.addNothing') : t('projects.addNoMatch')}
              </li>
            ) : (
              shown.map((choice) => {
                const key = keyOf(choice.member);
                const checked = picked.has(key);
                return (
                  <li key={key} className="border-t border-ink/[0.045] first:border-t-0">
                    <Checkbox
                      checked={checked}
                      onCheckedChange={() => toggle(choice)}
                      className="min-h-11 items-center px-3 py-1.5 hover:bg-ink/[0.04]"
                      label={
                        <span className="block min-w-0">
                          <span
                            className={cn(
                              'block truncate',
                              choice.mono && 'font-mono text-[12.5px]',
                            )}
                          >
                            {choice.title}
                          </span>
                          {choice.subtitle ? (
                            <span className="block truncate text-[11.5px] leading-4 font-normal text-subtle">
                              {choice.subtitle}
                            </span>
                          ) : null}
                        </span>
                      }
                    />
                  </li>
                );
              })
            )}
          </ul>
        </DialogBody>
      )}
      <DialogFooter>
        {naming ? (
          <Button variant="ghost" onClick={firstPart.back}>
            {t('envs.firstPart.back')}
          </Button>
        ) : (
          <Button variant="ghost" onClick={onDone}>
            {t('common.cancel')}
          </Button>
        )}
        {naming ? (
          <Button type="submit" form={stepId} variant="primary" loading={add.isPending}>
            {t('envs.firstPart.go')}
          </Button>
        ) : (
          <Button
            variant="primary"
            disabled={picked.size === 0}
            loading={add.isPending}
            onClick={go}
          >
            {picked.size === 0
              ? t('projects.addNone')
              : t('projects.addCount', { count: picked.size })}
          </Button>
        )}
      </DialogFooter>
    </DialogContent>
  );
}
