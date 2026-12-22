import type { TFunction } from 'i18next';
import { AlertTriangle, Link2 } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { type Route, useRouteIfAny } from '@/app/router';
import type { Project } from '@/bindings/Project';
import type { ProjectMember } from '@/bindings/ProjectMember';
import { FIELD_LABEL, Select } from '@/components/ui/Select';
import { cn } from '@/lib/cn';
import type { Need } from './follow';
import { holds } from './model';
import { PersonalTile, ProjectTile } from './ProjectTile';
import { useProjects } from './queries';

/** Personal in a project choice: Select values are strings, never empty. */
export const PERSONAL = 'personal';

/** The project (by id) a choice names; `null` for Personal. */
export function projectOf(choice: string): string | null {
  return choice === PERSONAL ? null : choice;
}

/**
 * The project a dialog that makes something starts with: the one the user
 * is in (its page, or a Library section opened from it, "← Shop"), else
 * Personal. `given` wins: the dialog was opened for that project.
 */
export function startingProject(
  route: Route | undefined,
  projects: readonly Project[],
  given?: string | null,
): string {
  const from =
    given ??
    (route?.page === 'project' ? route.id : route && 'back' in route ? route.back : undefined);
  return from && projects.some((project) => project.id === from) ? from : PERSONAL;
}

/**
 * The project a Library section was opened from ("← Shop"), as a choice: a
 * project's id or [`PERSONAL`]; `undefined` when it wasn't, or the project
 * is gone.
 */
export function backProject(
  route: Route | undefined,
  projects: readonly Project[],
): string | undefined {
  const back = route && 'back' in route ? route.back : undefined;
  if (back === PERSONAL) return PERSONAL;
  return back && projects.some((project) => project.id === back) ? back : undefined;
}

/**
 * The Project field's choice in a dialog that makes something: it starts
 * at [`startingProject`] (also once the projects have loaded) until the
 * user picks one. `project` is the chosen project; none for Personal, or
 * for one that is gone meanwhile.
 */
export function useProjectChoice(given?: string | null) {
  const route = useRouteIfAny();
  const projects = useProjects().data ?? [];
  const [picked, setPicked] = useState<{ id: string; name: string } | null>(null);
  // Where it starts, before asking whether that project still exists: one
  // deleted while the dialog is open is said, not swapped for Personal.
  const wanted =
    given ??
    (route?.page === 'project' ? route.id : route && 'back' in route ? route.back : undefined);
  const start = startingProject(route, projects, given);
  const [startName, setStartName] = useState<string | null>(null);
  const known = projects.find((item) => item.id === wanted)?.name;
  if (!picked && known && known !== startName) setStartName(known);
  const chosen = picked?.id ?? (startName ? (wanted ?? start) : start);
  const project = projects.find((item) => item.id === chosen);
  const lost = !project && chosen !== PERSONAL ? (picked?.name ?? startName) : null;
  return {
    /** A project's id, or [`PERSONAL`]. */
    choice: project ? chosen : PERSONAL,
    choose: (id: string) =>
      setPicked({ id, name: projects.find((item) => item.id === id)?.name ?? '' }),
    project,
    /** The name of the project chosen, deleted since: this goes to Personal. */
    gone: lost || undefined,
  };
}

interface ProjectFieldProps {
  /** A project's id, or [`PERSONAL`]. */
  value: string;
  onChange: (value: string) => void;
  /** Under the field: what else goes into the project with it, say. */
  note?: ReactNode;
  /** The project chosen was deleted meanwhile ([`useProjectChoice`]'s `gone`). */
  gone?: string;
  className?: string;
}

/**
 * "Project" in a dialog that makes something a project can hold: Personal
 * (in no project) or one project. More come later with Add to project.
 * Nothing when there are no projects: there is nothing to choose.
 */
export function ProjectField({ value, onChange, note, gone, className }: ProjectFieldProps) {
  const { t } = useTranslation();
  const projects = useProjects().data ?? [];
  if (projects.length === 0) return null;

  return (
    <Select
      label={t('projects.attach.label')}
      value={value}
      onValueChange={onChange}
      className={className}
      options={[
        { value: PERSONAL, label: t('projects.personal'), icon: <PersonalTile size={18} /> },
        ...projects.map((item) => ({
          value: item.id,
          label: item.name,
          icon: <ProjectTile project={item} size={18} />,
        })),
      ]}
      hint={
        gone ? (
          // A warning, not the note: what the user chose is gone.
          <span className="flex gap-1.5 text-warning">
            <AlertTriangle aria-hidden="true" className="mt-px size-3.5 shrink-0" strokeWidth={2} />
            <span>{t('projects.attach.projectGone', { name: gone })}</span>
          </span>
        ) : note ? (
          <span className="flex gap-1.5">
            <Link2 aria-hidden="true" className="mt-px size-3.5 shrink-0" strokeWidth={1.9} />
            <span>{note}</span>
          </span>
        ) : undefined
      }
    />
  );
}

/**
 * What a create dialog says goes into `project` with the item: the needs
 * of a server that the project doesn't hold yet, one sentence. Nothing for
 * Personal or when it holds them all.
 */
export function useFollowNote(
  project: Project | undefined,
  needs: readonly Need[],
): string | undefined {
  const { t } = useTranslation();
  const list = useListFormat();
  if (!project) return undefined;
  const joining = needs.filter((need) => !holds(project, need.member));
  if (joining.length === 0) return undefined;
  const [only] = joining;
  if (joining.length === 1 && only) {
    return only.member.type === 'key'
      ? t('projects.attach.keyToo', { key: only.name, project: project.name })
      : t('projects.attach.jumpToo', { jump: only.name, project: project.name });
  }
  return t('projects.attach.needsToo', { what: needList(t, list, joining), project: project.name });
}

/**
 * "Key id_shop and jump server bastion": things a server needs, in a
 * sentence; `start` when they begin it.
 */
export function needList(
  t: TFunction,
  list: (items: string[]) => string,
  needs: readonly Need[],
  start = true,
): string {
  return list(
    needs.map((need, index) => {
      const first = start && index === 0;
      if (need.member.type === 'key') {
        return first
          ? t('projects.attach.keyStart', { name: need.name })
          : t('projects.attach.key', { name: need.name });
      }
      return first
        ? t('projects.attach.jumpStart', { name: need.name })
        : t('projects.attach.jump', { name: need.name });
    }),
  );
}

/**
 * Joins words with the language's "and": "Shop, Lab and Home". A webview
 * without the language's list data (Uzbek, in some) would join them in
 * English: then the app's own word joins them.
 */
export function useListFormat(): (items: string[]) => string {
  const { t, i18n } = useTranslation();
  const format = new Intl.ListFormat(i18n.language, { type: 'conjunction' });
  const own = format.resolvedOptions().locale.split('-')[0] === i18n.language.split('-')[0];
  return (items) => (own ? format.format(items) : joinWith(items, t('projects.attach.and')));
}

/** "a, b and c", with `and` the language's word. */
export function joinWith(items: readonly string[], and: string): string {
  if (items.length <= 1) return items.join('');
  return `${items.slice(0, -1).join(', ')} ${and} ${items[items.length - 1]}`;
}

/**
 * Where a server's saved password or a key's passphrase is: wherever its
 * server or key is, with no project of its own. A row in place of the
 * Project field of a new entry.
 */
export function ProjectFollows({
  kind,
  owner,
  name,
  id,
}: {
  kind: 'host' | 'key';
  /** The server or key chosen; `null` while none is. */
  owner: ProjectMember | null;
  /** Its name: the server's alias, the key's name. */
  name: string;
  /**
   * Its text's id (its label's is `<id>-label`): the Server or Key field
   * names both in its `aria-describedby`, so they are heard from a field
   * Tab reaches.
   */
  id?: string;
}) {
  const { t } = useTranslation();
  const projects = useProjects().data ?? [];
  if (projects.length === 0) return null;
  const inside = owner ? projects.filter((project) => holds(project, owner)) : [];
  const text = !owner
    ? t(kind === 'host' ? 'projects.attach.followsServer' : 'projects.attach.followsKey')
    : kind === 'host'
      ? t('projects.attach.withServer', { server: name })
      : t('projects.attach.withKey', { key: name });
  return (
    // A group named "Project": read with its label, as the field it stands in for.
    <fieldset className="m-0 min-w-0 border-0 p-0">
      <legend id={id ? `${id}-label` : undefined} className={cn(FIELD_LABEL, 'mb-1.5 p-0')}>
        {t('projects.attach.label')}
      </legend>
      {/* Read-only: plain text under the label, no field's edge to suggest it can be changed. */}
      <p
        id={id}
        className="m-0 flex min-h-9 min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-[12.5px] text-fg-2"
      >
        {owner ? (
          inside.length === 0 ? (
            <span className="flex items-center gap-2">
              <PersonalTile size={18} />
              {t('projects.personal')}
            </span>
          ) : (
            inside.map((project) => (
              <span key={project.id} className="flex min-w-0 items-center gap-2">
                <ProjectTile project={project} size={18} />
                <span className="truncate">{project.name}</span>
              </span>
            ))
          )
        ) : null}
        <span className="text-subtle">{text}</span>
      </p>
    </fieldset>
  );
}
