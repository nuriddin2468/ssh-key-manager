import { Plus, ShieldCheck } from 'lucide-react';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { useConfig } from '@/api/queries';
import { useAppMutation } from '@/api/useAppMutation';
import { useRouter } from '@/app/router';
import type { HostEdit } from '@/bindings/HostEdit';
import { Button } from '@/components/ui/Button';
import { DialogBody, DialogContent, DialogFooter, DialogHeader } from '@/components/ui/Dialog';
import { Tile } from '@/components/ui/Tile';
import { joiningInto, useJoinMade } from '@/features/projects/actions';
import { editLinks, serverNeeds } from '@/features/projects/follow';
import { aliasOf } from '@/features/projects/model';
import { ProjectField, useFollowNote, useProjectChoice } from '@/features/projects/ProjectField';
import { configChangeError } from './fileErrors';
import { ConfigPreview, HostFields, useHostErrors, useKeyFinder } from './HostFields';
import { EMPTY_FORM, editFromForm, type HostForm, previewLines } from './model';

/**
 * Creates a `Host` block; the editor on the Hosts page takes over afterwards.
 * `initial` fills the form in (a host found in the shell history), and
 * `description` says where it came from. The Project field starts at the
 * project the user is in (`project`, else [`useProjectChoice`]'s): the
 * server goes in with its key and jump server.
 */
export function AddHostDialog({
  onDone,
  onSaved,
  initial,
  description,
  project: given,
}: {
  onDone: () => void;
  /** Called with the new host's name and its project instead of opening it in Hosts. */
  onSaved?: (alias: string, project: string | null) => void;
  initial?: HostForm;
  description?: string;
  /** The project the Project field starts at. */
  project?: string;
}) {
  const { t } = useTranslation();
  const { navigate } = useRouter();
  const config = useConfig();
  const hosts = config.data?.view.hosts ?? [];
  const revision = config.data?.view.revision ?? '';
  const keyFor = useKeyFinder();
  const { choice, choose, project, gone } = useProjectChoice(given);
  const join = useJoinMade();
  const [form, setForm] = useState<HostForm>(initial ?? EMPTY_FORM);
  // A filled-in form shows its problems (a name in use) right away.
  const [touched, setTouched] = useState(initial !== undefined);
  const set = <K extends keyof HostForm>(key: K, value: HostForm[K]) => {
    setTouched(true);
    setForm((f) => ({ ...f, [key]: value }));
  };

  const edit = editFromForm(form, null);
  const errors = useHostErrors(form, edit, hosts);
  const invalid = Boolean(errors.alias || errors.port);
  const alias = aliasOf(edit.patterns);
  // What goes into the project with it: its key and jump server.
  const needs = serverNeeds(editLinks(edit), hosts, keyFor, alias);
  const note = useFollowNote(alias ? project : undefined, needs);

  const add = useAppMutation((next: HostEdit) => api.saveHost(next, revision), {
    success: () => t('hosts.added', { name: edit.patterns.join(' ') }),
    onSuccess: (saved, next) => {
      // A project holds a host by a name, not a pattern: without one, it opens.
      const name = aliasOf(next.patterns);
      const into = name ? project : undefined;
      if (into && name) {
        join.mutate(
          joiningInto(
            into,
            [{ type: 'host', alias: name }, ...needs.map((need) => need.member)],
            name,
          ),
        );
      }
      if (onSaved && name) onSaved(name, into?.id ?? null);
      else navigate({ page: 'hosts', hostId: saved.id });
      onDone();
    },
    onError: (error) => configChangeError(t, error),
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    setTouched(true);
    if (invalid || add.isPending || !config.data) return;
    add.mutate(edit);
  };

  return (
    <DialogContent section="hosts" className="max-w-[680px]">
      <form onSubmit={submit} className="flex min-h-0 flex-col">
        <DialogHeader
          icon={
            <Tile tone="blue" size={44} glow>
              <Plus className="size-[22px]" strokeWidth={2} />
            </Tile>
          }
          title={t('hosts.addTitle')}
          description={description ?? t('hosts.addDescription')}
        />
        <DialogBody>
          <HostFields
            form={form}
            set={set}
            hosts={hosts}
            // Don't shout "required" at an empty form the user has not touched yet.
            errors={touched ? errors : { port: errors.port }}
            autoFocus
          />
          <ProjectField value={choice} onChange={choose} note={note} gone={gone} />
          <div className="flex flex-col gap-1.5">
            <span className="text-[12px] font-semibold tracking-[0.02em] text-subtle">
              {t('hosts.preview')}
            </span>
            <ConfigPreview lines={previewLines(edit)} />
            <p className="flex gap-2 text-[12px] leading-[18px] text-subtle">
              <ShieldCheck
                aria-hidden="true"
                className="mt-0.5 size-3.5 shrink-0"
                strokeWidth={1.75}
              />
              {t('hosts.backupNote')}
            </p>
          </div>
        </DialogBody>
        <DialogFooter>
          <Button size="lg" onClick={onDone}>
            {t('common.cancel')}
          </Button>
          <Button
            type="submit"
            variant="primary"
            size="lg"
            loading={add.isPending}
            disabled={touched && invalid}
            icon={<Plus className="size-4" strokeWidth={2.25} />}
          >
            {t('hosts.addHost')}
          </Button>
        </DialogFooter>
      </form>
    </DialogContent>
  );
}
