import {
  Bot,
  Cable,
  FilePlus2,
  FileText,
  GitBranch,
  LockKeyhole,
  MoreHorizontal,
  Unlink,
} from 'lucide-react';
import { useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { queryClient } from '@/api/queries';
import { useRouter } from '@/app/router';
import type { EnvFile } from '@/bindings/EnvFile';
import type { EnvFileReport } from '@/bindings/EnvFileReport';
import type { EnvFileStatus } from '@/bindings/EnvFileStatus';
import type { EnvSummary } from '@/bindings/EnvSummary';
import type { FileLevel } from '@/bindings/FileLevel';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Checkbox } from '@/components/ui/Checkbox';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
} from '@/components/ui/Dialog';
import { IconButton } from '@/components/ui/IconButton';
import { Menu, MenuContent, MenuItem, MenuTrigger } from '@/components/ui/Menu';
import { Tile } from '@/components/ui/Tile';
import { useVaultMutation } from '@/features/passwords/vault';
import { backgroundKey } from '@/features/settings/BackgroundSection';
import { cn } from '@/lib/cn';
import { platform } from '@/lib/platform';
import { useEnvLabel } from '../useProjectNames';
import { AGENT_NAMES, AgentRulesDialog, offered } from './AgentRulesDialog';
import { announceSynced } from './announce';
import { BindFileDialog } from './BindFileDialog';
import { ignoreFailed, isFileConflict } from './errors';
import { FileCompareDialog } from './FileCompareDialog';
import {
  bindingPath,
  cloudBadge,
  fileName,
  levelOf,
  levelStateLabel,
  levelStateText,
  missingNames,
  needsAction,
  sameFile,
  stateDetail,
  stateLook,
  TONE_CLASSES,
} from './model';
import { refreshFileReports, useAgentRules, useFileRisks, useFileStatuses } from './queries';
import { useMakeLocal } from './useMakeLocal';

/** What a toast says once a file is at a level. */
const NOW_AT = {
  always: 'envs.files.level.nowAlways',
  whileUnlocked: 'envs.files.level.nowWhileUnlocked',
  virtual: 'envs.files.level.nowVirtual',
} as const satisfies Record<FileLevel, string>;

type Open =
  | { kind: 'bind' }
  | { kind: 'compare'; file: EnvFile }
  | { kind: 'agents'; folder: string };

interface FilesSectionProps {
  env: EnvSummary;
  /** The files it is written to, in the order they were added. */
  files: EnvFile[];
  /** Those of `files` on disk only while the vault is unlocked. */
  whileUnlocked: EnvFile[];
  /** Those of `files` that are virtual: pipes the app serves. */
  virtualFiles: EnvFile[];
}

/**
 * Where an environment is written: its files and where each stands against
 * the vault, with Git and cloud folders that would take its values along,
 * and the action a file needs. A remote environment gets files only while
 * the vault is unlocked.
 */
export function FilesSection({ env, files, whileUnlocked, virtualFiles }: FilesSectionProps) {
  const { t } = useTranslation();
  const envLabelOf = useEnvLabel();
  const headingId = useId();
  const statuses = useFileStatuses();
  const risks = useFileRisks();
  const [open, setOpen] = useState<Open | null>(null);
  const [stopping, setStopping] = useState<EnvFile | null>(null);
  const [ignoring, setIgnoring] = useState<EnvFile | null>(null);
  const label = envLabelOf(env);
  const makeLocal = useMakeLocal(env);
  const ignore = useVaultMutation((file: EnvFile) => api.envsFilesIgnore(env.id, file), {
    success: (_, file) => t('envs.center.ignored', { file: fileName(file) }),
    onSuccess: () => {
      setIgnoring(null);
      void refreshFileReports();
    },
    onError: (error, file) => ignoreFailed(t, error, file),
  });
  const statusOf = (file: EnvFile): EnvFileStatus | undefined =>
    statuses.data?.find((status) => status.envId === env.id && sameFile(status.file, file));
  const reportOf = (file: EnvFile): EnvFileReport | undefined =>
    risks.data?.find((report) => report.envId === env.id && sameFile(report.file, file));

  if (env.inTrash) return null;

  return (
    <section aria-labelledby={headingId} className="flex flex-col gap-2.5">
      <div className="flex items-center gap-2">
        <h3 id={headingId} className="text-[13px] font-semibold">
          {t('envs.files.title')}
          {files.length > 0 ? (
            <span className="ml-1.5 font-normal text-subtle tabular-nums">{files.length}</span>
          ) : null}
        </h3>
        <Button
          variant="soft"
          size="sm"
          className="ml-auto"
          icon={<FilePlus2 className="size-3.5" strokeWidth={2.2} />}
          onClick={() => setOpen({ kind: 'bind' })}
        >
          {t('envs.files.add')}
        </Button>
      </div>

      {env.kind === 'remote' && files.length === 0 ? (
        <div className="flex flex-wrap items-center gap-2 rounded-xl border border-line bg-ink/[0.025] px-3 py-2">
          <p className="min-w-0 flex-1 text-[12.5px] text-muted">{t('envs.files.remoteNote')}</p>
          <Button variant="ghost" size="sm" loading={makeLocal.pending} onClick={makeLocal.start}>
            {t('envs.kind.makeLocal')}
          </Button>
        </div>
      ) : files.length === 0 ? (
        <p className="rounded-xl border border-dashed border-ink/[0.14] px-3 py-3 text-[12.5px] leading-[19px] text-muted">
          {t('envs.files.emptyText')}
        </p>
      ) : (
        <>
          {env.project
            ? [...new Set(files.map((file) => file.folder))].map((folder) => (
                <AgentPrompt
                  key={folder}
                  project={env.project ?? ''}
                  folder={folder}
                  onChoose={() => setOpen({ kind: 'agents', folder })}
                />
              ))
            : null}
          <ul
            aria-label={t('envs.files.listLabel', { env: label })}
            className="flex flex-col gap-1.5"
          >
            {files.map((file) => (
              <FileRow
                key={`${file.folder}\n${file.path}`}
                envId={env.id}
                file={file}
                level={levelOf(file, whileUnlocked, virtualFiles)}
                remote={env.kind === 'remote'}
                status={statusOf(file)}
                statusFailed={statuses.isError}
                report={reportOf(file)}
                onCompare={() => setOpen({ kind: 'compare', file })}
                onIgnore={() => setIgnoring(file)}
                onAgents={
                  env.project ? () => setOpen({ kind: 'agents', folder: file.folder }) : undefined
                }
                onStop={() => setStopping(file)}
              />
            ))}
          </ul>
        </>
      )}

      <Dialog open={open !== null} onOpenChange={(next) => (next ? undefined : setOpen(null))}>
        {open?.kind === 'bind' ? (
          <BindFileDialog
            env={env}
            bound={files}
            onDone={(conflict) => setOpen(conflict ? { kind: 'compare', file: conflict } : null)}
          />
        ) : null}
        {open?.kind === 'compare' ? (
          <FileCompareDialog envId={env.id} file={open.file} onDone={() => setOpen(null)} />
        ) : null}
        {open?.kind === 'agents' && env.project ? (
          <AgentRulesFor project={env.project} folder={open.folder} onDone={() => setOpen(null)} />
        ) : null}
      </Dialog>
      <StopDialog
        // Opened afresh for each file, so its choice starts from that file's level.
        key={stopping ? `${stopping.folder}\n${stopping.path}` : 'none'}
        envId={env.id}
        file={stopping}
        level={stopping ? levelOf(stopping, whileUnlocked, virtualFiles) : 'always'}
        fileThere={stopping !== null && savedOver(statusOf(stopping))}
        onDone={() => setStopping(null)}
      />
      <ConfirmDialog
        open={ignoring !== null}
        onOpenChange={(next) => (next ? undefined : setIgnoring(null))}
        title={t('envs.center.ignoreTitle', { file: ignoring ? fileName(ignoring) : '' })}
        description={t('envs.center.ignoreText', {
          repository: (ignoring && reportOf(ignoring)?.git?.repository) ?? '',
        })}
        confirmLabel={t('envs.center.ignoreConfirm')}
        busy={ignore.isPending}
        onConfirm={() => ignoring && ignore.mutate(ignoring)}
      />
      {makeLocal.dialog}
    </section>
  );
}

interface FileRowProps {
  envId: string;
  file: EnvFile;
  level: FileLevel;
  /** The environment is remote: its files stay at level 2. */
  remote: boolean;
  status: EnvFileStatus | undefined;
  /** The states couldn't be fetched. */
  statusFailed: boolean;
  /** What Git and cloud folders make of it, once known. */
  report: EnvFileReport | undefined;
  onCompare: () => void;
  onIgnore: () => void;
  /** Opens the AI tools' rules of the file's folder; none outside a project. */
  onAgents?: () => void;
  onStop: () => void;
}

/** One file: where it is, where it stands, what would take it along, and the action it needs. */
function FileRow({
  envId,
  file,
  level,
  remote,
  status,
  statusFailed,
  report,
  onCompare,
  onIgnore,
  onAgents,
  onStop,
}: FileRowProps) {
  const { t } = useTranslation();
  const { navigate } = useRouter();
  const state = status?.state;
  const look = state ? stateLook(state) : null;
  const tone = TONE_CLASSES[look?.tone ?? 'neutral'];
  const name = bindingPath(file);
  const writeAgain = useVaultMutation(() => api.envsFilesResolve(envId, file, 'vault', null), {
    onSuccess: (synced) => announceSynced(t, synced, navigate),
    onError: (error) => {
      // It came back meanwhile: then it is a comparison, not a write.
      if (!isFileConflict(error)) return false;
      toast.warning(t('envs.files.errors.fileBack', { file: fileName(file) }));
      return true;
    },
  });
  const setLevel = useVaultMutation(
    async (next: FileLevel) => {
      // A virtual file turns on running in the background: said if it was off.
      const before = next === 'virtual' ? await api.backgroundStatus().catch(() => null) : null;
      const status = await api.envsFilesSetLevel(envId, file, next);
      // Said only if it is on now: turning it on may have failed.
      const after = before ? await api.backgroundStatus().catch(() => null) : null;
      return { status, turnedOn: before?.enabled === false && after?.enabled === true };
    },
    {
      success: ({ turnedOn }, next) =>
        t(turnedOn ? 'envs.files.level.nowVirtualKeepRunning' : NOW_AT[next], {
          file: fileName(file),
        }),
      onSuccess: (_, next) => {
        void refreshFileReports();
        if (next === 'virtual') void queryClient.invalidateQueries({ queryKey: backgroundKey });
      },
    },
  );
  const git = report?.git?.state;
  const missing = report ? missingNames(report) : [];
  const Icon = look?.icon;
  const explained = state && needsAction(state) ? levelStateText(t, state, level) : null;
  return (
    <li className="flex items-center gap-2.5 rounded-xl border border-ink/[0.07] bg-ink/[0.025] px-3 py-2">
      <span
        aria-hidden="true"
        className={cn('grid size-7 shrink-0 place-items-center rounded-lg border', tone.tile)}
      >
        {Icon ? <Icon className="size-[14px]" strokeWidth={2} /> : null}
      </span>
      <span className="flex min-w-0 flex-1 flex-col gap-0.5">
        <span
          className="selectable truncate font-mono text-[12.5px] text-fg"
          title={status?.location ?? name}
        >
          <span className="text-subtle">{file.folder}/</span>
          {file.path}
        </span>
        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
          <span className={cn('text-[12px]', statusFailed && !state ? 'text-warning' : tone.text)}>
            {state
              ? levelStateLabel(t, state, level)
              : statusFailed
                ? t('envs.files.statusFailed')
                : t('common.loading')}
          </span>
          {level === 'whileUnlocked' ? (
            <Badge tone="violet">{t('envs.files.level.badge')}</Badge>
          ) : null}
          {level === 'virtual' ? (
            <Badge tone="cyan">{t('envs.files.level.badgeVirtual')}</Badge>
          ) : null}
          {git === 'untracked' ? (
            <Badge tone="warning">{t('envs.center.gitUntracked')}</Badge>
          ) : null}
          {git === 'tracked' ? <Badge tone="critical">{t('envs.center.gitTracked')}</Badge> : null}
          {report?.cloud ? <Badge tone="warning">{cloudBadge(t, report.cloud)}</Badge> : null}
          {missing.length > 0 ? (
            <Badge tone="info">{t('envs.center.exampleBadge', { count: missing.length })}</Badge>
          ) : null}
        </span>
        {state && explained ? (
          <span className="text-[12px] leading-[17px] text-muted" title={stateDetail(state)}>
            {explained}
          </span>
        ) : null}
        {missing.length > 0 && report?.example ? (
          // Which names, as the Files view lists them: the user adds them here.
          <span className="text-[12px] leading-[17px] text-muted">
            {t('envs.center.exampleText', { file: report.example.file })}{' '}
            <span className="selectable font-mono text-[11.5px] text-fg-2">
              {missing.join(', ')}
            </span>
          </span>
        ) : null}
      </span>
      {state?.type === 'conflict' ? (
        <Button
          size="sm"
          aria-label={t('envs.files.compareLabel', { file: name })}
          onClick={onCompare}
        >
          {t('envs.files.compare')}
        </Button>
      ) : null}
      {state?.type === 'missing' ? (
        <Button
          size="sm"
          aria-label={t('envs.files.writeAgainLabel', { file: name })}
          loading={writeAgain.isPending}
          onClick={() => writeAgain.mutate(undefined)}
        >
          {t('envs.files.writeAgain')}
        </Button>
      ) : null}
      <Menu>
        <MenuTrigger asChild>
          <IconButton
            label={t('envs.files.fileMenu', { file: name })}
            icon={<MoreHorizontal className="size-4" strokeWidth={2} />}
          />
        </MenuTrigger>
        <MenuContent align="end">
          {git === 'untracked' ? (
            <MenuItem icon={<GitBranch className="size-4" />} onSelect={onIgnore}>
              {t('envs.center.ignore')}
            </MenuItem>
          ) : null}
          {level !== 'always' && !remote ? (
            <MenuItem
              icon={<FileText className="size-4" />}
              onSelect={() => setLevel.mutate('always')}
            >
              {t('envs.files.level.makeAlways')}
            </MenuItem>
          ) : null}
          {level !== 'whileUnlocked' ? (
            <MenuItem
              icon={<LockKeyhole className="size-4" />}
              onSelect={() => setLevel.mutate('whileUnlocked')}
            >
              {t('envs.files.level.makeWhileUnlocked')}
            </MenuItem>
          ) : null}
          {level !== 'virtual' && platform !== 'windows' ? (
            <MenuItem
              icon={<Cable className="size-4" />}
              onSelect={() => setLevel.mutate('virtual')}
            >
              {t('envs.files.level.makeVirtual')}
            </MenuItem>
          ) : null}
          {onAgents ? (
            <MenuItem icon={<Bot className="size-4" />} onSelect={onAgents}>
              {t('envs.agents.menu')}
            </MenuItem>
          ) : null}
          <MenuItem icon={<Unlink className="size-4" />} onSelect={onStop}>
            {t('envs.files.stop')}
          </MenuItem>
        </MenuContent>
      </Menu>
    </li>
  );
}

/**
 * A virtual file's place holds a regular file saved over its pipe: the
 * vault couldn't take it yet.
 */
const savedOver = (status: EnvFileStatus | undefined) =>
  status?.level === 'virtual' && ['conflict', 'invalid', 'fileChanged'].includes(status.state.type);

interface StopDialogProps {
  envId: string;
  file: EnvFile | null;
  /** A virtual file's place holds a regular file, which may be deleted too. */
  fileThere: boolean;
  /**
   * The file's level: one on disk only while the vault is unlocked is
   * deleted by default; a virtual one has nothing to keep.
   */
  level: FileLevel;
  onDone: () => void;
}

/**
 * Stops writing to a file, and deletes it too if asked (only when nothing is
 * lost). A file kept only while the vault is unlocked is deleted unless the
 * user keeps it: the app wouldn't remove it any more. A virtual file's pipe
 * goes either way.
 */
function StopDialog({ envId, file, level, fileThere, onDone }: StopDialogProps) {
  const { t } = useTranslation();
  const whileUnlocked = level === 'whileUnlocked';
  // Only the pipe: nothing to keep or delete.
  const virtual = level === 'virtual' && !fileThere;
  const [deleteFile, setDeleteFile] = useState(whileUnlocked);
  const [notDeleted, setNotDeleted] = useState(false);
  const name = file ? fileName(file) : '';
  const close = () => {
    setDeleteFile(whileUnlocked);
    setNotDeleted(false);
    onDone();
  };
  const stop = useVaultMutation(
    (target: EnvFile) => api.envsFilesUnbind(envId, target, deleteFile),
    {
      success: () =>
        deleteFile && !virtual
          ? t('envs.files.unbind.deleted', { file: name })
          : t('envs.files.unbind.done', { file: name }),
      onSuccess: () => {
        void refreshFileReports();
        close();
      },
      onError: (error) => {
        // The file holds values the vault lacks: nothing was changed.
        if (!isFileConflict(error)) return false;
        setNotDeleted(true);
        setDeleteFile(false);
        return true;
      },
    },
  );
  return (
    <Dialog open={file !== null} onOpenChange={(next) => (next ? undefined : close())}>
      <DialogContent section="envs" className="max-w-[460px]">
        <DialogHeader
          icon={
            <Tile tone="slate" size={44}>
              <Unlink className="size-[20px]" strokeWidth={2} />
            </Tile>
          }
          title={t('envs.files.unbind.title', { file: name })}
          description={virtual ? t('envs.files.unbind.textVirtual') : t('envs.files.unbind.text')}
        />
        <DialogBody>
          {notDeleted ? (
            <p
              role="alert"
              className="rounded-xl border border-warning-solid/30 bg-warning-solid/[0.08] px-3 py-2 text-[12.5px] text-fg-2"
            >
              {t('envs.files.errors.notDeleted', { file: name })}
            </p>
          ) : null}
          {virtual ? null : (
            <div className="flex flex-col gap-1">
              <Checkbox
                checked={deleteFile}
                onCheckedChange={setDeleteFile}
                label={t('envs.files.unbind.delete')}
              />
              <p className="pl-[28px] text-[12px] text-subtle">
                {t('envs.files.unbind.deleteHint')}
              </p>
              {whileUnlocked && !deleteFile ? (
                <p className="pl-[28px] text-[12px] text-warning">
                  {t('envs.files.unbind.keepWhileUnlocked')}
                </p>
              ) : null}
            </div>
          )}
        </DialogBody>
        <DialogFooter>
          <Button size="lg" onClick={close}>
            {t('common.cancel')}
          </Button>
          <Button
            size="lg"
            variant={deleteFile && !virtual ? 'danger' : 'primary'}
            loading={stop.isPending}
            onClick={() => file && stop.mutate(file)}
          >
            {t('envs.files.unbind.confirm')}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

interface AgentPromptProps {
  project: string;
  folder: string;
  onChoose: () => void;
}

/**
 * Once per folder: AI tools used here could read its managed files, and
 * their ignore files lack them. The user chooses, or says not here.
 */
function AgentPrompt({ project, folder, onChoose }: AgentPromptProps) {
  const { t } = useTranslation();
  const rules = useAgentRules(project, folder);
  const decline = useVaultMutation(() => api.envsAgentsDecline(project, folder), {
    success: () => t('envs.agents.declined', { folder }),
    onSuccess: () => void refreshFileReports(),
  });
  const view = rules.data;
  const tools = view ? offered(view) : [];
  if (!view || view.choice !== null || tools.length === 0) return null;
  return (
    <div
      role="note"
      data-hue="agent"
      className="flex flex-col gap-2 rounded-xl border border-[rgb(var(--accent-rgb)/0.25)] bg-[rgb(var(--accent-rgb)/0.07)] px-3 py-2.5"
    >
      <p className="flex items-start gap-2 text-[12.5px] leading-[18px] text-fg-2">
        <Bot
          aria-hidden="true"
          className="mt-px size-4 shrink-0 text-[var(--accent-text)]"
          strokeWidth={2}
        />
        <span className="min-w-0">
          {t('envs.agents.prompt', {
            count: tools.length,
            tools: tools.map((x) => AGENT_NAMES[x.tool]).join(', '),
            folder,
          })}
        </span>
      </p>
      <div className="flex flex-wrap justify-end gap-2">
        <Button
          variant="ghost"
          size="sm"
          loading={decline.isPending}
          onClick={() => decline.mutate(undefined)}
        >
          {t('envs.agents.notHere')}
        </Button>
        <Button size="sm" onClick={onChoose}>
          {t('envs.agents.choose')}
        </Button>
      </div>
    </div>
  );
}

interface AgentRulesForProps {
  project: string;
  folder: string;
  onDone: () => void;
}

/** The AI tools' rules dialog of a folder, once they are read. */
function AgentRulesFor({ project, folder, onDone }: AgentRulesForProps) {
  const { t } = useTranslation();
  const rules = useAgentRules(project, folder);
  if (rules.data) return <AgentRulesDialog project={project} view={rules.data} onDone={onDone} />;
  return (
    <DialogContent section="envs" className="max-w-[460px]">
      <DialogHeader
        title={t('envs.agents.title')}
        description={rules.isError ? t('envs.agents.unreadable', { folder }) : t('common.loading')}
      />
      <DialogFooter>
        <Button size="lg" onClick={onDone}>
          {t('common.close')}
        </Button>
      </DialogFooter>
    </DialogContent>
  );
}
