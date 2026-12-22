import {
  createContext,
  type ReactNode,
  use,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState,
} from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { useAppMutation } from '@/api/useAppMutation';
import type { KeyView } from '@/bindings/KeyView';
import { Dialog } from '@/components/ui/Dialog';
import { UnlockDialog } from '@/features/agent/UnlockDialog';
import { AddHostDialog } from '@/features/hosts/AddHostDialog';
import { GenerateKeyDialog } from '@/features/keys/GenerateKeyDialog';
import { PassphraseDialog } from '@/features/keys/PassphraseDialog';
import { RotateKeyDialog } from '@/features/keys/rotation/RotateKeyDialog';
import { UnlockVaultDialog } from '@/features/passwords/UnlockVaultDialog';
import { useSetMember } from '@/features/projects/actions';
import { startingProject } from '@/features/projects/ProjectField';
import { useProjects } from '@/features/projects/queries';
import { useSettings } from '@/lib/settings';
import { useRouter } from './router';

/** A new key, the server made with it, and the project they went into. */
type Created = (key: KeyView, hostAlias: string | undefined, project: string | null) => void;

type Open =
  | { kind: 'generate'; onCreated?: Created; forServer?: boolean }
  | { kind: 'addHost'; onSaved?: (alias: string, project: string | null) => void }
  | { kind: 'passphrase'; key: KeyView; suggest: boolean }
  | { kind: 'unlock'; key: KeyView; lifetime: number | null; onUnlocked?: () => void }
  | null;

interface VaultUnlock {
  description?: string;
  onUnlocked?: () => void;
}

interface DialogsValue {
  generateKey: () => void;
  /**
   * Generates a key and hands it to `onCreated`, staying on the current page;
   * with the server the dialog can add too, its alias, and the project they
   * went into. `forServer`: made for a server that exists, which it joins
   * the projects of once it signs in with it (no server, no Project field).
   */
  generateKeyFor: (onCreated: Created, options?: { forServer?: boolean }) => void;
  addHost: () => void;
  /** Adds a server and hands its name and project to `onSaved`, staying on the current page. */
  addHostFor: (onSaved: (alias: string, project: string | null) => void) => void;
  /** `suggest` starts with a generated passphrase, to be saved in the vault. */
  editPassphrase: (key: KeyView, options?: { suggest?: boolean }) => void;
  /**
   * Adds a key to the agent, asking for its passphrase when it has one, then
   * calls `onUnlocked`.
   */
  unlockKey: (key: KeyView, lifetime?: number | null, onUnlocked?: () => void) => void;
  /**
   * Opens the vault in a dialog, on whatever page or dialog is showing (it
   * opens above the others), then calls `onUnlocked`. `description` says what
   * it is opened for.
   */
  unlockVault: (options?: VaultUnlock) => void;
  importKey: () => Promise<void>;
  /** Replaces a key with a new one on its hosts; goes on with a rotation already started. */
  rotateKey: (key: KeyView) => void;
}

const DialogsContext = createContext<DialogsValue | null>(null);

/** App-wide dialogs, so any page (or the menu bar) can open them. */
export function DialogsProvider({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const { route, navigate } = useRouter();
  const settings = useSettings();
  const projects = useProjects().data ?? [];
  // Joins a project from inside the context (`useSetMember` asks to unlock
  // through these dialogs): set by `MemberSetter` below.
  const setMember = useRef<SetMember | null>(null);
  const [open, setOpen] = useState<Open>(null);
  const close = useCallback(() => setOpen(null), []);
  // Its own state, so it opens above another of these dialogs instead of
  // replacing it. It opens from code, not a Radix trigger, so focus goes back
  // by hand.
  const [vault, setVault] = useState<VaultUnlock | null>(null);
  // Its own state too: the key and vault dialogs it opens go above it.
  const [rotating, setRotating] = useState<KeyView | null>(null);
  const vaultOpener = useRef<HTMLElement | null>(null);
  const showVault = useCallback((next: VaultUnlock) => {
    const active = document.activeElement;
    vaultOpener.current = active instanceof HTMLElement && active !== document.body ? active : null;
    setVault(next);
  }, []);
  const closeVault = useCallback(() => {
    const element = vaultOpener.current;
    vaultOpener.current = null;
    setVault(null);
    requestAnimationFrame(() => setTimeout(() => element?.isConnected && element.focus(), 0));
  }, []);

  // `pnpm dev` only: `?open=generate` or `?open=addHost` shows a dialog on load.
  useEffect(() => {
    if (!import.meta.env.DEV) return;
    const dialog = new URLSearchParams(window.location.search).get('open');
    if (dialog === 'generate' || dialog === 'addHost') setOpen({ kind: dialog });
  }, []);

  const addPlain = useAppMutation(
    (vars: { key: KeyView; lifetime: number | null }) =>
      api.agentAdd(vars.key.id, null, vars.lifetime),
    { success: (_, vars) => t('keys.unlocked', { name: vars.key.name }) },
  );
  // The backend opens the file dialog itself; `null` when it was cancelled.
  // Imported from a project (its page, or "← Shop"), the key joins it.
  const importMutation = useAppMutation((_into: string) => api.importKey(), {
    success: (key) => (key ? t('keys.imported', { name: key.name }) : undefined),
    onSuccess: (key, into) => {
      if (!key) return;
      const project = projects.find((p) => p.id === into);
      if (project && key.fingerprint) {
        setMember.current?.({
          project,
          member: { type: 'key', fingerprint: key.fingerprint },
          included: true,
          name: key.name,
        });
      }
      navigate({ page: 'keys', keyId: key.id });
    },
  });
  const here = startingProject(route, projects);

  const value = useMemo<DialogsValue>(
    () => ({
      generateKey: () => setOpen({ kind: 'generate' }),
      generateKeyFor: (onCreated, options) =>
        setOpen({ kind: 'generate', onCreated, forServer: options?.forServer }),
      addHost: () => setOpen({ kind: 'addHost' }),
      addHostFor: (onSaved) => setOpen({ kind: 'addHost', onSaved }),
      editPassphrase: (key, options) =>
        setOpen({ kind: 'passphrase', key, suggest: options?.suggest ?? false }),
      unlockKey: (key, lifetime = settings.defaultLifetime, onUnlocked) => {
        if (key.encrypted) setOpen({ kind: 'unlock', key, lifetime, onUnlocked });
        else addPlain.mutate({ key, lifetime }, { onSuccess: () => onUnlocked?.() });
      },
      unlockVault: (options) => showVault(options ?? {}),
      rotateKey: (key) => setRotating(key),
      importKey: async () => importMutation.mutate(here),
    }),
    [settings.defaultLifetime, addPlain, importMutation, showVault, here],
  );

  return (
    <DialogsContext value={value}>
      <MemberSetter into={setMember} />
      {children}
      <Dialog open={open !== null} onOpenChange={(next) => (next ? undefined : close())}>
        {open?.kind === 'generate' ? (
          <GenerateKeyDialog onDone={close} onCreated={open.onCreated} forServer={open.forServer} />
        ) : null}
        {open?.kind === 'addHost' ? <AddHostDialog onDone={close} onSaved={open.onSaved} /> : null}
        {open?.kind === 'passphrase' ? (
          <PassphraseDialog keyView={open.key} suggest={open.suggest} onDone={close} />
        ) : null}
        {open?.kind === 'unlock' ? (
          <UnlockDialog
            keyView={open.key}
            lifetime={open.lifetime}
            onDone={close}
            onUnlocked={open.onUnlocked}
          />
        ) : null}
      </Dialog>
      <Dialog
        open={rotating !== null}
        onOpenChange={(next) => (next ? undefined : setRotating(null))}
      >
        {rotating ? <RotateKeyDialog keyView={rotating} onDone={() => setRotating(null)} /> : null}
      </Dialog>
      <Dialog open={vault !== null} onOpenChange={(next) => (next ? undefined : closeVault())}>
        {vault ? (
          <UnlockVaultDialog
            description={vault.description}
            onUnlocked={vault.onUnlocked}
            onDone={closeVault}
          />
        ) : null}
      </Dialog>
    </DialogsContext>
  );
}

type SetMember = ReturnType<typeof useSetMember>['mutate'];

/** Hands `useSetMember`, which needs these dialogs, to their provider. */
function MemberSetter({ into }: { into: { current: SetMember | null } }) {
  const setMember = useSetMember();
  into.current = setMember.mutate;
  return null;
}

export function useDialogs(): DialogsValue {
  const value = use(DialogsContext);
  if (!value) throw new Error('useDialogs must be used inside <DialogsProvider>');
  return value;
}
