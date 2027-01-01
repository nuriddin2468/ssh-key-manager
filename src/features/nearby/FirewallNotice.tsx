import { useQuery } from '@tanstack/react-query';
import { Copy, ShieldAlert, X } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { toastError } from '@/api/useAppMutation';
import { Callout } from '@/components/ui/Callout';
import { IconButton } from '@/components/ui/IconButton';
import { copyText } from '@/lib/clipboard';
import { platform } from '@/lib/platform';
import { nearbyKeys } from './queries';

/** Remembers, on this computer, the command whose notice the user hid. */
const HIDDEN_KEY = 'sshkm.firewall.hidden';
/** How soon the notice goes once the user ran the command. */
const CHECK_EVERY = 3000;

function storedHidden(): string | null {
  try {
    return localStorage.getItem(HIDDEN_KEY);
  } catch {
    return null;
  }
}

function storeHidden(command: string): void {
  try {
    localStorage.setItem(HIDDEN_KEY, command);
  } catch {
    // Without storage it stays hidden until the page reloads.
  }
}

/**
 * This computer's firewall may keep the user's devices out (Linux): the
 * command that lets them in, until a rule does. Where the app can't read the
 * rules it can't tell, so on a page that stays (`hideable`) the user can put
 * the notice away.
 */
export function FirewallNotice({ hideable = false }: { hideable?: boolean }) {
  const { t } = useTranslation();
  const [hidden, setHidden] = useState(storedHidden);
  const command = useQuery({
    queryKey: nearbyKeys.firewall,
    queryFn: api.nearbyFirewall,
    enabled: platform === 'linux',
    refetchInterval: (query) => (query.state.data ? CHECK_EVERY : false),
  }).data?.command;
  if (!command || (hideable && hidden === command)) return null;

  const copy = () => {
    copyText(command)
      .then(() => toast.success(t('nearby.firewall.copied'), { id: 'firewall-copy' }))
      .catch((error: unknown) => toastError(t, error));
  };
  return (
    <div className="relative w-full">
      <Callout
        tone="warning"
        icon={ShieldAlert}
        className={hideable ? 'pr-11 [&>div]:flex-1' : '[&>div]:flex-1'}
      >
        <p>{t('nearby.firewall.text')}</p>
        <div className="mt-1.5 flex items-start gap-1 rounded-lg border border-line bg-fill-subtle py-0.5 pr-0.5 pl-2.5">
          <code className="min-w-0 flex-1 select-text break-words py-1.5 font-mono text-[12px] leading-[18px] text-fg">
            {command}
          </code>
          <IconButton
            label={t('nearby.firewall.copy')}
            icon={<Copy className="size-3.5" strokeWidth={1.9} />}
            onClick={copy}
          />
        </div>
      </Callout>
      {hideable ? (
        <IconButton
          label={t('nearby.firewall.hide')}
          icon={<X className="size-3.5" strokeWidth={2} />}
          onClick={() => {
            storeHidden(command);
            setHidden(command);
          }}
          className="absolute top-1.5 right-1.5"
        />
      ) : null}
    </div>
  );
}
