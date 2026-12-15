import { isTauri } from '@tauri-apps/api/core';
import { openUrl } from '@tauri-apps/plugin-opener';
import {
  ExternalLink,
  Globe,
  RotateCcw,
  Shield,
  ShieldCheck,
  ShieldOff,
  TriangleAlert,
} from 'lucide-react';
import { type ReactNode, useId, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { toastError, useAppMutation } from '@/api/useAppMutation';
import { useDialogs } from '@/app/dialogs';
import type { AskBeforeFill } from '@/bindings/AskBeforeFill';
import type { PairedBrowser } from '@/bindings/PairedBrowser';
import { Badge } from '@/components/ui/Badge';
import { Button } from '@/components/ui/Button';
import { Callout } from '@/components/ui/Callout';
import { ConfirmDialog } from '@/components/ui/ConfirmDialog';
import { Select } from '@/components/ui/Select';
import { Switch } from '@/components/ui/Switch';
import { Tile } from '@/components/ui/Tile';
import { useVaultMutation } from '@/features/passwords/vault';
import { cn } from '@/lib/cn';
import { formatDate } from '@/lib/format';
import { useBrowserStatus } from './queries';

/** The extension's page in the Chrome Web Store; Edge and Brave install from it too. */
export const CHROME_WEB_STORE =
  'https://chromewebstore.google.com/detail/ssh-key-manager/lkmgdcanagjeajepncgokapkbihahddb';
/** The extension's page on addons.mozilla.org, which picks the user's language itself. */
export const FIREFOX_ADD_ONS = 'https://addons.mozilla.org/firefox/addon/ssh-key-manager/';

/** How often the app asks before a browser fills a login, from the most to the least. */
const ASK_LEVELS = [
  'eachLogin',
  'onceAfterUnlock',
  'never',
] as const satisfies readonly AskBeforeFill[];

const ASK_LABEL = {
  eachLogin: 'browser.askEachLogin',
  onceAfterUnlock: 'browser.askOnceAfterUnlock',
  never: 'browser.askNever',
} as const satisfies Record<AskBeforeFill, string>;

/** Less of a shield the less the app asks. */
const ASK_ICON = {
  eachLogin: ShieldCheck,
  onceAfterUnlock: Shield,
  never: ShieldOff,
} as const satisfies Record<AskBeforeFill, unknown>;

const ASK_HINT = {
  eachLogin: 'browser.askEachLoginHint',
  onceAfterUnlock: 'browser.askOnceAfterUnlockHint',
  never: 'browser.askNeverHint',
} as const satisfies Record<AskBeforeFill, string>;

/**
 * Browser autofill on the Settings page: the switch, which browsers can
 * reach the app, and the browsers paired with the vault. Styled like the
 * page's other groups.
 */
export function BrowserAutofillSection() {
  const { t, i18n } = useTranslation();
  const dialogs = useDialogs();
  const titleId = useId();
  const switchId = useId();
  const status = useBrowserStatus().data;
  const [confirm, setConfirm] = useState<PairedBrowser | null>(null);

  const toggle = useAppMutation((enabled: boolean) => api.browserSetEnabled(enabled));
  // Asking less is confirmed in a native dialog; a no leaves the setting as it
  // was and, as every declined confirmation, says nothing.
  const setAsk = useVaultMutation((ask: AskBeforeFill) => api.browserSetAskBeforeFill(ask));
  const revoke = useAppMutation((browser: PairedBrowser) => api.browserRevoke(browser.id), {
    success: (_, browser) => t('browser.disconnected', { browser: browser.browser }),
    onSuccess: () => setConfirm(null),
  });
  if (!status) return null;

  const openStore = async (url: string) => {
    try {
      if (isTauri()) await openUrl(url);
      else window.open(url, '_blank', 'noopener,noreferrer');
    } catch (error) {
      toastError(t, error);
    }
  };
  const name = (browser: PairedBrowser) =>
    t('browser.connectedOn', { browser: browser.browser, computer: browser.computer });
  // While the app asks, the choice shows; a no puts the saved one back.
  const ask = setAsk.isPending ? setAsk.variables : status.askBeforeFill;
  // Setting up again can't help a copy in a temporary folder or on a mounted volume.
  const unregistered =
    !status.temporaryLocation &&
    !status.mountedLocation &&
    status.browsers.some((browser) => !browser.registered);

  return (
    <section aria-labelledby={titleId} className="flex flex-col gap-2">
      <h2 id={titleId} className="px-1 text-[12px] font-semibold tracking-[0.02em] text-subtle">
        {t('browser.title')}
      </h2>
      <div className="glass flex flex-col divide-y divide-line-soft overflow-hidden rounded-2xl">
        <div className="flex min-h-[52px] items-center gap-3 px-4 py-2">
          <span className="flex min-w-0 flex-col">
            <span id={`${switchId}-label`} className="font-medium">
              {t('browser.enable')}
            </span>
            <span id={`${switchId}-hint`} className="text-[12px] text-subtle">
              {t('browser.enableHint')}
            </span>
          </span>
          <span className="ml-auto flex shrink-0 items-center">
            <Switch
              aria-labelledby={`${switchId}-label`}
              aria-describedby={`${switchId}-hint`}
              checked={status.enabled}
              disabled={toggle.isPending}
              onCheckedChange={(enabled) => toggle.mutate(enabled)}
            />
          </span>
        </div>

        <div className="flex min-h-[52px] items-center gap-3 px-4 py-2">
          <span className="flex min-w-0 flex-col">
            <span className="font-medium">{t('browser.extension')}</span>
            <span id={`${switchId}-store`} className="text-[12px] text-subtle">
              {t('browser.extensionHint')}
            </span>
          </span>
          <span className="ml-auto flex shrink-0 flex-wrap justify-end gap-1">
            <Button
              size="sm"
              variant="ghost"
              icon={<ExternalLink className="size-[15px]" strokeWidth={1.75} />}
              aria-describedby={`${switchId}-store`}
              onClick={() => void openStore(CHROME_WEB_STORE)}
            >
              Chrome Web Store
            </Button>
            <Button
              size="sm"
              variant="ghost"
              icon={<ExternalLink className="size-[15px]" strokeWidth={1.75} />}
              aria-describedby={`${switchId}-store`}
              onClick={() => void openStore(FIREFOX_ADD_ONS)}
            >
              Firefox Add-ons
            </Button>
          </span>
        </div>

        {status.enabled ? (
          <>
            {status.problem ? (
              <div className="px-4 py-3">
                <Callout tone="warning" icon={TriangleAlert}>
                  {t('browser.problem', { error: status.problem })}
                </Callout>
              </div>
            ) : null}
            {status.temporaryLocation ? (
              <div className="px-4 py-3">
                <Callout tone="warning" icon={TriangleAlert}>
                  {t('browser.temporary', { path: status.temporaryLocation })}
                </Callout>
              </div>
            ) : null}
            {status.mountedLocation ? (
              <div className="px-4 py-3">
                <Callout tone="warning" icon={TriangleAlert}>
                  {t('browser.mounted', { path: status.mountedLocation })}
                </Callout>
              </div>
            ) : null}

            <Row label={t('browser.browsers')}>
              {status.browsers.length === 0 ? (
                <span className="text-[12.5px] text-subtle">{t('browser.noBrowsers')}</span>
              ) : (
                <span className="flex flex-wrap justify-end gap-1.5">
                  {status.browsers.map((browser) =>
                    browser.registered ? (
                      <Badge key={browser.name} tone="accent">
                        {browser.name}
                      </Badge>
                    ) : (
                      <Badge key={browser.name} tone="warning">
                        {t('browser.notSetUp', { name: browser.name })}
                      </Badge>
                    ),
                  )}
                </span>
              )}
              {unregistered ? (
                <Button
                  size="sm"
                  variant="ghost"
                  icon={<RotateCcw className="size-[15px]" strokeWidth={1.75} />}
                  loading={toggle.isPending}
                  onClick={() => toggle.mutate(true)}
                >
                  {t('browser.setUpAgain')}
                </Button>
              ) : null}
            </Row>

            {ask ? (
              <div className="flex min-h-[52px] items-center gap-3 px-4 py-2">
                <span className="flex min-w-0 flex-col">
                  <span className="font-medium">{t('browser.ask')}</span>
                  {/* Never gives the most away: its hint reads as a warning, as the page's others do. */}
                  <span
                    id={`${switchId}-ask`}
                    className={cn('text-[12px]', ask === 'never' ? 'text-warning' : 'text-subtle')}
                  >
                    {t(ASK_HINT[ask])}
                  </span>
                </span>
                <span className="ml-auto flex shrink-0 items-center">
                  <Select
                    aria-label={t('browser.ask')}
                    aria-describedby={`${switchId}-ask`}
                    aria-busy={setAsk.isPending}
                    size="sm"
                    // Room for the longest level, "Один раз после разблокировки", in any system font.
                    className="w-[280px]"
                    value={ask}
                    // Not disabled while the app asks: that would drop the keyboard focus.
                    onValueChange={(next) => {
                      if (!setAsk.isPending) setAsk.mutate(next as AskBeforeFill);
                    }}
                    options={ASK_LEVELS.map((level) => {
                      const Icon = ASK_ICON[level];
                      return {
                        value: level,
                        label: t(ASK_LABEL[level]),
                        icon: (
                          <Icon
                            aria-hidden="true"
                            className="size-3.5 text-subtle"
                            strokeWidth={2}
                          />
                        ),
                      };
                    })}
                  />
                </span>
              </div>
            ) : null}

            <div className="flex flex-col gap-2 px-4 py-3">
              <span className="font-medium">{t('browser.connected')}</span>
              {status.paired === null ? (
                <div className="flex items-center gap-3">
                  <span className="min-w-0 text-[12.5px] text-muted">{t('browser.locked')}</span>
                  <Button
                    size="sm"
                    className="ml-auto"
                    onClick={() => dialogs.unlockVault({ description: t('browser.locked') })}
                  >
                    {t('passwords.unlock')}
                  </Button>
                </div>
              ) : status.paired.length === 0 ? (
                <p className="text-[12.5px] leading-[19px] text-subtle">
                  {t('browser.connectedNone')}
                </p>
              ) : (
                <ul className="flex flex-col gap-1">
                  {status.paired.map((browser) => (
                    <li key={browser.id} className="flex items-center gap-3 py-1">
                      <Tile tone="pink" size={30}>
                        <Globe className="size-4" strokeWidth={2} />
                      </Tile>
                      <span className="flex min-w-0 flex-col">
                        <span id={`${switchId}-${browser.id}`} className="truncate font-medium">
                          {name(browser)}
                        </span>
                        <span className="text-[12px] text-subtle">
                          {t('browser.connectedSince', {
                            date: formatDate(browser.paired, i18n.language),
                          })}
                        </span>
                      </span>
                      <Button
                        size="sm"
                        variant="danger"
                        className="ml-auto"
                        aria-describedby={`${switchId}-${browser.id}`}
                        onClick={() => setConfirm(browser)}
                      >
                        {t('browser.disconnect')}
                      </Button>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </>
        ) : null}
      </div>

      <ConfirmDialog
        open={confirm !== null}
        onOpenChange={(open) => (open ? undefined : setConfirm(null))}
        title={confirm ? t('browser.disconnectTitle', { browser: name(confirm) }) : ''}
        description={t('browser.disconnectText')}
        confirmLabel={t('browser.disconnect')}
        destructive
        busy={revoke.isPending}
        onConfirm={() => {
          if (confirm) revoke.mutate(confirm);
        }}
      />
    </section>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex min-h-[52px] items-center gap-3 px-4 py-2">
      <span className="shrink-0 font-medium">{label}</span>
      <span className="ml-auto flex min-w-0 items-center justify-end gap-2">{children}</span>
    </div>
  );
}
