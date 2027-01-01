// The QR code a phone scans (docs/phone-sync.md): "Add a phone", for the
// phone to become one of the user's devices, or, on a computer without a
// vault, "Get my vault from a phone", for the phone to give it. Once a phone
// has scanned it and connected, the pairing dialog takes over with the
// usual steps. A phone without the app gets it first: "No app on the
// phone yet?" shows a code for the release page instead.

import { useQuery } from '@tanstack/react-query';
import { ArrowLeft, Copy, Download, MonitorOff, RefreshCw, Smartphone } from 'lucide-react';
import { Fragment, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { toast } from 'sonner';
import { api } from '@/api/commands';
import { toastError } from '@/api/useAppMutation';
import type { GetApp } from '@/bindings/GetApp';
import type { InviteCode } from '@/bindings/InviteCode';
import { Button } from '@/components/ui/Button';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
} from '@/components/ui/Dialog';
import { IconButton } from '@/components/ui/IconButton';
import { Spinner } from '@/components/ui/Spinner';
import { Tile } from '@/components/ui/Tile';
import { copyText } from '@/lib/clipboard';
import { platform } from '@/lib/platform';
import { FirewallNotice } from './FirewallNotice';
import { clock, isActive } from './model';
import { useNearby } from './queries';
import { useCountdown } from './useCountdown';

/** Modules of light around the code, as the QR standard asks. */
const QUIET = 4;

export function AddPhoneDialog({
  open,
  onClose,
  join = false,
}: {
  open: boolean;
  onClose: () => void;
  /** This computer, without a vault, gets it from the phone. */
  join?: boolean;
}) {
  const { t } = useTranslation();
  const status = useNearby().data;
  const [code, setCode] = useState<InviteCode | null>(null);
  const [loading, setLoading] = useState(false);
  // The pairing code, or where the phone gets the app first.
  const [view, setView] = useState<'code' | 'app'>('code');
  const getAppButton = useRef<HTMLButtonElement>(null);
  const left = useCountdown(status?.inviteUntil ?? null);
  // The code shows while the computer listens for it: once it doesn't (out
  // of time, or a phone took it), the code is gone.
  const live = code !== null && status?.inviteUntil != null;

  // Whether a code should show: a show that resolves once the dialog has
  // closed (or gone with the page, or the vault locking) stops it at once,
  // so the computer never listens with no dialog up.
  const wanted = useRef(false);
  // Counts the requests for a code: only the latest one's answer counts, as
  // the computer shows only the latest call's code.
  const latest = useRef(0);
  const invite = join ? api.nearbyJoinInvite : api.nearbyInvite;
  const stop = () => void invite(false).catch(() => undefined);

  const show = async () => {
    const request = ++latest.current;
    setLoading(true);
    try {
      const shown = await invite(true);
      if (request !== latest.current) return;
      if (wanted.current) setCode(shown);
      else if (shown) stop();
    } catch (error) {
      if (request !== latest.current) return;
      if (wanted.current) toastError(t, error);
      setCode(null);
    } finally {
      if (request === latest.current) setLoading(false);
    }
  };
  const close = () => {
    wanted.current = false;
    setCode(null);
    setLoading(false);
    stop();
    onClose();
  };
  // Back from getting the app: a new code if this one ran out meanwhile,
  // and focus where it was.
  const back = () => {
    setView('code');
    if (!live && !loading) void show();
    requestAnimationFrame(() => getAppButton.current?.focus());
  };

  // A new code each time the dialog opens.
  // biome-ignore lint/correctness/useExhaustiveDependencies: only on opening
  useEffect(() => {
    wanted.current = open;
    if (open) {
      setView('code');
      void show();
    }
  }, [open]);

  // Unmounted while a code shows (the page left, the vault locked): it stops.
  // biome-ignore lint/correctness/useExhaustiveDependencies: only on unmount; the kind of code doesn't change meanwhile
  useEffect(
    () => () => {
      if (wanted.current) {
        wanted.current = false;
        stop();
      }
    },
    [],
  );

  // A phone connected: the pairing dialog goes on from here.
  const phone = isActive(status?.pairing) && (status?.pairing?.phone ?? false);
  useEffect(() => {
    if (open && phone) {
      wanted.current = false;
      setCode(null);
      onClose();
    }
  }, [open, phone, onClose]);

  const size = code ? code.size + 2 * QUIET : 0;
  return (
    <Dialog open={open} onOpenChange={(next) => next || close()}>
      <DialogContent section="nearby" className="max-w-[460px]">
        {/* Screen readers say the dialog's title only when it opens: the
            other view's title is said here when it shows. */}
        <p role="status" className="sr-only">
          {view === 'app' ? t('nearby.phone.app.title') : ''}
        </p>
        {view === 'app' ? (
          <GetAppView onBack={back} onClose={close} />
        ) : (
          <>
            <DialogHeader
              icon={
                <Tile tone="orange" size={44} glow>
                  <Smartphone className="size-5" strokeWidth={2} />
                </Tile>
              }
              title={t(join ? 'nearby.phone.join.title' : 'nearby.phone.title')}
              description={t(join ? 'nearby.phone.join.description' : 'nearby.phone.description')}
            />
            <DialogBody>
              <div className="flex flex-col items-center gap-4">
                {/* Black on white in either theme, as cameras read QR codes best;
                theme colours would invert in dark mode. */}
                <div className="grid size-[232px] place-items-center rounded-2xl bg-white p-2 shadow-[inset_0_0_0_1px_rgb(0_0_0/0.08)]">
                  {live ? (
                    <svg
                      role="img"
                      aria-label={t('nearby.phone.qr')}
                      viewBox={`${-QUIET} ${-QUIET} ${size} ${size}`}
                      className="size-full"
                      shapeRendering="crispEdges"
                    >
                      <path d={code.path} fill="#000" />
                    </svg>
                  ) : loading ? (
                    <Spinner className="size-6 text-black/50" />
                  ) : null}
                  {/* Said once when the code goes; the time left ticks silently. */}
                  <p
                    role="status"
                    className={
                      live || loading
                        ? 'sr-only'
                        : 'px-6 text-center text-[13px] leading-5 text-black/70'
                    }
                  >
                    {live || loading ? '' : t('nearby.phone.expired')}
                  </p>
                </div>
                <p className="min-h-[18px] text-[12.5px] leading-[18px] text-subtle">
                  {live && left !== null ? t('nearby.phone.left', { time: clock(left) }) : null}
                </p>
                <ol className="flex w-full list-decimal flex-col gap-1.5 pl-5 text-[13px] leading-5 text-fg-2 marker:text-subtle">
                  <li>{t(join ? 'nearby.phone.join.step1' : 'nearby.phone.step1')}</li>
                  <li>{t('nearby.phone.step2')}</li>
                </ol>
                <button
                  ref={getAppButton}
                  type="button"
                  onClick={() => setView('app')}
                  className="-my-0.5 inline-flex items-center gap-1.5 self-start rounded py-0.5 text-[13px] font-medium leading-5 text-[var(--accent-text)] decoration-current/40 underline-offset-[3px] outline-none hover:underline focus-visible:ring-2 focus-visible:ring-[rgb(var(--focus-rgb)/var(--ring-alpha))]"
                >
                  <Download aria-hidden="true" className="size-3.5" strokeWidth={2} />
                  {t('nearby.phone.app.link')}
                </button>
                <p className="w-full text-[12.5px] leading-[18px] text-subtle">
                  {t('nearby.phone.wifi')}
                </p>
                <FirewallNotice />
                {platform === 'linux' ? (
                  <p className="flex w-full gap-2 text-[12.5px] leading-[18px] text-subtle">
                    <MonitorOff
                      aria-hidden="true"
                      className="mt-px size-3.5 shrink-0"
                      strokeWidth={2}
                    />
                    {t('nearby.phone.share')}
                  </p>
                ) : null}
              </div>
            </DialogBody>
            <DialogFooter>
              <Button
                size="lg"
                icon={<RefreshCw aria-hidden="true" className="size-4" strokeWidth={2} />}
                loading={loading}
                onClick={() => void show()}
              >
                {t('nearby.phone.newCode')}
              </Button>
              {/* Focus starts here rather than on the header's close button,
              whose tooltip would cover the description. */}
              {/* biome-ignore lint/a11y/noAutofocus: the dialog's first focus */}
              <Button size="lg" variant="primary" autoFocus onClick={close}>
                {t('common.close')}
              </Button>
            </DialogFooter>
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

/** `text` wrapping only after each `mark`: an address after its slashes, a fingerprint after its colons. */
function breakAfter(text: string, mark: string) {
  const parts = text.split(mark);
  return parts.map((part, index) => (
    // biome-ignore lint/suspicious/noArrayIndexKey: the parts of one fixed text
    <Fragment key={index}>
      {part}
      {index < parts.length - 1 ? (
        <>
          {mark}
          <wbr />
        </>
      ) : null}
    </Fragment>
  ));
}

/**
 * Where a phone without the app gets it: a code for the latest release's
 * page (the address is built in, not read from the network), the address
 * itself, and the certificate the APK must be signed with.
 */
function GetAppView({ onBack, onClose }: { onBack: () => void; onClose: () => void }) {
  const { t } = useTranslation();
  const app = useQuery({
    queryKey: ['nearby', 'getApp'],
    queryFn: api.nearbyGetApp,
    staleTime: Number.POSITIVE_INFINITY,
  });
  const data: GetApp | undefined = app.data;
  const size = data ? data.size + 2 * QUIET : 0;
  const copy = (text: string, done: string) => {
    copyText(text)
      .then(() => toast.success(done, { id: 'get-app-copy' }))
      .catch((error: unknown) => toastError(t, error));
  };
  return (
    <>
      <DialogHeader
        icon={
          <Tile tone="orange" size={44} glow>
            <Download className="size-5" strokeWidth={2} />
          </Tile>
        }
        title={t('nearby.phone.app.title')}
        description={t('nearby.phone.app.description')}
      />
      <DialogBody>
        <div className="flex flex-col items-center gap-4">
          {/* As the pairing code: black on white in either theme. */}
          <div className="grid size-[232px] place-items-center rounded-2xl bg-white p-2 shadow-[inset_0_0_0_1px_rgb(0_0_0/0.08)]">
            {data ? (
              <svg
                role="img"
                aria-label={t('nearby.phone.app.qr')}
                viewBox={`${-QUIET} ${-QUIET} ${size} ${size}`}
                className="size-full"
                shapeRendering="crispEdges"
              >
                <path d={data.path} fill="#000" />
              </svg>
            ) : app.isError ? (
              <p role="status" className="px-6 text-center text-[13px] leading-5 text-black/70">
                {t('nearby.phone.app.failed')}
              </p>
            ) : (
              <Spinner className="size-6 text-black/50" />
            )}
          </div>
          {data ? (
            <div className="flex w-full items-start gap-1 rounded-xl border border-line bg-fill-subtle py-1.5 pr-1.5 pl-3">
              <span className="min-w-0 flex-1 select-text break-words py-1 font-mono text-[12px] leading-[18px] text-fg-2">
                {breakAfter(data.url, '/')}
              </span>
              <IconButton
                label={t('nearby.phone.app.copyLink')}
                icon={<Copy className="size-3.5" strokeWidth={1.9} />}
                onClick={() => copy(data.url, t('nearby.phone.app.linkCopied'))}
                className="shrink-0"
              />
            </div>
          ) : null}
          <ol className="flex w-full list-decimal flex-col gap-1.5 pl-5 text-[13px] leading-5 text-fg-2 marker:text-subtle">
            <li>{t('nearby.phone.app.step1')}</li>
            <li>{t('nearby.phone.app.step2')}</li>
            <li>{t('nearby.phone.app.step3')}</li>
          </ol>
          {data?.fingerprint ? (
            <div className="flex w-full flex-col gap-1">
              <p className="text-[12.5px] font-medium leading-[18px] text-fg-2">
                {t('nearby.phone.app.fingerprint')}
              </p>
              <div className="flex items-start gap-1">
                <span className="min-w-0 flex-1 select-text break-words font-mono text-[11.5px] leading-[17px] text-subtle">
                  {breakAfter(data.fingerprint, ':')}
                </span>
                <IconButton
                  label={t('nearby.phone.app.copyFingerprint')}
                  icon={<Copy className="size-3.5" strokeWidth={1.9} />}
                  onClick={() =>
                    copy(data.fingerprint ?? '', t('nearby.phone.app.fingerprintCopied'))
                  }
                  className="-mt-1.5 shrink-0"
                />
              </div>
              <p className="text-[12.5px] leading-[18px] text-subtle">
                {t('nearby.phone.app.fingerprintHint')}
              </p>
            </div>
          ) : null}
        </div>
      </DialogBody>
      <DialogFooter>
        <Button size="lg" onClick={onClose}>
          {t('common.close')}
        </Button>
        {/* Focus starts on where the user goes next. */}
        <Button
          size="lg"
          variant="primary"
          autoFocus
          icon={<ArrowLeft aria-hidden="true" className="size-4" strokeWidth={2} />}
          onClick={onBack}
        >
          {t('nearby.phone.app.back')}
        </Button>
      </DialogFooter>
    </>
  );
}
