// The QR code a phone scans (docs/phone-sync.md): "Add a phone", for the
// phone to become one of the user's devices, or, on a computer without a
// vault, "Get my vault from a phone", for the phone to give it. Once a phone
// has scanned it and connected, the pairing dialog takes over with the
// usual steps.

import { MonitorOff, RefreshCw, Smartphone } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { api } from '@/api/commands';
import { toastError } from '@/api/useAppMutation';
import type { InviteCode } from '@/bindings/InviteCode';
import { Button } from '@/components/ui/Button';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogFooter,
  DialogHeader,
} from '@/components/ui/Dialog';
import { Spinner } from '@/components/ui/Spinner';
import { Tile } from '@/components/ui/Tile';
import { platform } from '@/lib/platform';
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

  // A new code each time the dialog opens.
  // biome-ignore lint/correctness/useExhaustiveDependencies: only on opening
  useEffect(() => {
    wanted.current = open;
    if (open) void show();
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
            <p className="w-full text-[12.5px] leading-[18px] text-subtle">
              {t('nearby.phone.wifi')}
            </p>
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
      </DialogContent>
    </Dialog>
  );
}
