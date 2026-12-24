// Starting over on this computer: `?startOver=` picks what the dialog and the
// card after it show. Without it, a few items are only here; `none`: nothing
// is; `kept`: the vault is in a cloud folder; `many`: a long list; `left`:
// some files stay. With `&vault=missing` it is over already.

import type { Elsewhere } from '@/bindings/Elsewhere';
import type { OnlyHere } from '@/bindings/OnlyHere';
import type { StartedOver } from '@/bindings/StartedOver';
import type { StartOverPreview } from '@/bindings/StartOverPreview';
import { isMockVaultUnlocked, removeMockVault } from './vault';

const params = new URLSearchParams(window.location.search);
const SWITCH = params.get('startOver');
const DATA = '~/Library/Application Support/dev.sshkeymanager.desktop';
const KEPT = '/Users/dev/Library/CloudStorage/Dropbox/Passwords/work-and-home.kdbx';

const item = (kind: OnlyHere['kind'], title: string, changed = false): OnlyHere => ({
  kind,
  title,
  changed,
});

function onlyHere(): OnlyHere[] {
  if (SWITCH === 'none' || SWITCH === 'kept') return [];
  const few = [
    item('login', 'GitHub', true),
    item('login', 'Grafana'),
    item('login', 'admin.shop.internal — the staging panel with a very long name to cut'),
    item('environment', 'Shop · backend · prod', true),
    item('project', 'Shop'),
    item('contact', 'MacBook Aziza'),
  ];
  if (SWITCH !== 'many') return few;
  return [...Array.from({ length: 40 }, (_, n) => item('login', `Login ${n + 1}`)), ...few];
}

const elsewhere = (): Elsewhere[] =>
  SWITCH === 'kept'
    ? []
    : [
        { name: 'Pixel 9', synced: '2026-12-20T18:04:00Z' },
        { name: 'iMac Studio', synced: '2026-12-03T09:12:00Z' },
      ];

const after = (justNow: boolean): StartedOver => ({
  justNow,
  changedHosts: SWITCH === 'none' ? [] : ['web-prod', 'db-replica.internal'],
  kept: SWITCH === 'kept' ? KEPT : null,
  setAside: SWITCH === 'kept' ? `${DATA}/vault-2026-12-24.kdbx` : null,
  otherDevices: true,
  left: SWITCH === 'left' ? [`${DATA}/chats`] : [],
});

let started: StartedOver | null =
  SWITCH !== null && params.get('vault') === 'missing' ? after(true) : null;

const fail = (code: string, message: string) => Promise.reject({ code, message });

export const startOverHandlers: Record<string, (args: Record<string, unknown>) => unknown> = {
  nearby_start_over_preview: (): StartOverPreview | Promise<never> => {
    if (!isMockVaultUnlocked()) return fail('vault_locked', 'the vault is locked');
    return { onlyHere: onlyHere(), elsewhere: elsewhere(), kept: SWITCH === 'kept' ? KEPT : null };
  },
  // The app would ask in a system dialog and restart.
  nearby_start_over: () => {
    if (!window.confirm('Start over on this computer?')) {
      return fail('cancelled', 'cancelled');
    }
    started = after(true);
    removeMockVault();
    return undefined;
  },
  nearby_started_over: () => {
    const now = started;
    if (started) started = { ...started, justNow: false };
    return now;
  },
  nearby_started_over_read: () => {
    started = null;
    return undefined;
  },
};
