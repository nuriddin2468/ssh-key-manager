// Mock Nearby for `pnpm dev`. Computers turn up a moment after the page
// starts looking:
// - pairing with the first goes through the code;
// - the second can't be reached;
// - the third has no vault and waits to be added as one of the user's
//   devices.
// The user's devices are this computer and an iMac on the network.
//
// URL switches:
// - `?nearby=incoming`: a fourth computer asks to pair a few seconds after
//   this one is shown, and sends a login; `&item=group`, `&item=key` or
//   `&item=server` makes it send a hosts file group, a public key or a
//   server's password instead.
// - `?vault=missing&nearby=join`: another computer gives this one its vault
//   a few seconds after "Get it from my other computer".
// - `?nearby=sync`: "Sync" brings conflicts (a host, a login, an
//   environment), a risky host, a risky variable and many deletions to
//   decide on.
// - `?nearby=cloud`: the vault is in iCloud Drive, so its entries don't
//   sync with the user's devices; a sync says why.
// - `?nearby=renamed`: whatever computer the user sends to, a contact
//   answers that calls itself by that computer's name.
// - `?nearby=phone`: a phone scans the code "Add a phone" shows a few
//   seconds after it shows, and is added with the vault.
// - `?vault=missing&nearby=phone`: a phone scans the code "Get my vault
//   from a phone" shows, and gives this computer its vault.
// - `?nearby=phone-key`: the Pixel's key is new to this computer, which
//   offers to put it on its servers; and a Galaxy marked lost on the iMac
//   still has its key on `staging-api`. `?nearby=phone-key-changed`: the
//   Pixel's key isn't the one this computer saw before.
// - `?nearby=loss`: a sync with the iMac says that the MacBook Air is lost,
//   a few seconds in. Once the iMac is marked lost instead, the others lack
//   the devices' new key.
// - `?nearby=lost`: a MacBook Air to mark lost: a key of its own, on two
//   servers, one this computer has too, one the iMac has, one an agent held,
//   and maybe others; the Mac mini hasn't told its keys. A ThinkPad was marked
//   lost on another device and never told its keys, and an old MacBook Pro was
//   removed. `?nearby=lost-folder`: the same, with the vault in a folder that
//   the lost computer may have too.
// - `?nearby=recovery`: a new recovery key made on the iMac waits for the
//   master password (`master`): in My devices, or at an unlock with it.
// - A new recovery key made here leaves the other devices on the old one.
// - `?nearby=auto`: automatic sync is on. In My devices, changes from the
//   iMac wait for the user ("Review"), automatic syncs with the Mac mini keep
//   failing, the ThinkPad has automatic sync off, the MacBook Air hasn't
//   synced since it got automatic sync, and the Pixel's app is older than
//   automatic sync. A few seconds in, an
//   automatic sync with the iMac changes something here: a toast with
//   "Undo…", and an "Automatic" sync in the history.
// - `?nearby=alone`: this computer is the user's only device.
// - `?startOver=`: see `startOver.ts`.

import type { Contact } from '@/bindings/Contact';
import type { ConversationKind } from '@/bindings/ConversationKind';
import type { ItemSummary } from '@/bindings/ItemSummary';
import type { LossQuestion } from '@/bindings/LossQuestion';
import type { MyDevice } from '@/bindings/MyDevice';
import type { MyLostDevice } from '@/bindings/MyLostDevice';
import type { NearbyDevice } from '@/bindings/NearbyDevice';
import type { NearbyStatus } from '@/bindings/NearbyStatus';
import type { Pairing } from '@/bindings/Pairing';
import type { ReceivedGroup } from '@/bindings/ReceivedGroup';
import type { RecoveryNews } from '@/bindings/RecoveryNews';
import type { RemovedDevice } from '@/bindings/RemovedDevice';
import type { Review } from '@/bindings/Review';
import type { SendRequest } from '@/bindings/SendRequest';
import type { SyncDecisions } from '@/bindings/SyncDecisions';
import type { SyncSummary } from '@/bindings/SyncSummary';
import type { VaultFolder } from '@/bindings/VaultFolder';
import type { VaultStatus } from '@/bindings/VaultStatus';
import { mayShow } from '@/features/nearby/model';
import {
  MOCK_CHANGED_EVENT,
  MOCK_CONTACTS_EVENT,
  MOCK_DEVICES_EVENT,
  MOCK_LOSS_EVENT,
} from '@/features/nearby/queries';
import { envSummary } from './envs';
import { hostsFileInfo } from './hostsFile';
import {
  MOCK_INVITE_PATH,
  MOCK_INVITE_SIZE,
  MOCK_RELEASES_PATH,
  MOCK_RELEASES_SIZE,
} from './inviteCode';
import {
  AIR_FINGERPRINT,
  AIR_KEY,
  LOST_PHONE_FINGERPRINT,
  LOST_PHONE_KEY,
  lostKey,
  lostKeysHandlers,
  setLostKeys,
} from './lostKeys';
import { PHONE_FINGERPRINT, PHONE_KEY, phoneKeyInstalled } from './phoneKey';
import { startOverHandlers } from './startOver';
import { historyHandlers, keepSyncRecord } from './syncHistory';
import { recoveryKey, takeRecoveryKey, vaultHandlers } from './vault';

const FOUND: NearbyDevice[] = [
  { id: 'aziz', name: 'MacBook Aziza', joining: false },
  { id: 'office-pc', name: 'office-pc', joining: false },
  { id: 'thinkpad', name: 'ThinkPad X1', joining: true },
];
const CODE = '482913';
const IMAC = 'bW9jay1pbWFj';
const MINI = 'bW9jay1taW5p';
const THINKPAD = 'bW9jay10aGlua3BhZA==';
const AIR = 'bW9jay1haXI=';
const PIXEL = 'bW9jay10YWJsZXQ=';
const SWITCH = new URLSearchParams(window.location.search).get('nearby');

let name = 'macbook-pro';
let visibleUntil: string | null = null;
let joining = false;
let inviteUntil: string | null = null;
/** The phone a first sync is to be with, while this computer looks for it. */
let firstSync: string | null = null;
let reachable = true;
/** Automatic sync, on in `?nearby=auto`. */
let auto = SWITCH === 'auto';
let devices: NearbyDevice[] = [];
let pairing: Pairing | null = null;
let nextId = 1;
/** What the pairing going on goes on to send, or to receive. */
let sending: ItemSummary | null = null;
let receiving: ItemSummary | null = null;
const timers: number[] = [];
/** Hosts file groups received, by pairing. */
const receivedGroups = new Map<number, ReceivedGroup>();

/** What the computer that asks to pair sends, by `?item=`. */
const INCOMING: Record<string, ItemSummary> = {
  password: {
    type: 'password',
    title: 'Office Wi-Fi',
    username: 'guest',
    url: '',
    otp: false,
    host: null,
    server: null,
  },
  server: {
    type: 'password',
    title: 'prod-api',
    username: 'deploy',
    url: '',
    otp: true,
    host: 'prod',
    server: { user: 'deploy', hostName: '10.0.4.12', port: 22, proxyJump: null },
  },
  group: {
    type: 'hostsGroup',
    name: 'Staging',
    entries: 3,
    names: ['qa-api.internal', 'qa-db.internal', 'qa-cache.internal'],
  },
  key: {
    type: 'publicKey',
    name: 'id_ed25519',
    keyType: 'ssh-ed25519',
    fingerprint: 'SHA256:76vvbGumhP/HpDH4tlyySHWs5hgRZJHr2wQ7hSDwRK8',
    comment: 'sardor@thinkpad',
  },
};

const GROUP_ENTRIES = [
  { address: '10.0.12.10', names: ['qa-api.internal'], enabled: true, expires: null },
  { address: '10.0.12.11', names: ['qa-db.internal'], enabled: true, expires: null },
  { address: '10.0.12.12', names: ['qa-cache.internal'], enabled: false, expires: null },
];

/** The summary the backend makes of what `request` names. */
function summary(request: SendRequest): ItemSummary {
  switch (request.type) {
    case 'host':
      return {
        type: 'host',
        alias: request.alias,
        address: 'ubuntu@10.0.4.12',
        proxyJump: null,
        hostKeys: 1,
      };
    case 'password':
      return {
        type: 'password',
        title: 'prod-api',
        username: 'deploy',
        url: '',
        otp: request.otp,
        host: 'prod-api',
        server: { user: 'deploy', hostName: '10.0.4.12', port: 22, proxyJump: null },
      };
    case 'hostsGroup': {
      const entries = hostsFileInfo().view.entries.filter((e) => e.group === request.name);
      return {
        type: 'hostsGroup',
        name: request.name,
        entries: entries.length,
        names: [...new Set(entries.flatMap((e) => e.names.slice(0, 1)))].slice(0, 3),
      };
    }
    case 'publicKey': {
      // Mock key ids are `<fingerprint>#<file name>`.
      const [fingerprint = '', file = ''] = request.keyId.split('#');
      return {
        type: 'publicKey',
        name: file.replace(/\.pub$/, ''),
        keyType: 'ssh-ed25519',
        fingerprint,
        comment: 'dev@macbook-pro',
      };
    }
    case 'environment':
      return envSummary(request.envId);
  }
}

/** The name a received item gets, as the backend gives it. */
function receivedName(item: ItemSummary, peer: string): string {
  switch (item.type) {
    case 'host':
      return item.alias;
    case 'password':
      return item.title;
    case 'hostsGroup':
      return item.name;
    case 'publicKey':
      return /^id_[a-z0-9_]+$/.test(item.name)
        ? `${item.name}-${peer.replace(/[^A-Za-z0-9_.]+/g, '-')}`
        : item.name;
    case 'environment':
      return [item.project, item.name].filter(Boolean).join(' · ');
    case 'unknown':
      return '';
  }
}

const contacts: Contact[] = [
  { key: 'bW9jay1ib2J1cg==', name: 'ThinkPad Bobura', paired: '2026-10-21T09:12:00Z' },
];
/** A computer's keys as its record tells them: files by name, then an agent's. */
function computerKeys(
  names: readonly (string | null)[],
  more = false,
): NonNullable<MyDevice['sshKeys']> {
  const keys = names.map((name, index) => {
    const hardware = name?.endsWith('_sk') ?? false;
    const mark = String.fromCharCode(65 + index).repeat(4);
    return {
      publicKey: `${hardware ? 'sk-ssh-ed25519@openssh.com' : 'ssh-ed25519'} AAAAC3NzaC1lZDI1NTE5AAAAIMock${mark}`,
      fingerprint: `SHA256:${mark}q2Zr0T1mWk7hYv3nXo9sLd5cEuG8bJf4iPaRtMw6`,
      name,
      agent: name === null,
      hardware,
    };
  });
  return { keys, more };
}

const mine: MyDevice[] = [
  {
    key: 'bW9jay10aGlz',
    name,
    added: '2026-09-02T08:00:00Z',
    this: true,
    phone: false,
    lastSync: null,
    reachable: false,
    learned: null,
    keyNote: null,
    sshKey: null,
    keyState: null,
    sshKeys: computerKeys(['id_ed25519', 'work_servers']),
    waits: null,
    auto: null,
  },
  {
    key: IMAC,
    name: 'iMac at home',
    added: '2026-09-02T08:05:00Z',
    this: false,
    phone: false,
    lastSync: new Date(Date.now() - 2 * 3600_000).toISOString(),
    reachable: true,
    learned: null,
    keyNote: null,
    sshKey: null,
    keyState: null,
    sshKeys: computerKeys(['id_ed25519', 'deploy_production_eu', 'token_sk', null], true),
    waits: null,
    auto: null,
  },
  {
    key: PIXEL,
    name: 'Pixel 9',
    added: '2026-10-30T18:20:00Z',
    this: false,
    phone: true,
    lastSync: null,
    reachable: false,
    learned: {
      from: 'iMac at home',
      at: '2026-10-30T18:24:00Z',
      throughLost: false,
      mine: false,
    },
    keyNote: null,
    sshKey: {
      line: `${PHONE_KEY} Pixel 9`,
      publicKey: PHONE_KEY,
      fingerprint: PHONE_FINGERPRINT,
    },
    keyState: SWITCH === 'phone-key' ? 'new' : SWITCH === 'phone-key-changed' ? 'changed' : 'known',
    sshKeys: null,
    waits: null,
    auto: null,
  },
];
/** The devices marked lost that this computer isn't done with. */
let lostDevices: MyLostDevice[] = [];
/** The devices removed from the user's, not marked lost. */
let removedDevices: RemovedDevice[] = [];

/** `device` is no longer the user's; one that came through it says so. */
function markLost(key: string): MyLostDevice | null {
  const index = mine.findIndex((device) => device.key === key && !device.this);
  const [lost] = index < 0 ? removedDevices.filter((d) => d.key === key) : mine.splice(index, 1);
  removedDevices = removedDevices.filter((device) => device.key !== key);
  for (const device of mine) {
    if (device.learned && device.learned.from === lost?.name) {
      device.learned = { ...device.learned, throughLost: true };
    }
  }
  if (!lost) return null;
  const loss: MyLostDevice = {
    key: lost.key,
    name: lost.name,
    phone: lost.phone,
    recoveryRenewed: false,
    lost: new Date().toISOString().replace(/\.\d+Z$/, 'Z'),
  };
  lostDevices = [loss, ...lostDevices];
  return loss;
}

/** Where the vault is: `?nearby=lost-folder` keeps it in a folder that others may have. */
let folder: VaultFolder =
  SWITCH === 'cloud' ? 'cloud' : SWITCH === 'lost-folder' ? 'elsewhere' : 'own';

/** The devices share a new key, which none of the others has yet; a vault in a cloud folder gets none. */
function newKey() {
  if (SWITCH === 'cloud') return;
  for (const device of mine) if (!device.this) device.keyNote = 'behind';
}

/** A recovery key from the iMac: `?nearby=recovery`. */
let recovery: RecoveryNews = { waits: SWITCH === 'recovery', switched: null };
recoveryKey.onMaster = () => {
  if (!recovery.waits) return;
  takeRecoveryKey();
  const at = new Date().toISOString().replace(/\.\d+Z$/, 'Z');
  recovery = { waits: false, switched: { from: 'iMac at home', at, deviceUnlock: true } };
};
recoveryKey.onNew = () => {
  for (const device of mine) if (!device.this) device.keyNote ??= 'recovery';
  lostDevices = lostDevices.map((lost) => ({ ...lost, recoveryRenewed: true }));
};

/** What the user's other devices say of a lost one: `?nearby=loss`. */
let losses: LossQuestion[] = [];
if (SWITCH === 'loss') {
  setLostKeys(AIR, {
    keys: [lostKey({ name: 'id_ed25519', publicKey: AIR_KEY, fingerprint: AIR_FINGERPRINT })],
  });
  mine.splice(2, 0, {
    key: AIR,
    name: 'MacBook Air',
    added: '2026-10-02T08:00:00Z',
    this: false,
    phone: false,
    lastSync: new Date(Date.now() - 50 * 3600_000).toISOString(),
    reachable: false,
    learned: {
      from: 'iMac at home',
      at: '2026-10-02T08:10:00Z',
      throughLost: false,
      mine: false,
    },
    keyNote: null,
    sshKey: null,
    keyState: null,
    sshKeys: computerKeys(['id_ed25519']),
    waits: null,
    auto: null,
  });
  losses = [
    {
      device: {
        key: AIR,
        name: 'MacBook Air',
        firstName: null,
        phone: false,
        since: '2026-10-02T08:10:00Z',
        from: 'iMac at home',
        addedHere: false,
      },
      by: {
        key: IMAC,
        name: 'iMac at home',
        firstName: 'iMac',
        phone: false,
        since: '2026-09-02T08:05:00Z',
        from: null,
        addedHere: true,
      },
      lost: '2026-12-22T19:00:00Z',
    },
  ];
  window.setTimeout(() => {
    window.dispatchEvent(new CustomEvent(MOCK_LOSS_EVENT, { detail: losses }));
  }, 3000);
}
if (SWITCH === 'lost' || SWITCH === 'lost-folder') {
  const computer = (key: string, name: string, sshKeys: MyDevice['sshKeys']): MyDevice => ({
    key,
    name,
    added: '2026-10-02T08:00:00Z',
    this: false,
    phone: false,
    lastSync: new Date(Date.now() - 50 * 3600_000).toISOString(),
    reachable: false,
    learned: null,
    keyNote: null,
    sshKey: null,
    keyState: null,
    sshKeys,
    waits: null,
    auto: null,
  });
  const keys = [
    lostKey({ name: 'id_ed25519', publicKey: AIR_KEY, fingerprint: AIR_FINGERPRINT }),
    lostKey({
      name: 'deploy_ci',
      publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockDEPLOY',
      fingerprint: 'SHA256:Ze4Wq8Tn1Lm6Xc3Vb9Rk2Hs7Dj5Fg0Ay8Up4Io1Ke6W',
      here: true,
    }),
    lostKey({
      name: 'deploy_production_eu',
      publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockBBBB',
      fingerprint: 'SHA256:BBBBq2Zr0T1mWk7hYv3nXo9sLd5cEuG8bJf4iPaRtMw6',
      also: ['iMac at home'],
    }),
    lostKey({
      publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockDDDD',
      fingerprint: 'SHA256:DDDDq2Zr0T1mWk7hYv3nXo9sLd5cEuG8bJf4iPaRtMw6',
      agent: true,
    }),
  ];
  setLostKeys(AIR, {
    keys,
    more: true,
    untold: [{ key: MINI, name: 'Mac mini at the office' }],
  });
  mine.splice(
    2,
    0,
    computer(AIR, 'MacBook Air', {
      keys: keys.map(({ here: _here, also: _also, ...key }) => key),
      more: true,
    }),
    computer(MINI, 'Mac mini at the office', null),
  );
  lostDevices = [
    {
      key: THINKPAD,
      name: 'ThinkPad',
      phone: false,
      lost: '2026-11-28T19:40:00Z',
      recoveryRenewed: false,
    },
  ];
  removedDevices = [{ key: 'bW9jay1vbGQ=', name: 'Old MacBook Pro', phone: false }];
}
setLostKeys(PIXEL, {
  keys: [lostKey({ publicKey: PHONE_KEY, fingerprint: PHONE_FINGERPRINT })],
});
{
  // What the iMac's row says; this computer has its main key too.
  const imac = mine.find((device) => device.key === IMAC)?.sshKeys;
  setLostKeys(IMAC, {
    more: true,
    keys: (imac?.keys ?? []).map((key) => lostKey({ ...key, here: key.name === 'id_ed25519' })),
  });
}
if (SWITCH === 'alone') mine.length = 1;
if (SWITCH === 'auto') {
  const computer = (key: string, name: string, hours: number): MyDevice => ({
    key,
    name,
    added: '2026-10-02T08:00:00Z',
    this: false,
    phone: false,
    lastSync: new Date(Date.now() - hours * 3600_000).toISOString(),
    reachable: false,
    learned: null,
    keyNote: null,
    sshKey: null,
    keyState: null,
    sshKeys: null,
    waits: null,
    auto: null,
  });
  mine.splice(
    2,
    0,
    computer(MINI, 'Mac mini at the office', 26),
    computer(THINKPAD, 'ThinkPad', 72),
    computer(AIR, 'MacBook Air', 400),
  );
  // It said at a sync that its app has no automatic sync.
  const pixel = mine.find((device) => device.key === PIXEL);
  if (pixel) pixel.lastSync = new Date(Date.now() - 50 * 3600_000).toISOString();
}

/** What a device's row says in `?nearby=auto`: what waits, and how automatic syncs go. */
const notes: Record<string, Pick<MyDevice, 'waits' | 'auto'>> = SWITCH === 'auto'
  ? {
      [IMAC]: { waits: { changes: 2, conflicts: 1 }, auto: null },
      [MINI]: { waits: null, auto: { type: 'failing', reason: 'timedOut' } },
      [THINKPAD]: { waits: null, auto: { type: 'off' } },
      [AIR]: { waits: null, auto: { type: 'learn' } },
      [PIXEL]: { waits: null, auto: { type: 'old' } },
    }
  : {};

/** The automatic sync of `?nearby=auto`, once, a few seconds after the page asks for the status. */
let autoSynced = false;
function autoSyncLater() {
  if (SWITCH !== 'auto' || autoSynced) return;
  autoSynced = true;
  later(4000, () => {
    if (!auto || locked() || active()) return;
    const id = nextId++;
    pairing = {
      id,
      peer: 'iMac at home',
      outgoing: true,
      kind: 'sync',
      phone: false,
      auto: true,
      phase: { type: 'syncing', percent: null },
      received: null,
    };
    changed();
    later(1200, () => {
      const summary = syncSummary(null);
      summary.record = keepSyncRecord('iMac at home', summary, true);
      update(id, { phase: { type: 'synced', summary } });
    });
  });
}

// A key that went on a server here is the one this computer knows now.
phoneKeyInstalled.listener = (key) => {
  for (const device of mine) if (device.key === key) device.keyState = 'known';
  window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
};
if (SWITCH === 'phone-key') {
  const key = 'bW9jay1nYWxheHk=';
  lostDevices = [
    { key, name: 'Galaxy S21', phone: true, lost: '2026-11-28T19:40:00Z', recoveryRenewed: false },
  ];
  setLostKeys(key, {
    // With one its record had before, which the other phone's has too.
    keys: [
      lostKey({ publicKey: LOST_PHONE_KEY, fingerprint: LOST_PHONE_FINGERPRINT }),
      lostKey({
        publicKey: 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockEEEE',
        fingerprint: 'SHA256:EEEEq2Zr0T1mWk7hYv3nXo9sLd5cEuG8bJf4iPaRtMw6',
        maybe: [{ key: PIXEL, name: 'Pixel 9' }],
      }),
    ],
  });
}

const fail = (code: string, message: string) => Promise.reject({ code, message });

function status(): NearbyStatus {
  return {
    name,
    visibleUntil,
    address: visibleUntil ? '192.168.1.24:48213' : null,
    joining,
    hiddenAfterAttempts: false,
    inviteUntil,
    firstSync,
    reachable,
    auto,
    present: reachable && !locked(),
    ownFound: (reachable || auto) && !locked() ? (SWITCH === 'auto' ? [IMAC, MINI] : [IMAC]) : [],
    devices: [...devices].sort((a, b) => a.name.localeCompare(b.name)),
    pairing,
  };
}

function changed(): NearbyStatus {
  const now = status();
  window.dispatchEvent(new CustomEvent(MOCK_CHANGED_EVENT, { detail: now }));
  return now;
}

function later(ms: number, step: () => void) {
  timers.push(window.setTimeout(step, ms));
}

function vaultState(): VaultStatus['state'] | undefined {
  return (vaultHandlers.vault_status?.({}) as VaultStatus | undefined)?.state;
}

function locked(): boolean {
  return vaultState() !== 'unlocked';
}

/** Moves pairing `id` on, if it is still the one going on. */
function update(id: number, next: Partial<Pairing>) {
  if (pairing?.id !== id) return;
  pairing = { ...pairing, ...next };
  changed();
}

function start(
  outgoing: boolean,
  peer: string,
  reachable: boolean,
  kind: ConversationKind = 'pair',
): number {
  const id = nextId++;
  pairing = {
    id,
    peer: null,
    outgoing,
    kind,
    phone: false,
    auto: false,
    phase: { type: 'connecting' },
    received: null,
  };
  changed();
  later(800, () =>
    update(
      id,
      reachable
        ? { peer, phase: { type: 'compare', code: CODE } }
        : { phase: { type: 'failed', reason: 'unreachable' } },
    ),
  );
  return id;
}

const ACTIVE = [
  'connecting',
  'compare',
  'waiting',
  'nameMismatch',
  'offering',
  'offered',
  'authorize',
  'approving',
  'transfer',
  'setMaster',
  'syncing',
  'decide',
];
const active = () => pairing !== null && ACTIVE.includes(pairing.phase.type);

/** After pairing (or straight away, between contacts): send or receive. */
function afterPairing(id: number) {
  if (sending) {
    const item = sending;
    update(id, { phase: { type: 'offering', item } });
    later(2000, () => {
      if (pairing?.id === id && pairing.phase.type === 'offering') {
        update(id, { phase: { type: 'sent', item } });
      }
    });
  } else if (receiving) {
    update(id, { phase: { type: 'offered', item: receiving } });
  } else {
    update(id, { phase: { type: 'paired' } });
  }
}

/** The vault goes over in a few steps, then `done`. */
function transfer(id: number, done: () => void) {
  const total = 2_400_000;
  for (const [step, share] of [0.25, 0.6, 1].entries()) {
    later(500 * (step + 1), () =>
      update(id, { phase: { type: 'transfer', done: total * share, total } }),
    );
  }
  later(1900, done);
}

/** After the codes matched, adding a device goes on. */
function afterCompare(id: number) {
  const current = pairing;
  if (!current) return;
  if (current.outgoing) {
    const vault =
      current.phone || (devices.find((device) => device.name === current.peer)?.joining ?? false);
    update(id, { phase: { type: 'authorize', vault } });
  } else {
    update(id, { phase: { type: 'approving' } });
    later(2500, () =>
      transfer(id, () =>
        update(id, { phase: { type: 'setMaster' }, received: { logins: 42, servers: 7 } }),
      ),
    );
  }
}

function addMine(peer: string, phone = false) {
  mine.push({
    key: btoa(`mock-${peer}`),
    name: peer,
    added: new Date().toISOString(),
    this: false,
    phone,
    lastSync: null,
    reachable: false,
    learned: null,
    keyNote: null,
    sshKey: null,
    keyState: null,
    sshKeys: null,
    waits: null,
    auto: null,
  });
  window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
}

const REVIEW: Review = {
  conflicts: [
    {
      id: 'prod-api',
      mine: {
        id: 'prod-api',
        fields: [
          { key: 'HostName', values: ['10.0.4.12'] },
          { key: 'User', values: ['deploy'] },
        ],
      },
      theirs: {
        id: 'prod-api',
        fields: [
          { key: 'HostName', values: ['10.0.4.40'] },
          { key: 'User', values: ['deploy'] },
          { key: 'Port', values: ['2222'] },
        ],
      },
    },
  ],
  risky: [
    {
      id: 'lab-gpu',
      lines: [{ key: 'ProxyCommand', value: 'ssh -W %h:%p lab-gateway' }],
    },
  ],
  deletions: ['old-ci-1', 'old-ci-2', 'old-ci-3', 'old-ci-4', 'old-ci-5', 'old-ci-6', 'old-vpn'],
  vault: {
    conflicts: [
      {
        id: '3f6c2a10-6d3b-4c1e-9a55-0b7d2e8f4a01',
        kind: 'login',
        label: 'GitHub',
        here: 'changed',
        there: 'changed',
        fields: ['s:Password', 's:URL'],
        risky: [],
        toBin: false,
      },
      {
        id: '3f6c2a10-6d3b-4c1e-9a55-0b7d2e8f4a07',
        kind: 'login',
        label: 'Old VPN',
        here: 'changed',
        there: 'changed',
        fields: ['s:Password'],
        risky: [],
        toBin: true,
      },
      {
        id: '3f6c2a10-6d3b-4c1e-9a55-0b7d2e8f4a02',
        kind: 'environment',
        label: 'Shop · backend · staging',
        here: 'deleted',
        there: 'changed',
        fields: [],
        risky: [],
        toBin: false,
      },
    ],
    risky: [
      {
        id: '3f6c2a10-6d3b-4c1e-9a55-0b7d2e8f4a03',
        kind: 'environment',
        label: 'Shop · frontend · local',
        op: 'update',
        fields: ['s:NODE_OPTIONS', 'cd:sshkm.env'],
        removal: false,
        fromBin: false,
        risky: ['NODE_OPTIONS'],
        version: 'mock',
      },
    ],
    deletions: [
      ['…a04', 'login', 'Old CI token', false],
      ['…a05', 'login', 'Staging admin', true],
      ['…a06', 'environment', 'Blog · prod', false],
    ].map(([id, kind, label, fromBin]) => ({
      id: `3f6c2a10-6d3b-4c1e-9a55-0b7d2e8f4${String(id).slice(1)}`,
      kind: kind as 'login' | 'environment',
      label: String(label),
      op: 'delete' as const,
      fields: [],
      removal: true,
      fromBin: Boolean(fromBin),
      risky: [],
      version: '',
    })),
  },
};

/** Most values shown in one sync's review, as in the app. */
const MAX_VALUES_SHOWN = 200;
let valuesShown = 0;

/** The two values of a conflict's field, as each computer has it. */
const CONFLICT_VALUES: Record<string, [string, string]> = {
  's:Password': ['correct-horse-1', 'correct-horse-2'],
  's:URL': ['https://github.com', 'https://github.com/login'],
};

function syncSummary(decisions: SyncDecisions | null): SyncSummary {
  return {
    added: 2 + (decisions?.apply.length ?? 0),
    changed: 1 + (decisions?.theirs.length ?? 0),
    removed: decisions?.delete ? REVIEW.deletions.length : 0,
    keysAdded: 3,
    devicesAdded: SWITCH === 'sync' ? ['Pixel 9'] : [],
    keysDiffer: [
      {
        host: 'legacy-nas',
        port: 22,
        here: ['SHA256:Zr2sJ1mJ8m9cGQh3yV2G4k1Xb0n1Lp0b3uYbW7bS5aQ'],
        there: ['SHA256:9pQ4o0wq7L2yKcH8u3tN6a1Jm5fVbX2rZsE4dW8gT1c'],
      },
    ],
    deferred: decisions
      ? REVIEW.risky.length -
        decisions.apply.length -
        decisions.decline.length +
        (decisions.delete ? 0 : REVIEW.deletions.length)
      : 0,
    deferredThere: 1,
    conflicts: decisions
      ? REVIEW.conflicts.length - decisions.mine.length - decisions.theirs.length
      : 0,
    failed: 0,
    vault:
      SWITCH === 'cloud'
        ? {
            logins: { added: 0, changed: 0, removed: 0 },
            environments: { added: 0, changed: 0, removed: 0 },
            shared: { added: 0, changed: 0, removed: 0 },
            folders: { added: 0, changed: 0, removed: 0 },
          }
        : {
            logins: {
              added: 3,
              changed: 1 + (decisions?.vaultTheirs.length ?? 0),
              removed: decisions?.delete ? 2 : 0,
            },
            environments: {
              added: 2,
              changed: decisions?.vaultApply.length ?? 0,
              removed: decisions?.delete ? 1 : 0,
            },
            shared: { added: 1, changed: 0, removed: 0 },
            folders: { added: 1, changed: 0, removed: 0 },
          },
    vaultOff: SWITCH === 'cloud' ? { type: 'cloud', service: 'iCloudDrive', here: true } : null,
    // What the iMac changed there, as it said; a cloud vault's peer is shown
    // as an older version that doesn't say.
    there:
      SWITCH === 'cloud'
        ? null
        : {
            hosts: { added: 1, changed: 0, removed: 0 },
            keysAdded: 0,
            vault: {
              logins: { added: 1, changed: 0, removed: 0 },
              environments: { added: 0, changed: 0, removed: 0 },
              shared: { added: 0, changed: 0, removed: 0 },
              folders: { added: 0, changed: 0, removed: 0 },
            },
          },
    record: null,
  };
}

function synced(id: number, decisions: SyncDecisions | null) {
  const summary = syncSummary(decisions);
  summary.record = keepSyncRecord(pairing?.peer ?? 'iMac at home', summary);
  update(id, { phase: { type: 'synced', summary } });
  const imac = mine.find((device) => device.key === IMAC);
  if (imac) imac.lastSync = new Date().toISOString();
  // A sync by hand took what waited.
  delete notes[IMAC];
  window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
}

export const nearbyHandlers: Record<string, (args: Record<string, unknown>) => unknown> = {
  ...historyHandlers(active),
  nearby_status: () => {
    autoSyncLater();
    return status();
  },
  nearby_set_name: ({ name: next }) => {
    const clean = String(next).trim().replace(/\s+/g, ' ').slice(0, 64);
    if (!clean) return fail('invalid_input', 'a device needs a name');
    name = clean;
    return changed();
  },
  nearby_set_visible: ({ visible }) => {
    joining = false;
    if (!visible) {
      visibleUntil = null;
      return changed();
    }
    if (locked()) return fail('vault_locked', 'the vault is locked');
    visibleUntil = new Date(Date.now() + 10 * 60_000).toISOString();
    if (SWITCH === 'incoming') {
      later(3000, () => {
        if (active()) return;
        sending = null;
        const kind = new URLSearchParams(window.location.search).get('item') ?? 'password';
        receiving = INCOMING[kind] ?? INCOMING.password ?? null;
        start(false, 'ThinkPad Sardora', true);
      });
    }
    return changed();
  },
  nearby_join: ({ on }) => {
    if (!on) {
      joining = false;
      visibleUntil = null;
      return changed();
    }
    if (vaultState() !== 'missing')
      return fail('already_exists', 'this computer has a vault already');
    joining = true;
    visibleUntil = new Date(Date.now() + 10 * 60_000).toISOString();
    if (SWITCH === 'join') {
      later(3000, () => {
        if (!active()) start(false, 'MacBook Pro', true, 'device');
      });
    }
    return changed();
  },
  nearby_set_looking: ({ looking }) => {
    devices = [];
    if (looking) {
      later(1200, () => {
        devices = FOUND.slice(0, 1);
        changed();
      });
      later(2600, () => {
        devices = [...FOUND];
        changed();
      });
    }
    return changed();
  },
  nearby_pair: ({ target }) => {
    if (locked()) return fail('vault_locked', 'the vault is locked');
    if (active()) return fail('conflict', 'another pairing is going on');
    const found = devices.find((device) => device.id === target);
    sending = null;
    receiving = null;
    return start(true, found?.name ?? String(target), target === 'aziz');
  },
  nearby_invite: ({ on }) => {
    if (!on) {
      inviteUntil = null;
      changed();
      return null;
    }
    if (locked()) return fail('vault_locked', 'the vault is locked');
    inviteUntil = new Date(Date.now() + 10 * 60_000).toISOString();
    const shown = inviteUntil;
    if (SWITCH === 'phone') {
      later(4000, () => {
        if (inviteUntil !== shown || active()) return;
        inviteUntil = null;
        const id = nextId++;
        pairing = {
          id,
          peer: null,
          outgoing: true,
          kind: 'device',
          phone: true,
          auto: false,
          phase: { type: 'connecting' },
          received: null,
        };
        changed();
        later(800, () =>
          update(id, { peer: 'Galaxy A56', phase: { type: 'compare', code: CODE } }),
        );
      });
    }
    changed();
    return { size: MOCK_INVITE_SIZE, path: MOCK_INVITE_PATH, expires: shown };
  },
  nearby_get_app: () => ({
    url: 'https://github.com/nuriddin2468/ssh-key-manager/releases/latest',
    size: MOCK_RELEASES_SIZE,
    path: MOCK_RELEASES_PATH,
    // Made up: no release key is pinned yet.
    fingerprint:
      'A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90',
  }),
  /** A Linux firewall in the way: `?nearby=firewall`. */
  nearby_firewall: () =>
    SWITCH === 'firewall'
      ? { command: "sudo ufw allow 28340:28359/tcp comment 'SSH Key Manager'" }
      : null,
  nearby_join_invite: ({ on }) => {
    if (!on) {
      inviteUntil = null;
      changed();
      return null;
    }
    if (vaultState() !== 'missing')
      return fail('already_exists', 'this computer has a vault already');
    inviteUntil = new Date(Date.now() + 10 * 60_000).toISOString();
    const shown = inviteUntil;
    if (SWITCH === 'phone') {
      later(4000, () => {
        if (inviteUntil !== shown || active()) return;
        inviteUntil = null;
        const id = nextId++;
        pairing = {
          id,
          peer: null,
          outgoing: false,
          kind: 'device',
          phone: true,
          auto: false,
          phase: { type: 'connecting' },
          received: null,
        };
        changed();
        later(800, () =>
          update(id, { peer: 'Galaxy A56', phase: { type: 'compare', code: CODE } }),
        );
      });
    }
    changed();
    return { size: MOCK_INVITE_SIZE, path: MOCK_INVITE_PATH, expires: shown };
  },
  nearby_add_device: ({ target }) => {
    if (locked()) return fail('vault_locked', 'the vault is locked');
    if (active()) return fail('conflict', 'another pairing is going on');
    const found = devices.find((device) => device.id === target);
    if (found && !found.joining) {
      // The colleague's MacBook has a vault of its own.
      const id = nextId++;
      pairing = {
        id,
        peer: null,
        outgoing: true,
        kind: 'device',
        phone: false,
        auto: false,
        phase: { type: 'connecting' },
        received: null,
      };
      changed();
      later(800, () =>
        update(id, { peer: found.name, phase: { type: 'failed', reason: 'otherVault' } }),
      );
      return id;
    }
    return start(true, found?.name ?? String(target), target !== 'office-pc', 'device');
  },
  nearby_authorize: ({ id: raw, master }) => {
    const id = Number(raw);
    if (pairing?.id !== id || pairing.phase.type !== 'authorize') {
      return fail('not_found', 'nothing to confirm');
    }
    if (master === 'wrong') return fail('wrong_passphrase', 'wrong passphrase');
    const vault = pairing.phase.vault;
    const peer = pairing.peer ?? '?';
    const phone = pairing.phone;
    const done = () => {
      update(id, { phase: { type: 'added', vault } });
      addMine(peer, phone);
    };
    if (vault) transfer(id, done);
    else later(600, done);
    return undefined;
  },
  nearby_finish_join: ({ id: raw, master }) => {
    const id = Number(raw);
    if (pairing?.id !== id || pairing.phase.type !== 'setMaster') {
      return fail('not_found', 'no vault waits here');
    }
    const created = vaultHandlers.vault_create?.({ master });
    if (created instanceof Promise) return created;
    joining = false;
    visibleUntil = null;
    const peer = pairing.peer ?? '?';
    const phone = pairing.phone;
    addMine(peer, phone);
    update(id, { phase: { type: 'joined' }, received: null });
    // Given by a phone: the first sync with it brings the servers.
    if (phone) {
      firstSync = peer;
      changed();
      later(3000, () => {
        firstSync = null;
        changed();
      });
    }
    return undefined;
  },
  nearby_devices: () => {
    if (locked()) return fail('vault_locked', 'the vault is locked');
    const found = status().ownFound;
    return mine.map((device) => {
      const note = notes[device.key];
      return {
        ...device,
        name: device.this ? name : device.name,
        reachable: found.includes(device.key),
        waits: note?.waits ?? null,
        // As the app: notes on automatic syncs only while they are on here.
        auto: auto ? (note?.auto ?? null) : null,
      };
    });
  },
  nearby_remove_device: ({ key }) => {
    const index = mine.findIndex((device) => device.key === key && !device.this);
    if (index < 0) return fail('not_found', 'that device is not one of yours');
    removedDevices.push(...mine.splice(index, 1));
    window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
    return undefined;
  },
  nearby_key_offered: ({ device: key, fingerprint }) => {
    for (const device of mine) {
      if (device.key !== key || device.sshKey?.fingerprint !== fingerprint) continue;
      if (device.keyState === 'new') device.keyState = 'known';
      if (device.keyState === 'changed') device.keyState = 'unchecked';
    }
    window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
    return undefined;
  },
  nearby_mark_lost: ({ key, also, shared, master }) => {
    if (master === 'wrong') return fail('wrong_passphrase', 'wrong passphrase');
    const lost = markLost(String(key));
    if (!lost) return fail('not_found', 'that device is not one of yours');
    for (const other of (also as string[]) ?? []) markLost(other);
    if (shared) folder = 'shared';
    else newKey();
    window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
    return lost;
  },
  nearby_removed_devices: () => removedDevices,
  nearby_vault_folder: () => folder,
  ...lostKeysHandlers,
  ...startOverHandlers,
  nearby_devices_mine: ({ devices: keys }) => {
    for (const device of mine) {
      if (device.learned && (keys as string[]).includes(device.key)) {
        device.learned = { ...device.learned, mine: true, throughLost: false };
      }
    }
    window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
    return undefined;
  },
  nearby_loss_questions: () => {
    if (locked()) return fail('vault_locked', 'the vault is locked');
    return losses;
  },
  nearby_answer_loss: ({ device, by, answer, shared, master }) => {
    if (master === 'wrong') return fail('wrong_passphrase', 'wrong passphrase');
    losses = losses.filter((loss) => loss.device.key !== device || loss.by.key !== by);
    // The iMac made the new key without the MacBook Air: it comes with the
    // next sync. Without the iMac, this computer makes one.
    if (answer === 'device') markLost(String(device));
    if (answer === 'by') {
      markLost(String(by));
      if (!shared) newKey();
    }
    if (shared) folder = 'shared';
    window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
    return undefined;
  },
  nearby_recovery_news: () => {
    if (locked()) return fail('vault_locked', 'the vault is locked');
    return recovery;
  },
  nearby_recovery_read: () => {
    recovery = { ...recovery, switched: null };
    return undefined;
  },
  nearby_use_recovery_key: async ({ master }) => {
    await vaultHandlers.vault_unlock?.({ master });
    window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
  },
  nearby_lost_devices: () => {
    if (locked()) return fail('vault_locked', 'the vault is locked');
    return lostDevices;
  },
  nearby_lost_handled: ({ key, lost }) => {
    lostDevices = lostDevices.filter((device) => device.key !== key || device.lost !== lost);
    window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
    return undefined;
  },
  nearby_set_reachable: ({ reachable: on }) => {
    reachable = Boolean(on);
    return changed();
  },
  nearby_set_auto: ({ on }) => {
    auto = Boolean(on);
    window.dispatchEvent(new CustomEvent(MOCK_DEVICES_EVENT));
    return changed();
  },
  nearby_sync: () => {
    if (locked()) return fail('vault_locked', 'the vault is locked');
    if (active()) return fail('conflict', 'another pairing is going on');
    if (status().ownFound.length === 0) return fail('not_found', 'no device of yours is reachable');
    const id = nextId++;
    valuesShown = 0;
    pairing = {
      id,
      peer: null,
      outgoing: true,
      kind: 'sync',
      phone: false,
      auto: false,
      phase: { type: 'connecting' },
      received: null,
    };
    changed();
    later(600, () =>
      update(id, { peer: 'iMac at home', phase: { type: 'syncing', percent: null } }),
    );
    // The copies of the vault cross: slowly in `?nearby=progress`.
    const pace = SWITCH === 'progress' ? 400 : 60;
    for (let step = 1; step <= 10; step++) {
      later(700 + step * pace, () =>
        update(id, { phase: { type: 'syncing', percent: step * 10 } }),
      );
    }
    later(1000 + 10 * pace, () => {
      if (SWITCH === 'sync') update(id, { phase: { type: 'decide', review: REVIEW } });
      else synced(id, null);
    });
    return undefined;
  },
  nearby_sync_value: ({ id: raw, item, field, theirs }) => {
    const id = Number(raw);
    if (pairing?.id !== id || pairing.phase.type !== 'decide') {
      return fail('invalid_input', 'no sync under review');
    }
    // As the app: a field of a conflict under review, a limited number of times.
    if (!mayShow(pairing.phase.review, String(item), String(field))) {
      return fail('invalid_input', 'not a field of a conflict under review');
    }
    if (valuesShown >= MAX_VALUES_SHOWN)
      return fail('invalid_input', 'no more values in this sync');
    valuesShown += 1;
    // As the app: a field one side doesn't have reads as empty there.
    const values = CONFLICT_VALUES[String(field)] ?? ['', ''];
    return values[theirs ? 1 : 0];
  },
  nearby_vault_cloud: () => (SWITCH === 'cloud' ? 'iCloudDrive' : null),
  nearby_decide: ({ id: raw, decisions }) => {
    const id = Number(raw);
    if (pairing?.id !== id || pairing.phase.type !== 'decide') {
      return fail('not_found', 'the pairing has ended');
    }
    update(id, { phase: { type: 'syncing', percent: null } });
    later(900, () => synced(id, decisions as SyncDecisions));
    return undefined;
  },
  nearby_send: ({ target, item }) => {
    if (locked()) return fail('vault_locked', 'the vault is locked');
    if (active()) return fail('conflict', 'another pairing is going on');
    receiving = null;
    sending = summary(item as SendRequest);
    const found = devices.find((device) => device.id === target);
    const peer = found?.name ?? String(target);
    if (SWITCH === 'renamed') {
      const id = nextId++;
      pairing = {
        id,
        peer: null,
        outgoing: true,
        kind: 'pair',
        phone: false,
        auto: false,
        phase: { type: 'connecting' },
        received: null,
      };
      changed();
      later(700, () =>
        update(id, {
          peer: contacts[0]?.name ?? '?',
          phase: { type: 'nameMismatch', announced: peer },
        }),
      );
      return id;
    }
    if (!contacts.some((contact) => contact.name === peer)) {
      return start(true, peer, target === 'aziz');
    }
    // Contacts already: straight to the offer.
    const id = nextId++;
    pairing = {
      id,
      peer: null,
      outgoing: true,
      kind: 'pair',
      phone: false,
      auto: false,
      phase: { type: 'connecting' },
      received: null,
    };
    changed();
    later(700, () => {
      update(id, { peer });
      afterPairing(id);
    });
    return id;
  },
  nearby_answer: ({ id: raw, matched }) => {
    const id = Number(raw);
    if (pairing?.id === id && pairing.phase.type === 'nameMismatch') {
      if (matched) afterPairing(id);
      else update(id, { phase: { type: 'failed', reason: 'cancelled' } });
      return undefined;
    }
    if (pairing?.id === id && pairing.phase.type === 'offered') {
      const item = pairing.phase.item;
      const peer = pairing.peer ?? '?';
      if (matched && item.type === 'hostsGroup') {
        receivedGroups.set(id, {
          id,
          name: item.name,
          from: peer,
          entries: GROUP_ENTRIES.map((entry) => ({ ...entry, comment: null, group: item.name })),
        });
      }
      update(
        id,
        matched
          ? {
              phase: {
                type: 'received',
                item,
                name: receivedName(item, peer),
                keysDiffer: false,
                leftOut: [],
              },
            }
          : { phase: { type: 'failed', reason: 'turned' } },
      );
      return undefined;
    }
    if (pairing?.id !== id || pairing.phase.type !== 'compare') {
      return fail('not_found', 'the pairing has ended');
    }
    if (!matched) {
      update(id, { phase: { type: 'failed', reason: 'declined' } });
      return undefined;
    }
    update(id, { phase: { type: 'waiting', code: CODE } });
    later(1800, () => {
      const current = pairing;
      if (current?.id !== id || current.phase.type !== 'waiting') return;
      if (current.kind === 'device') {
        afterCompare(id);
        return;
      }
      contacts.push({
        key: btoa(`mock-${current.peer}`),
        name: current.peer ?? '?',
        paired: new Date().toISOString(),
      });
      window.dispatchEvent(new CustomEvent(MOCK_CONTACTS_EVENT));
      afterPairing(id);
    });
    return undefined;
  },
  nearby_close: ({ id }) => {
    if (pairing?.id !== id) return undefined;
    if (active() && pairing?.phase.type !== 'setMaster') {
      update(Number(id), { phase: { type: 'failed', reason: 'cancelled' } });
    } else {
      pairing = null;
      changed();
    }
    return undefined;
  },
  nearby_received_group: ({ id }) => receivedGroups.get(Number(id)) ?? null,
  nearby_contacts: () => {
    if (locked()) return fail('vault_locked', 'the vault is locked');
    return [...contacts].sort((a, b) => a.name.localeCompare(b.name));
  },
  nearby_remove_contact: ({ key }) => {
    const index = contacts.findIndex((contact) => contact.key === key);
    if (index < 0) return fail('not_found', 'that device is not a contact');
    contacts.splice(index, 1);
    return undefined;
  },
};
