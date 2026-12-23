// The SSH keys of the user's lost devices, shared by the Nearby and server
// keys mocks: what each had, and who else needs it.

import type { LostKey } from '@/bindings/LostKey';
import type { LostKeys } from '@/bindings/LostKeys';

export const LOST_PHONE_KEY =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHJCszOHaI9X/yGLtjn22f0hO6VPMQDVtctkym6FJH1W';
export const LOST_PHONE_FINGERPRINT = 'SHA256:Lq7nWzVx2Rb8Tc4Hd1Fs6Jk9Mp3Yg5Ue0Ai7Oo2Kl8Q';

/** The MacBook Air's own key, which is on two servers. */
export const AIR_KEY =
  'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ5sVd0R1mGkz3cYw8TqLh2uXbNf7pKe4oA6iC9rZtUv';
export const AIR_FINGERPRINT = 'SHA256:Vt6Hn2Ks9Wd4Rb7Xq1Mz5Lc8Jp3Gy0Fe6Ta2Uo4Ni7S';

export const lostKey = (
  partial: Partial<LostKey> & Pick<LostKey, 'publicKey' | 'fingerprint'>,
): LostKey => ({
  name: null,
  agent: false,
  hardware: false,
  here: false,
  also: [],
  maybe: [],
  ...partial,
});

const none = (): LostKeys => ({ keys: [], told: false, more: false, untold: [] });

/** What is known of each device's keys, by device key. */
const known = new Map<string, LostKeys>();

export const setLostKeys = (device: string, keys: Partial<LostKeys>) =>
  known.set(device, { ...none(), told: true, ...keys });

export const lostKeysOf = (device: string): LostKeys => known.get(device) ?? none();

const fail = (code: string, message: string) => Promise.reject({ code, message });

export const lostKeysHandlers: Record<string, (args: Record<string, unknown>) => unknown> = {
  nearby_lost_keys: ({ device }) => lostKeysOf(String(device)),
  nearby_lost_key_found: ({ device, publicKey, name }) => {
    const line = String(publicKey);
    if (!/^\S+ AAAA\S{20,}$/.test(line)) return fail('invalid_input', 'not one plain public key');
    const keys = lostKeysOf(String(device));
    if (!keys.keys.some((key) => key.publicKey === line)) {
      const blob = line.split(' ')[1] ?? '';
      const fingerprint =
        line === AIR_KEY ? AIR_FINGERPRINT : `SHA256:${blob.slice(-43).padStart(43, 'x')}`;
      const found = lostKey({
        publicKey: line,
        fingerprint,
        name: (name as string | null) ?? null,
        hardware: line.startsWith('sk-'),
      });
      known.set(String(device), { ...keys, told: true, more: true, keys: [...keys.keys, found] });
    }
    return lostKeysOf(String(device));
  },
  // One key pair on two computers: the rotation's demo key is on the iMac too.
  nearby_key_also_on: ({ fingerprint }) => alsoOn.get(String(fingerprint)) ?? [],
};

/** Keys of this computer's that others of the user's have, by fingerprint. */
export const alsoOn = new Map<string, string[]>();
