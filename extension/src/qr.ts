// Reading a 2FA setup from the QR code in a picture. The decoder is `qr`
// (github.com/paulmillr/qr, MIT or Apache-2.0), bundled with the extension:
// browsers have none that works everywhere.

import { decodeQRBatch } from 'qr/decode.js';
import { MAX_PICTURE, type Picture } from './shared/messages';
import { readSetup, type Setup } from './shared/otpauth';

/** What the picture's QR code sets 2FA up with; `null` if it shows none, or several. */
export async function setupIn(
  image: Pick<ImageData, 'width' | 'height' | 'data'>,
): Promise<Setup | null> {
  const { width, height } = image;
  // Every code in it: a page often shows one for getting an app, too.
  const [codes = []] = await decodeQRBatch([image], { maxSize: { width, height } });
  const setups = codes
    .map((code) => (typeof code === 'string' && /^otpauth:/i.test(code) ? readSetup(code) : null))
    .filter((setup) => setup !== null);
  const [first] = setups;
  return first && setups.every(({ key }) => key === first.key) ? first : null;
}

/**
 * What the QR code in a picture from a page sets 2FA up with. The page's
 * content script sends it, so its size and length are checked first.
 */
export async function setupInPicture({ width, height, grey }: Picture): Promise<Setup | null> {
  const side = (value: unknown) =>
    Number.isInteger(value) && Number(value) >= 21 && Number(value) <= MAX_PICTURE;
  if (!side(width) || !side(height) || typeof grey !== 'string') return null;
  const size = width * height;
  if (grey.length !== Math.ceil(size / 3) * 4) return null;
  if (!/^[\w+/]*={0,2}$/.test(grey)) return null;
  const bytes = atob(grey);
  if (bytes.length !== size) return null;
  const data = new Uint8ClampedArray(size * 4);
  for (let at = 0; at < size; at += 1) data.fill(bytes.charCodeAt(at), at * 4, at * 4 + 4);
  return setupIn({ width, height, data });
}
