// Reading a 2FA setup from the QR code in a picture. The decoder is `qr`
// (github.com/paulmillr/qr, MIT or Apache-2.0), bundled with the extension:
// browsers have none that works everywhere.

import { decodeQRBatch } from 'qr/decode.js';
import { readSetup, type Setup } from './shared/otpauth';

/** What the picture's QR code sets 2FA up with; `null` if it shows none, or several. */
export async function setupIn(image: ImageData): Promise<Setup | null> {
  const { width, height } = image;
  // Every code in it: a page often shows one for getting an app, too.
  const [codes = []] = await decodeQRBatch([image], { maxSize: { width, height } });
  const setups = codes
    .map((code) => (typeof code === 'string' && /^otpauth:/i.test(code) ? readSetup(code) : null))
    .filter((setup) => setup !== null);
  const [first] = setups;
  return first && setups.every(({ key }) => key === first.key) ? first : null;
}
