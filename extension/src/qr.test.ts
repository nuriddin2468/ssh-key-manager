import encodeQR from 'qr';
import { describe, expect, it } from 'vitest';
import { setupIn } from './qr';

const LINK = 'otpauth://totp/Bank:nina?secret=JBSWY3DPEHPK3PXP&issuer=Bank';
const OTHER = 'otpauth://totp/Shop:nina?secret=KRSXG5CTMVRXEZLU';
const SCALE = 4;

/** A picture 900×500 with these codes side by side, dark on light unless `inverted`. */
function picture(codes: string[], inverted = false): ImageData {
  const [width, height] = [900, 500];
  const data = new Uint8ClampedArray(width * height * 4).fill(inverted ? 20 : 240);
  codes.forEach((text, at) => {
    const rows = encodeQR(text, 'raw', { border: 2 });
    rows.forEach((row, y) => {
      row.forEach((dark, x) => {
        for (let dy = 0; dy < SCALE; dy += 1) {
          const from = ((y * SCALE + dy + 40) * width + x * SCALE + 30 + at * 280) * 4;
          data.fill(dark === inverted ? 255 : 0, from, from + SCALE * 4);
        }
      });
    });
  });
  return { width, height, data, colorSpace: 'srgb' } as ImageData;
}

describe('a picture of a page', () => {
  it('gives the 2FA setup in its QR code, dark on light or the other way round', async () => {
    expect(await setupIn(picture([LINK]))).toMatchObject({ issuer: 'Bank', account: 'nina' });
    expect(await setupIn(picture([LINK], true))).toMatchObject({ issuer: 'Bank' });
  });

  it('gives it from among codes for something else', async () => {
    expect(await setupIn(picture(['https://apps.example.com', LINK]))).toMatchObject({
      issuer: 'Bank',
    });
  });

  it('gives nothing without one, or with two', async () => {
    expect(await setupIn(picture([]))).toBeNull();
    expect(await setupIn(picture(['https://apps.example.com']))).toBeNull();
    expect(await setupIn(picture([LINK, OTHER]))).toBeNull();
    // A bare key in a code could be anything's.
    expect(await setupIn(picture(['JBSWY3DPEHPK3PXP']))).toBeNull();
  });
});
