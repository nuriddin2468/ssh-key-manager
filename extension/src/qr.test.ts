import encodeQR from 'qr';
import { describe, expect, it } from 'vitest';
import { setupIn, setupInPicture } from './qr';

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

describe('a picture a page’s content script sent', () => {
  /** The same picture as the script makes it: smaller, a byte a pixel. */
  const sent = (codes: string[]) => {
    const { width, height, data } = picture(codes);
    const side = 300;
    let grey = '';
    for (let y = 0; y < side; y += 1) {
      for (let x = 0; x < side; x += 1) {
        grey += String.fromCharCode(data[(y * width + x) * 4] ?? 0);
      }
    }
    expect(height).toBeGreaterThan(side);
    return { width: side, height: side, grey: btoa(grey) };
  };

  it('is read the same', async () => {
    expect(await setupInPicture(sent([LINK]))).toMatchObject({ issuer: 'Bank', account: 'nina' });
    expect(await setupInPicture(sent(['https://apps.example.com']))).toBeNull();
  });

  it('is not read when its size isn’t what it says, or is too large', async () => {
    const good = sent([LINK]);
    for (const bad of [
      { width: 299 },
      { width: 300.5 },
      { width: 0 },
      { width: 100_000, height: 100_000 },
      { width: '300' as unknown as number },
      { grey: good.grey.slice(4) },
      { grey: `!${good.grey.slice(1)}` },
      { grey: `${good.grey.slice(0, -4)}A===` },
      { grey: undefined as unknown as string },
    ]) {
      expect(
        await setupInPicture({ ...good, ...bad }),
        JSON.stringify(bad).slice(0, 60),
      ).toBeNull();
    }
  });
});
