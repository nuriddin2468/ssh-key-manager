import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Picture } from '../shared/messages';
import { isTwoTone, type ReadPicture, SetupQr } from './setupQr';

const LINK = 'otpauth://totp/Bank:nina?secret=JBSWY3DPEHPK3PXP&issuer=Bank';
const OTHER = 'otpauth://totp/Shop:nina?secret=KRSXG5CTMVRXEZLU';

/** What is drawn, for jsdom, which draws nothing: half dark, half light, `shade` for the dark. */
let shade = 0;
let tainted = false;
/** The colours painted, in order. */
let painted: string[] = [];

beforeEach(() => {
  shade = 0;
  tainted = false;
  painted = [];
  let own: string | undefined;
  vi.spyOn(Element.prototype, 'getBoundingClientRect').mockImplementation(function (this: Element) {
    const [width, height] = (this.getAttribute('data-size') ?? '180x180').split('x').map(Number);
    return new DOMRect(0, 0, width, height);
  });
  vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue({
    fillStyle: '',
    fillRect(this: { fillStyle: string }) {
      painted.push(this.fillStyle);
    },
    drawImage: (source: HTMLElement) => {
      own = source.dataset.shade;
    },
    getImageData: (_x: number, _y: number, width: number, height: number) => {
      if (tainted) throw new DOMException('tainted', 'SecurityError');
      const data = new Uint8ClampedArray(width * height * 4).fill(255);
      data.fill(Number(own ?? shade), 0, data.length / 2);
      return { data };
    },
  } as never);
});

afterEach(() => {
  document.body.innerHTML = '';
});

function on(html: string, read: ReadPicture) {
  document.body.innerHTML = html;
  return new SetupQr(read).find();
}
const canvas = (more = '') => `<canvas width="180" height="180" ${more}></canvas>`;

describe('a QR code on the page', () => {
  it('is read once, small and grey, near words about 2FA', async () => {
    const read = vi.fn(async (_: Picture) => ({ otp: LINK }));
    document.body.innerHTML = `<p>Scan this with your app</p>${canvas()}`;
    const qr = new SetupQr(read);
    expect(await qr.find()).toMatchObject({ issuer: 'Bank', account: 'nina' });
    expect(await qr.find()).toMatchObject({ issuer: 'Bank' });
    expect(read).toHaveBeenCalledTimes(1);
    const sent = read.mock.calls[0]?.[0];
    expect(Object.keys(sent ?? {})).toEqual(['width', 'height', 'grey']);
    expect(atob(sent?.grey ?? '')).toHaveLength((sent?.width ?? 0) * (sent?.height ?? 0));
    // Another picture in its place is read anew.
    shade = 40;
    await qr.find();
    expect(read).toHaveBeenCalledTimes(2);
  });

  it.each([
    ['without such words', canvas()],
    ['hidden', `<p>Authenticator app</p>${canvas('hidden')}`],
    ['too small', `<p>Authenticator app</p>${canvas('data-size="24x24"')}`],
    ['too large', `<p>Authenticator app</p>${canvas('data-size="900x900"')}`],
    ['far from square', `<p>Authenticator app</p>${canvas('data-size="600x120"')}`],
  ])('is left alone %s', async (_, html) => {
    const read = vi.fn(async () => ({ otp: LINK }));
    expect(await on(html, read)).toBeNull();
    expect(read).not.toHaveBeenCalled();
  });

  it('of another site can’t be read, and stops nothing', async () => {
    tainted = true;
    const read = vi.fn(async () => ({ otp: LINK }));
    expect(await on(`<p>Authenticator app</p>${canvas()}`, read)).toBeNull();
    expect(read).not.toHaveBeenCalled();
  });

  it('gives nothing for another code, or a strange answer', async () => {
    const page = `<p>Authenticator app</p>${canvas()}`;
    for (const answer of [null, 'https://apps.example.com', 'JBSWY3DPEHPK3PXP', 'otpauth://x']) {
      expect(await on(page, async () => ({ otp: answer }))).toBeNull();
    }
  });

  it('is asked about again when the background had no time for it', async () => {
    document.body.innerHTML = `<p>Authenticator app</p>${canvas()}`;
    const read = vi.fn<ReadPicture>().mockResolvedValueOnce(null).mockResolvedValue({ otp: LINK });
    const qr = new SetupQr(read);
    expect(await qr.find()).toBeNull();
    expect(await qr.find()).toMatchObject({ issuer: 'Bank' });
  });

  it('is found after hundreds of icons', async () => {
    const icons = '<svg data-size="16x16"></svg>'.repeat(500);
    const page = `<div>${icons}</div><p>Authenticator app</p>${canvas()}`;
    expect(await on(page, async () => ({ otp: LINK }))).toMatchObject({ issuer: 'Bank' });
  });

  it('is only read so many times, and two different ones count for none', async () => {
    let at = 0;
    const read = vi.fn(async () => {
      shade += 1;
      at += 1;
      return { otp: at === 1 ? LINK : OTHER };
    });
    const page = `<p>Authenticator app</p>${canvas().repeat(20)}`;
    expect(await on(page, read)).toBe('several');
    expect(read).toHaveBeenCalledTimes(6);
  });

  it('is found after logos, which count only when they had to be read', async () => {
    const at = (tone: number) => canvas(`data-shade="${tone}"`);
    const read = vi.fn(async ({ grey }: Picture) => ({
      otp: atob(grey).charCodeAt(0) === 90 ? LINK : null,
    }));
    // Pale logos don't look like a code: none is sent.
    const pale = `<p>Authenticator app</p>${at(230).repeat(10)}${at(90)}`;
    expect(await on(pale, read)).toMatchObject({ issuer: 'Bank' });
    expect(read).toHaveBeenCalledTimes(1);
    // Six that do take this look's share; the next look knows them.
    document.body.innerHTML = `<p>Authenticator app</p>${[1, 2, 3, 4, 5, 6, 90].map(at).join('')}`;
    const qr = new SetupQr(read);
    expect(await qr.find()).toBeNull();
    expect(await qr.find()).toMatchObject({ issuer: 'Bank' });
  });

  it('is drawn on what is behind it, see-through colours and all', async () => {
    await on(
      `<div style="background: rgb(250, 250, 250)"><p>Authenticator app</p>
        <div style="background: rgba(0, 0, 0, 0.05)">${canvas()}</div></div>`,
      async () => ({ otp: LINK }),
    );
    expect(painted[0]).toBe('#fff');
    expect(painted.filter((color) => !['#fff', '', 'rgba(0, 0, 0, 0)'].includes(color))).toEqual([
      'rgb(250, 250, 250)',
      'rgba(0, 0, 0, 0.05)',
    ]);
  });
});

describe('what looks like a QR code', () => {
  const picture = (shadeAt: (at: number) => number) =>
    Uint8Array.from({ length: 10_000 }, (_, at) => shadeAt(at));

  it('has two shades, and a logo at most', () => {
    expect(isTwoTone(picture((at) => (at % 2 ? 0 : 255)))).toBe(true);
    expect(isTwoTone(picture((at) => (at % 10 === 0 ? 128 : at % 2 ? 30 : 240)))).toBe(true);
  });

  it('isn’t a photo, one colour, or a few lines on a page', () => {
    expect(isTwoTone(picture((at) => at % 256))).toBe(false);
    expect(isTwoTone(picture(() => 255))).toBe(false);
    expect(isTwoTone(picture((at) => (at % 20 ? 255 : 0)))).toBe(false);
  });
});
