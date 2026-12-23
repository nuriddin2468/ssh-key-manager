// Finding the QR code a page shows to set 2FA up with. Pages draw one as an
// image, a canvas or inline SVG. What looks like a QR code, near words about
// 2FA, is drawn small and grey here and read by the background script, which
// has the decoder: this script runs in every page, and it would add 90 KB.
//
// Nothing is fetched. A picture from another site can't be read from here
// (the browser taints the canvas); the popup's "Scan QR code" takes those.

import { MAX_PICTURE, type Picture, type ReadQrReply } from '../shared/messages';
import { readSetup, type Setup } from '../shared/otpauth';
import { isVisible } from './fields';
import { type Found, only } from './setup';
import { textIn } from './words';

/**
 * Pictures measured in one go (a page may have hundreds of icons before the
 * dialog with the code), those whose surroundings are read, those drawn, and
 * those the background is asked to read.
 */
const MAX_MEASURED = 2000;
const MAX_LOOKED = 60;
const MAX_DRAWN = 30;
const MAX_READ = 6;
/** How far up, and in how much text, the words about 2FA may be. */
const NEAR_DEPTH = 7;
const NEAR_TEXT = 4000;
/** What a page says around a QR code to set 2FA up with: the code tells itself what it is for. */
const NEAR =
  /authenticat(?:or|ion app)|\b(?:2fa|mfa|totp|otp)\b|(?:two|2|multi)[- ]?(?:factor|step)|one[- ]time (?:code|pass)|\bqr\b|\bscan\b|аутентификатор|двухфактор|двухэтап|одноразов|сканир|autentifikator|ikki (?:bosqich|faktor)|skaner/i;
/** Sides of a QR code on the page, in CSS pixels, and how far from a square it may be. */
const MIN_SHOWN = 70;
const MAX_SHOWN = 700;
const MAX_RATIO = 1.25;
/** Space put around it, as part of its side: some pages leave it out. */
const MARGIN = 0.08;
/** The longest inline SVG drawn, and the most shapes in it. */
const MAX_SVG = 600_000;
const MAX_SHAPES = 3000;
const DRAW_WITHIN = 2000;
/** What was read already, by the picture's own hash. */
const MAX_KNOWN = 30;

type Source = HTMLImageElement | HTMLCanvasElement | SVGSVGElement;

/** Has the background read a picture; `null` if it wouldn't, for now. */
export type ReadPicture = (picture: Picture) => Promise<ReadQrReply | null>;

/** Whether the text around `element` is about 2FA, or about scanning a code. */
function isNearWords(element: Element): boolean {
  let node: Element | null = element;
  for (let depth = 0; node && depth < NEAR_DEPTH; depth += 1) {
    const text = textIn(node, NEAR_TEXT);
    if (text === null) return false;
    if (NEAR.test(text)) return true;
    node = node.parentElement;
  }
  return false;
}

/**
 * Paints what is behind `element`, for a picture that is see-through: the
 * page's white and each background on it, the outermost first, as they may be
 * see-through, too.
 */
function paintBehind(
  element: Element,
  context: CanvasRenderingContext2D,
  width: number,
  height: number,
): void {
  const colors = ['#fff'];
  for (let node: Element | null = element; node; node = node.parentElement) {
    colors.splice(1, 0, getComputedStyle(node).backgroundColor);
  }
  for (const color of colors) {
    // A colour the canvas doesn't know changes nothing: not the last one again.
    context.fillStyle = 'transparent';
    context.fillStyle = color;
    context.fillRect(0, 0, width, height);
  }
}

function looksSquare(element: Element): boolean {
  const { width, height } = element.getBoundingClientRect();
  const [short, long] = width < height ? [width, height] : [height, width];
  return short >= MIN_SHOWN && long <= MAX_SHOWN && long / short <= MAX_RATIO;
}

/** What to draw for `source`, and its own size; `null` if it can't be drawn. */
async function drawable(
  source: Source,
): Promise<{ image: CanvasImageSource; width: number; height: number } | null> {
  if (source instanceof HTMLCanvasElement) {
    return { image: source, width: source.width, height: source.height };
  }
  if (source instanceof HTMLImageElement) {
    const { naturalWidth: width, naturalHeight: height } = source;
    // Inline SVG files may have no size of their own.
    const shown = source.getBoundingClientRect();
    return source.complete
      ? { image: source, width: width || shown.width, height: height || shown.height }
      : null;
  }
  return drawnSvg(source);
}

/** Inline SVG as an image: a copy, with the colours the page's styles give it. */
async function drawnSvg(
  svg: SVGSVGElement,
): Promise<{ image: CanvasImageSource; width: number; height: number } | null> {
  // Copied into a document of its own, where nothing loads or runs.
  const inert = document.implementation.createHTMLDocument('');
  const copy = inert.importNode(svg, true);
  const [theirs, ours] = [svg.querySelectorAll('*'), copy.querySelectorAll('*')];
  if (theirs.length > MAX_SHAPES) return null;
  const paint = (from: Element, to: SVGElement) => {
    const { color, fill, stroke } = getComputedStyle(from);
    Object.assign(to.style, { color, fill, stroke });
  };
  paint(svg, copy);
  theirs.forEach((shape, at) => {
    paint(shape, ours[at] as SVGElement);
  });
  const { width, height } = svg.getBoundingClientRect();
  copy.setAttribute('width', String(width));
  copy.setAttribute('height', String(height));
  const text = new XMLSerializer().serializeToString(copy);
  if (text.length > MAX_SVG) return null;
  // An image of SVG runs no scripts and loads nothing.
  const image = new Image();
  image.src = `data:image/svg+xml;charset=utf-8,${encodeURIComponent(text)}`;
  const late = new Promise<never>((_, reject) => setTimeout(reject, DRAW_WITHIN));
  await Promise.race([image.decode(), late]);
  return { image, width, height };
}

/**
 * `source` as a small grey picture; `null` if it can't be drawn or read
 * (another site's), or doesn't look like a QR code: nearly all of one is
 * either of two shades.
 */
async function pictureOf(source: Source): Promise<Picture | null> {
  const drawn = await drawable(source);
  if (!drawn || drawn.width < 21 || drawn.height < 21) return null;
  const room = MAX_PICTURE * (1 - 2 * MARGIN);
  const vector = source instanceof SVGSVGElement;
  const scale = Math.min(vector ? 4 : 1, room / Math.max(drawn.width, drawn.height));
  const [w, h] = [Math.round(drawn.width * scale), Math.round(drawn.height * scale)];
  const margin = Math.round(Math.max(w, h) * MARGIN);
  const canvas = document.createElement('canvas');
  const [width, height] = [w + 2 * margin, h + 2 * margin];
  canvas.width = width;
  canvas.height = height;
  const context = canvas.getContext('2d', { willReadFrequently: true });
  if (!context) return null;
  paintBehind(source, context, width, height);
  context.drawImage(drawn.image, margin, margin, w, h);
  const { data } = context.getImageData(0, 0, width, height);
  const grey = new Uint8Array(width * height);
  for (let at = 0; at < grey.length; at += 1) {
    const from = at * 4;
    grey[at] =
      ((data[from] ?? 0) * 77 + (data[from + 1] ?? 0) * 150 + (data[from + 2] ?? 0) * 29) >> 8;
  }
  return isTwoTone(grey) ? { width, height, grey: base64(grey) } : null;
}

/** Whether most of `grey` is near its darkest or its lightest shade, with enough of both. */
export function isTwoTone(grey: Uint8Array): boolean {
  let [low, high] = [255, 0];
  for (const shade of grey) {
    if (shade < low) low = shade;
    if (shade > high) high = shade;
  }
  const span = high - low;
  if (span < 60) return false;
  let [dark, light] = [0, 0];
  for (const shade of grey) {
    if (shade - low < span * 0.25) dark += 1;
    else if (high - shade < span * 0.25) light += 1;
  }
  const least = grey.length * 0.12;
  return dark >= least && light >= least && dark + light >= grey.length * 0.75;
}

function base64(bytes: Uint8Array): string {
  let text = '';
  for (let at = 0; at < bytes.length; at += 0x8000) {
    text += String.fromCharCode(...bytes.subarray(at, at + 0x8000));
  }
  return btoa(text);
}

/** A short name for a picture, to know it again. */
function hash(picture: Picture): string {
  let value = 5381;
  for (let at = 0; at < picture.grey.length; at += 1) {
    value = (Math.imul(value, 33) ^ picture.grey.charCodeAt(at)) | 0;
  }
  return `${picture.width}x${picture.height}:${value}`;
}

export class SetupQr {
  private readonly known = new Map<string, Setup | null>();

  constructor(private readonly read: ReadPicture) {}

  /** What the QR codes the page shows set 2FA up with. */
  async find(doc: Document = document): Promise<Found> {
    const found: Setup[] = [];
    const sources = [...doc.querySelectorAll<Source>('img, canvas, svg')]
      .slice(0, MAX_MEASURED)
      .filter((source) => looksSquare(source) && isVisible(source))
      .slice(0, MAX_LOOKED)
      .filter(isNearWords)
      .slice(0, MAX_DRAWN);
    // Logos before the code don't count: only what the background has to read.
    let reads = 0;
    for (const source of sources) {
      // Another site's picture, or one that doesn't draw: not for us.
      const picture = await pictureOf(source).catch(() => null);
      if (!picture) continue;
      const name = hash(picture);
      let setup = this.known.get(name);
      if (setup === undefined && reads < MAX_READ) {
        reads += 1;
        setup = await this.setupIn(picture, name);
      }
      if (setup) found.push(setup);
    }
    return only(found);
  }

  /** Has `picture` read, and remembers what it is by its `name`. */
  private async setupIn(picture: Picture, name: string): Promise<Setup | null> {
    const reply = await this.read(picture);
    if (!reply) return null;
    const { otp } = reply;
    const setup = typeof otp === 'string' && /^otpauth:/i.test(otp) ? readSetup(otp) : null;
    if (this.known.size >= MAX_KNOWN) this.known.clear();
    this.known.set(name, setup);
    return setup;
  }
}
