// What the extension draws on a page: the menu of saved logins under a login
// field, the "Save login?" banner, and the "Couldn't sign in?" banner. Each lives in a closed shadow root on
// an element of its own, so the page's styles can't reach in and its scripts
// can't read the logins listed. The look follows the app: its popover
// surface, dark or light as the browser is, the Passwords section's pink
// accent and its type sizes.
//
// A closed shadow root keeps out the page's scripts, but not find-in-page:
// `window.find` matches text in it. So what comes from the vault (titles,
// usernames, other sites' names) is drawn as CSS generated content, which
// find doesn't search (`drawText`). The menu is as tall whatever it shows,
// so its size doesn't tell how many logins there are.
//
// A choice in them counts only when the user could see what they chose:
// not in the first moments after the surface appeared or moved (a page
// could have put it under a click or a key press meant for something else),
// not where anything covers it, not after the page restyled, moved or hid
// the element it lives on, which is in the page's own DOM, and not while it
// shows smaller or elsewhere than it was put (a page's `zoom` scales even
// the top layer).

import type { LoginOffer } from '../shared/client';
import { type Key, loginName, t } from '../shared/i18n';

const STYLE = `
:host { all: initial; }
* { box-sizing: border-box; }
[data-text]::before { content: attr(data-text); }
/* The colours, dark as the app; light when the browser is (src/styles/app.css). */
.panel {
  --fg: #f2f4f8; --fg-2: #c9cfda; --muted: #a7b0c0; --subtle: #8892a6;
  --icon: #fbcfe8; --accent-fg: #f9a8d4; --accent-rgb: 244 114 182;
  --warning: #ffc266; --warning-rgb: 255 194 102; --ok: #5eead4;
  --critical: #ff9b9b; --critical-hover: #ffb4b4; --critical-rgb: 255 107 107;
  --ink: 255 255 255;
  --panel-from: #1a1f2e; --panel-to: #0f121c; --field-bg: rgb(255 255 255 / 0.05);
  --panel-shadow: 0 24px 48px -16px rgb(0 0 0 / 0.7), inset 0 1px 0 rgb(255 255 255 / 0.06);
  --scheme: dark;
}
@media (prefers-color-scheme: light) {
  .panel {
    --fg: #0f1420; --fg-2: #2a3242; --muted: #4b5567; --subtle: #5d6779;
    --icon: #be185d; --accent-fg: #be185d; --accent-rgb: 219 39 119;
    --warning: #93500a; --warning-rgb: 147 80 10; --ok: #0f766e;
    --critical: #b42318; --critical-hover: #912018; --critical-rgb: 217 45 32;
    --ink: 15 23 42;
    --panel-from: #ffffff; --panel-to: #f8f9fb; --field-bg: #ffffff;
    --panel-shadow: 0 16px 40px -12px rgb(15 23 42 / 0.25), 0 2px 6px rgb(15 23 42 / 0.08);
    --scheme: light;
  }
}
.panel {
  font: 13px/1.4 -apple-system, BlinkMacSystemFont, "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif;
  color: var(--fg);
  background: linear-gradient(180deg, var(--panel-from), var(--panel-to));
  border: 1px solid rgb(var(--ink) / 0.1);
  border-radius: 12px;
  box-shadow: var(--panel-shadow);
  color-scheme: var(--scheme);
  -webkit-font-smoothing: antialiased;
}
.head {
  display: flex; align-items: center; gap: 7px;
  padding: 8px 12px 6px;
  font-size: 11px; font-weight: 600; letter-spacing: 0.02em; color: var(--subtle);
}
.logo {
  display: grid; place-items: center; flex: none;
  width: 16px; height: 16px; border-radius: 5px;
  background: linear-gradient(140deg, #f9a8d4, #db2777);
  box-shadow: inset 0 1px 0 rgb(255 255 255 / 0.32);
}
.logo svg { width: 10px; height: 10px; }
.list { margin: 0; padding: 0 4px 4px; list-style: none; overflow-y: auto; }
.body { display: flex; flex-direction: column; }
.body > .list { flex: 1; }
/* A state in place of the logins (locked, waiting for the app, not filled):
   an icon, a line and an action, centred in the body, which keeps its height. */
.body.state {
  align-items: center; justify-content: center; gap: 8px;
  padding: 0 16px; overflow: hidden; text-align: center;
}
.body.state > .list { flex: none; max-width: 100%; padding: 4px 0 0; overflow: visible; }
.badge {
  display: grid; place-items: center; flex: none;
  width: 32px; height: 32px; border-radius: 50%;
  color: var(--icon); background: rgb(var(--accent-rgb) / 0.14);
}
.badge.warning { color: var(--warning); background: rgb(var(--warning-rgb) / 0.14); }
.badge svg { width: 16px; height: 16px; }
/* Where the window leaves the body too little room, the words and the action come first. */
.body.short .badge { display: none; }
.state-title { margin: 0; max-width: 100%; font-weight: 600; line-height: 18px; color: var(--fg); }
/* A label too long for a narrow menu takes a second line rather than being cut. */
.body.state .btn { max-width: 100%; height: auto; min-height: 30px; padding-block: 6px; line-height: 18px; text-align: center; }
.item {
  all: unset; box-sizing: border-box;
  display: flex; align-items: center; gap: 10px;
  width: 100%; padding: 7px 8px; border-radius: 8px; cursor: pointer;
}
.item:hover { background: rgb(var(--ink) / 0.06); }
.item:focus-visible { background: rgb(var(--accent-rgb) / 0.16); outline: 2px solid var(--accent-fg); outline-offset: -2px; }
.lines { display: flex; flex-direction: column; min-width: 0; }
.main, .sub { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.main { font-weight: 600; color: var(--fg); }
.sub { font-size: 12px; color: var(--muted); }
.sub.none { font-style: italic; color: var(--subtle); }
.item:hover .sub.none, .item:focus-visible .sub.none { color: var(--muted); }
.notice {
  display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 3; overflow: hidden;
  max-width: 100%; margin: 0; font-size: 12.5px; line-height: 18px; color: var(--fg-2);
}
.banner { width: 100%; padding: 14px 14px 12px; }
.sr-only {
  position: absolute; width: 1px; height: 1px; margin: -1px; padding: 0; border: 0;
  overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap;
}
.banner .row { display: flex; align-items: flex-start; gap: 10px; }
.banner .logo { width: 28px; height: 28px; border-radius: 8px; }
.banner .logo svg { width: 15px; height: 15px; }
.banner h2 {
  display: -webkit-box; -webkit-box-orient: vertical; -webkit-line-clamp: 2; overflow: hidden;
  height: 38px; margin: 1px 0 2px; font-size: 14px; line-height: 19px; font-weight: 600; color: var(--fg); overflow-wrap: anywhere;
}
.banner h2.short { height: auto; margin-bottom: 4px; }
.banner .text { flex: 1; min-width: 0; }
.banner .input {
  appearance: none; box-sizing: border-box; display: block; width: 100%;
  height: 30px; margin: 4px 0 0; padding: 0 9px; border-radius: 8px;
  font: 12.5px/28px ui-monospace, "Geist Mono", Menlo, monospace; color: var(--fg);
  background: var(--field-bg); border: 1px solid rgb(var(--ink) / 0.14);
  outline: none; caret-color: var(--accent-fg);
}
.banner .input::placeholder {
  font-family: -apple-system, BlinkMacSystemFont, "Segoe UI Variable Text", "Segoe UI", system-ui, sans-serif;
  color: var(--subtle); opacity: 1;
}
.banner .input:hover { border-color: rgb(var(--ink) / 0.22); }
.banner .input:focus { border-color: var(--accent-fg); box-shadow: 0 0 0 3px rgb(var(--accent-rgb) / 0.22); }
.banner .input:disabled { opacity: 0.6; }
.status { margin: 10px 0 0; font-size: 12.5px; line-height: 18px; color: var(--warning); }
.status.ok { color: var(--ok); }
/* Waiting for the user in the app, or what to do next: neither done nor wrong. */
.status.info { color: var(--fg-2); }
.banner:focus { outline: none; }
.banner:focus-visible { outline: 2px solid var(--accent-fg); outline-offset: 2px; }
.status:empty:not([data-text]) { display: none; }
.actions { display: flex; justify-content: flex-end; gap: 8px; margin-top: 12px; }
.btn {
  all: unset; box-sizing: border-box;
  display: inline-flex; align-items: center; justify-content: center;
  height: 30px; padding: 0 12px; border-radius: 8px;
  font-size: 12.5px; font-weight: 500; color: var(--fg-2); cursor: pointer;
}
.btn:hover { background: rgb(var(--ink) / 0.06); color: var(--fg); }
.btn.primary {
  background: linear-gradient(135deg, #f9a8d4, #ec4899); color: #3f0a24; font-weight: 600;
  box-shadow: 0 8px 20px -8px rgb(var(--accent-rgb) / 0.75), inset 0 1px 0 rgb(255 255 255 / 0.5);
}
.btn.primary:hover { filter: brightness(1.1); }
.btn.danger { color: var(--critical); }
.btn.danger:hover { background: rgb(var(--critical-rgb) / 0.12); color: var(--critical-hover); }
/* The logins to save to, or what stands in their place: as tall whatever it shows. */
.banner .choices { height: 126px; margin: 10px -6px 0; padding: 0; }
.banner .detail.choices { height: auto; margin: 8px 0 0; }
.banner .row + .detail { margin-top: 8px; }
.choice .dot {
  flex: none; width: 16px; height: 16px; border-radius: 50%;
  border: 1.5px solid var(--subtle);
}
.choice[aria-checked="true"] .dot { border: 5px solid var(--accent-fg); }
.banner .detail { margin: 0; font-size: 12.5px; line-height: 18px; color: var(--fg-2); overflow-wrap: anywhere; }
.btn:focus-visible { outline: 2px solid var(--accent-fg); outline-offset: 2px; }
.btn[aria-busy="true"] { opacity: 0.6; pointer-events: none; }
.close {
  all: unset; box-sizing: border-box; flex: none;
  display: grid; place-items: center; width: 24px; height: 24px; border-radius: 6px;
  color: var(--subtle); cursor: pointer;
}
.close:hover { background: rgb(var(--ink) / 0.06); color: var(--fg); }
.close:focus-visible { outline: 2px solid var(--accent-fg); }
.close svg { width: 14px; height: 14px; }

`;

const SVG = 'http://www.w3.org/2000/svg';

/**
 * The height of the menu below its header, whatever it shows: two logins
 * (49 px each), half of a third, which shows there are more to scroll to,
 * and the list's padding. Less where the window has no room.
 */
const BODY_HEIGHT = 126;
/** Below this, a state (locked, a notice) leaves out its icon: the words and the action fit. */
const STATE_HEIGHT = 100;
/** The header, and the space kept above and below the menu. */
const HEAD_HEIGHT = 36;
/** The banners' width, where the window has room. */
const BANNER_WIDTH = 340;

function icon(paths: string[], className?: string): SVGSVGElement {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '2.25');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  if (className) svg.setAttribute('class', className);
  for (const d of paths) {
    const path = document.createElementNS(SVG, 'path');
    path.setAttribute('d', d);
    svg.append(path);
  }
  return svg;
}

const KEY = [
  'M2.586 17.414A2 2 0 0 0 2 18.828V21a1 1 0 0 0 1 1h3a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h1a1 1 0 0 0 1-1v-1a1 1 0 0 1 1-1h.172a2 2 0 0 0 1.414-.586l.814-.814a6.5 6.5 0 1 0-4-4z',
  'M16.5 7.5h.01',
];
const LOCK = [
  'M5 11h14a2 2 0 0 1 2 2v7a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-7a2 2 0 0 1 2-2z',
  'M7 11V7a5 5 0 0 1 10 0v4',
];
const HOURGLASS = [
  'M5 22h14',
  'M5 2h14',
  'M17 22v-4.172a2 2 0 0 0-.586-1.414L12 12l-4.414 4.414A2 2 0 0 0 7 17.828V22',
  'M7 2v4.172a2 2 0 0 0 .586 1.414L12 12l4.414-4.414A2 2 0 0 0 17 6.172V2',
];
const ALERT = [
  'm21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3',
  'M12 9v4',
  'M12 17h.01',
];
const CLOSE = ['M18 6 6 18', 'm6 6 12 12'];
/** Lucide's power: the app isn't running. */
const POWER = ['M12 2v10', 'M18.4 6.6a9 9 0 1 1-12.77.04'];
/** Lucide's arrow-left-right: another vault is open than this browser's. */
const SWAP = ['M8 3 4 7l4 4', 'M4 7h16', 'm16 21 4-4-4-4', 'M20 17H4'];
/** Lucide's unlink: the app disconnected this browser. */
const UNLINK = [
  'm18.84 12.25 1.72-1.71h-.02a5.004 5.004 0 0 0-.12-7.07 5.006 5.006 0 0 0-6.95 0l-1.72 1.71',
  'm5.17 11.75-1.71 1.71a5.004 5.004 0 0 0 .12 7.07 5.006 5.006 0 0 0 6.95 0l1.71-1.71',
  'M8 2v3',
  'M2 8h3',
  'M16 19v3',
  'M19 16h3',
];

/** A state's icon in a tinted circle: the accent's, or the warning's for nothing filled. */
function badge(paths: string[], tone: 'accent' | 'warning' = 'accent'): HTMLElement {
  const box = element('span', tone === 'warning' ? 'badge warning' : 'badge');
  box.setAttribute('aria-hidden', 'true');
  box.append(icon(paths));
  return box;
}

export function element<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className?: string,
  text?: string,
): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

/**
 * Shows `text` in `node` as CSS generated content rather than as text in
 * the DOM: a page's `window.find` searches the text of closed shadow roots,
 * but not generated content. Screen readers read it all the same.
 */
export function drawText<T extends Element>(node: T, text: string): T {
  node.textContent = '';
  node.setAttribute('data-text', text);
  return node;
}

/** What `drawText` put in `node`. */
export function drawnText(node: Element | null | undefined): string | null {
  return node?.getAttribute('data-text') ?? null;
}

function logo(): HTMLElement {
  const box = element('span', 'logo');
  box.append(icon(KEY));
  box.style.color = '#fff';
  return box;
}

/** How long a surface must stay put before a choice in it counts. */
export const SETTLE_MS = 500;

/** At most this many returns to the front of the top layer a second; a page that forces more gets no surface. */
const MAX_FRONTS = 5;

/** How far, in pixels, a surface may show from where it was put. */
const PLACE_SLACK = 1;
/** Shorter than this, a surface can't be what the user sees. */
const MIN_HEIGHT = 24;

interface Point {
  x: number;
  y: number;
}

/** Where `place` put a surface, in the window's pixels, as far as it said. */
interface Placement {
  left?: number;
  top?: number;
  width?: number;
}

/**
 * How much `element` and its ancestors scale what they hold with CSS
 * `zoom`. The top layer is no exception.
 */
function zoomOf(element: Element): number {
  const current = (element as Element & { currentCSSZoom?: number }).currentCSSZoom;
  if (typeof current === 'number') return current > 0 && Number.isFinite(current) ? current : 1;
  // Browsers before `currentCSSZoom`: each element's own.
  let zoom = 1;
  for (let node: Element | null = element; node; node = node.parentElement) {
    const own = Number.parseFloat(getComputedStyle(node).zoom);
    if (own > 0 && Number.isFinite(own)) zoom *= own;
  }
  return zoom;
}

function pixels(value: string | undefined): number | undefined {
  const parsed = value?.endsWith('px') ? Number.parseFloat(value) : Number.NaN;
  return Number.isFinite(parsed) ? parsed : undefined;
}

/**
 * IntersectionObserver v2 (Chromium) also tells whether anything covers an
 * element, including what hit testing skips: content with
 * `pointer-events: none` on top of it.
 */
const TRACKS_VISIBILITY =
  typeof IntersectionObserverEntry !== 'undefined' &&
  'isVisible' in IntersectionObserverEntry.prototype;

/** When a choice in a surface starts to count. */
export class Settling {
  private from = Number.POSITIVE_INFINITY;

  constructor(private readonly now: () => number = () => performance.now()) {}

  /** The surface appeared or moved: wait again. */
  restart(): void {
    this.from = this.now() + SETTLE_MS;
  }

  get settled(): boolean {
    return this.now() >= this.from;
  }
}

/** Whether the middle of `part`, inside the surface on `host`, shows: no page content is over it. */
export function uncovered(host: Element, part: Element): boolean {
  return uncoveredAt(host, visibleMiddle(part));
}

/** Whether the surface on `host` is what shows at `point`. */
export function uncoveredAt(host: Element, point: Point): boolean {
  const doc = host.ownerDocument;
  // jsdom: no layout to ask.
  if (typeof doc.elementFromPoint !== 'function') return true;
  // Points in the closed shadow root come back as its host.
  return doc.elementFromPoint(point.x, point.y) === host;
}

/** The middle of the part of `part` inside the window. */
function visibleMiddle(part: Element): Point {
  const rect = part.getBoundingClientRect();
  const left = Math.max(rect.left, 0);
  const right = Math.min(rect.right, window.innerWidth);
  const top = Math.max(rect.top, 0);
  const bottom = Math.min(rect.bottom, window.innerHeight);
  return { x: (left + right) / 2, y: (top + bottom) / 2 };
}

/** An element in a closed shadow root, shown in the top layer where it can be. */
export class Surface {
  readonly host: HTMLElement;
  protected readonly root: ShadowRoot;
  protected readonly settling = new Settling();
  /** The `style` attribute `place` wrote, and where it put the host. */
  private written: string | null = null;
  private parent: ParentNode | null = null;
  private placement: Placement = {};
  /** Whether the host made it into the top layer. */
  private inTopLayer = false;
  /** What IntersectionObserver v2 last said: shown with nothing over it, where it can tell. */
  private seen: boolean | null = null;
  private visibility: IntersectionObserver | null = null;
  /** When the surface last came back to the front. */
  private fronts: number[] = [];

  constructor() {
    // A built-in element: a page can define a custom element of any name
    // first, and reach the shadow root of one it defined.
    this.host = document.createElement('div');
    this.root = this.host.attachShadow({ mode: 'closed' });
    const style = element('style');
    style.textContent = STYLE;
    this.root.append(style);
    // The host is in the page's DOM, so the page can restyle, move or hide
    // it. Whatever it changes takes the surface down.
    new MutationObserver(() => {
      if (this.shown && !this.intact()) this.hide();
    }).observe(this.host, { attributes: true });
    this.host.addEventListener('toggle', () => {
      if (this.shown && !this.intact()) this.hide();
    });
    // Page content can't cover the top layer, but a popover, modal dialog or
    // full-screen element opened later joins it above this one: come back to
    // the front, and wait again.
    document.addEventListener(
      'toggle',
      (event) => {
        if (!this.shown || event.target === this.host) return;
        if ((event as Event & { newState?: string }).newState === 'open') this.front();
      },
      true,
    );
    document.addEventListener('fullscreenchange', () => {
      if (this.shown) this.front();
    });
  }

  protected place(styles: Record<string, string>, near: Element | null): void {
    const host = this.host;
    const appearing = !this.shown;
    if (appearing) this.seen = null;
    // Inside an open modal dialog, everything else is inert: join it.
    const parent = near?.closest('dialog[open]') ?? document.documentElement;
    host.removeAttribute('style');
    const all: Record<string, string> = {
      all: 'initial',
      position: 'fixed',
      'z-index': '2147483647',
      margin: '0',
      inset: 'auto',
      border: '0',
      padding: '0',
      background: 'transparent',
      overflow: 'visible',
      display: 'block',
      ...styles,
    };
    // A `zoom` on the page's root (or the dialog) scales the surface too:
    // undo it, so that it shows at its size, where it was put.
    const zoom = zoomOf(parent);
    if (Math.abs(zoom - 1) > 0.001) all.zoom = String(1 / zoom);
    for (const [name, value] of Object.entries(all))
      host.style.setProperty(name, value, 'important');
    this.written = host.getAttribute('style');
    this.placement = {
      left: pixels(styles.left),
      top: pixels(styles.top),
      width: pixels(styles.width),
    };
    if (host.parentNode !== parent) parent.append(host);
    this.parent = parent;
    this.inTopLayer = false;
    if ('showPopover' in host && typeof host.showPopover === 'function') {
      host.popover = 'manual';
      try {
        if (host.matches(':popover-open')) host.hidePopover();
        host.showPopover();
        this.inTopLayer = true;
      } catch {
        // Not connected yet, or the page forbids it: stay a fixed element.
      }
    }
    this.watchVisibility(appearing);
  }

  /**
   * Has IntersectionObserver v2 report on the host. Observed anew each time
   * the surface appears, so that a report comes even when nothing changed
   * since the last one.
   */
  private watchVisibility(anew: boolean): void {
    if (!TRACKS_VISIBILITY) return;
    if (!this.visibility) {
      this.visibility = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            this.seen =
              (entry as IntersectionObserverEntry & { isVisible?: boolean }).isVisible ?? null;
          }
        },
        { threshold: [0, 1], trackVisibility: true, delay: 100 } as IntersectionObserverInit,
      );
    } else if (anew) {
      this.visibility.unobserve(this.host);
    } else {
      return;
    }
    this.visibility.observe(this.host);
  }

  /** Brings the surface back above layers opened after it, and waits again. */
  private front(): void {
    const now = performance.now();
    this.fronts = this.fronts.filter((at) => now - at < 1000);
    this.fronts.push(now);
    if (this.fronts.length > MAX_FRONTS || !this.inTopLayer) {
      this.hide();
      return;
    }
    try {
      this.host.hidePopover();
      this.host.showPopover();
    } catch {
      this.hide();
      return;
    }
    this.settling.restart();
  }

  get shown(): boolean {
    return this.host.isConnected;
  }

  /** Whether the host is as `place` left it: same style, same place, still in the top layer. */
  private intact(): boolean {
    const host = this.host;
    if (!host.isConnected || host.parentNode !== this.parent) return false;
    if (host.getAttribute('style') !== this.written) return false;
    if (this.inTopLayer) {
      if (host.getAttribute('popover') !== 'manual') return false;
      try {
        if (!host.matches(':popover-open')) return false;
      } catch {
        // No `:popover-open` to ask (tests).
      }
    }
    // The inline `all: initial !important` keeps the page's style sheets
    // out; this is a second look.
    const style = getComputedStyle(host);
    const is = (value: string, normal: string) => value === '' || value === normal;
    return (
      is(style.opacity, '1') &&
      is(style.visibility, 'visible') &&
      is(style.transform, 'none') &&
      is(style.filter, 'none') &&
      is(style.clipPath, 'none') &&
      this.atItsPlace()
    );
  }

  /**
   * Whether the host shows unscaled, where and as wide as `place` put it,
   * whatever might scale it: the page's `zoom` on its root, or anything else.
   */
  private atItsPlace(): boolean {
    const host = this.host;
    const zoom = (host as HTMLElement & { currentCSSZoom?: number }).currentCSSZoom;
    if (typeof zoom === 'number' && Math.abs(zoom - 1) > 0.01) return false;
    // jsdom: no layout to ask.
    if (typeof host.ownerDocument.elementFromPoint !== 'function') return true;
    const rect = host.getBoundingClientRect();
    const near = (at: number, put: number | undefined) =>
      put === undefined || Math.abs(at - put) <= PLACE_SLACK;
    const { left, top, width } = this.placement;
    return (
      near(rect.left, left) &&
      near(rect.top, top) &&
      near(rect.width, width) &&
      rect.height >= MIN_HEIGHT
    );
  }

  /** Whether a real click or key press on `part` counts as the user's choice. */
  protected accepts(event: Event, part: Element): boolean {
    if (!event.isTrusted || !this.settling.settled) return false;
    if (!this.intact()) {
      // Restyled, moved or scaled since it was put: what the user sees isn't
      // what they'd choose. Shown again, it is put right.
      this.hide();
      return false;
    }
    // Where the browser tells (Chromium), only while it says nothing covers
    // the surface or fades it out, its frame included: for a key press as
    // for a click. A report comes soon after the surface appears, well
    // within the time it takes to settle.
    if (this.seen === false || (TRACKS_VISIBILITY && this.seen === null)) return false;
    // A click with the pointer counts where it landed; a key press, on what
    // of the part the window shows.
    if (event instanceof MouseEvent && event.detail > 0) {
      return uncoveredAt(this.host, { x: event.clientX, y: event.clientY });
    }
    return uncovered(this.host, part);
  }

  hide(): void {
    this.seen = null;
    this.host.remove();
  }

  /** Whether an event's target is this surface (events from inside are retargeted to the host). */
  contains(target: EventTarget | null): boolean {
    return target === this.host;
  }
}

/**
 * What stands between the user and their logins, which the menu shows in
 * their place with the one action that gets past it.
 */
/**
 * What stands between a login field and its logins, with the one thing to
 * do about it: the vault is locked (Unlock), the app isn't running (Open),
 * the app disconnected this browser (Connect again), or another vault is
 * open there (Open the app, to open this browser's).
 */
export type MenuState = 'locked' | 'notRunning' | 'disconnected' | 'otherVault';

const STATES: Record<MenuState, { icon: string[]; title: Key; action: Key }> = {
  locked: { icon: LOCK, title: 'lockedTitle', action: 'unlockInApp' },
  notRunning: { icon: POWER, title: 'notRunningTitle', action: 'openApp' },
  disconnected: { icon: UNLINK, title: 'revokedTitle', action: 'connectAgain' },
  otherVault: { icon: SWAP, title: 'otherVaultTitle', action: 'openApp' },
};

/** What stands in place of the logins in `state`, and what its one action says. */
export function stateLines(state: MenuState): {
  lines: [HTMLElement, HTMLElement];
  action: string;
} {
  const { icon, title, action } = STATES[state];
  const line = drawText(element('p', 'state-title'), t(title));
  line.id = 'menu-state';
  return { lines: [badge(icon), line], action: t(action) };
}

export interface MenuHandlers {
  onPick: (login: LoginOffer) => void;
  /** The user chose the action of the state the menu shows. */
  onAction: (state: MenuState) => void;
  /** Escape or Tab: give focus back to the field. */
  onLeave: () => void;
}

/** What a notice says: wait for the app, or nothing was filled. */
export type NoticeKind = 'waiting' | 'problem';

/**
 * The saved logins for a login field, or for a 2FA code's, under it. Everything that differs
 * from one state to the next (titles and usernames, locked, a notice) is
 * drawn (`drawText`), and it is as tall with one login as with many, locked,
 * or with a notice: the page can measure the element it lives on.
 */
export class LoginMenu extends Surface {
  private anchor: HTMLInputElement | null = null;
  /** What shows below the header, as tall whatever it holds. */
  private body: HTMLElement | null = null;
  /** Where the menu was put last. */
  private placed = '';
  private readonly reposition = () => this.position();

  constructor(private readonly handlers: MenuHandlers) {
    super();
  }

  showLogins(anchor: HTMLInputElement, logins: LoginOffer[]): void {
    // The username first: it tells two logins for the same site apart.
    // Without one, the title, and a word that there is none.
    const items = logins.map((login) =>
      this.login(
        login,
        login.username ? login.title : t('noUsername'),
        login.username ? 'sub' : 'sub none',
      ),
    );
    this.render(anchor, items, t('menuLabel'));
  }

  /**
   * The logins whose 2FA code goes into `anchor`. The digits never show
   * here: the page could read them off a surface it covers or measures.
   */
  showCodes(anchor: HTMLInputElement, logins: LoginOffer[]): void {
    const items = logins.map((login) =>
      this.login(login, login.username ? t('codeFor', { title: login.title }) : t('code'), 'sub'),
    );
    this.render(anchor, items, t('codesLabel'));
  }

  /** A login to choose: its username, else its title, over `sub`. */
  private login(login: LoginOffer, sub: string, className: string): HTMLButtonElement {
    const button = this.item('item', () => this.handlers.onPick(login));
    const lines = element('span', 'lines');
    lines.append(
      drawText(element('span', 'main'), login.username || login.title),
      drawText(element('span', className), sub),
    );
    button.append(lines);
    return button;
  }

  /**
   * `state` in place of the logins: an icon, a line that says what it is,
   * and the action that gets past it (the vault locked: unlock it in the app).
   */
  showState(anchor: HTMLInputElement, state: MenuState): void {
    const { lines, action: label } = stateLines(state);
    const action = drawText(
      this.item('btn primary', () => this.handlers.onAction(state)),
      label,
    );
    action.setAttribute('aria-describedby', lines[1].id);
    this.render(anchor, [action], null, lines);
  }

  /** A line of text in place of the logins: waiting for the app, or why nothing was filled. */
  showNotice(anchor: HTMLInputElement, text: string, kind: NoticeKind): void {
    const panel = this.panel();
    const body = element('div', 'body state');
    const notice = drawText(element('p', 'notice'), text);
    notice.setAttribute('role', 'status');
    body.append(kind === 'waiting' ? badge(HOURGLASS) : badge(ALERT, 'warning'), notice);
    panel.append(body);
    this.mount(anchor, panel, body);
  }

  /** Whether the menu shows a notice rather than logins. */
  get showsNotice(): boolean {
    return this.shown && this.root.querySelector('.notice') !== null;
  }

  /** A new, empty panel with the app's name at the top, in place of what was shown. */
  private panel(): HTMLDivElement {
    for (const node of [...this.root.childNodes]) if (node.nodeName !== 'STYLE') node.remove();
    const panel = element('div', 'panel');
    const head = element('div', 'head');
    head.setAttribute('aria-hidden', 'true');
    head.append(logo(), document.createTextNode(t('appName')));
    panel.append(head);
    return panel;
  }

  private mount(anchor: HTMLInputElement, panel: HTMLElement, body: HTMLElement): void {
    this.root.append(panel);
    this.anchor = anchor;
    this.body = body;
    this.placed = '';
    this.position();
    window.addEventListener('scroll', this.reposition, true);
    window.addEventListener('resize', this.reposition);
  }

  /** A choice in the menu, for the arrow keys; a click on it counts as `accepts` says. */
  private item(className: string, onChoose: () => void): HTMLButtonElement {
    const button = element('button', className);
    button.type = 'button';
    button.setAttribute('role', 'menuitem');
    button.tabIndex = -1;
    button.addEventListener('click', (event) => {
      if (this.accepts(event, button)) onChoose();
    });
    return button;
  }

  /**
   * The menu of `items`: the logins, called `label`, or, after what `state`
   * shows (an icon and a line), its one action.
   */
  private render(
    anchor: HTMLInputElement,
    items: HTMLButtonElement[],
    label: string | null,
    state?: HTMLElement[],
  ): void {
    const panel = this.panel();
    const body = element('div', state ? 'body state' : 'body');
    const list = element('ul', 'list');
    list.setAttribute('role', 'menu');
    // No "saved logins" in a menu whose one action is to unlock.
    list.setAttribute('aria-label', label ? `${t('appName')}: ${label}` : t('appName'));
    for (const button of items) {
      const li = element('li');
      li.setAttribute('role', 'none');
      li.append(button);
      list.append(li);
    }
    list.addEventListener('keydown', (event) => this.onKey(event));
    // The field is the page's, so it can't point at the menu: say it's there.
    const hint = element('p', 'sr-only');
    hint.setAttribute('role', 'status');
    if (state) body.append(...state);
    body.append(list);
    panel.append(body, hint);
    setTimeout(() => {
      hint.textContent = t('menuHint');
    }, 50);
    this.mount(anchor, panel, body);
  }

  private position(): void {
    const anchor = this.anchor;
    if (!anchor?.isConnected) {
      this.hide();
      return;
    }
    const rect = anchor.getBoundingClientRect();
    const width = Math.min(Math.max(rect.width, 260), 360, window.innerWidth - 16);
    const left = Math.min(Math.max(8, rect.left), window.innerWidth - width - 8);
    const below = window.innerHeight - rect.bottom;
    const styles: Record<string, string> = { width: `${width}px`, left: `${left}px` };
    const above = below < 200 && rect.top > below;
    if (above) styles.bottom = `${window.innerHeight - rect.top + 4}px`;
    else styles.top = `${rect.bottom + 4}px`;
    // As tall whatever it shows, within the window; the list scrolls, so
    // every login can be reached.
    const room = (above ? rect.top : below) - 4 - 8 - HEAD_HEIGHT;
    const height = Math.max(64, Math.min(BODY_HEIGHT, room));
    if (this.body) {
      this.body.style.height = `${height}px`;
      this.body.classList.toggle('short', height < STATE_HEIGHT);
    }
    // A menu that moves may have moved under the pointer: it starts anew.
    const placed = JSON.stringify(styles);
    if (placed !== this.placed) this.settling.restart();
    this.placed = placed;
    this.place(styles, anchor);
  }

  /**
   * Moves focus into the menu, for the arrow keys. Only a key press the
   * browser marks as the user's own calls this, so it needn't wait again.
   */
  focusFirst(): void {
    this.buttons()[0]?.focus();
  }

  private buttons(): HTMLButtonElement[] {
    return [...this.root.querySelectorAll<HTMLButtonElement>('button[role="menuitem"]')];
  }

  private onKey(event: KeyboardEvent): void {
    const buttons = this.buttons();
    const at = buttons.indexOf(this.root.activeElement as HTMLButtonElement);
    const go = (index: number) => {
      event.preventDefault();
      buttons[(index + buttons.length) % buttons.length]?.focus();
    };
    if (event.key === 'ArrowDown') go(at + 1);
    else if (event.key === 'ArrowUp') go(at - 1);
    else if (event.key === 'Home') go(0);
    else if (event.key === 'End') go(buttons.length - 1);
    else if (event.key === 'Escape' || event.key === 'Tab') {
      event.preventDefault();
      this.handlers.onLeave();
    }
  }

  override hide(): void {
    window.removeEventListener('scroll', this.reposition, true);
    window.removeEventListener('resize', this.reposition);
    this.anchor = null;
    super.hide();
  }
}

/**
 * The frame of a banner at the top right of the page, in place of what
 * `root` showed: the logo, a two-line title, a close button, a line for
 * what happened, the actions, and a line for screen readers.
 */
export function bannerParts(root: ShadowRoot, title: string) {
  for (const node of [...root.childNodes]) if (node.nodeName !== 'STYLE') node.remove();
  const panel = element('div', 'panel banner');
  panel.setAttribute('role', 'dialog');
  panel.setAttribute('aria-label', title);
  const row = element('div', 'row');
  const text = element('div', 'text');
  const heading = drawText(element('h2'), title);
  // A title too long for two lines shows in full on hover.
  heading.title = title;
  text.append(heading);
  const close = element('button', 'close');
  close.type = 'button';
  close.setAttribute('aria-label', t('close'));
  close.append(icon(CLOSE));
  row.append(logo(), text, close);
  const status = element('p', 'status');
  status.setAttribute('role', 'status');
  const actions = element('div', 'actions');
  const announce = element('p', 'sr-only');
  announce.setAttribute('role', 'status');
  panel.append(row, status, actions, announce);
  return { panel, text, heading, close, status, actions, announce };
}

/** How a banner's line reads: done, waiting or what to do next, or why not. */
type Tone = 'ok' | 'info' | 'problem';

export function say(status: HTMLElement, message: string, tone: Tone, fromVault = false): void {
  // What names the vault's things (a project) is drawn, out of find's reach.
  if (fromVault) drawText(status, message);
  else {
    status.removeAttribute('data-text');
    status.textContent = message;
  }
  status.classList.toggle('ok', tone === 'ok');
  status.classList.toggle('info', tone === 'info');
}

/** Runs `then` once the user is at the window: now, or when they come back to it. */
function whenInFront(then: () => void): void {
  if (document.hasFocus()) {
    then();
    return;
  }
  const back = (event: Event) => {
    if (!event.isTrusted) return;
    window.removeEventListener('focus', back);
    then();
  };
  window.addEventListener('focus', back);
}

export function actionButton(label: string, className = 'btn'): HTMLButtonElement {
  const button = element('button', className, label);
  button.type = 'button';
  return button;
}

/** Where a banner goes: the top right of the window. */
export function bannerPlace(): Record<string, string> {
  const width = Math.max(0, Math.min(BANNER_WIDTH, window.innerWidth - 32));
  return { top: '16px', right: '16px', width: `${width}px` };
}

export interface SaveOffer {
  id: string;
  /** The page's host, to name it. */
  site: string;
  username: string;
  mode: 'save' | 'update';
  /** The login to update. */
  title?: string;
  /**
   * Typed on another site than this page's (a sign-in that sent you on, or
   * a sign-in frame): only that site's name is shown here, not the username
   * or the saved login's title.
   */
  elsewhere?: boolean;
  /**
   * The vault named the login (a password change on a form without a
   * username): its username isn't put in the field, which starts empty and
   * keeps it unless the user types another.
   */
  fromVault?: boolean;
  /**
   * The app wasn't running when it was typed (a password to set, kept for
   * that): Save starts it first.
   */
  appOff?: boolean;
}

/** What came of Save or Remove in a banner, and what to say. */
export interface BannerResult {
  ok: boolean;
  message: string;
  /**
   * `message` names something of the vault's (the project a login went
   * into): drawn as generated content, which find-in-page doesn't search.
   */
  fromVault?: boolean;
  /**
   * Not done yet: it waits for the user to unlock the vault in the app.
   * The action stays, to ask again (the app's window may have been closed).
   */
  waiting?: boolean;
}

export interface SaveResult extends BannerResult {
  /** Ask this in place of what the banner asked (`SaveReply`'s `ask`). */
  ask?: SaveOffer;
  /** The login is no longer kept (its minutes passed): Save can't work again. */
  gone?: boolean;
}

export interface BannerHandlers {
  /** Resolves with what came of it. `username` is what the banner's field holds, if it has one. */
  onSave: (offer: SaveOffer, username?: string) => Promise<SaveResult>;
  onDismiss: (offer: SaveOffer) => void;
}

/** How long the banner stays once the login was saved, with the user at the window. */
const SAVED_FOR = 2500;

/**
 * "Save login for example.com?", at the top right of the page.
 *
 * The page can't read its title (drawn, as `drawText` says), but it can
 * measure the element it lives on: the title always takes two lines, so the
 * banner's size doesn't tell whether it offers to save or to update, or the
 * saved login's title.
 *
 * The username is a field the user can change: a form with only a password
 * sent none, and one remembered from a two-step login's first step may be
 * the wrong one. It holds only what the user typed on the site, which the
 * page's `window.find` can match in a field: what they type is for the
 * site's own login, so the page learns nothing it wasn't told at sign-in.
 * Key presses in it stop at the banner all the same, so that the page's
 * keyboard shortcuts don't take them. A username the vault supplied isn't
 * put in it, and a login typed on another site gets no field: that page
 * isn't to see its username.
 */
export class SaveBanner extends Surface {
  /** Save as its button does it, and the line that says how it went: of the banner shown. */
  private shownSave: {
    submit: () => Promise<void>;
    status: HTMLElement;
    end: () => void;
  } | null = null;

  constructor(private readonly handlers: BannerHandlers) {
    super();
  }

  /**
   * Chooses Save again, for the user who chose it while the vault was
   * locked: it opened since. Only the content script calls this, once the
   * background says so; a page can't.
   */
  resume(): void {
    void this.shownSave?.submit();
  }

  /**
   * Says the save waits no more for the vault (it stayed locked, or the
   * login is gone), and why. `gone`: Save can't work again, and goes.
   */
  stopWaiting(message: string, gone = false): void {
    if (!this.shownSave) return;
    say(this.shownSave.status, message, 'problem');
    if (gone) this.shownSave.end();
  }

  show(offer: SaveOffer): void {
    // Asked again, in place of what it asked: focus stays in the banner.
    const hadFocus = this.root.activeElement !== null;
    const title =
      offer.mode === 'update'
        ? t('updateTitle', { title: offer.title ?? offer.site })
        : t('saveTitle', { site: offer.site });
    const { panel, text, close, status, actions, announce } = bannerParts(this.root, title);
    let username: HTMLInputElement | null = null;
    if (!offer.elsewhere) {
      username = element('input', 'input');
      username.value = offer.fromVault ? '' : offer.username;
      username.type = 'text';
      username.autocomplete = 'off';
      username.spellcheck = false;
      username.maxLength = 256;
      username.placeholder = t('usernamePlaceholder');
      username.setAttribute('aria-label', t('usernameField'));
      text.append(username);
    }
    const later = element('button', 'btn', t('notNow'));
    later.type = 'button';
    const label = offer.appOff ? 'openAndSave' : offer.mode === 'update' ? 'update' : 'save';
    const save = element('button', 'btn primary', t(label));
    save.type = 'button';
    actions.append(later, save);
    // Save starts the app first: say why it says so.
    if (offer.appOff) say(status, t('notRunningTitle'), 'info');
    this.root.append(panel);
    // Shown without taking focus: announce it. Focus moved into it says it
    // already (the dialog's name, and its status line as that changes).
    if (!hadFocus) {
      const said = offer.appOff ? `${title} ${t('notRunningTitle')}` : title;
      setTimeout(() => {
        drawText(announce, said);
      }, 50);
    }

    const dismiss = (event: Event) => {
      if (!event.isTrusted) return;
      this.hide();
      this.handlers.onDismiss(offer);
    };
    close.addEventListener('click', dismiss);
    later.addEventListener('click', dismiss);
    panel.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') dismiss(event);
    });
    const submit = async () => {
      if (save.hasAttribute('aria-busy')) return;
      save.setAttribute('aria-busy', 'true');
      const result = await this.handlers.onSave(offer, username?.value.trim());
      save.removeAttribute('aria-busy');
      // Closed, or asking something else, meanwhile.
      if (this.shownSave !== shown) return;
      if (result.ask) {
        this.show(result.ask);
        return;
      }
      say(
        status,
        result.message,
        result.ok ? 'ok' : result.waiting ? 'info' : 'problem',
        result.fromVault,
      );
      if (result.gone) end();
      if (result.ok) {
        end();
        // Once the user can see it said so: they may be in the app's window.
        whenInFront(() =>
          setTimeout(() => {
            if (this.shownSave === shown) this.hide();
          }, SAVED_FOR),
        );
      }
    };
    /**
     * The login is gone: only what was said, and the close button, stay
     * (where focus goes if it was on what left).
     */
    const end = () => {
      const focused = this.root.activeElement;
      actions.remove();
      if (username) username.disabled = true;
      if (focused && focused !== close && focused !== panel) close.focus();
    };
    const shown = { submit, status, end };
    this.shownSave = shown;
    save.addEventListener('click', (event) => {
      if (this.accepts(event, save)) void submit();
    });
    if (username) {
      username.addEventListener('keydown', (event) => {
        if (event.key === 'Enter') {
          event.preventDefault();
          if (this.accepts(event, save)) void submit();
        }
      });
      // Typing here is for the banner alone, not for the page's shortcuts.
      for (const type of ['keydown', 'keyup', 'keypress', 'beforeinput', 'input']) {
        panel.addEventListener(type, (event) => {
          if (event.composedPath()[0] === username) event.stopPropagation();
        });
      }
    }

    this.place(bannerPlace(), document.activeElement);
    this.settling.restart();
    if (hadFocus) {
      panel.tabIndex = -1;
      panel.focus();
    }
  }

  override hide(): void {
    this.shownSave = null;
    super.hide();
  }
}

/** The login a sign-in that seems to have failed was filled with. */
export interface SignInLogin {
  title: string;
  username: string;
}

export interface SignInHandlers {
  /** The user will type the right password: point them at the page's field. */
  onUpdate: () => void;
  /** Resolves with what came of it: moved to the recycle bin, waiting for the vault, or why not. */
  onRemove: () => Promise<BannerResult>;
  onDismiss: () => void;
}

/** How long the banner stays once it said what happens next. */
const SIGN_IN_DONE_FOR = 12_000;

/**
 * "Couldn't sign in?", at the top right of the page, when the page's
 * sign-in form came back right after the user sent it filled with a saved
 * login: the saved password may be out of date. Update points the user at
 * the page's password field, whose new password the "Update password?"
 * banner then offers to save once they sign in. Remove moves the login to
 * the vault's recycle bin, after asking.
 */
export class SignInBanner extends Surface {
  private timer: ReturnType<typeof setTimeout> | undefined;
  /** The line that says how Remove went, in the banner shown. */
  private status: HTMLElement | null = null;

  constructor(private readonly handlers: SignInHandlers) {
    super();
  }

  /**
   * The vault opened after the user chose Remove while it was locked: says
   * Remove is ready. It removes nothing by itself: the login would go.
   */
  ready(message: string): void {
    if (this.status) say(this.status, message, 'info');
  }

  /** Says Remove waits no more for the vault (it stayed locked), and why. */
  stopWaiting(message: string): void {
    if (this.status) say(this.status, message, 'problem');
  }

  show(login: SignInLogin): void {
    clearTimeout(this.timer);
    const title = t('signInFailedTitle');
    const { panel, text, heading, close, status, actions, announce } = bannerParts(
      this.root,
      title,
    );
    // One line, unlike the save banner's, whose height mustn't tell what it offers.
    heading.classList.add('short');
    const name = loginName(login);
    const failed = t('signInFailedText', { login: name });
    const detail = drawText(element('p', 'detail'), failed);
    text.append(detail);
    const remove = actionButton(t('signInRemove'), 'btn danger');
    const update = actionButton(t('update'), 'btn primary');
    actions.append(remove, update);
    this.root.append(panel);
    this.status = status;
    setTimeout(() => {
      drawText(announce, `${title} ${failed}`);
    }, 50);

    /** Answered: the actions go, and focus on them moves to the close button. */
    const finish = () => {
      const focused = this.root.activeElement;
      actions.remove();
      if (focused && focused !== close && focused !== panel) close.focus();
      this.timer = setTimeout(() => this.hide(), SIGN_IN_DONE_FOR);
    };
    const dismiss = (event: Event) => {
      if (!event.isTrusted) return;
      this.hide();
      this.handlers.onDismiss();
    };
    close.addEventListener('click', dismiss);
    panel.addEventListener('keydown', (event) => {
      if (event.key === 'Escape') dismiss(event);
    });
    update.addEventListener('click', (event) => {
      if (!this.accepts(event, update)) return;
      say(status, t('signInUpdateHint'), 'ok');
      finish();
      this.handlers.onUpdate();
    });
    remove.addEventListener('click', (event) => {
      if (!this.accepts(event, remove)) return;
      // Ask first, in the banner: the login goes to the recycle bin.
      const question = t('moveToBinConfirm', { login: name });
      drawText(detail, question);
      const cancel = actionButton(t('keepLogin'));
      const confirm = actionButton(t('moveToBin'), 'btn danger');
      actions.replaceChildren(cancel, confirm);
      drawText(announce, question);
      // The safe choice has focus: Enter keeps the login.
      cancel.focus();
      this.settling.restart();
      cancel.addEventListener('click', (cancelled) => {
        if (!cancelled.isTrusted) return;
        drawText(detail, failed);
        actions.replaceChildren(remove, update);
        remove.focus();
      });
      confirm.addEventListener('click', async (confirmed) => {
        if (!this.accepts(confirmed, confirm) || confirm.hasAttribute('aria-busy')) return;
        confirm.setAttribute('aria-busy', 'true');
        const result = await this.handlers.onRemove();
        confirm.removeAttribute('aria-busy');
        say(status, result.message, result.ok ? 'ok' : result.waiting ? 'info' : 'problem');
        if (result.ok) {
          // The question is answered: only the title and what came of it stay.
          detail.remove();
          finish();
        }
      });
    });

    this.place(bannerPlace(), document.activeElement);
    this.settling.restart();
  }

  override hide(): void {
    clearTimeout(this.timer);
    this.status = null;
    super.hide();
  }
}
