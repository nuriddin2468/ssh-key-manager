// The connect page: pairs this browser with SSH Key Manager. It shows the
// code the app shows too, then waits until the user decides in the app. A
// tab rather than the popup, which closes as soon as the app takes focus.

import {
  hello,
  launchAndWait,
  type Problem,
  pair,
  showApp,
  unlockVault,
  waitForApp,
} from './shared/client';
import { button, h } from './shared/dom';
import { openDownload } from './shared/ext';
import { currentLanguage, type Key, t } from './shared/i18n';
import { UNLOCK_WAIT } from './shared/messages';

/** How often the page asks the app whether the vault opened, while it says it's locked. */
const UNLOCK_POLL = 1500;

const app = document.getElementById('app') as HTMLElement;
document.documentElement.lang = currentLanguage();

const PROBLEMS: Partial<Record<Problem, Key>> = {
  denied: 'connectDenied',
  expired: 'connectExpired',
  busy: 'connectBusy',
  locked: 'connectLocked',
  notRunning: 'connectNotRunning',
  outdatedApp: 'connectOutdatedApp',
  noVault: 'noVaultText',
  noHost: 'noHostText',
};

function brand(): HTMLElement {
  return h(
    'div',
    { className: 'brand' },
    h('img', { src: 'icons/icon-32.png', alt: '' }),
    h('span', {}, t('appName')),
  );
}

/** Counts what the page showed: a wait for the app ends once the page shows something else. */
let shown = 0;

function show(...card: (Node | string | null)[]): void {
  shown += 1;
  // The button just pressed goes away: keep keyboard focus in the card.
  const hadFocus = app.contains(document.activeElement);
  const section = h('section', { className: 'card', tabindex: '-1' }, ...card);
  app.replaceChildren(brand(), section);
  if (hadFocus) section.focus({ preventScroll: true });
}

function heading(key: Key = 'connectTitle'): HTMLElement {
  return h('h1', {}, t(key));
}

function grouped(code: string): string {
  return `${code.slice(0, 3)} ${code.slice(3)}`;
}

function checking(): void {
  show(
    heading(),
    h(
      'p',
      { className: 'status', role: 'status' },
      h('span', { className: 'spinner' }),
      t('checking'),
    ),
  );
}

/**
 * Says what stands in the way, with what to do about it. Where the app can
 * do that (start, or unlock the vault), the page goes on by itself once it
 * did: `next`, what the user was doing.
 */
function problem(found: Problem, next: () => Promise<void> = start): void {
  const actions = h('div', { className: 'actions' });
  if (found === 'notRunning') {
    const open = async () => {
      checking();
      await launchAndWait();
      await next();
    };
    actions.append(button(t('openApp'), () => void open(), 'primary'));
  } else if (found === 'locked') {
    // The app's own small window for the master password, as the menu's Unlock.
    actions.append(button(t('unlockInApp'), () => void unlockVault(), 'primary'));
  } else if (found === 'noVault' || found === 'outdatedApp') {
    actions.append(button(t('openApp'), () => void showApp()));
  } else if (found === 'noHost') {
    // The app may not be installed at all: the browser can't tell.
    actions.append(button(t('downloadApp'), openDownload, 'primary'));
  }
  const another = found === 'notRunning' || found === 'noHost' || found === 'locked';
  actions.append(button(t('tryAgain'), () => void start(), another ? 'secondary' : 'primary'));
  show(
    heading(),
    h('p', { className: 'problem', role: 'alert' }, t(PROBLEMS[found] ?? 'connectFailed')),
    actions,
  );
  if (found === 'locked') {
    // However the user unlocks it: here, or in the app's main window.
    const at = shown;
    void waitForApp((reply) => !(reply.ok && reply.value === 'locked'), {
      within: UNLOCK_WAIT,
      every: UNLOCK_POLL,
      stopped: () => shown !== at,
    }).then((changed) => {
      if (changed) void next();
    });
  }
}

async function connect(): Promise<void> {
  checking();
  const result = await pair((code) => {
    show(
      heading(),
      h('p', {}, t('connectCompare')),
      h('p', { className: 'status' }, t('connectCode')),
      h(
        'div',
        { className: 'code', role: 'img', 'aria-label': code.split('').join(' ') },
        grouped(code),
      ),
      h(
        'p',
        { className: 'status', role: 'status' },
        h('span', { className: 'spinner' }),
        t('connectWaiting'),
      ),
    );
  });
  if (result.ok) {
    show(
      h('h1', { className: 'success' }, t('readyTitle')),
      h('p', { role: 'status' }, t('connectDoneText')),
    );
  } else {
    problem(result.problem, connect);
  }
}

async function start(): Promise<void> {
  checking();
  const reply = await hello();
  if (!reply.ok) return problem(reply.problem);
  if (reply.value === 'missing') return problem('noVault');
  if (reply.value === 'locked') return problem('locked');
  show(
    heading(),
    h('p', {}, t('connectIntro')),
    h(
      'div',
      { className: 'actions' },
      button(t('connect'), () => void connect(), 'primary'),
    ),
  );
}

void start();
