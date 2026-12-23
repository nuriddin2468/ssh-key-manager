// A login's 2FA code in the popup: the digits, how long they last, and Copy.
//
// The app asks the user before a login's code first goes to a page's site,
// as for its password. So the popup first asks for the code without a
// question (`ask` false): allowed already, it shows at once. Else a button
// asks. The app's question takes the focus, which closes the popup in most
// browsers; opened again after a yes, it shows the code.

import { type Code, codeFor, type LoginOffer } from './shared/client';
import { button, h } from './shared/dom';
import { codeProblem, loginName, t } from './shared/i18n';

/** Slack after a code ends before asking for the next, so it is really new. */
const REFRESH_SLACK = 600;
/** A request that takes longer than this waits for the user in the app. */
const CONFIRM_NOTICE_AFTER = 400;
/** How long Copy says it did. */
const COPIED_FOR = 2000;
/** Seconds left when the countdown turns to a warning, as in the app. */
const ENDING = 5;

const SVG = 'http://www.w3.org/2000/svg';
const RADIUS = 8;
const LENGTH = 2 * Math.PI * RADIUS;

/** "123456" as "123 456", as the app shows it. */
export function spaced(code: string): string {
  const half = Math.ceil(code.length / 2);
  return `${code.slice(0, half)} ${code.slice(half)}`;
}

/** The seconds a code has left, in a ring that runs out. */
function countdown(period: number): { node: HTMLElement; show: (seconds: number) => void } {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('viewBox', '0 0 20 20');
  svg.setAttribute('aria-hidden', 'true');
  const [track, left] = ['track', 'left'].map((name) => {
    const circle = document.createElementNS(SVG, 'circle');
    for (const [key, value] of Object.entries({ cx: '10', cy: '10', r: String(RADIUS) })) {
      circle.setAttribute(key, value);
    }
    circle.setAttribute('class', name);
    svg.append(circle);
    return circle;
  });
  track?.setAttribute('fill', 'none');
  left?.setAttribute('fill', 'none');
  left?.setAttribute('stroke-dasharray', String(LENGTH));
  const number = h('span', { 'aria-hidden': 'true' });
  const node = h('span', { className: 'countdown', role: 'img' }, svg, number);
  const show = (seconds: number) => {
    number.textContent = String(seconds);
    node.setAttribute('aria-label', t('codeChangesIn', { seconds: String(seconds) }));
    node.classList.toggle('ending', seconds <= ENDING);
    const gone = 1 - Math.min(1, Math.max(0, seconds / period));
    left?.setAttribute('stroke-dashoffset', String(LENGTH * gone));
  };
  return { node, show };
}

export interface CodeLine {
  node: HTMLElement;
  /** Shows the code if the app gives it without asking the user, else the button that asks. */
  start: () => Promise<void>;
  /** Shows the button that asks. */
  offer: () => void;
}

/** The line under a login of `origin`'s site with its 2FA code. */
export function codeLine(origin: string, login: LoginOffer): CodeLine {
  // The popup is a live region: a code that changes by itself isn't read out.
  const node = h('div', { className: 'login-code', 'aria-live': 'off' });
  let timer: ReturnType<typeof setInterval> | undefined;

  const stop = () => {
    clearInterval(timer);
    timer = undefined;
  };

  /** Shows what was just said under the last row too: the list scrolls. */
  const inView = () => node.scrollIntoView?.({ block: 'nearest' });

  /** The button that has the app ask the user, and why the last try gave nothing. */
  const offer = (why?: string) => {
    stop();
    const ask = button(t('showCode'), () => {
      if (ask.getAttribute('aria-disabled') !== 'true') void reveal(ask);
    });
    ask.classList.add('small');
    ask.setAttribute('aria-label', `${t('showCode')}: ${loginName(login)}`);
    node.replaceChildren(ask);
    if (why) {
      node.append(h('p', { className: 'problem', role: 'alert' }, why));
      inView();
    }
    return ask;
  };

  const reveal = async (ask: HTMLButtonElement) => {
    // Not `disabled`, which would drop the keyboard's focus.
    ask.setAttribute('aria-disabled', 'true');
    const waiting = h('p', { className: 'waiting', role: 'status' });
    node.replaceChildren(ask, waiting);
    const slow = setTimeout(() => {
      waiting.textContent = t('fillConfirm');
      inView();
    }, CONFIRM_NOTICE_AFTER);
    const result = await codeFor(origin, login.id, true);
    clearTimeout(slow);
    if (result.ok) show(result.value).focus();
    else offer(t(codeProblem(result.problem))).focus();
  };

  const show = (code: Code): HTMLButtonElement => {
    stop();
    const until = Date.now() + code.validFor * 1000;
    const digits = h('span', { className: 'digits' }, spaced(code.code));
    const ring = countdown(code.period);
    const said = h('span', { className: 'sr-only', role: 'status' });
    const name = t('codeFor', { title: loginName(login) });
    const copy = button(t('copy'), () => {
      navigator.clipboard.writeText(code.code).then(
        () => {
          problem.textContent = '';
          copy.textContent = t('copied');
          said.textContent = t('copied');
          setTimeout(() => {
            copy.textContent = t('copy');
            said.textContent = '';
          }, COPIED_FOR);
        },
        () => {
          problem.textContent = t('copyFailed');
          inView();
        },
      );
    });
    copy.classList.add('small');
    // Which login's, for a list of several; it begins with what the button says.
    copy.setAttribute('aria-label', `${t('copy')}: ${name}`);
    const problem = h('p', { className: 'problem', role: 'alert' });
    const hadFocus = node.contains(document.activeElement);
    node.replaceChildren(
      h('span', { className: 'sr-only' }, name),
      digits,
      ring.node,
      copy,
      problem,
      said,
    );
    if (hadFocus) copy.focus();
    const tick = () => {
      // The row went, or shows the form: `start` begins anew.
      if (!node.isConnected) return stop();
      const left = until - Date.now();
      ring.show(Math.max(0, Math.ceil(left / 1000)));
      if (left > -REFRESH_SLACK) return;
      stop();
      void start();
    };
    tick();
    timer = setInterval(tick, 250);
    return copy;
  };

  const start = async () => {
    const result = await codeFor(origin, login.id, false);
    if (result.ok) show(result.value);
    else if (result.problem === 'outdatedApp') offer(t('updateApp'));
    else offer();
  };

  return { node, start, offer: () => void offer() };
}
