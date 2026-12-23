// A page's wait for the vault to open, after the user chose an action that
// needs it unlocked: Unlock in the menu, Save in the banner, or Remove in the
// "couldn't sign in?" banner. The background asks the app to unlock it in a
// window of its own and tells the page once it opened (`UNLOCK_PORT`).

import { ext } from '../shared/ext';
import { UNLOCK_KEEP_AWAKE, UNLOCK_PORT, type UnlockReply } from '../shared/messages';

/**
 * Asks the background to have the app unlock the vault, and waits for it to
 * open. `answer` is called once: `true` when it opened; `false` when the
 * background gave up (after `UNLOCK_WAIT`), the app couldn't be asked, or
 * `within` milliseconds passed first, and only then with `timeUp`. Never after
 * the returned `stop`.
 * Null when the background can't be reached: the extension was updated or
 * removed, and this script is cut off.
 *
 * While it waits, it says so on the port every `UNLOCK_KEEP_AWAKE`, which
 * keeps the background running (Firefox ends one that had no event for 30
 * seconds, and the wait with it).
 */
export function waitForUnlock(
  answer: (unlocked: boolean, timeUp: boolean) => void,
  within?: number,
): (() => void) | null {
  let port: WebExt.Port;
  try {
    port = ext.runtime.connect({ name: UNLOCK_PORT });
  } catch {
    return null;
  }
  let done = false;
  const awake = setInterval(() => {
    try {
      port.postMessage({ waiting: true });
    } catch {
      // Gone: `onDisconnect` stops this.
    }
  }, UNLOCK_KEEP_AWAKE);
  const timer = within === undefined ? undefined : setTimeout(() => finish(false, true), within);
  const end = () => {
    done = true;
    clearInterval(awake);
    clearTimeout(timer);
  };
  const stop = () => {
    if (done) return;
    end();
    try {
      port.disconnect();
    } catch {
      // Gone already.
    }
  };
  // Once, and never after `stop`: whatever a browser's port still delivers.
  function finish(unlocked: boolean, timeUp = false): void {
    if (done) return;
    stop();
    answer(unlocked, timeUp);
  }
  port.onMessage.addListener((message) =>
    finish((message as UnlockReply | null)?.unlocked === true),
  );
  // The background let go without an answer.
  port.onDisconnect.addListener(() => {
    if (done) return;
    end();
    answer(false, false);
  });
  return stop;
}
