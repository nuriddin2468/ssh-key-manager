// Which key an `IdentityFile` value names. The value is read in a block of
// ~/.ssh/config, and ssh expands `%n`, `%h`, `%r` and the like per block: the
// same line can name a different key in each one. So a value is matched for
// its block: the backend's expansion for a saved one (`IdentityUsage`), the
// tokens the app can stand in for in one not saved yet (Add server).

import type { HostEntry } from '@/bindings/HostEntry';
import type { IdentityUsage } from '@/bindings/IdentityUsage';
import type { KeyView } from '@/bindings/KeyView';
import { displayPath } from '@/lib/format';

/** The block an `IdentityFile` value is read in. */
export interface KeyBlock {
  /** Its id, once saved. */
  hostId?: number | null;
  /** Its name, for `%n`; and for `%h` without a HostName. */
  alias?: string;
  hostName?: string;
  user?: string;
}

const TOKEN = /%./g;

/**
 * `file` with `~` and the tokens the block stands for expanded, as ssh would:
 * `%n` (the alias), `%h` (HostName, else the alias), `%r` (the user), `%d`
 * (home) and `%%`. `null` when it has a token the app can't stand in for
 * (`%u`, `%C`, `%p` and the rest), or the block lacks what one needs.
 */
export function expandIdentity(file: string, block: KeyBlock, home: string | undefined) {
  let unknown = false;
  const expanded = file.replace(TOKEN, (token) => {
    const value =
      token === '%%'
        ? '%'
        : token === '%n'
          ? block.alias
          : token === '%h'
            ? block.hostName || block.alias
            : token === '%r'
              ? block.user
              : token === '%d'
                ? home
                : undefined;
    if (!value) unknown = true;
    return value ?? '';
  });
  if (unknown) return null;
  if (expanded === '~' || expanded.startsWith('~/') || expanded.startsWith('~\\')) {
    return home ? `${home}${expanded.slice(1)}` : null;
  }
  return expanded;
}

/** A path compared as a path: `\` and `/` alike (Windows takes both). */
function same(a: string, b: string): boolean {
  return a.replaceAll('\\', '/') === b.replaceAll('\\', '/');
}

/**
 * The key `file` names in `block`: by the backend's expansion of that very
 * block when it is saved, else by expanding it here. A value without tokens
 * names the same file in any block. A key is matched by its private file or
 * its `.pub` (a key that exists only as `.pub`: 1Password, Secretive, a
 * hardware key).
 */
export function keyForFile(
  file: string,
  keys: readonly KeyView[],
  usage: readonly IdentityUsage[],
  home: string | undefined,
  block: KeyBlock = {},
): KeyView | undefined {
  if (!file) return undefined;
  const tokens = /%./.test(file);
  const saved =
    block.hostId != null
      ? usage.find((u) => u.raw === file && u.hostId === block.hostId)
      : undefined;
  const path =
    saved?.path ??
    (tokens ? undefined : usage.find((u) => u.raw === file)?.path) ??
    expandIdentity(file, block, home) ??
    undefined;
  if (!path) return undefined;
  const pub = path.endsWith('.pub');
  const base = pub ? path.slice(0, -4) : path;
  const key = keys.find(
    (k) =>
      (k.privatePath != null &&
        (same(k.privatePath, base) || (!tokens && same(displayPath(k.privatePath, home), file)))) ||
      (k.publicPath != null && same(k.publicPath, `${base}.pub`)),
  );
  // A `.pub` that isn't its private file's pair: ssh offers the `.pub`'s
  // key, whose fingerprint the list doesn't give.
  if (pub && key?.pairMismatch && key.privatePath != null) return undefined;
  return key;
}

/** The block of a saved `Host` entry, for `keyForFile`. */
export function blockOf(host: HostEntry): KeyBlock {
  const names = host.patterns.filter((p) => !p.startsWith('!'));
  return {
    hostId: host.id,
    alias: host.patterns.length === 1 && !host.isWildcard ? names[0] : undefined,
    hostName: host.hostName ?? undefined,
    user: host.user ?? undefined,
  };
}
