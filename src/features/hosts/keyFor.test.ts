import { describe, expect, it } from 'vitest';
import type { IdentityUsage } from '@/bindings/IdentityUsage';
import type { KeyView } from '@/bindings/KeyView';
import { expandIdentity, keyForFile } from './keyFor';

const HOME = '/home/me';
const key = (name: string, priv: string | null, pub: string | null = null): KeyView =>
  ({
    id: name,
    name,
    fingerprint: `SHA256:${name}`,
    privatePath: priv,
    publicPath: pub,
  }) as KeyView;
const KEYS = [
  key('alpha_key', `${HOME}/.ssh/alpha_key`),
  key('beta_key', `${HOME}/.ssh/beta_key`),
  key('op', null, `${HOME}/.ssh/op.pub`),
];
const usage = (hostId: number, raw: string, path: string): IdentityUsage => ({
  hostId,
  patterns: [],
  path,
  raw,
  resolved: true,
  exists: true,
  remote: false,
});
const SHARED = '~/.ssh/%n_key';
const USAGE = [
  usage(1, SHARED, `${HOME}/.ssh/alpha_key`),
  usage(2, SHARED, `${HOME}/.ssh/beta_key`),
];

describe('the key an IdentityFile value names', () => {
  it('is read in its own block when a token makes it differ', () => {
    expect(keyForFile(SHARED, KEYS, USAGE, HOME, { hostId: 2 })?.name).toBe('beta_key');
    expect(keyForFile(SHARED, KEYS, USAGE, HOME, { hostId: 1 })?.name).toBe('alpha_key');
    // Not saved yet: its own name stands for %n; no other block's key.
    expect(keyForFile(SHARED, KEYS, USAGE, HOME, { alias: 'gamma' })).toBeUndefined();
    expect(keyForFile(SHARED, KEYS, USAGE, HOME, { alias: 'beta' })?.name).toBe('beta_key');
    // A token the app can't stand in for names nothing.
    expect(keyForFile('~/.ssh/%C', KEYS, USAGE, HOME, { alias: 'beta' })).toBeUndefined();
    expect(keyForFile(SHARED, KEYS, USAGE, HOME)).toBeUndefined();
  });

  it('is the same in any block without tokens, and found by its .pub too', () => {
    expect(keyForFile('~/.ssh/alpha_key', KEYS, [], HOME)?.name).toBe('alpha_key');
    expect(keyForFile('~/.ssh/alpha_key.pub', KEYS, [], HOME)?.name).toBe('alpha_key');
    // A key that is only a .pub (an agent's, a hardware key's).
    expect(keyForFile('~/.ssh/op.pub', KEYS, [], HOME)?.name).toBe('op');
    expect(keyForFile('~/.ssh/op', KEYS, [], HOME)?.name).toBe('op');
  });

  it('expands the tokens ssh would, and only those it can', () => {
    const block = { alias: 'web', hostName: 'web.example', user: 'deploy' };
    expect(expandIdentity('~/.ssh/%n-%h-%r%%', block, HOME)).toBe(
      `${HOME}/.ssh/web-web.example-deploy%`,
    );
    expect(expandIdentity('%d/k_%h', { alias: 'web' }, HOME)).toBe(`${HOME}/k_web`);
    expect(expandIdentity('~/.ssh/%u', block, HOME)).toBeNull();
    expect(expandIdentity('~/.ssh/%r', { alias: 'web' }, HOME)).toBeNull();
  });
});

describe('the key a value names, on Windows and with a mismatched .pub', () => {
  it('compares paths with either slash, and names no key for a .pub that isn’t its pair', () => {
    const win = 'C:\\Users\\me';
    const keys = [
      { ...key('work', `${win}\\.ssh\\work`), pairMismatch: false },
      { ...key('odd', `${win}\\.ssh\\odd`, `${win}\\.ssh\\odd.pub`), pairMismatch: true },
    ] as KeyView[];
    expect(keyForFile('~/.ssh/work', keys, [], win)?.name).toBe('work');
    expect(keyForFile('%d/.ssh/work', keys, [], win, {})?.name).toBe('work');
    expect(keyForFile('~/.ssh/odd', keys, [], win)?.name).toBe('odd');
    expect(keyForFile('~/.ssh/odd.pub', keys, [], win)).toBeUndefined();
  });
});
