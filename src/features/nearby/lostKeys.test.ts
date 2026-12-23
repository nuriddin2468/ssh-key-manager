import { describe, expect, it } from 'vitest';
import type { HostEntry } from '@/bindings/HostEntry';
import type { KeysTakenOff } from '@/bindings/KeysTakenOff';
import type { LostKey } from '@/bindings/LostKey';
import {
  chosenKeys,
  gitSites,
  mayHaveOthers,
  otherNames,
  parsePublicKey,
  takenOff,
} from './lostKeys';

const key = (fingerprint: string, rest: Partial<LostKey> = {}): LostKey => ({
  publicKey: `ssh-ed25519 ${fingerprint}`,
  fingerprint,
  name: fingerprint,
  agent: false,
  hardware: false,
  here: false,
  also: [],
  ...rest,
});

function host(patterns: string[], rest: Partial<HostEntry> = {}): HostEntry {
  const hostName = rest.hostName ?? null;
  return {
    id: 0,
    kind: 'host',
    patterns,
    criteria: null,
    options: hostName ? [{ key: 'HostName', value: hostName }] : [],
    hostName,
    user: null,
    port: null,
    identityFiles: [],
    proxyJump: null,
    isWildcard: patterns.some((pattern) => pattern.includes('*')),
    lineStart: 1,
    lineEnd: 1,
    ...rest,
  };
}

describe('chosenKeys', () => {
  it('ticks the keys only the lost device had, and lets the user choose the others', () => {
    const keys = [key('own'), key('agent', { agent: true }), key('token', { hardware: true })];
    expect(chosenKeys(keys, new Map()).map((one) => one.fingerprint)).toEqual(['own']);
    expect(
      chosenKeys(
        keys,
        new Map([
          ['own', false],
          ['agent', true],
        ]),
      ).map((one) => one.fingerprint),
    ).toEqual(['agent']);
  });

  it('never takes one that another of the user’s computers has, even ticked before', () => {
    const keys = [key('here', { here: true }), key('imac', { also: ['iMac'] })];
    const picked = new Map([
      ['here', true],
      ['imac', true],
    ]);
    expect(chosenKeys(keys, picked)).toEqual([]);
  });
});

describe('mayHaveOthers', () => {
  it('only a device that told all its keys has no others', () => {
    const known = { keys: [], told: true, more: false, untold: [] };
    expect(mayHaveOthers(known)).toBe(false);
    expect(mayHaveOthers({ ...known, more: true })).toBe(true);
    expect(mayHaveOthers({ ...known, told: false })).toBe(true);
  });
});

describe('otherNames', () => {
  const hosts = [
    host(['web', 'www'], { hostName: '10.0.0.1', user: 'root' }),
    host(['web-root'], { hostName: '10.0.0.1' }),
    host(['web-deploy'], { hostName: '10.0.0.1', user: 'deploy' }),
    host(['db'], { hostName: '10.0.0.2' }),
    host(['*']),
  ];

  it('finds the other blocks of the same account', () => {
    expect(otherNames('web', hosts)).toEqual(['web-root']);
    // Without a user written, it may be either account.
    expect(otherNames('web-root', hosts)).toEqual(['web', 'web-deploy']);
    expect(otherNames('db', hosts)).toEqual([]);
    expect(otherNames('elsewhere', hosts)).toEqual([]);
  });
});

describe('takenOff', () => {
  const server = {
    ok: true,
    changed: true,
    read: true,
    file: { keys: [], invalid: [] },
    output: '',
    prompts: [],
  };
  const result = (partial: Partial<KeysTakenOff>): KeysTakenOff => ({
    by: 'other',
    host: 'web',
    server,
    ...partial,
  });

  it('says whose key let this computer in before what changed', () => {
    expect(takenOff(result({}))).toEqual({ kind: 'removed' });
    expect(takenOff(result({ server: { ...server, changed: false } }))).toEqual({ kind: 'absent' });
    expect(takenOff(result({ by: 'lostKey', host: 'web-root' }))).toEqual({
      kind: 'lostKey',
      host: 'web-root',
    });
    expect(takenOff(result({ by: 'unknown' }))).toEqual({ kind: 'unknownKey', host: 'web' });
  });
});

describe('gitSites', () => {
  it('lists each service of the config and known_hosts once, with its page where known', () => {
    expect(
      gitSites(
        [host(['github.com']), host(['work-git'], { hostName: 'github.com' }), host(['web'])],
        ['GitHub', 'Azure DevOps'],
      ),
    ).toEqual([
      { name: 'GitHub', url: 'https://github.com/settings/keys' },
      { name: 'Azure DevOps', url: null },
    ]);
    expect(gitSites([host(['web'])], [])).toEqual([]);
  });
});

describe('parsePublicKey', () => {
  it('reads the key and its comment, without the options before it', () => {
    expect(parsePublicKey('ssh-ed25519 AAAAC3Nz dev@macbook air\n')).toEqual({
      publicKey: 'ssh-ed25519 AAAAC3Nz',
      name: 'dev@macbook air',
    });
    expect(parsePublicKey('from="10.0.0.1",no-pty ecdsa-sha2-nistp256 AAAAE2Vj')).toEqual({
      publicKey: 'ecdsa-sha2-nistp256 AAAAE2Vj',
      name: null,
    });
    expect(parsePublicKey('sk-ssh-ed25519@openssh.com AAAAGnNr token')).toEqual({
      publicKey: 'sk-ssh-ed25519@openssh.com AAAAGnNr',
      name: 'token',
    });
  });

  it('refuses what isn’t one', () => {
    for (const text of [
      '',
      'SHA256:abc',
      'id_ed25519.pub',
      '-----BEGIN OPENSSH PRIVATE KEY-----',
    ]) {
      expect(parsePublicKey(text)).toBeNull();
    }
  });
});
