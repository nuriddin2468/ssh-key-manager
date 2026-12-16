import { describe, expect, it } from 'vitest';
import type { HostEntry } from '@/bindings/HostEntry';
import type { KeyView } from '@/bindings/KeyView';
import type { Project } from '@/bindings/Project';
import {
  editLinks,
  followAfterSave,
  joins,
  jumpHosts,
  newNeeds,
  serverNeeds,
  undoOf,
} from './follow';
import { entryOwner } from './model';
import { joinWith } from './ProjectField';

const host = (alias: string, more: Partial<HostEntry> = {}): HostEntry => ({
  id: alias.length,
  kind: 'host',
  patterns: [alias],
  criteria: null,
  options: [],
  hostName: null,
  user: null,
  port: null,
  identityFiles: [],
  proxyJump: null,
  isWildcard: false,
  lineStart: 0,
  lineEnd: 0,
  ...more,
});
const keys: Record<string, KeyView> = {
  '~/.ssh/id_shop': { name: 'id_shop', fingerprint: 'SHA256:shop' } as KeyView,
  '~/.ssh/id_jump': { name: 'id_jump', fingerprint: 'SHA256:jump' } as KeyView,
  '~/.ssh/id_hw': { name: 'id_hw', fingerprint: null } as KeyView,
};
const keyFor = (file: string) => keys[file];

describe('what a server needs to connect', () => {
  it('reads the hosts of a ProxyJump, users, ports and URIs aside', () => {
    expect(jumpHosts('bastion')).toEqual(['bastion']);
    expect(jumpHosts('deploy@bastion:2222, ssh://ops@gw.example:22')).toEqual([
      'bastion',
      'gw.example',
    ]);
    expect(jumpHosts('[fe80::1]:22')).toEqual(['fe80::1']);
    expect(jumpHosts('none')).toEqual([]);
    expect(jumpHosts(null)).toEqual([]);
  });

  it('is its keys and jump servers, and theirs, each once', () => {
    const hosts = [
      host('prod', { identityFiles: ['~/.ssh/id_shop'], proxyJump: 'bastion' }),
      host('bastion', { identityFiles: ['~/.ssh/id_jump'], proxyJump: 'gw' }),
      host('gw', { identityFiles: ['~/.ssh/id_shop'], proxyJump: 'bastion' }),
    ];
    const needs = serverNeeds(
      { identityFiles: ['~/.ssh/id_shop'], proxyJump: 'bastion' },
      hosts,
      keyFor,
      'prod',
    );
    expect(needs.map((need) => need.name)).toEqual(['id_shop', 'bastion', 'id_jump', 'gw']);
  });

  it('leaves out keys it can’t name, hosts not in the config, and itself', () => {
    const needs = serverNeeds(
      { identityFiles: ['~/.ssh/id_hw', '~/.ssh/gone'], proxyJump: 'jump.example.com,prod' },
      [host('prod', { proxyJump: 'prod' })],
      keyFor,
      'prod',
    );
    expect(needs).toEqual([]);
  });

  it('reads a shared IdentityFile line in each block, and names jump servers in any case', () => {
    const named: Record<string, KeyView> = {
      alpha: { name: 'alpha_key', fingerprint: 'SHA256:alpha' } as KeyView,
      beta: { name: 'beta_key', fingerprint: 'SHA256:beta' } as KeyView,
    };
    // As the backend expands `%n` per block.
    const perBlock = (file: string, block?: { alias?: string }) =>
      file === '~/.ssh/%n_key' && block?.alias ? named[block.alias] : undefined;
    const hosts = [
      host('alpha', { identityFiles: ['~/.ssh/%n_key'] }),
      host('beta', { identityFiles: ['~/.ssh/%n_key'], proxyJump: 'Alpha' }),
    ];
    const needs = serverNeeds(
      { identityFiles: ['~/.ssh/%n_key'], proxyJump: 'Alpha', block: { alias: 'beta' } },
      hosts,
      perBlock,
      'beta',
    );
    expect(needs.map((need) => need.member)).toEqual([
      { type: 'key', fingerprint: 'SHA256:beta' },
      // As the config spells it, and with the jump server's own key.
      { type: 'host', alias: 'alpha' },
      { type: 'key', fingerprint: 'SHA256:alpha' },
    ]);
  });

  it('reads an edit’s IdentityFile and ProxyJump, whatever their case', () => {
    expect(
      editLinks({
        id: null,
        patterns: ['prod'],
        options: [
          { key: 'HostName', value: 'prod.example' },
          { key: 'identityfile', value: '~/.ssh/id_shop' },
          { key: 'ProxyJump', value: 'bastion' },
        ],
      }),
    ).toEqual({
      identityFiles: ['~/.ssh/id_shop'],
      proxyJump: 'bastion',
      // Read in the block it writes, for `%n`-style tokens.
      block: { alias: 'prod', hostName: 'prod.example', user: undefined },
    });
  });

  it('after a change of links, is only what wasn’t needed before', () => {
    const shop = { member: { type: 'key' as const, fingerprint: 'SHA256:shop' }, name: 'id_shop' };
    const jump = { member: { type: 'host' as const, alias: 'bastion' }, name: 'bastion' };
    expect(newNeeds([shop], [shop, jump])).toEqual([jump]);
  });
});

describe('joining projects', () => {
  const project = (id: string, keys: string[]): Project =>
    ({
      id,
      name: id,
      hosts: [],
      keys,
      logins: [],
      environments: [],
      folders: [],
      hostsFile: [],
    }) as unknown as Project;

  it('puts members only into the projects that lack them, and undoes in reverse', () => {
    const member = { type: 'key' as const, fingerprint: 'SHA256:a' };
    const made = joins([project('shop', []), project('lab', ['SHA256:a'])], [member]);
    expect(made).toEqual([{ project: 'shop', member, included: true }]);
    expect(undoOf([...made, { project: 'lab', member, included: false }])).toEqual([
      { project: 'lab', member, included: true },
      { project: 'shop', member, included: false },
    ]);
  });
});

describe('where a vault entry shows in projects', () => {
  const entry = { id: 'e1', inTrash: false, host: null, keyFingerprint: null };
  it('is a login itself, a server’s password with its server, a passphrase with its key', () => {
    expect(entryOwner({ ...entry, kind: 'login' })).toEqual({ type: 'login', id: 'e1' });
    expect(entryOwner({ ...entry, kind: 'host', host: 'prod' })).toEqual({
      type: 'host',
      alias: 'prod',
    });
    expect(entryOwner({ ...entry, kind: 'key', keyFingerprint: 'SHA256:a' })).toEqual({
      type: 'key',
      fingerprint: 'SHA256:a',
    });
    expect(entryOwner({ ...entry, kind: 'host' })).toBeNull();
    expect(entryOwner({ ...entry, kind: 'login', inTrash: true })).toBeNull();
  });
});

describe('a server saved in its editor', () => {
  const keysByFile: Record<string, KeyView> = {
    '~/.ssh/id_old': { name: 'id_old', fingerprint: 'SHA256:old' } as KeyView,
    '~/.ssh/id_new': { name: 'id_new', fingerprint: 'SHA256:new' } as KeyView,
  };
  const find = (file: string) => keysByFile[file];
  const prod = host('prod', { identityFiles: ['~/.ssh/id_old'], patterns: ['prod', 'prod-eu'] });
  const edit = (patterns: string[], key: string) => ({
    id: prod.id,
    patterns,
    options: [{ key: 'IdentityFile', value: key }],
  });

  it('brings its new key along, held by its names before and after a rename', () => {
    const followed = followAfterSave(prod, edit(['web', 'prod-eu'], '~/.ssh/id_new'), [prod], find);
    expect(followed).toEqual({
      servers: ['web'],
      aliases: ['prod', 'prod-eu', 'web'],
      needs: [{ member: { type: 'key', fingerprint: 'SHA256:new' }, name: 'id_new' }],
    });
  });

  it('brings nothing when its links stay as they were', () => {
    expect(followAfterSave(prod, edit(['web'], '~/.ssh/id_old'), [prod], find)).toBeNull();
    expect(followAfterSave(prod, edit(['*.corp'], '~/.ssh/id_new'), [prod], find)).toBeNull();
  });
});

describe('a list in a sentence', () => {
  it('joins with the language’s own word when the webview has no list data', () => {
    expect(joinWith(['a'], 'va')).toBe('a');
    expect(joinWith(['a', 'b'], 'va')).toBe('a va b');
    expect(joinWith(['a', 'b', 'c'], 'va')).toBe('a, b va c');
  });
});

describe('a server renamed in its editor', () => {
  it('reads a `%n` key line again for its new name', () => {
    const named: Record<string, KeyView> = {
      alpha: { name: 'alpha_key', fingerprint: 'SHA256:alpha' } as KeyView,
      beta: { name: 'beta_key', fingerprint: 'SHA256:beta' } as KeyView,
    };
    // The saved block's expansion for its id; else the name given.
    const perBlock = (file: string, block?: { hostId?: number | null; alias?: string }) =>
      file === '~/.ssh/%n_key'
        ? block?.hostId != null
          ? named.alpha
          : block?.alias
            ? named[block.alias]
            : undefined
        : undefined;
    const alpha = host('alpha', { identityFiles: ['~/.ssh/%n_key'] });
    const followed = followAfterSave(
      alpha,
      {
        id: alpha.id,
        patterns: ['beta'],
        options: [{ key: 'IdentityFile', value: '~/.ssh/%n_key' }],
      },
      [alpha],
      perBlock,
    );
    expect(followed?.needs).toEqual([
      { member: { type: 'key', fingerprint: 'SHA256:beta' }, name: 'beta_key' },
    ]);
  });
});
