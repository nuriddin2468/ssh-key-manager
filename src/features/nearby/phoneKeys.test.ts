import { describe, expect, it } from 'vitest';
import type { HostEntry } from '@/bindings/HostEntry';
import type { HostOption } from '@/bindings/HostOption';
import type { ServerKeys } from '@/bindings/ServerKeys';
import { outcomeOf, serverChoices, settled, suggested } from './phoneKeys';

function block(patterns: string[], options: HostOption[] = [], kind: 'host' | 'match' = 'host') {
  const first = (key: string) =>
    options.find((o) => o.key.toLowerCase() === key.toLowerCase())?.value ?? null;
  return {
    id: 0,
    kind,
    patterns,
    criteria: null,
    options,
    hostName: first('HostName'),
    user: first('User'),
    port: null,
    identityFiles: [],
    proxyJump: first('ProxyJump'),
    isWildcard: patterns.some((p) => /[*?]/.test(p)),
    lineStart: 1,
    lineEnd: 1,
  } satisfies HostEntry;
}

const opt = (key: string, value: string): HostOption => ({ key, value });

function keys(partial: Partial<ServerKeys>): ServerKeys {
  return {
    ok: true,
    changed: true,
    read: true,
    file: { keys: [], invalid: [] },
    output: '',
    prompts: [],
    ...partial,
  };
}

describe('serverChoices', () => {
  it('lists named hosts once but git services, and those the phone can connect to are ticked', () => {
    const choices = serverChoices([
      block(['web-1'], [opt('HostName', '10.0.0.5')]),
      block(['github.com'], [opt('User', 'git')]),
      block(['gitea'], [opt('HostName', 'git.example.com'), opt('User', 'git')]),
      block(['db'], [opt('ProxyJump', 'bastion')]),
      block(['*.example.com']),
      block(['build'], [opt('ProxyCommand', 'ssh -W %h:%p jump')]),
      block(['plain'], [opt('proxycommand', 'none')]),
      block(['web-1'], [opt('User', 'other')]),
      block([], [], 'match'),
      block(['bastion', 'jump'], [opt('LocalCommand', 'echo hi')]),
    ]);
    expect(choices).toEqual([
      { alias: 'web-1', via: null, phoneCannot: null },
      { alias: 'db', via: 'bastion', phoneCannot: null },
      { alias: 'build', via: null, phoneCannot: 'ProxyCommand' },
      { alias: 'plain', via: null, phoneCannot: null },
      { alias: 'bastion', via: null, phoneCannot: 'LocalCommand' },
    ]);
    expect([...suggested(choices)]).toEqual(['web-1', 'db', 'plain']);
  });
});

describe('outcomeOf', () => {
  it('tells a key added from one that was there', () => {
    expect(outcomeOf('add', keys({ changed: true }))).toEqual({ kind: 'added' });
    expect(outcomeOf('add', keys({ changed: false }))).toEqual({ kind: 'present' });
    expect(outcomeOf('remove', keys({ changed: true }))).toEqual({ kind: 'removed' });
    expect(outcomeOf('remove', keys({ changed: false }))).toEqual({ kind: 'absent' });
    expect(settled({ kind: 'absent' })).toBe(true);
    expect(settled({ kind: 'notOwnKey' })).toBe(false);
    expect(settled(undefined)).toBe(false);
  });

  it('changes nothing where this computer has no key of its own that gets in', () => {
    const denied = keys({
      ok: false,
      read: false,
      changed: false,
      output: 'alice@db: Permission denied (publickey,password).',
    });
    expect(outcomeOf('remove', denied)).toEqual({ kind: 'notOwnKey' });
    // Adding signs in with the saved password too: a plain failed sign-in.
    expect(outcomeOf('add', denied)).toEqual({ kind: 'login', run: denied });
    const unreachable = keys({ ok: false, read: false, output: 'connect: Connection refused' });
    expect(outcomeOf('remove', unreachable)).toEqual({ kind: 'login', run: unreachable });
  });

  it('tells a server that would not change the file from a failed sign-in', () => {
    const failed = keys({ ok: false, read: true, output: 'mkdir: Permission denied' });
    expect(outcomeOf('add', failed)).toEqual({
      kind: 'server',
      output: 'mkdir: Permission denied',
    });
  });
});
