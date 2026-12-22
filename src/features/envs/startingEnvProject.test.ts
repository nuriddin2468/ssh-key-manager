import { describe, expect, it } from 'vitest';
import { PERSONAL, startingEnvProject } from './WhereFields';

describe('where a new environment starts', () => {
  it('is the section’s own, else where the user came from, else the selected one’s', () => {
    expect(startingEnvProject('p-site', 'p-shop', null)).toBe('p-site');
    expect(startingEnvProject(null, 'p-shop', 'p-site')).toBeNull();
    expect(startingEnvProject(undefined, 'p-shop', 'p-site')).toBe('p-shop');
    expect(startingEnvProject(undefined, PERSONAL, 'p-site')).toBeNull();
    expect(startingEnvProject(undefined, undefined, 'p-site')).toBe('p-site');
  });
});
