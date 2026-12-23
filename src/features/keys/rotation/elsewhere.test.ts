import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppError } from '@/lib/ipc';
import { keyElsewhere } from './elsewhere';

const api = vi.hoisted(() => ({ nearbyKeyAlsoOn: vi.fn() }));
vi.mock('@/api/commands', () => ({ api }));

beforeEach(() => vi.clearAllMocks());

describe('keyElsewhere', () => {
  it('names the computers that have the key', async () => {
    api.nearbyKeyAlsoOn.mockResolvedValue(['iMac']);
    expect(await keyElsewhere('SHA256:a')).toEqual(['iMac']);
    expect(api.nearbyKeyAlsoOn).toHaveBeenCalledWith('SHA256:a');
  });

  it('says that one may have it while that can’t be told, for whatever reason', async () => {
    api.nearbyKeyAlsoOn.mockRejectedValue(new AppError('vault_locked', 'locked'));
    expect(await keyElsewhere('SHA256:a')).toBe('locked');
    api.nearbyKeyAlsoOn.mockRejectedValue(new AppError('io', ''));
    expect(await keyElsewhere('SHA256:a')).toBe('locked');
    api.nearbyKeyAlsoOn.mockResolvedValue([]);
    expect(await keyElsewhere('SHA256:a')).toEqual([]);
  });

  it('asks nothing for a key that couldn’t be read', async () => {
    expect(await keyElsewhere(null)).toEqual([]);
    expect(api.nearbyKeyAlsoOn).not.toHaveBeenCalled();
  });
});
