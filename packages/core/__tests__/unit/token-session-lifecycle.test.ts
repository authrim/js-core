import { describe, expect, it } from 'vitest';
import { TokenManager } from '../../src/token/manager.js';
import { tokenResponseToTokenSet } from '../../src/token/response.js';
import { createMockStorage } from '../mocks/storage.js';
import { createMockHttp, createMockDiscoveryDocument } from '../mocks/http.js';

describe('token session lifecycle', () => {
  function setup(storage = createMockStorage()) {
    const http = createMockHttp();
    const manager = new TokenManager({
      http,
      storage,
      clientId: 'client',
      issuerHash: 'issuer',
      clientIdHash: 'client',
    });
    manager.setDiscovery(createMockDiscoveryDocument('https://issuer.example'));
    return { manager, http, storage };
  }
  const expired = () => ({
    accessToken: 'old-token',
    refreshToken: 'refresh-1',
    tokenType: 'DPoP' as const,
    expiresAt: Date.now() / 1000 - 1,
  });

  it('never restores a session after logout while refresh is in flight', async () => {
    const { manager, http } = setup();
    await manager.saveTokens(expired());
    let respond!: () => void;
    http.setHandler(
      () =>
        new Promise((resolve) => {
          respond = () =>
            resolve({
              ok: true,
              status: 200,
              data: { access_token: 'new-token', token_type: 'DPoP', expires_in: 3600 },
            });
        })
    );
    const refreshing = manager.refresh();
    while (!respond) await Promise.resolve();
    await manager.clearTokens();
    respond();
    await expect(refreshing).rejects.toMatchObject({ code: 'no_tokens' });
    expect(await manager.getTokens()).toBeNull();
  });

  it('re-reads a shared token store under its lock instead of rotating twice', async () => {
    const base = createMockStorage();
    let queue = Promise.resolve();
    const storage = {
      ...base,
      withLock: async <T>(_key: string, operation: () => Promise<T>) => {
        const prior = queue;
        let release!: () => void;
        queue = new Promise<void>((resolve) => {
          release = resolve;
        });
        await prior;
        try {
          return await operation();
        } finally {
          release();
        }
      },
    };
    const first = setup(storage),
      second = setup(storage);
    await first.manager.saveTokens(expired());
    const response = () => ({
      ok: true,
      status: 200,
      data: {
        access_token: 'new-token',
        token_type: 'DPoP',
        refresh_token: 'refresh-2',
        expires_in: 3600,
      },
    });
    first.http.setHandler(response);
    second.http.setHandler(response);
    const tokens = await Promise.all([first.manager.refresh(), second.manager.refresh()]);
    expect(tokens.map((v) => v.accessToken)).toEqual(['new-token', 'new-token']);
    expect(first.http.calls.length + second.http.calls.length).toBe(1);
  });

  it('uses an unexpired access token until expiry when refresh is disabled', async () => {
    const { manager } = setup();
    await manager.saveTokens({
      accessToken: 'still-valid',
      tokenType: 'Bearer',
      expiresAt: Date.now() / 1000 + 5,
    });
    expect(await manager.getAccessToken()).toBe('still-valid');
  });

  it('preserves a non-rotating refresh lifetime and rejects malformed token types', () => {
    const previous = { ...expired(), refreshTokenExpiresAt: 1234567890 };
    expect(
      tokenResponseToTokenSet({ access_token: 'next', token_type: 'DPoP', expires_in: 0 }, previous)
    ).toMatchObject({
      refreshToken: 'refresh-1',
      refreshTokenExpiresAt: 1234567890,
      tokenType: 'DPoP',
    });
    expect(() =>
      tokenResponseToTokenSet({ access_token: 'next', token_type: 'unknown' })
    ).toThrow();
  });
  it('drains an asynchronous storage write before clearing both credentials', async () => {
    const base = createMockStorage();
    let release!: () => void;
    const storage = {
      ...base,
      set: async (key: string, value: string) => {
        if (!release)
          await new Promise<void>((resolve) => {
            release = resolve;
          });
        await base.set(key, value);
      },
    };
    const { manager } = setup(storage);
    const write = manager.saveTokens({ ...expired(), idToken: 'old-id-token' });
    while (!release) await Promise.resolve();
    const clearing = manager.clearTokens();
    release();
    await Promise.all([write, clearing]);
    expect(await manager.getTokens()).toBeNull();
    expect(await manager.getIdToken()).toBeNull();
  });

  it('rejects a callback captured before authentication was invalidated', async () => {
    const { manager } = setup();
    const generation = manager.authenticationGeneration();
    manager.invalidatePendingAuthentication();
    await expect(manager.saveTokens(expired(), generation)).rejects.toMatchObject({
      code: 'invalid_state',
    });
    expect(await manager.getTokens()).toBeNull();
  });
  it('does not clear newer credentials while an older failure waits behind a storage write', async () => {
    const base = createMockStorage();
    let release: () => void = () => {};
    let entered: () => void = () => {};
    const reached = new Promise<void>((resolve) => (entered = resolve)),
      held = new Promise<void>((resolve) => (release = resolve));
    const storage = {
      ...base,
      set: async (key: string, value: string) => {
        if (value.includes('new-token')) {
          entered();
          await held;
        }
        await base.set(key, value);
      },
    };
    const { manager } = setup(storage);
    await manager.saveTokens({ ...expired(), accessToken: 'old-token' });
    const saving = manager.saveTokens({ ...expired(), accessToken: 'new-token' });
    await reached;
    const clearing = manager.clearTokensIfCurrent('old-token');
    release();
    await saving;
    expect(await clearing).toBe(false);
    expect((await manager.getTokens())?.accessToken).toBe('new-token');
    expect(await manager.clearTokensIfCurrent('new-token')).toBe(true);
    expect(await manager.getTokens()).toBeNull();
  });
});
