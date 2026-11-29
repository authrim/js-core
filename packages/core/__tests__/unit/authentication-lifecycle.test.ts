import { describe, it, expect } from 'vitest';
import { createAuthrimClient } from '../../src/client/index.js';
import { createMockCrypto } from '../mocks/crypto.js';
import { createMockStorage } from '../mocks/storage.js';
import {
  createMockHttp,
  createMockDiscoveryDocument,
  createMockIdToken,
  createMockTokenResponse,
} from '../mocks/http.js';
const issuer = 'https://auth.example.com',
  redirectUri = 'https://app.example.com/callback';
function fixture() {
  const storage = createMockStorage(),
    transactions = createMockStorage(),
    http = createMockHttp();
  let nonce = '',
    release!: () => void,
    entered!: () => void;
  const reached = new Promise<void>((r) => (entered = r)),
    held = new Promise<void>((r) => (release = r));
  http.setHandler(async (url, options) => {
    if (url.endsWith('/.well-known/openid-configuration'))
      return { ok: true, status: 200, data: createMockDiscoveryDocument(issuer) };
    if (url === `${issuer}/token`) {
      const p = new URLSearchParams(String(options?.body));
      if (p.get('grant_type') === 'authorization_code') {
        entered();
        await held;
        return {
          ok: true,
          status: 200,
          data: createMockTokenResponse({
            access_token: 'new-login-token',
            id_token: createMockIdToken({ nonce }),
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        data: createMockTokenResponse({ access_token: 'refreshed-old-session' }),
      };
    }
    return { ok: true, status: 200, data: {} };
  });
  const config = {
    issuer,
    clientId: 'test-client',
    storage,
    transactionStorage: transactions,
    http,
    crypto: createMockCrypto(),
  };
  return {
    storage,
    transactions,
    http,
    config,
    reached,
    release,
    async start(client: Awaited<ReturnType<typeof createAuthrimClient>>) {
      const u = new URL((await client.buildAuthorizationUrl({ redirectUri })).url);
      nonce = u.searchParams.get('nonce')!;
      return `${redirectUri}?code=auth-code&state=${u.searchParams.get('state')}`;
    },
  };
}
describe('authentication lifecycle across clients', () => {
  it('rejects a callback when another client logs out the shared store', async () => {
    const f = fixture();
    const a = await createAuthrimClient(f.config),
      b = await createAuthrimClient(f.config);
    const pending = a.handleCallback(await f.start(a));
    await f.reached;
    await b.logout();
    expect(await b.token.getTokens()).toBeNull();
    f.release();
    await expect(pending).rejects.toMatchObject({ code: 'invalid_state' });
    expect(await b.token.getTokens()).toBeNull();
  });
  it('accepts a fresh login after an ordinary refresh completes during its callback', async () => {
    const f = fixture();
    const a = await createAuthrimClient(f.config);
    await a.token.setTokens({
      accessToken: 'old-session',
      refreshToken: 'refresh',
      tokenType: 'Bearer',
      expiresAt: Date.now() / 1000 + 3600,
    });
    const pending = a.handleCallback(await f.start(a));
    await f.reached;
    await a.token.refresh();
    f.release();
    await expect(pending).resolves.toMatchObject({ accessToken: 'new-login-token' });
    expect((await a.token.getTokens())?.accessToken).toBe('new-login-token');
  });
  it('removes credentials even when storing the shared logout marker fails', async () => {
    const f = fixture();
    const a = await createAuthrimClient({
      ...f.config,
      storage: {
        ...f.storage,
        set: async (key, value) => {
          if (key.endsWith(':auth_generation')) throw new Error('state quota exceeded');
          await f.storage.set(key, value);
        },
      },
    });
    await a.token.setTokens({
      accessToken: 'still-active',
      tokenType: 'Bearer',
      expiresAt: Date.now() / 1000 + 3600,
    });
    await expect(a.logout()).rejects.toThrow('state quota exceeded');
    expect(await a.token.getTokens()).toBeNull();
    expect(await a.token.isAuthenticated()).toBe(false);
  });
  it('rolls back an asynchronous token write completed after another client logs out', async () => {
    const f = fixture();
    let written!: () => void, entered!: () => void;
    const writing = new Promise<void>((r) => (entered = r)),
      held = new Promise<void>((r) => (written = r));
    const storage = {
      ...f.storage,
      set: async (key: string, value: string) => {
        if (key.endsWith(':tokens')) {
          entered();
          await held;
        }
        await f.storage.set(key, value);
      },
    };
    const a = await createAuthrimClient({ ...f.config, storage }),
      b = await createAuthrimClient({ ...f.config, storage });
    const pending = a.handleCallback(await f.start(a));
    await f.reached;
    f.release();
    await writing;
    await b.logout();
    written();
    await expect(pending).rejects.toMatchObject({ code: 'invalid_state' });
    expect(await b.token.getTokens()).toBeNull();
  });
  it('uses the shared credential store to invalidate clients with different transaction stores', async () => {
    const f = fixture();
    const a = await createAuthrimClient(f.config);
    const b = await createAuthrimClient({ ...f.config, transactionStorage: createMockStorage() });
    const pending = a.handleCallback(await f.start(a));
    await f.reached;
    await b.logout();
    f.release();
    await expect(pending).rejects.toMatchObject({ code: 'invalid_state' });
    expect(await a.token.getTokens()).toBeNull();
  });
  it('clears tokens even when removing a pending transaction fails', async () => {
    const f = fixture();
    const tx = {
      ...f.transactions,
      remove: async () => {
        throw new Error('state removal failed');
      },
    };
    const a = await createAuthrimClient({ ...f.config, transactionStorage: tx });
    await f.start(a);
    await a.token.setTokens({
      accessToken: 'active',
      tokenType: 'Bearer',
      expiresAt: Date.now() / 1000 + 3600,
    });
    await expect(a.logout()).rejects.toThrow('state removal failed');
    expect(await a.token.getTokens()).toBeNull();
  });

  it.each(['network', 'invalid_grant'])(
    'does not retry an old refresh or expire a newer login after %s',
    async (failure) => {
      const f = fixture();
      const a = await createAuthrimClient(f.config);
      await a.token.setTokens({
        accessToken: 'old-session',
        refreshToken: 'old-refresh',
        tokenType: 'Bearer',
        expiresAt: Date.now() / 1000 + 3600,
      });
      let enter!: () => void,
        release!: () => void,
        nonce = '',
        refreshCalls = 0;
      const reached = new Promise<void>((r) => (enter = r)),
        held = new Promise<void>((r) => (release = r));
      f.http.setHandler(async (url, options) => {
        if (url.endsWith('/.well-known/openid-configuration'))
          return { ok: true, status: 200, data: createMockDiscoveryDocument(issuer) };
        const body = new URLSearchParams(String(options?.body));
        if (body.get('grant_type') === 'refresh_token') {
          refreshCalls++;
          if (refreshCalls === 1) {
            enter();
            await held;
            if (failure === 'network') throw new Error('connection lost');
          }
          return { ok: false, status: 400, data: { error: 'invalid_grant' } };
        }
        return {
          ok: true,
          status: 200,
          data: createMockTokenResponse({
            access_token: 'new-session',
            refresh_token: 'new-refresh',
            id_token: createMockIdToken({ nonce }),
          }),
        };
      });
      const expired: string[] = [];
      a.on('auth:required', (event) => expired.push(event.reason));
      const refreshing = a.token.refresh();
      const rejected = expect(refreshing).rejects.toBeDefined();
      await reached;
      const request = new URL((await a.buildAuthorizationUrl({ redirectUri })).url);
      nonce = request.searchParams.get('nonce')!;
      await a.handleCallback(`${redirectUri}?code=new&state=${request.searchParams.get('state')}`);
      release();
      await rejected;
      expect(refreshCalls).toBe(1);
      expect((await a.token.getTokens())?.accessToken).toBe('new-session');
      expect(expired).toEqual([]);
    }
  );

  it.each(['success', 'network', 'invalid_grant'])(
    'rejects a shared-store refresh completed after logout: %s',
    async (outcome) => {
      const f = fixture(),
        a = await createAuthrimClient(f.config),
        b = await createAuthrimClient(f.config);
      await a.token.setTokens({
        accessToken: 'old',
        refreshToken: 'refresh',
        tokenType: 'Bearer',
        expiresAt: Date.now() / 1000 + 3600,
      });
      let enter!: () => void, release!: () => void;
      const reached = new Promise<void>((r) => (enter = r)),
        held = new Promise<void>((r) => (release = r));
      f.http.setHandler(async (url) => {
        if (url.endsWith('/.well-known/openid-configuration'))
          return { ok: true, status: 200, data: createMockDiscoveryDocument(issuer) };
        if (url === `${issuer}/token`) {
          enter();
          await held;
          if (outcome === 'network') throw new Error('offline');
          return outcome === 'success'
            ? { ok: true, status: 200, data: createMockTokenResponse() }
            : { ok: false, status: 400, data: { error: 'invalid_grant' } };
        }
        return { ok: true, status: 200, data: {} };
      });
      const expired: string[] = [];
      a.on('auth:required', (e) => expired.push(e.reason));
      const pending = a.token.refresh(),
        rejected = expect(pending).rejects.toMatchObject({ code: 'no_tokens' });
      await reached;
      await b.logout();
      release();
      await rejected;
      expect(await a.token.getTokens()).toBeNull();
      expect(expired).toEqual([]);
    }
  );
  it('uses the provider lock without reacquiring it during refresh persistence', async () => {
    const f = fixture();
    let locked = false,
      calls = 0;
    const storage = {
      ...f.storage,
      withLock: async <T>(_key: string, operation: () => Promise<T>): Promise<T> => {
        if (locked) throw new Error('Reentrant storage lock');
        locked = true;
        calls++;
        try {
          return await operation();
        } finally {
          locked = false;
        }
      },
    };
    const a = await createAuthrimClient({ ...f.config, storage });
    const callback = a.handleCallback(await f.start(a));
    await f.reached;
    f.release();
    await callback;
    expect((await a.token.refresh()).accessToken).toBe('refreshed-old-session');
    expect(calls).toBe(2);
  });

  it('allows a pending new login when the previous session expires during refresh', async () => {
    const f = fixture(),
      a = await createAuthrimClient(f.config);
    await a.token.setTokens({
      accessToken: 'old',
      refreshToken: 'refresh',
      tokenType: 'Bearer',
      expiresAt: Date.now() / 1000 + 3600,
    });
    const callback = a.handleCallback(await f.start(a));
    await f.reached;
    // Preserve the pending code exchange; reject only the previous account's refresh.
    f.http.setHandler((url, options) =>
      new URLSearchParams(String(options?.body)).get('grant_type') === 'refresh_token'
        ? { ok: false, status: 400, data: { error: 'invalid_grant' } }
        : Promise.reject(new Error(`Unexpected request ${url}`))
    );
    await expect(a.token.refresh()).rejects.toMatchObject({ code: 'refresh_error' });
    f.release();
    await expect(callback).resolves.toMatchObject({ accessToken: 'new-login-token' });
    expect((await a.token.getTokens())?.accessToken).toBe('new-login-token');
  });

  it.each(['success', 'network', 'invalid_grant'])(
    'keeps another client login when an older refresh returns %s',
    async (outcome) => {
      const f = fixture(),
        a = await createAuthrimClient(f.config),
        b = await createAuthrimClient(f.config);
      await a.token.setTokens({
        accessToken: 'old',
        refreshToken: 'old-refresh',
        tokenType: 'Bearer',
        expiresAt: Date.now() / 1000 + 3600,
      });
      let enter!: () => void, release!: () => void;
      const reached = new Promise<void>((r) => (enter = r)),
        held = new Promise<void>((r) => (release = r));
      f.http.setHandler(async (url) => {
        if (url.endsWith('/.well-known/openid-configuration'))
          return { ok: true, status: 200, data: createMockDiscoveryDocument(issuer) };
        enter();
        await held;
        if (outcome === 'network') throw new Error('offline');
        return outcome === 'success'
          ? { ok: true, status: 200, data: createMockTokenResponse() }
          : { ok: false, status: 400, data: { error: 'invalid_grant' } };
      });
      const expired: string[] = [];
      a.on('auth:required', (e) => expired.push(e.reason));
      const pending = a.token.refresh(),
        rejected = expect(pending).rejects.toMatchObject({ code: 'no_tokens' });
      await reached;
      await b.token.setTokens({
        accessToken: 'new',
        refreshToken: 'new-refresh',
        tokenType: 'Bearer',
        expiresAt: Date.now() / 1000 + 3600,
      });
      release();
      await rejected;
      expect((await b.token.getTokens())?.accessToken).toBe('new');
      expect(expired).toEqual([]);
    }
  );
});
