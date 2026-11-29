import { describe, expect, it } from 'vitest';

import { createAuthrimClient } from '../../src/client/index.js';
import { createMockCrypto } from '../mocks/crypto.js';
import { createMockStorage } from '../mocks/storage.js';
import {
  createMockDiscoveryDocument,
  createMockHttp,
  createMockIdToken,
  createMockTokenResponse,
} from '../mocks/http.js';

describe('AuthrimClient authorization code token target', () => {
  it('persists resource and audience from authorization start to token request', async () => {
    const issuer = 'https://auth.example.com';
    const clientId = 'test-client';
    const redirectUri = 'https://app.example.com/callback';
    const storage = createMockStorage();
    const http = createMockHttp();
    let callbackNonce = 'test-nonce';

    http.setHandler((url) => {
      if (url.endsWith('/.well-known/openid-configuration')) {
        return {
          ok: true,
          status: 200,
          data: createMockDiscoveryDocument(issuer),
        };
      }

      return {
        ok: true,
        status: 200,
        data: createMockTokenResponse({
          id_token: createMockIdToken({ nonce: callbackNonce }),
        }),
      };
    });

    const client = await createAuthrimClient({
      issuer,
      clientId,
      http,
      crypto: createMockCrypto(),
      storage,
    });

    const authUrl = await client.buildAuthorizationUrl({
      redirectUri,
      resource: ['https://api.example.com/orders', 'https://api.example.com/profile'],
      audience: 'https://api.example.com',
    });
    const parsedAuthUrl = new URL(authUrl.url);
    const state = parsedAuthUrl.searchParams.get('state');
    callbackNonce = parsedAuthUrl.searchParams.get('nonce') ?? callbackNonce;

    await client.handleCallback(`${redirectUri}?code=auth-code&state=${state}`);

    const tokenCall = http.calls.find((call) => call.url === `${issuer}/token`);
    const requestBody = new URLSearchParams(tokenCall?.options?.body as string);

    expect(parsedAuthUrl.searchParams.getAll('resource')).toEqual([
      'https://api.example.com/orders',
      'https://api.example.com/profile',
    ]);
    expect(parsedAuthUrl.searchParams.get('audience')).toBe('https://api.example.com');
    expect(requestBody.getAll('resource')).toEqual([
      'https://api.example.com/orders',
      'https://api.example.com/profile',
    ]);
    expect(requestBody.get('audience')).toBe('https://api.example.com');
  });
  it('rejects pre-logout callbacks after reload without enumerable storage, and accepts a new attempt', async () => {
    const issuer = 'https://auth.example.com',
      redirectUri = 'https://app.example.com/callback';
    const base = createMockStorage();
    const storage = { get: base.get, set: base.set, remove: base.remove, clear: base.clear };
    const http = createMockHttp();
    let nonce = '';
    http.setHandler((url) => ({
      ok: true,
      status: 200,
      data: url.endsWith('/.well-known/openid-configuration')
        ? createMockDiscoveryDocument(issuer)
        : createMockTokenResponse({ id_token: createMockIdToken({ nonce }) }),
    }));
    const config = { issuer, clientId: 'test-client', storage, http, crypto: createMockCrypto() };
    const client = await createAuthrimClient(config);
    const first = new URL((await client.buildAuthorizationUrl({ redirectUri })).url);
    nonce = first.searchParams.get('nonce')!;
    const callback = `${redirectUri}?code=old-code&state=${first.searchParams.get('state')}`;
    await client.logout();
    const reloaded = await createAuthrimClient(config);
    await expect(reloaded.handleCallback(callback)).rejects.toMatchObject({
      code: 'invalid_state',
    });
    expect(http.calls.some((call) => call.url === `${issuer}/token`)).toBe(false);
    expect(await reloaded.token.getTokens()).toBeNull();
    const current = new URL((await reloaded.buildAuthorizationUrl({ redirectUri })).url);
    nonce = current.searchParams.get('nonce')!;
    await reloaded.handleCallback(
      `${redirectUri}?code=new-code&state=${current.searchParams.get('state')}`
    );
    expect((await reloaded.token.getTokens())?.accessToken).toBeTruthy();
  });
});
