import { describe, expect, it, vi } from 'vitest';
import { createAuthrimClient } from '../../src/client/index.js';
import { createMockCrypto } from '../mocks/crypto.js';
import { createMockStorage } from '../mocks/storage.js';
import {
  createMockHttp,
  createMockDiscoveryDocument,
  createMockIdToken,
  createMockTokenResponse,
} from '../mocks/http.js';
import type { AuthrimClientConfig } from '../../src/client/config.js';
import { decodeJwt } from '../../src/utils/jwt.js';
import { ProtocolHttpClient } from '../../src/security/protocol-http.js';
import { DPoPManager } from '../../src/security/dpop.js';

const issuer = 'https://auth.example.com';
const redirectUri = 'https://app.example.com/callback';
function setup() {
  const http = createMockHttp();
  const tokenStorage = createMockStorage();
  const transactions = createMockStorage();
  const sign = vi.fn(async () => new Uint8Array([1, 2, 3]));
  const crypto = {
    ...createMockCrypto(),
    generateDPoPKeyPair: vi.fn(async () => ({
      algorithm: 'ES256' as const,
      publicKeyJwk: { kty: 'EC' },
      thumbprint: 'thumbprint',
      sign,
    })),
  };
  const discovery = {
    ...createMockDiscoveryDocument(issuer),
    pushed_authorization_request_endpoint: `${issuer}/par`,
    require_pushed_authorization_requests: true,
    token_endpoint_auth_methods_supported: ['private_key_jwt'],
    code_challenge_methods_supported: ['S256'],
    dpop_signing_alg_values_supported: ['ES256'],
    authorization_response_iss_parameter_supported: true,
    response_modes_supported: ['query', 'query.jwt'],
    authorization_signing_alg_values_supported: ['ES256'],
  };
  const config: AuthrimClientConfig = {
    issuer,
    clientId: 'test-client',
    redirectUri,
    resource: 'https://api.example.com',
    scopes: ['openid', 'email'],
    http,
    crypto,
    storage: tokenStorage,
    transactionStorage: transactions,
    dpop: { tokenRequests: true },
  };
  return { http, tokenStorage, transactions, crypto, discovery, config };
}

describe('configured authorization lifecycle', () => {
  it('retries read-only Check nonce challenges without replaying arbitrary mutations', async () => {
    const env = setup();
    const manager = new DPoPManager(env.crypto);
    const http = new ProtocolHttpClient(env.http, {
      clientId: 'test-client',
      fapi: false,
      dpop: () => manager,
    });
    let calls = 0;
    const proofs: Record<string, unknown>[] = [];
    env.http.setHandler((_url, options) => {
      calls++;
      proofs.push(decodeJwt(options?.headers?.DPoP ?? '').payload);
      if (calls !== 2)
        return {
          ok: false,
          status: 401,
          headers: { 'DPoP-Nonce': 'rs-nonce' },
          data: { error: 'use_dpop_nonce' },
        };
      return { ok: true, status: 200, data: { allowed: true } };
    });
    const tokens = { accessToken: 'token', tokenType: 'DPoP' as const };
    expect(
      (await http.resource(`${issuer}/api/check`, { method: 'POST', body: '{}' }, tokens, true)).ok
    ).toBe(true);
    expect(calls).toBe(2);
    expect(proofs[1]).toMatchObject({ nonce: 'rs-nonce', ath: expect.any(String) });
    expect(proofs[0].jti).not.toBe(proofs[1].jti);
    expect(
      (await http.resource(`${issuer}/mutation`, { method: 'POST', body: '{}' }, tokens)).ok
    ).toBe(false);
    expect(calls).toBe(3);
  });

  it('automatically pushes PAR with defaults and completes callback, refresh and UserInfo using one key', async () => {
    const env = setup();
    let state = '',
      nonce = '';
    env.http.setHandler((url, options) => {
      if (url.includes('openid-configuration'))
        return { ok: true, status: 200, data: env.discovery };
      if (url.endsWith('/par')) {
        const body = new URLSearchParams(String(options?.body));
        state = body.get('state')!;
        nonce = body.get('nonce')!;
        expect(body.get('scope')).toBe('openid email');
        expect(body.get('resource')).toBe('https://api.example.com');
        expect(body.get('code_challenge_method')).toBe('S256');
        return { ok: true, status: 201, data: { request_uri: 'urn:request:1', expires_in: 60 } };
      }
      expect(options?.headers?.DPoP).toBeTruthy();
      if (url.endsWith('/userinfo')) {
        expect(options?.headers?.Authorization).toBe('DPoP new-token');
        return { ok: true, status: 200, data: { sub: 'user', authrim_roles: ['reader'] } };
      }
      const body = new URLSearchParams(String(options?.body));
      return {
        ok: true,
        status: 200,
        data: createMockTokenResponse({
          access_token: body.get('grant_type') === 'refresh_token' ? 'new-token' : 'first-token',
          token_type: 'DPoP',
          id_token: createMockIdToken({ nonce }),
        }),
      };
    });
    const client = await createAuthrimClient(env.config);
    const result = await client.buildAuthorizationUrl();
    expect([...new URL(result.url).searchParams.keys()]).toEqual(['client_id', 'request_uri']);
    expect(env.tokenStorage.store.size).toBe(0);
    expect(env.transactions.store.size).toBe(1);
    await client.handleCallback(
      `${redirectUri}?code=code&state=${state}&iss=${encodeURIComponent(issuer)}`
    );
    expect(env.transactions.store.size).toBe(0);
    await client.token.refresh();
    expect(await client.getUser()).toMatchObject({ sub: 'user' });
    expect(env.crypto.generateDPoPKeyPair).toHaveBeenCalledTimes(1);
    await expect(
      client.handleCallback(
        `${redirectUri}?code=code&state=${state}&iss=${encodeURIComponent(issuer)}`
      )
    ).rejects.toMatchObject({ code: 'invalid_state' });
    await expect(client.request('https://untrusted.example/path')).rejects.toMatchObject({
      code: 'origin_not_allowed',
    });
  });

  it('uses issuer audience for FAPI authentication at PAR and token endpoints', async () => {
    const env = setup();
    const signJwt = vi.fn(async () => 'signed-assertion');
    env.http.setHandler((url, options) => {
      if (url.includes('openid-configuration'))
        return { ok: true, status: 200, data: env.discovery };
      expect(new URLSearchParams(String(options?.body)).get('client_assertion')).toBe(
        'signed-assertion'
      );
      return { ok: true, status: 201, data: { request_uri: 'urn:request:1', expires_in: 60 } };
    });
    const client = await createAuthrimClient({
      ...env.config,
      security: 'fapi2',
      clientAuthentication: { method: 'private_key_jwt', signJwt },
      verifyJwt: async () => ({}),
    });
    await client.buildAuthorizationUrl();
    expect(signJwt).toHaveBeenCalledWith(expect.objectContaining({ aud: issuer }));
    await expect(
      client.handleCallback(`${redirectUri}?code=code&state=s&iss=https://other.example`)
    ).rejects.toMatchObject({ code: 'invalid_issuer' });
    await expect(createAuthrimClient({ ...env.config, security: 'fapi2' })).rejects.toMatchObject({
      code: 'configuration_error',
    });
  });

  it('rejects DPoP downgrade before saving any tokens', async () => {
    const env = setup();
    let state = '';
    env.http.setHandler((url, options) => {
      if (url.includes('openid-configuration'))
        return { ok: true, status: 200, data: env.discovery };
      if (url.endsWith('/par')) {
        state = new URLSearchParams(String(options?.body)).get('state')!;
        return { ok: true, status: 201, data: { request_uri: 'urn:request:1', expires_in: 60 } };
      }
      return { ok: true, status: 200, data: createMockTokenResponse({ token_type: 'Bearer' }) };
    });
    const client = await createAuthrimClient(env.config);
    await client.buildAuthorizationUrl();
    await expect(
      client.handleCallback(
        `${redirectUri}?code=c&state=${state}&iss=${encodeURIComponent(issuer)}`
      )
    ).rejects.toMatchObject({ code: 'token_binding_failed' });
    expect(env.tokenStorage.store.size).toBe(0);
  });

  it('sends a signed request object with nbf and validates JARM before exchanging its code', async () => {
    const env = setup();
    let state = '',
      nonce = '';
    let requestClaims: Record<string, unknown> = {};
    const responseClaims = () => ({
      iss: issuer,
      aud: 'test-client',
      exp: Math.floor(Date.now() / 1000) + 60,
      state,
      code: 'signed-code',
    });
    env.http.setHandler((url, options) => {
      if (url.includes('openid-configuration'))
        return {
          ok: true,
          status: 200,
          data: { ...env.discovery, request_object_signing_alg_values_supported: ['ES256'] },
        };
      if (url.endsWith('/par')) {
        const body = new URLSearchParams(String(options?.body));
        expect(body.get('request')).toBe('signed-request');
        expect(body.get('response_mode')).toBe('query.jwt');
        state = body.get('state')!;
        nonce = body.get('nonce')!;
        return {
          ok: true,
          status: 201,
          data: { request_uri: 'urn:request:signed', expires_in: 60 },
        };
      }
      expect(new URLSearchParams(String(options?.body)).get('code')).toBe('signed-code');
      return {
        ok: true,
        status: 200,
        data: createMockTokenResponse({
          token_type: 'DPoP',
          id_token: createMockIdToken({ nonce }),
        }),
      };
    });
    const client = await createAuthrimClient({
      ...env.config,
      security: 'fapi2-message-signing',
      clientAuthentication: { method: 'private_key_jwt', signJwt: async () => 'assertion' },
      requestObject: {
        algorithm: 'ES256',
        signJwt: async (_header, claims) => {
          requestClaims = claims as Record<string, unknown>;
          return 'signed-request';
        },
      },
      verifyJwt: async (jwt) =>
        jwt === 'signed-response' ? responseClaims() : decodeJwt(jwt).payload,
    });
    await client.buildAuthorizationUrl();
    expect(requestClaims).toMatchObject({
      aud: issuer,
      nbf: expect.any(Number),
      resource: 'https://api.example.com',
      response_mode: 'query.jwt',
      dpop_jkt: 'thumbprint',
    });
    expect((requestClaims.exp as number) - (requestClaims.nbf as number)).toBeLessThanOrEqual(3600);
    expect(
      (await client.handleCallback(`${redirectUri}?response=signed-response`, state)).tokenType
    ).toBe('DPoP');
    await expect(
      client.handleCallback(`${redirectUri}?response=signed-response`, state)
    ).rejects.toMatchObject({ code: 'invalid_state' });
  });

  it('keeps AS and RS nonce domains separate on the same origin and renews client assertions on retry', async () => {
    const env = setup();
    const manager = new DPoPManager(env.crypto);
    const assertions: string[] = [];
    const proofs: Record<string, unknown>[] = [];
    const signJwt = vi.fn(async (claims: Record<string, unknown>) => String(claims.jti));
    const http = new ProtocolHttpClient(env.http, {
      clientId: 'test-client',
      fapi: true,
      credentials: { method: 'private_key_jwt', signJwt },
      dpop: () => manager,
    });
    http.setDiscovery(env.discovery);
    env.http.setHandler((url, options) => {
      const claims = decodeJwt(options?.headers?.DPoP ?? '').payload;
      proofs.push(claims);
      if (url.endsWith('/token')) {
        assertions.push(new URLSearchParams(String(options?.body)).get('client_assertion')!);
        if (assertions.length === 1)
          return {
            ok: false,
            status: 400,
            headers: { 'DPoP-Nonce': 'as-nonce' },
            data: { error: 'use_dpop_nonce' },
          };
        expect(claims.nonce).toBe('as-nonce');
        return { ok: true, status: 200, data: { access_token: 'token', token_type: 'DPoP' } };
      }
      expect(claims.nonce).toBeUndefined();
      expect(claims.ath).toBeTruthy();
      return { ok: true, status: 200, data: {} };
    });
    await http.fetch(`${issuer}/token`, { method: 'POST', body: 'grant_type=refresh_token' });
    await http.resource(
      `${issuer}/userinfo`,
      { method: 'GET' },
      { accessToken: 'token', tokenType: 'DPoP' }
    );
    expect(new Set(assertions).size).toBe(2);
    expect(new Set(proofs.map((p) => p.jti)).size).toBe(3);
  });
});
