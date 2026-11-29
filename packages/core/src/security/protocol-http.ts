import type { HttpClient, HttpOptions, HttpResponse } from '../providers/http.js';
import type { OIDCDiscoveryDocument } from '../types/oidc.js';
import type { ClientCredentials } from '../types/client-auth.js';
import type { TokenSet } from '../types/token.js';
import { buildClientAuthentication } from '../auth/client-auth.js';
import { AuthrimError } from '../types/errors.js';
import type { JwtVerifier } from '../client/config.js';
import type { DPoPManager } from './dpop.js';

export function responseHeader(response: HttpResponse<unknown>, name: string): string | undefined {
  return Object.entries(response.headers ?? {}).find(
    ([key]) => key.toLowerCase() === name.toLowerCase()
  )?.[1];
}

/** Protocol credentials are attached only to endpoints from validated discovery. */
export class ProtocolHttpClient implements HttpClient {
  private discovery?: OIDCDiscoveryDocument;
  constructor(
    private readonly http: HttpClient,
    private readonly options: {
      clientId: string;
      credentials?: ClientCredentials;
      fapi: boolean;
      verifyJwt?: JwtVerifier;
      dpop?: () => DPoPManager | null;
    }
  ) {}

  setDiscovery(discovery: OIDCDiscoveryDocument): void {
    this.discovery = discovery;
  }

  async fetch<T = unknown>(url: string, options: HttpOptions = {}): Promise<HttpResponse<T>> {
    const protocol =
      options.method === 'POST' &&
      [
        this.discovery?.token_endpoint,
        this.discovery?.pushed_authorization_request_endpoint,
        this.discovery?.introspection_endpoint,
        this.discovery?.revocation_endpoint,
      ].includes(url);
    if (!protocol) return this.http.fetch<T>(url, options);
    const prepare = async (): Promise<HttpOptions> => {
      let body = options.body;
      const headers = { ...options.headers };
      if (this.options.credentials) {
        const authentication = await buildClientAuthentication(
          this.options.credentials,
          this.options.clientId,
          this.options.fapi ? this.discovery!.issuer : this.discovery!.token_endpoint
        );
        Object.assign(headers, authentication.headers);
        const params = new URLSearchParams(
          typeof body === 'string' ? body : body instanceof URLSearchParams ? body : undefined
        );
        for (const [key, value] of Object.entries(authentication.bodyParams))
          params.set(key, value);
        body = params.toString();
      }
      return { ...options, headers, body };
    };
    const tokenRequest =
      url === this.discovery?.token_endpoint ||
      url === this.discovery?.pushed_authorization_request_endpoint;
    const manager = tokenRequest ? this.options.dpop?.() : undefined;
    if (tokenRequest && this.options.dpop && !manager)
      throw new AuthrimError(
        'dpop_key_generation_error',
        'The configured crypto provider does not support DPoP'
      );
    const response = await this.send<T>(
      url,
      options,
      manager ?? undefined,
      undefined,
      true,
      prepare
    );
    if (response.ok && url === this.discovery?.token_endpoint && manager) {
      const data = response.data as Record<string, unknown>;
      if (
        !data ||
        typeof data.access_token !== 'string' ||
        !data.access_token ||
        data.token_type !== 'DPoP'
      )
        throw new AuthrimError('token_binding_failed', 'A DPoP-bound access token was required');
    }
    if (response.ok && url === this.discovery?.token_endpoint && this.options.verifyJwt) {
      const data = response.data as Record<string, unknown>;
      if (!data || typeof data !== 'object')
        throw new AuthrimError('invalid_response', 'Invalid token response');
      if (typeof data.id_token === 'string') {
        const claims = await this.options.verifyJwt(
          data.id_token,
          this.discovery,
          this.discovery.id_token_signing_alg_values_supported
        );
        const now = Math.floor(Date.now() / 1000);
        const audience = [claims.aud].flat();
        if (
          claims.iss !== this.discovery.issuer ||
          !audience.includes(this.options.clientId) ||
          typeof claims.sub !== 'string' ||
          !claims.sub ||
          typeof claims.exp !== 'number' ||
          !Number.isFinite(claims.exp) ||
          claims.exp <= now ||
          typeof claims.iat !== 'number' ||
          !Number.isFinite(claims.iat) ||
          claims.iat > now + 60 ||
          (claims.nbf !== undefined &&
            (typeof claims.nbf !== 'number' ||
              !Number.isFinite(claims.nbf) ||
              claims.nbf > now + 60)) ||
          (claims.azp !== undefined && claims.azp !== this.options.clientId) ||
          (audience.length > 1 && claims.azp !== this.options.clientId)
        )
          throw new AuthrimError('invalid_id_token', 'Invalid signed ID token claims');
      }
    }
    return response;
  }

  async proof<T>(url: string, options: HttpOptions): Promise<HttpResponse<T>> {
    const manager = this.options.dpop?.();
    if (!manager)
      throw new AuthrimError('dpop_key_generation_error', 'A DPoP provider is required');
    return this.send<T>(url, options, manager, undefined, true);
  }

  async resource<T>(
    url: string,
    options: HttpOptions,
    tokens: Pick<TokenSet, 'accessToken' | 'tokenType'>,
    safeToReplay = false
  ): Promise<HttpResponse<T>> {
    const headers: Record<string, string> = { ...options.headers };
    for (const key of Object.keys(headers))
      if (['dpop', 'authorization'].includes(key.toLowerCase())) delete headers[key];
    headers.Authorization = `${tokens.tokenType} ${tokens.accessToken}`;
    const manager = tokens.tokenType === 'DPoP' ? this.options.dpop?.() : undefined;
    if (tokens.tokenType === 'DPoP' && !manager)
      throw new AuthrimError('token_binding_failed', 'DPoP token requires its original key');
    return this.send<T>(
      url,
      { ...options, headers },
      manager ?? undefined,
      tokens.accessToken,
      false,
      undefined,
      safeToReplay
    );
  }

  private async send<T>(
    url: string,
    options: HttpOptions,
    manager?: DPoPManager,
    token?: string,
    protocol = false,
    prepare?: () => Promise<HttpOptions>,
    safeToReplay = false
  ): Promise<HttpResponse<T>> {
    const method = options.method ?? 'GET';
    const send = async () => {
      const request = prepare ? await prepare() : options;
      const headers = { ...request.headers };
      if (manager) {
        await manager.initialize();
        headers.DPoP = await manager.generateProof(method, url, {
          accessTokenHash: token ? await manager.calculateAccessTokenHash(token) : undefined,
          nonceScope: protocol ? 'authorization_server' : 'resource_server',
        });
      }
      return this.http.fetch<T>(url, { ...request, headers, redirect: 'error' });
    };
    let response = await send();
    if (!manager) return response;
    const nonce = responseHeader(response, 'DPoP-Nonce');
    if (nonce)
      manager.handleNonceResponse(
        nonce,
        url,
        protocol ? 'authorization_server' : 'resource_server'
      );
    const data = response.data as Record<string, unknown> | null;
    const challenge =
      data?.error === 'use_dpop_nonce' ||
      responseHeader(response, 'WWW-Authenticate')?.includes('use_dpop_nonce');
    const replayable =
      protocol ||
      safeToReplay ||
      method === 'GET' ||
      Object.keys(options.headers ?? {}).some((key) => key.toLowerCase() === 'idempotency-key');
    if (
      !response.ok &&
      (response.status === 400 || response.status === 401) &&
      challenge &&
      nonce &&
      replayable &&
      !(typeof FormData !== 'undefined' && options.body instanceof FormData)
    ) {
      response = await send();
      const nextNonce = responseHeader(response, 'DPoP-Nonce');
      if (nextNonce)
        manager.handleNonceResponse(
          nextNonce,
          url,
          protocol ? 'authorization_server' : 'resource_server'
        );
    }
    return response;
  }
}
