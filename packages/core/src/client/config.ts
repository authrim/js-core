/**
 * Client Configuration
 */

import type { HttpClient } from '../providers/http.js';
import type { CryptoProvider } from '../providers/crypto.js';
import type { AuthrimStorage } from '../providers/storage.js';
import type { DPoPAlgorithm } from '../types/dpop.js';
import type { ClientCredentials } from '../types/client-auth.js';
import type { JARBuilderConfig } from '../types/jar.js';
import type { OIDCDiscoveryDocument } from '../types/oidc.js';
import { AuthrimError } from '../types/errors.js';

export type SecurityProfile = 'standard' | 'fapi2' | 'fapi2-message-signing';
export type JwtVerifier = (
  jwt: string,
  discovery: OIDCDiscoveryDocument,
  algorithms: readonly string[]
) => Promise<Record<string, unknown>>;

/**
 * Endpoint overrides
 */
export interface EndpointOverrides {
  /** Authorization endpoint */
  authorization?: string;
  /** Token endpoint */
  token?: string;
  /** UserInfo endpoint */
  userinfo?: string;
  /** Revocation endpoint */
  revocation?: string;
  /** End session endpoint (null to disable) */
  endSession?: string | null;
}

/**
 * Hash options for storage key generation
 */
export interface HashOptions {
  /**
   * Hash length for storage keys
   *
   * Default: 16 characters (96 bits)
   * Alternative: 22 characters (132 bits) for lower collision risk
   */
  hashLength?: number;
}

/**
 * DPoP options.
 */
export interface DPoPOptions {
  /**
   * Attach DPoP proofs to token endpoint requests such as authorization-code
   * exchange. Browser public clients in strict mode should enable this.
   */
  tokenRequests?: boolean;
  /** DPoP signing algorithm. Browser Phase 1 default is ES256. */
  algorithm?: DPoPAlgorithm;
}

/**
 * Authrim Client Configuration
 */
export interface AuthrimClientConfig {
  /** Security requirements applied as a unit. Browser public clients use standard. */
  security?: SecurityProfile;
  clientAuthentication?: ClientCredentials;
  /** Required for signed ID tokens/JARM in FAPI mode; provided by platform SDKs. */
  verifyJwt?: JwtVerifier;
  requestObject?: JARBuilderConfig;
  /** Short-lived authorization transactions, separate from token storage. */
  transactionStorage?: AuthrimStorage;
  resource?: string | string[];
  audience?: string;
  /** Additional trusted API origins for authenticated requests. */
  allowedOrigins?: string[];
  /** Resource/audience of the self Check API. Defaults to the issuer. */
  checkResource?: string;

  /**
   * OpenID Connect issuer URL
   *
   * This is used to fetch the discovery document and validate tokens.
   * Trailing slashes are automatically normalized.
   */
  issuer: string;

  /**
   * OAuth 2.0 client ID
   */
  clientId: string;

  /**
   * Optional tenant identifier used to isolate storage keys on multi-tenant origins.
   */
  tenantId?: string;

  /**
   * HTTP client implementation
   *
   * Required for @authrim/core.
   * @authrim/web provides a default browser implementation.
   */
  http: HttpClient;

  /**
   * Crypto provider implementation
   *
   * Required for @authrim/core.
   * @authrim/web provides a default browser implementation.
   */
  crypto: CryptoProvider;

  /**
   * Storage provider implementation
   *
   * Required for @authrim/core.
   * @authrim/web provides localStorage/sessionStorage implementations.
   */
  storage: AuthrimStorage;

  /**
   * Default redirect URI for authorization requests
   */
  redirectUri?: string;

  /**
   * Default scopes to request
   *
   * Default: ['openid', 'profile']
   */
  scopes?: string[];

  /**
   * Manual endpoint overrides
   *
   * Use these to override discovery document endpoints.
   * Set endSession to null to disable logout redirect.
   */
  endpoints?: EndpointOverrides;

  /**
   * Enable Flow Engine (server-driven UI)
   *
   * Default: false
   * Set to true to enable server-driven UI flows.
   * Note: Both SDK and server must have Flow Engine enabled for it to work.
   */
  flowEngine?: boolean;

  /**
   * Discovery cache TTL in milliseconds
   *
   * Default: 3600000 (1 hour)
   */
  discoveryCacheTtlMs?: number;

  /**
   * Token refresh skew in seconds
   *
   * Refresh tokens this many seconds before expiration.
   * Default: 30
   */
  refreshSkewSeconds?: number;

  /**
   * State/nonce TTL in seconds
   *
   * Default: 600 (10 minutes)
   */
  stateTtlSeconds?: number;

  /**
   * Hash options for storage key generation
   */
  hashOptions?: HashOptions;

  /**
   * DPoP configuration.
   *
   * Default: disabled for platform-neutral core clients. Browser SDKs enable
   * token request DPoP for strict browser-held token paths.
   */
  dpop?: DPoPOptions;
}

/**
 * Resolved configuration with defaults applied
 */
export interface ResolvedConfig extends Required<
  Omit<
    AuthrimClientConfig,
    | 'endpoints'
    | 'redirectUri'
    | 'hashOptions'
    | 'dpop'
    | 'clientAuthentication'
    | 'verifyJwt'
    | 'requestObject'
    | 'resource'
    | 'audience'
    | 'tenantId'
  >
> {
  tenantId?: string;
  clientAuthentication?: ClientCredentials;
  verifyJwt?: JwtVerifier;
  requestObject?: JARBuilderConfig;
  resource?: string | string[];
  audience?: string;
  endpoints?: EndpointOverrides;
  redirectUri?: string;
  hashOptions: Required<HashOptions>;
  dpop: Required<DPoPOptions>;
}

/**
 * Apply defaults to configuration
 */
export function resolveConfig(config: AuthrimClientConfig): ResolvedConfig {
  const security = config.security ?? 'standard';
  if (!['standard', 'fapi2', 'fapi2-message-signing'].includes(security))
    throw new AuthrimError('configuration_error', 'Unknown security profile');
  if (
    security !== 'standard' &&
    (config.clientAuthentication?.method !== 'private_key_jwt' ||
      !config.verifyJwt ||
      config.dpop?.tokenRequests === false ||
      config.endpoints)
  ) {
    throw new AuthrimError(
      'configuration_error',
      'FAPI requires private_key_jwt, a JWT verifier, DPoP and discovery endpoints'
    );
  }
  if (
    security === 'fapi2-message-signing' &&
    (!config.requestObject ||
      !['PS256', 'ES256', 'EdDSA'].includes(config.requestObject.algorithm ?? 'RS256'))
  )
    throw new AuthrimError(
      'configuration_error',
      'Message Signing requires a requestObject signer'
    );
  if (security !== 'standard' && new URL(config.issuer).protocol !== 'https:')
    throw new AuthrimError('configuration_error', 'FAPI requires HTTPS');
  return {
    ...config,
    security,
    transactionStorage: config.transactionStorage ?? config.storage,
    allowedOrigins: config.allowedOrigins ?? [],
    checkResource: config.checkResource ?? config.issuer.replace(/\/+$/, ''),
    scopes: config.scopes ?? ['openid', 'profile'],
    flowEngine: config.flowEngine ?? false,
    discoveryCacheTtlMs: config.discoveryCacheTtlMs ?? 3600 * 1000,
    refreshSkewSeconds: config.refreshSkewSeconds ?? 30,
    stateTtlSeconds: config.stateTtlSeconds ?? 600,
    hashOptions: {
      hashLength: config.hashOptions?.hashLength ?? 16,
    },
    dpop: {
      tokenRequests: config.dpop?.tokenRequests ?? security !== 'standard',
      algorithm: config.dpop?.algorithm ?? 'ES256',
    },
  };
}
