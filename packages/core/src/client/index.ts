/**
 * Authrim Client
 *
 * Main entry point for the Authrim SDK.
 */

import { ProtocolHttpClient } from '../security/protocol-http.js';
import { JARBuilder } from '../security/jar.js';
import { JARMValidator } from '../security/jarm.js';
import { AuthorizationClient } from '../authorization/client.js';
import { normalizeAuthorizationClaims } from '../authorization/claims.js';
import { decodeJwt } from '../utils/jwt.js';
import type { HttpOptions, HttpResponse } from '../providers/http.js';
import type { JARMResponseClaims } from '../types/jarm.js';
import type { AuthrimClientConfig, ResolvedConfig } from './config.js';
import type { OIDCDiscoveryDocument, UserInfo } from '../types/oidc.js';
import type {
  TokenSet,
  TokenEndpointResponse,
  TokenExchangeRequest,
  TokenExchangeResult,
  NativeSSOTokenExchangeRequest,
} from '../types/token.js';
import type { AuthrimEventName, AuthrimEventHandler } from '../events/types.js';
import type {
  DeviceFlowState,
  DeviceFlowPollResult,
  DeviceFlowStartOptions,
} from '../types/device-flow.js';
import type {
  StepUpActionResponse,
  StepUpCompleteRequest,
  StepUpStartRequest,
} from '../types/step-up.js';
import type { PARResult } from '../types/par.js';
import type { DPoPCryptoProvider } from '../types/dpop.js';
import type { CryptoProvider } from '../providers/crypto.js';
import { resolveConfig } from './config.js';
import { DiscoveryClient, normalizeIssuer } from './discovery.js';
import { EventEmitter } from '../events/emitter.js';
import { PKCEHelper } from '../auth/pkce.js';
import { StateManager } from '../auth/state.js';
import {
  AuthorizationCodeFlow,
  type BuildAuthorizationUrlOptions,
  type AuthorizationUrlResult,
} from '../auth/authorization-code.js';
import { PARClient } from '../auth/par.js';
import { DeviceFlowClient } from '../auth/device-flow.js';
import { StepUpClient } from '../step-up/client.js';
import {
  CustomerProfileClient,
  type CustomerProfileDelegatedWriteOptions,
  type CustomerProfileElevationReadOptions,
  type CustomerProfileUpdateInput,
} from '../product/customer-profile.js';
import { DPoPManager } from '../security/dpop.js';
import { TokenManager } from '../token/manager.js';
import {
  TokenIntrospector,
  type IntrospectionResponse,
  type IntrospectTokenOptions,
} from '../token/introspection.js';
import { TokenRevoker, type RevokeTokenOptions } from '../token/revocation.js';
import { LogoutHandler, type LogoutOptions, type LogoutResult } from '../session/logout.js';
import { TokenApiClient } from '../session/token-api.js';
import { SessionManager } from '../session/manager.js';
import { base64urlEncode } from '../utils/base64url.js';
import { AuthrimError } from '../types/errors.js';
import type { IDiagnosticLogger } from '../debug/diagnostic-logger.js';

/**
 * Hash a value for use in storage keys
 *
 * @param crypto - Crypto provider
 * @param value - Value to hash
 * @param length - Hash length (default: 16 = 96 bits)
 * @returns Base64url-encoded hash
 */
async function hashForKey(
  crypto: AuthrimClientConfig['crypto'],
  value: string,
  length = 16
): Promise<string> {
  const hash = await crypto.sha256(value);
  return base64urlEncode(hash).slice(0, length);
}

/**
 * Authrim Client
 */
export class AuthrimClient {
  /** Resolved configuration */
  private readonly config: ResolvedConfig;
  private readonly protocolHttp: ProtocolHttpClient;
  private readonly resourceTokens = new Map<string, { subjectToken: string; tokens: TokenSet }>();

  /** Event emitter */
  private readonly events: EventEmitter;

  /** Discovery client */
  private readonly discoveryClient: DiscoveryClient;

  /** PKCE helper */
  private readonly pkce: PKCEHelper;

  /** State manager (initialized in initialize()) */
  private stateManager!: StateManager;

  /** Authorization code flow helper */
  private readonly authCodeFlow: AuthorizationCodeFlow;

  /** PAR client */
  private readonly parClient: PARClient;

  /** Device Flow client */
  private readonly deviceFlowClient: DeviceFlowClient;

  /** Canonical Step-Up client */
  private readonly stepUpClient: StepUpClient;

  /** Customer profile product protected resource client */
  private readonly customerProfileClient: CustomerProfileClient;

  /** DPoP manager (lazily initialized) */
  private dpopManager: DPoPManager | null = null;

  /** Token manager (initialized in initialize()) */
  private tokenManager!: TokenManager;

  /** Logout handler (initialized in initialize()) */
  private logoutHandler!: LogoutHandler;

  /** Session manager (initialized in initialize()) */
  private sessionManager!: SessionManager;

  /** Token introspector */
  private tokenIntrospector!: TokenIntrospector;

  /** Token revoker */
  private tokenRevoker!: TokenRevoker;

  /** Issuer hash for storage keys */
  private issuerHash!: string;

  /** Client ID hash for storage keys */
  private clientIdHash!: string;

  /** Normalized issuer URL */
  private readonly normalizedIssuer: string;

  /** Whether the client has been initialized */
  private initialized = false;

  /** Diagnostic logger (optional, for OIDF conformance testing) */
  private diagnosticLogger: IDiagnosticLogger | null = null;

  private getOrCreateDPoPManager(): DPoPManager | null {
    const cryptoWithDPoP = this.config.crypto as DPoPCryptoProvider;
    if (!cryptoWithDPoP.generateDPoPKeyPair) {
      return null;
    }

    if (!this.dpopManager) {
      this.dpopManager = new DPoPManager(
        this.config.crypto as CryptoProvider & DPoPCryptoProvider,
        { algorithm: this.config.dpop.algorithm }
      );
    }

    return this.dpopManager;
  }

  private async clearDPoPLocalState(): Promise<void> {
    if (this.dpopManager) {
      await this.dpopManager.clear();
      return;
    }

    const cryptoWithDPoP = this.config.crypto as DPoPCryptoProvider;
    if (cryptoWithDPoP.clearDPoPKeyPair) {
      await cryptoWithDPoP.clearDPoPKeyPair();
    }
  }

  /**
   * Get the event emitter for subscribing to SDK events
   */
  get eventEmitter(): EventEmitter {
    return this.events;
  }

  /**
   * Create a new Authrim client
   *
   * @internal Use createAuthrimClient() instead
   */
  constructor(config: AuthrimClientConfig) {
    this.config = resolveConfig(config);
    this.normalizedIssuer = normalizeIssuer(config.issuer);

    // Initialize components that don't need hashes
    this.events = new EventEmitter();

    this.discoveryClient = new DiscoveryClient({
      http: this.config.http,
      cacheTtlMs: this.config.discoveryCacheTtlMs,
    });

    this.pkce = new PKCEHelper(this.config.crypto);

    this.protocolHttp = new ProtocolHttpClient(this.config.http, {
      clientId: this.config.clientId,
      credentials: this.config.clientAuthentication,
      fapi: this.config.security !== 'standard',
      verifyJwt: this.config.verifyJwt,
      dpop: this.config.dpop.tokenRequests ? () => this.getOrCreateDPoPManager() : undefined,
    });
    this.authCodeFlow = new AuthorizationCodeFlow(
      this.protocolHttp,
      this.config.clientId,
      this.config.verifyJwt
    );

    this.parClient = new PARClient(this.protocolHttp, this.config.clientId);

    this.deviceFlowClient = new DeviceFlowClient(this.protocolHttp, this.config.clientId);

    const protectedHttp = {
      fetch: <T>(url: string, options?: HttpOptions) =>
        this.requestWithToken<T>(url, options ?? {}),
    };
    this.stepUpClient = new StepUpClient({
      http: protectedHttp,
      issuer: this.normalizedIssuer,
    });

    this.customerProfileClient = new CustomerProfileClient({
      http: protectedHttp,
      issuer: this.normalizedIssuer,
    });
  }

  /**
   * Initialize the client
   *
   * @internal Called by createAuthrimClient()
   */
  async initialize(): Promise<void> {
    if (this.initialized) {
      return;
    }

    // Calculate hashes for storage keys
    const hashLength = this.config.hashOptions.hashLength;
    this.issuerHash = await hashForKey(this.config.crypto, this.normalizedIssuer, hashLength);
    const clientScopeKey = this.config.tenantId
      ? `${this.config.clientId}:${this.config.tenantId}`
      : this.config.clientId;
    this.clientIdHash = await hashForKey(this.config.crypto, clientScopeKey, hashLength);

    // Initialize state manager
    this.stateManager = new StateManager(
      this.config.crypto,
      this.config.transactionStorage,
      this.issuerHash,
      this.clientIdHash,
      this.config.storage
    );

    // Initialize token manager
    this.tokenManager = new TokenManager({
      http: this.protocolHttp,
      storage: this.config.storage,
      clientId: this.config.clientId,
      issuerHash: this.issuerHash,
      clientIdHash: this.clientIdHash,
      refreshSkewSeconds: this.config.refreshSkewSeconds,
      eventEmitter: this.events,
      lifecycle: {
        capture: () => this.stateManager.authenticationGeneration(),
        guard: (generation, operation, rollback) =>
          this.stateManager.guardTokenWrite(generation, operation, rollback, false),
      },
    });

    // Initialize logout handler
    this.logoutHandler = new LogoutHandler({
      storage: this.config.storage,
      http: this.protocolHttp,
      clientId: this.config.clientId,
      issuerHash: this.issuerHash,
      clientIdHash: this.clientIdHash,
      eventEmitter: this.events,
      endpoints: this.config.endpoints,
    });

    // Initialize token introspector
    this.tokenIntrospector = new TokenIntrospector({
      http: this.protocolHttp,
      clientId: this.config.clientId,
    });

    // Initialize token revoker
    this.tokenRevoker = new TokenRevoker({
      http: this.protocolHttp,
      clientId: this.config.clientId,
    });

    // Initialize token API client
    const tokenApiClient = new TokenApiClient({
      http: {
        fetch: async <T>(url: string, options?: HttpOptions) => {
          const discovery = await this.discover();
          const tokens = await this.getResourceTokens(
            discovery.userinfo_endpoint ?? this.normalizedIssuer,
            this.normalizedIssuer
          );
          return this.protocolHttp.resource<T>(url, options ?? {}, tokens);
        },
      },
    });

    // Initialize session manager
    this.sessionManager = new SessionManager({
      tokenManager: this.tokenManager,
      tokenApiClient,
    });

    // Clean up expired states (best-effort)
    await this.stateManager.cleanupExpiredStates();

    this.initialized = true;
  }

  /**
   * Ensure client is initialized
   */
  private ensureInitialized(): void {
    if (!this.initialized) {
      throw new AuthrimError(
        'not_initialized',
        'Client not initialized. Use createAuthrimClient().'
      );
    }
  }

  /**
   * Get OIDC discovery document
   *
   * @returns Discovery document
   */
  async discover(): Promise<OIDCDiscoveryDocument> {
    const discovered = await this.discoveryClient.discover(this.normalizedIssuer);
    const discovery = { ...discovered };
    const endpoints = this.config.endpoints;
    if (endpoints?.authorization) discovery.authorization_endpoint = endpoints.authorization;
    if (endpoints?.token) discovery.token_endpoint = endpoints.token;
    if (endpoints?.userinfo) discovery.userinfo_endpoint = endpoints.userinfo;
    if (endpoints?.revocation) discovery.revocation_endpoint = endpoints.revocation;
    if (this.config.security !== 'standard') {
      if (
        discovery.issuer !== this.config.issuer ||
        !discovery.pushed_authorization_request_endpoint ||
        !discovery.token_endpoint_auth_methods_supported?.includes('private_key_jwt') ||
        !discovery.code_challenge_methods_supported?.includes('S256') ||
        !discovery.dpop_signing_alg_values_supported?.includes(this.config.dpop.algorithm) ||
        discovery.authorization_response_iss_parameter_supported !== true
      ) {
        throw new AuthrimError(
          'configuration_error',
          'Discovery does not satisfy the selected FAPI profile'
        );
      }
      for (const endpoint of [
        discovery.authorization_endpoint,
        discovery.token_endpoint,
        discovery.pushed_authorization_request_endpoint,
        discovery.jwks_uri,
      ]) {
        if (new URL(endpoint).protocol !== 'https:')
          throw new AuthrimError('configuration_error', 'FAPI endpoints must use HTTPS');
      }
    }
    this.protocolHttp.setDiscovery(discovery);

    // Update dependent components
    this.tokenManager.setDiscovery(discovery);
    this.sessionManager.setDiscovery(discovery);

    return discovery;
  }

  // ============================================================
  // Authorization Code Flow
  // ============================================================

  /**
   * Build authorization URL
   *
   * Generates the URL to redirect the user to for authentication.
   * Stores state, nonce, and code_verifier in storage.
   *
   * @param options - Authorization options
   * @returns Authorization URL result
   */
  async buildAuthorizationUrl(
    input: Partial<BuildAuthorizationUrlOptions> = {}
  ): Promise<AuthorizationUrlResult> {
    const { par: _par, ...result } = await this.prepareAuthorization(input);
    return result;
  }

  private async captureAuthentication() {
    const generation = this.tokenManager.authenticationGeneration();
    const sharedGeneration = await this.stateManager.authenticationGeneration();
    return { generation, sharedGeneration };
  }

  private saveAuthentication(
    tokens: TokenSet,
    context: { generation: number; sharedGeneration: string | null }
  ) {
    return this.stateManager.guardTokenWrite(
      context.sharedGeneration,
      () => this.tokenManager.saveTokens(tokens, context.generation),
      () => this.tokenManager.clearTokensIfCurrent(tokens.accessToken)
    );
  }

  private async prepareAuthorization(
    input: Partial<BuildAuthorizationUrlOptions>
  ): Promise<AuthorizationUrlResult & { par?: PARResult }> {
    this.ensureInitialized();
    const context = await this.captureAuthentication();
    const options = this.resolveAuthorizationOptions(input);
    const discovery = await this.discover();
    const usePar =
      this.config.security !== 'standard' ||
      discovery.require_pushed_authorization_requests === true ||
      options.usePar === true;
    const useJar =
      this.config.security === 'fapi2-message-signing' ||
      discovery.require_signed_request_object === true ||
      options.useJar === true;
    if (usePar && !discovery.pushed_authorization_request_endpoint)
      throw new AuthrimError('no_par_endpoint', 'The selected profile requires PAR');
    if (useJar && !this.config.requestObject)
      throw new AuthrimError('configuration_error', 'A requestObject signer is required');
    if (
      this.config.security !== 'standard' &&
      (options.responseType === 'none' || new URL(options.redirectUri).protocol !== 'https:')
    )
      throw new AuthrimError(
        'configuration_error',
        'FAPI requires response_type=code and an HTTPS redirect URI'
      );
    if (useJar) {
      const algorithm = this.config.requestObject!.algorithm ?? 'RS256';
      const allowed = discovery.request_object_signing_alg_values_supported;
      if (
        (allowed && !allowed.includes(algorithm)) ||
        (this.config.security === 'fapi2-message-signing' && !allowed)
      )
        throw new AuthrimError(
          'configuration_error',
          'The request-object algorithm is not supported by discovery'
        );
    }
    const responseMode =
      this.config.security === 'fapi2-message-signing' ||
      (discovery.response_modes_supported?.includes('query.jwt') &&
        !discovery.response_modes_supported.includes('query'))
        ? 'query.jwt'
        : options.responseMode;
    if (
      responseMode === 'query.jwt' &&
      (!this.config.verifyJwt || !discovery.response_modes_supported?.includes('query.jwt'))
    )
      throw new AuthrimError('configuration_error', 'JARM requires a verifier and server support');
    const pkcePair = await this.pkce.generatePKCE();
    const authState = await this.stateManager.generateAuthState({
      redirectUri: options.redirectUri,
      codeVerifier: pkcePair.codeVerifier,
      scope: options.scope!,
      resource: options.resource,
      audience: options.audience,
      maxAge: options.maxAge,
      responseMode,
      ttlSeconds: this.config.stateTtlSeconds,
    });
    const assertCurrent = async () => {
      if (
        context.generation !== this.tokenManager.authenticationGeneration() ||
        context.sharedGeneration !== (await this.stateManager.authenticationGeneration())
      ) {
        await this.stateManager.discardState(authState.state);
        throw new AuthrimError('invalid_state', 'Authorization request was invalidated');
      }
    };
    await assertCurrent();
    let dpopJkt: string | undefined;
    if (this.config.dpop.tokenRequests) {
      const manager = this.getOrCreateDPoPManager();
      if (!manager)
        throw new AuthrimError('dpop_key_generation_error', 'CryptoProvider does not support DPoP');
      await manager.initialize();
      dpopJkt = manager.getThumbprint() ?? undefined;
    }
    const request = useJar
      ? await new JARBuilder(this.config.requestObject!).buildRequestObject({
          clientId: this.config.clientId,
          issuer: discovery.issuer,
          redirectUri: options.redirectUri,
          responseType: options.responseType,
          scope: options.scope!,
          state: authState.state,
          nonce: authState.nonce,
          codeChallenge: pkcePair.codeChallenge,
          codeChallengeMethod: 'S256',
          prompt: options.prompt,
          loginHint: options.loginHint,
          maxAge: options.maxAge,
          acrValues: options.acrValues,
          extraClaims: {
            ...options.extraParams,
            ...(options.resource && { resource: options.resource }),
            ...(options.audience && { audience: options.audience }),
            ...(responseMode && { response_mode: responseMode }),
            ...(dpopJkt && { dpop_jkt: dpopJkt }),
          },
        })
      : undefined;
    let url: string;
    let par: PARResult | undefined;
    if (usePar) {
      const result = await this.parClient.pushAuthorizationRequest(discovery, {
        ...options,
        state: authState.state,
        nonce: authState.nonce,
        codeChallenge: pkcePair.codeChallenge,
        codeChallengeMethod: 'S256',
        request,
        responseMode,
        dpopJkt,
      });
      par = result;
      url = this.parClient.buildAuthorizationUrlWithPar(discovery, result.requestUri);
    } else if (request) {
      const target = new URL(discovery.authorization_endpoint);
      target.searchParams.set('client_id', this.config.clientId);
      target.searchParams.set('request', request);
      url = target.toString();
    } else {
      const result = this.authCodeFlow.buildAuthorizationUrl(discovery, authState, pkcePair, {
        ...options,
        usePar: false,
        useJar: false,
      });
      const target = new URL(result.url);
      if (responseMode) target.searchParams.set('response_mode', responseMode);
      if (dpopJkt) target.searchParams.set('dpop_jkt', dpopJkt);
      url = target.toString();
    }
    await assertCurrent();
    this.events.emit('auth:redirecting', {
      url,
      timestamp: Date.now(),
      source: 'core',
      operationId: authState.operationId,
    });
    return {
      url,
      par,
      ...(options.exposeState && { state: authState.state, nonce: authState.nonce }),
    };
  }

  private resolveAuthorizationOptions(
    input: Partial<BuildAuthorizationUrlOptions>
  ): BuildAuthorizationUrlOptions {
    const redirectUri = input.redirectUri ?? this.config.redirectUri;
    if (!redirectUri) throw new AuthrimError('configuration_error', 'redirectUri is required');
    const reserved = new Set([
      'request',
      'request_uri',
      'response_mode',
      'dpop_jkt',
      'client_id',
      'redirect_uri',
      'response_type',
      'state',
      'nonce',
      'code_challenge',
      'code_challenge_method',
      'scope',
      'resource',
      'audience',
    ]);
    const extraParams = input.extraParams
      ? Object.fromEntries(
          Object.entries(input.extraParams).filter(([key]) => !reserved.has(key.toLowerCase()))
        )
      : undefined;
    return {
      ...input,
      extraParams,
      redirectUri,
      scope: input.scope ?? this.config.scopes.join(' '),
      resource: input.resource ?? this.config.resource,
      audience: input.audience ?? this.config.audience,
    };
  }

  /**
   * Handle authorization callback
   *
   * Processes the callback URL, validates state/nonce, and exchanges
   * the authorization code for tokens.
   *
   * @param callbackUrl - Callback URL or query string
   * @returns Token set
   */
  async handleCallback(
    callbackUrl: string,
    expectedState?: string,
    options?: { operationId?: string }
  ): Promise<TokenSet> {
    this.ensureInitialized();
    const context = await this.captureAuthentication();

    const discovery = await this.discover();
    const params = callbackUrl.includes('?')
      ? new URL(callbackUrl, 'https://callback.invalid').searchParams
      : new URLSearchParams(callbackUrl);
    for (const key of ['code', 'state', 'iss', 'error', 'response'])
      if (params.getAll(key).length > 1)
        throw new AuthrimError('invalid_callback', `Duplicate callback parameter: ${key}`);
    const responseJwt = params.get('response');
    if (expectedState && !responseJwt && params.get('state') !== expectedState)
      throw new AuthrimError('state_mismatch', 'Callback belongs to a different attempt');
    let parsed: { code: string; state: string };
    if (responseJwt) {
      if (!this.config.verifyJwt)
        throw new AuthrimError('configuration_error', 'JARM requires a JWT verifier');
      const claims = await this.config.verifyJwt(
        responseJwt,
        discovery,
        discovery.authorization_signing_alg_values_supported ?? []
      );
      if (expectedState && claims.state !== expectedState)
        throw new AuthrimError('state_mismatch', 'Signed callback belongs to a different attempt');
      try {
        parsed = await new JARMValidator({
          verifyJwt: async () => claims as unknown as JARMResponseClaims,
        }).validateResponse(discovery, responseJwt, {
          expectedState: typeof claims.state === 'string' ? claims.state : '',
          clientId: this.config.clientId,
        });
      } catch (error) {
        if (
          error instanceof AuthrimError &&
          error.code === 'oauth_error' &&
          typeof claims.state === 'string'
        )
          await this.stateManager.validateAndConsumeState(claims.state);
        throw error;
      }
    } else {
      if (this.config.security === 'fapi2-message-signing')
        throw new AuthrimError(
          'jarm_validation_error',
          'A signed authorization response is required'
        );
      if (
        (discovery.authorization_response_iss_parameter_supported ||
          this.config.security !== 'standard') &&
        params.get('iss') !== discovery.issuer
      )
        throw new AuthrimError(
          'invalid_issuer',
          'Authorization response issuer does not match discovery'
        );
      if (params.has('error') && !params.get('state'))
        throw new AuthrimError('missing_state', 'Authorization error did not include state');
      if (params.has('error') && params.get('state'))
        await this.stateManager.validateAndConsumeState(params.get('state')!);
      parsed = this.authCodeFlow.parseCallback(callbackUrl);
    }
    const { code, state } = parsed;
    if (expectedState && state !== expectedState)
      throw new AuthrimError(
        'state_mismatch',
        'Callback belongs to a different authorization attempt'
      );

    // Validate and consume state (always deletes) - do this first to get operationId
    const authState = await this.stateManager.validateAndConsumeState(state);
    if (authState.responseMode === 'query.jwt' && !responseJwt)
      throw new AuthrimError(
        'jarm_validation_error',
        'Signed response required for this transaction'
      );
    const operationId = options?.operationId ?? authState.operationId;

    // Emit callback received event with operationId
    this.events.emit('auth:callback', {
      code,
      state,
      timestamp: Date.now(),
      source: 'core',
      operationId,
    });

    // Emit callback processing event
    this.events.emit('auth:callback:processing', {
      state,
      timestamp: Date.now(),
      source: 'core',
      operationId,
    });

    try {
      // Get discovery

      // Exchange code for tokens
      const tokens = await this.authCodeFlow.exchangeCode(discovery, {
        code,
        state,
        redirectUri: authState.redirectUri,
        codeVerifier: authState.codeVerifier,
        nonce: authState.nonce,
        scope: authState.scope,
        resource: authState.resource,
        audience: authState.audience,
        maxAge: authState.maxAge,
      });

      // Save tokens
      await this.saveAuthentication(tokens, context);

      // Emit callback complete event
      this.events.emit('auth:callback:complete', {
        success: true,
        timestamp: Date.now(),
        source: 'core',
        operationId,
      });

      return tokens;
    } catch (error) {
      // Emit callback complete event with failure
      this.events.emit('auth:callback:complete', {
        success: false,
        timestamp: Date.now(),
        source: 'core',
        operationId,
      });
      throw error;
    }
  }

  // ============================================================
  // PAR API (Pushed Authorization Request - RFC 9126)
  // ============================================================

  /**
   * PAR API accessor
   *
   * Provides access to Pushed Authorization Request functionality.
   * PAR allows pushing authorization request parameters to a dedicated endpoint,
   * receiving a request_uri to use in the authorization URL.
   */
  get par() {
    return {
      /**
       * Push authorization request and get request_uri
       *
       * @param options - Authorization options
       * @returns PAR result with request_uri and expiration
       */
      push: async (input: Partial<BuildAuthorizationUrlOptions> = {}): Promise<PARResult> => {
        const result = await this.prepareAuthorization({ ...input, usePar: true });
        return result.par!;
      },

      /**
       * Build authorization URL using request_uri from PAR
       *
       * @param requestUri - Request URI from PAR response
       * @returns Authorization URL
       */
      buildAuthorizationUrl: async (requestUri: string): Promise<string> => {
        const discovery = await this.discover();
        return this.parClient.buildAuthorizationUrlWithPar(discovery, requestUri);
      },

      /**
       * Check if PAR is available
       *
       * @returns True if PAR endpoint is available
       */
      isAvailable: async (): Promise<boolean> => {
        const discovery = await this.discover();
        return !!discovery.pushed_authorization_request_endpoint;
      },

      /**
       * Check if PAR is required by the server
       *
       * @returns True if server requires PAR
       */
      isRequired: async (): Promise<boolean> => {
        const discovery = await this.discover();
        return discovery.require_pushed_authorization_requests === true;
      },
    };
  }

  // ============================================================
  // Device Flow API (RFC 8628)
  // ============================================================

  /**
   * Device Flow API accessor
   *
   * Provides access to Device Authorization Grant functionality.
   * Used for devices with limited input capabilities (TVs, CLIs, IoT).
   */
  get deviceFlow() {
    return {
      /**
       * Start device authorization
       *
       * @param options - Start options (scope, etc.)
       * @returns Device flow state with codes and URIs
       */
      start: async (options?: DeviceFlowStartOptions): Promise<DeviceFlowState> => {
        this.ensureInitialized();
        const discovery = await this.discover();
        return this.deviceFlowClient.startDeviceAuthorization(discovery, options);
      },

      /**
       * Poll once for token
       *
       * @param state - Device flow state
       * @returns Poll result
       */
      pollOnce: async (state: DeviceFlowState): Promise<DeviceFlowPollResult> => {
        const discovery = await this.discover();
        return this.deviceFlowClient.pollOnce(discovery, state);
      },

      /**
       * Poll until complete or expired
       *
       * @param state - Device flow state
       * @param options - Polling options (signal for abort)
       * @returns Token set on success
       */
      pollUntilComplete: async (
        state: DeviceFlowState,
        options?: { signal?: AbortSignal }
      ): Promise<TokenSet> => {
        const context = await this.captureAuthentication();
        const discovery = await this.discover();
        const tokens = await this.deviceFlowClient.pollUntilComplete(discovery, state, options);

        // Save tokens
        await this.saveAuthentication(tokens, context);

        return tokens;
      },

      /**
       * Check if Device Flow is available
       *
       * @returns True if device authorization endpoint is available
       */
      isAvailable: async (): Promise<boolean> => {
        const discovery = await this.discover();
        return !!discovery.device_authorization_endpoint;
      },
    };
  }

  // ============================================================
  // Step-Up API
  // ============================================================

  /**
   * Canonical Step-Up API accessor.
   *
   * Defaults: token TTL 5 minutes, action TTL 10 minutes, receipt TTL 5 minutes,
   * 5 attempts, 60 second resend cooldown, 3 max resends. Tenant policy may override.
   */
  get stepUp() {
    this.ensureInitialized();
    return {
      start: (request: StepUpStartRequest): Promise<StepUpActionResponse> =>
        this.stepUpClient.start(request),
      getAction: (actionId: string): Promise<StepUpActionResponse> =>
        this.stepUpClient.getAction(actionId),
      complete: <Input = unknown>(
        actionId: string,
        request: StepUpCompleteRequest<Input>,
        options?: Parameters<StepUpClient['complete']>[2]
      ): Promise<StepUpActionResponse> => this.stepUpClient.complete(actionId, request, options),
      resend: (
        actionId: string,
        options?: Parameters<StepUpClient['resend']>[1]
      ): Promise<StepUpActionResponse> => this.stepUpClient.resend(actionId, options),
      cancel: (actionId: string): Promise<StepUpActionResponse> =>
        this.stepUpClient.cancel(actionId),
    };
  }

  // ============================================================
  // Product Protected Resources
  // ============================================================

  /**
   * Customer profile product protected resource API.
   *
   * `getWithElevationGrant` is product-specific downstream elevation grant read access.
   * `updateDelegated` is the standard delegated write path and requires a Step-Up receipt.
   */
  get customerProfiles() {
    this.ensureInitialized();
    return {
      getWithElevationGrant: (
        subjectUserId: string,
        options: CustomerProfileElevationReadOptions
      ) => this.customerProfileClient.getWithElevationGrant(subjectUserId, options),
      updateDelegated: (
        subjectUserId: string,
        input: CustomerProfileUpdateInput,
        options: CustomerProfileDelegatedWriteOptions
      ) => this.customerProfileClient.updateDelegated(subjectUserId, input, options),
    };
  }

  // ============================================================
  // DPoP API (RFC 9449)
  // ============================================================

  /**
   * DPoP API accessor
   *
   * Provides access to DPoP (Demonstrating Proof of Possession) functionality.
   * DPoP binds access tokens to a cryptographic key held by the client,
   * preventing token theft and replay attacks.
   *
   * NOTE: The CryptoProvider must implement DPoPCryptoProvider interface
   * for DPoP to be available.
   *
   * @returns DPoP API accessor, or undefined if not supported
   */
  get dpop() {
    const manager = this.getOrCreateDPoPManager();
    if (!manager) {
      return undefined;
    }

    return {
      /**
       * Initialize DPoP (generates or retrieves key pair)
       */
      initialize: () => manager.initialize(),

      /**
       * Check if DPoP is initialized
       */
      isInitialized: () => manager.isInitialized(),

      /**
       * Generate a DPoP proof for a request
       *
       * @param method - HTTP method (GET, POST, etc.)
       * @param uri - Full request URI
       * @param options - Additional options (access token hash, nonce)
       * @returns Signed DPoP proof JWT
       */
      generateProof: (
        method: string,
        uri: string,
        options?: {
          accessTokenHash?: string;
          nonce?: string;
          nonceScope?: 'authorization_server' | 'resource_server';
        }
      ) => manager.generateProof(method, uri, options),

      /**
       * Handle DPoP-Nonce response from server
       *
       * @param nonce - Server-provided nonce
       */
      handleNonceResponse: (
        nonce: string,
        uri?: string,
        scope?: 'authorization_server' | 'resource_server'
      ) => manager.handleNonceResponse(nonce, uri, scope),

      /**
       * Calculate access token hash for ath claim
       *
       * @param accessToken - Access token to hash
       * @returns Base64url-encoded SHA-256 hash
       */
      calculateAccessTokenHash: (accessToken: string) =>
        manager.calculateAccessTokenHash(accessToken),

      /**
       * Get the public key JWK
       */
      getPublicKeyJwk: () => manager.getPublicKeyJwk(),

      /**
       * Get the JWK thumbprint
       */
      getThumbprint: () => manager.getThumbprint(),

      /**
       * Clear DPoP key pair (call on logout)
       */
      clear: () => manager.clear(),

      /**
       * Check if DPoP is supported by the server
       *
       * @returns True if server advertises DPoP support
       */
      isServerSupported: async (): Promise<boolean> => {
        const discovery = await this.discover();
        return (
          Array.isArray(discovery.dpop_signing_alg_values_supported) &&
          discovery.dpop_signing_alg_values_supported.length > 0
        );
      },
    };
  }

  // ============================================================
  // Token API
  // ============================================================

  /**
   * Token API accessor
   */
  get token() {
    this.ensureInitialized();
    return {
      /**
       * Get access token (refreshes if needed)
       */
      getAccessToken: async () => {
        await this.discover();
        return this.tokenManager.getAccessToken();
      },
      /** @internal Platform auth exchanges capture before sending a token-producing request. */
      captureAuthentication: () => this.captureAuthentication(),
      setTokens: (
        tokens: TokenSet,
        context?: { generation: number; sharedGeneration: string | null }
      ) => {
        if (this.config.dpop.tokenRequests && tokens.tokenType !== 'DPoP')
          throw new AuthrimError('token_binding_failed', 'DPoP-bound token required');
        return context
          ? this.saveAuthentication(tokens, context)
          : this.tokenManager.saveTokens(tokens);
      },
      /** @internal Shared token endpoint for platform Direct Auth adapters. */
      request: async (
        parameters: URLSearchParams
      ): Promise<HttpResponse<TokenEndpointResponse>> => {
        const discovery = await this.discover();
        return this.protocolHttp.fetch<TokenEndpointResponse>(discovery.token_endpoint, {
          method: 'POST',
          headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
          body: parameters.toString(),
        });
      },
      /** @internal Prevent pending callbacks from installing credentials during logout. */
      invalidatePending: () => {
        this.tokenManager.invalidatePendingAuthentication();
        return this.stateManager.clearAllStates();
      },
      clear: () => {
        this.resourceTokens.clear();
        return this.tokenManager.clearTokens();
      },
      /** @internal Atomic invalidation for an API response tied to one access token. */
      clearIfCurrent: async (accessToken: string) => {
        const cleared = await this.tokenManager.clearTokensIfCurrent(accessToken);
        if (cleared) this.resourceTokens.clear();
        return cleared;
      },
      refresh: async () => {
        await this.discover();
        return this.tokenManager.refresh();
      },

      /**
       * Get current tokens
       */
      getTokens: () => this.tokenManager.getTokens(),

      /**
       * Get ID token
       */
      getIdToken: () => this.tokenManager.getIdToken(),

      /**
       * Check if authenticated
       */
      isAuthenticated: () => this.tokenManager.isAuthenticated(),

      /**
       * Exchange token (RFC 8693)
       *
       * Exchanges a token for a new token with different audience, scope,
       * or delegation. Useful for:
       * - Cross-service token acquisition
       * - Delegation (actor token)
       * - Scope reduction
       *
       * @param request - Token exchange request parameters
       * @returns Token exchange result
       */
      exchange: async (request: TokenExchangeRequest): Promise<TokenExchangeResult> => {
        // Ensure discovery is loaded
        await this.discover();
        return this.tokenManager.exchangeToken(request);
      },

      /**
       * Exchange an ID Token + device_secret using the Native SSO token exchange profile.
       *
       * Requires channel=native and a DPoP proof.
       */
      exchangeNativeSSO: async (
        request: NativeSSOTokenExchangeRequest
      ): Promise<TokenExchangeResult> => {
        await this.discover();
        return this.tokenManager.exchangeNativeSSOToken(request);
      },

      /**
       * Introspect a token (RFC 7662)
       *
       * Validates a token server-side and returns its metadata.
       * Useful for resource servers to validate access tokens.
       *
       * @param options - Introspection options (token and optional type hint)
       * @returns Introspection response with token metadata
       * @throws AuthrimError if introspection endpoint not available or request fails
       */
      introspect: async (options: IntrospectTokenOptions): Promise<IntrospectionResponse> => {
        const discovery = await this.discover();
        return this.tokenIntrospector.introspect(discovery, options);
      },

      /**
       * Revoke a token (RFC 7009)
       *
       * Explicitly invalidates a token at the authorization server.
       * Use this when you want to ensure a token can no longer be used.
       *
       * @param options - Revocation options (token and optional type hint)
       * @throws AuthrimError if revocation endpoint not available or request fails
       */
      revoke: async (options: RevokeTokenOptions): Promise<void> => {
        const discovery = await this.discover();
        return this.tokenRevoker.revoke(discovery, options);
      },
    };
  }

  // ============================================================
  // Session API
  // ============================================================

  /**
   * Session API accessor
   */
  get session() {
    this.ensureInitialized();
    return {
      /**
       * Check if authenticated locally
       */
      isAuthenticated: () => this.sessionManager.isAuthenticated(),

      /**
       * Check session with authorization server
       */
      check: async () => {
        await this.discover();
        return this.sessionManager.checkSession();
      },
    };
  }

  /**
   * Check if user is authenticated
   *
   * @returns True if tokens exist
   */
  async isAuthenticated(): Promise<boolean> {
    this.ensureInitialized();
    return this.tokenManager.isAuthenticated();
  }

  /**
   * Get user information
   *
   * @returns User info
   */
  async getUser(): Promise<UserInfo> {
    this.ensureInitialized();
    await this.discover();
    return this.sessionManager.getUser();
  }

  /** @internal Shared protected transport, preserving explicit delegated/elevation tokens. */
  async requestWithToken<T>(url: string, options: HttpOptions): Promise<HttpResponse<T>> {
    this.assertRequestOrigin(url);
    const authorization = Object.entries(options.headers ?? {}).find(
      ([key]) => key.toLowerCase() === 'authorization'
    )?.[1];
    const token = authorization?.replace(/^(Bearer|DPoP)\s+/i, '');
    if (token) {
      const current = await this.tokenManager.getTokens();
      let tokenType: 'Bearer' | 'DPoP' = this.config.dpop.tokenRequests ? 'DPoP' : 'Bearer';
      if (current?.accessToken === token) tokenType = current.tokenType;
      else {
        try {
          if (decodeJwt(token).payload.cnf) tokenType = 'DPoP';
        } catch {
          /* Opaque tokens use the configured transport. */
        }
      }
      return this.protocolHttp.resource<T>(url, options, { accessToken: token, tokenType });
    }
    if (await this.tokenManager.getTokens()) return this.request<T>(url, options);
    return this.config.http.fetch<T>(url, options);
  }

  /** @internal Browser handoff uses proof of possession without an access token. */
  async requestHandoff<T>(url: string, options: HttpOptions): Promise<HttpResponse<T>> {
    const target = new URL(url);
    const expected = new URL(`${this.normalizedIssuer}/handoff/verify`);
    if (
      target.origin !== expected.origin ||
      target.pathname !== expected.pathname ||
      options.method !== 'POST'
    )
      throw new AuthrimError('origin_not_allowed', 'Invalid handoff endpoint');
    // Handoff requires possession even when token-endpoint DPoP is disabled (cookie mode).
    return new ProtocolHttpClient(this.config.http, {
      clientId: this.config.clientId,
      fapi: false,
      dpop: () => this.getOrCreateDPoPManager(),
    }).proof<T>(url, options);
  }

  /** Authenticated requests are limited to the issuer and configured API origins. */
  async request<T>(url: string, options: HttpOptions = {}): Promise<HttpResponse<T>> {
    await this.discover();
    this.assertRequestOrigin(url);
    const tokens = await this.getRequestTokens(url);
    return this.protocolHttp.resource<T>(url, options, tokens);
  }

  /** @internal Select a configured API token for native platform fetch implementations. */
  async getRequestTokens(url: string): Promise<TokenSet> {
    this.assertRequestOrigin(url);
    const resources = this.config.resource ? [this.config.resource].flat() : [];
    const resource = resources.find((value) => {
      try {
        return new URL(value).origin === new URL(url).origin;
      } catch {
        return false;
      }
    });
    return this.getResourceTokens(resource);
  }

  private async getResourceTokens(
    resource?: string,
    alternateAudience?: string
  ): Promise<TokenSet> {
    await this.discover();
    await this.tokenManager.getAccessToken();
    const current = await this.tokenManager.getTokens();
    if (!current) throw new AuthrimError('no_tokens', 'No authenticated session');
    if (!resource) return current;
    let audience: unknown;
    try {
      audience = decodeJwt(current.accessToken).payload.aud;
    } catch {
      return current;
    }
    if (
      [audience]
        .flat()
        .some((value) => value === resource || (alternateAudience && value === alternateAudience))
    )
      return current;
    const cached = this.resourceTokens.get(resource);
    if (
      cached?.subjectToken === current.accessToken &&
      cached.tokens.expiresAt > Date.now() / 1000 + this.config.refreshSkewSeconds
    )
      return cached.tokens;
    const context = await this.captureAuthentication();
    const result = await this.tokenManager.exchangeToken({
      subjectToken: current.accessToken,
      resource,
    });
    if (context.generation !== this.tokenManager.authenticationGeneration())
      throw new AuthrimError('invalid_state', 'Resource exchange was invalidated by logout');
    await this.stateManager.assertAuthenticationCurrent(context.sharedGeneration);
    this.resourceTokens.set(resource, { subjectToken: current.accessToken, tokens: result.tokens });
    return result.tokens;
  }

  private assertRequestOrigin(url: string): void {
    const resources = this.config.resource ? [this.config.resource].flat() : [];
    const origins = [this.config.issuer, ...resources, ...this.config.allowedOrigins].flatMap(
      (value) => {
        try {
          const parsed = new URL(value);
          return ['http:', 'https:'].includes(parsed.protocol) ? [parsed.origin] : [];
        } catch {
          return [];
        }
      }
    );
    if (!origins.includes(new URL(url).origin))
      throw new AuthrimError(
        'origin_not_allowed',
        'Configure the API resource or allowedOrigins before sending credentials'
      );
  }

  get authorization() {
    const http = {
      fetch: async <T>(url: string, options?: HttpOptions) => {
        const tokens = await this.getResourceTokens(this.config.checkResource);
        // Check is a read-only operation even though its wire method is POST.
        return this.protocolHttp.resource<T>(url, options ?? {}, tokens, true);
      },
    };
    const client = new AuthorizationClient(http, `${this.normalizedIssuer}/api/check`);
    return {
      get: async () => {
        const tokens = await this.tokenManager.getTokens();
        if (!tokens) return null;
        try {
          return normalizeAuthorizationClaims(
            decodeJwt(tokens.accessToken).payload,
            'access_token'
          );
        } catch (error) {
          if (error instanceof AuthrimError) throw error;
          return null;
        }
      },
      check: client.check.bind(client),
      checkBatch: client.checkBatch.bind(client),
    };
  }

  // ============================================================
  // Logout
  // ============================================================

  /**
   * Log out the user
   *
   * Clears local tokens and optionally redirects to IdP for logout.
   *
   * @param options - Logout options
   * @returns Logout result
   */
  async logout(options?: LogoutOptions): Promise<LogoutResult> {
    this.ensureInitialized();
    this.tokenManager.invalidatePendingAuthentication();
    try {
      await this.stateManager.clearAllStates();
      let discovery: OIDCDiscoveryDocument | null = null;
      try {
        discovery = await this.discover();
      } catch {
        /* Local logout still applies. */
      }
      return await this.logoutHandler.logout(discovery, options);
    } finally {
      try {
        await this.tokenManager.clearTokens();
      } finally {
        this.resourceTokens.clear();
        await this.clearDPoPLocalState();
      }
    }
  }

  // ============================================================
  // Diagnostic Logging
  // ============================================================

  /**
   * Set diagnostic logger for OIDF conformance testing
   *
   * When a diagnostic logger is set, the SDK will log token validation steps,
   * authentication decisions, and other diagnostic information.
   *
   * @param logger - Diagnostic logger instance (or null to disable)
   */
  setDiagnosticLogger(logger: IDiagnosticLogger | null): void {
    this.diagnosticLogger = logger;

    // Set diagnostic logger on authorization code flow
    this.authCodeFlow.setDiagnosticLogger(logger);
  }

  /**
   * Get diagnostic session ID (if diagnostic logging is enabled)
   *
   * This ID should be sent to the server via X-Diagnostic-Session-Id header
   * to correlate SDK logs with server logs.
   *
   * @returns Diagnostic session ID or null if diagnostic logging is disabled
   */
  getDiagnosticSessionId(): string | null {
    return this.diagnosticLogger?.getDiagnosticSessionId() ?? null;
  }

  // ============================================================
  // Events
  // ============================================================

  /**
   * Subscribe to an event
   *
   * @param event - Event name
   * @param handler - Event handler
   * @returns Unsubscribe function
   */
  on<T extends AuthrimEventName>(event: T, handler: AuthrimEventHandler<T>): () => void {
    return this.events.on(event, handler);
  }

  /**
   * Subscribe to an event (one-time)
   *
   * @param event - Event name
   * @param handler - Event handler
   * @returns Unsubscribe function
   */
  once<T extends AuthrimEventName>(event: T, handler: AuthrimEventHandler<T>): () => void {
    return this.events.once(event, handler);
  }

  /**
   * Unsubscribe from an event
   *
   * @param event - Event name
   * @param handler - Event handler
   */
  off<T extends AuthrimEventName>(event: T, handler: AuthrimEventHandler<T>): void {
    this.events.off(event, handler);
  }
}

/**
 * Create an Authrim client
 *
 * This is the main entry point for creating a client.
 * The client is fully initialized when returned.
 *
 * @param config - Client configuration
 * @returns Initialized Authrim client
 */
export async function createAuthrimClient(config: AuthrimClientConfig): Promise<AuthrimClient> {
  const client = new AuthrimClient(config);
  await client.initialize();
  return client;
}
