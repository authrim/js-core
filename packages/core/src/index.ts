/**
 * @authrim/core
 *
 * Platform-agnostic core library for Authrim authentication.
 */

// Main client
export { AuthrimClient, createAuthrimClient } from './client/index.js';

// Configuration
export {
  type AuthrimClientConfig,
  type ResolvedConfig,
  type EndpointOverrides,
  type HashOptions,
  resolveConfig,
} from './client/config.js';

// Discovery
export { DiscoveryClient, normalizeIssuer } from './client/discovery.js';
export {
  TenantDiscoveryClient,
  buildDiscoveryRequest,
  type DiscoveredTenant,
  type TenantDiscoveryClientOptions,
  type TenantDiscoveryInput,
  type TenantDiscoveryMode,
  type TenantDiscoveryResult,
} from './client/tenant-discovery.js';

// Provider interfaces
export {
  type HttpClient,
  type HttpOptions,
  type HttpResponse,
  type OAuthErrorResponse,
} from './providers/http.js';
export { type CryptoProvider } from './providers/crypto.js';
export { type AuthrimStorage } from './providers/storage.js';

// Auth
export { PKCEHelper, type PKCEPair, type CodeChallengeMethod } from './auth/pkce.js';
export {
  StateManager,
  STORAGE_KEYS,
  type AuthState,
  type GenerateAuthStateOptions,
} from './auth/state.js';
export {
  AuthorizationCodeFlow,
  type BuildAuthorizationUrlOptions,
  type AuthorizationUrlResult,
  type AuthorizationContext,
  type ExchangeCodeOptions,
} from './auth/authorization-code.js';
export {
  SilentAuthHandler,
  type SilentAuthOptions,
  type SilentAuthUrlResult,
  type SilentAuthResult,
} from './auth/silent-auth.js';
export { PARClient } from './auth/par.js';
export type { PARRequest, PARResponse, PARResult, PARClientOptions } from './types/par.js';

// Client Authentication
export { buildClientAuthentication, type ClientAuthResult } from './auth/client-auth.js';
export {
  ClientCredentialsClient,
  type ClientCredentialsClientOptions,
  type ClientCredentialsTokenOptions,
} from './auth/client-credentials.js';
export type {
  ClientAuthMethod,
  ClientSecretCredentials,
  PrivateKeyJwtCredentials,
  NoClientCredentials,
  ClientCredentials,
  ClientAssertionClaims,
} from './types/client-auth.js';

// Device Flow
export { DeviceFlowClient } from './auth/device-flow.js';
export { StepUpClient } from './step-up/index.js';
export {
  DeviceInventoryClient,
  type DeviceInventoryClientOptions,
  type DeviceInventoryFailureBody,
  type DeviceInventoryItem,
  type DeviceInventoryRequestOptions,
  type DeviceUnlinkResult,
  type ListDevicesOptions,
  type ListDevicesResponse,
  type RenameDeviceOptions,
  type RenameDeviceResponse,
  type UnlinkDeviceOptions,
  type UnlinkDeviceResponse,
} from './devices/index.js';
export type {
  DeviceAuthorizationResponse,
  DeviceFlowState,
  DeviceFlowPollResult,
  DeviceFlowPendingResult,
  DeviceFlowCompletedResult,
  DeviceFlowSlowDownResult,
  DeviceFlowExpiredResult,
  DeviceFlowAccessDeniedResult,
  DeviceFlowStartOptions,
} from './types/device-flow.js';

// Security (DPoP, JAR, JARM)
export { DPoPManager } from './security/dpop.js';
export type {
  JWK,
  DPoPKeyPair,
  DPoPAlgorithm,
  DPoPProofHeader,
  DPoPProofClaims,
  DPoPProofOptions,
  DPoPManagerConfig,
  DPoPCryptoProvider,
  DPoPClientMetadata,
  DPoPKeyStorageFallbackPolicy,
} from './types/dpop.js';
export { JARBuilder, isJarRequired } from './security/jar.js';
export type { JARRequestObjectClaims, JARBuilderConfig, JARRequestOptions } from './types/jar.js';
export { JARMValidator } from './security/jarm.js';
export type {
  JARMResponseClaims,
  JARMValidationOptions,
  JARMValidationResult,
  JARMValidatorConfig,
} from './types/jarm.js';

// Session Management Types (implementation in web SDK)
export type {
  SessionState,
  CheckSessionMessage,
  CheckSessionResponse,
  SessionManagementConfig,
  SessionChangeEvent,
  FrontChannelLogoutParams,
  FrontChannelLogoutUrlOptions,
  LogoutTokenClaims,
} from './types/session-management.js';

// Token
export { TokenManager, type TokenManagerOptions } from './token/manager.js';
export { AutoRefreshScheduler, type AutoRefreshOptions } from './token/auto-refresh.js';
export {
  TokenIntrospector,
  type TokenIntrospectorOptions,
  type IntrospectionResponse,
  type IntrospectTokenOptions,
  type IntrospectionTokenTypeHint,
} from './token/introspection.js';
export {
  TokenRevoker,
  type TokenRevokerOptions,
  type RevokeTokenOptions,
  type TokenTypeHint,
} from './token/revocation.js';

// Session
export {
  LogoutHandler,
  type LogoutScope,
  type LogoutOptions,
  type LogoutResult,
  type LogoutHandlerOptions,
} from './session/logout.js';
export {
  BackChannelLogoutValidator,
  type BackChannelLogoutTokenVerifier,
  type BackChannelLogoutValidatorConfig,
  type BackChannelLogoutValidationOptions,
  type BackChannelLogoutValidationResult,
} from './session/back-channel-logout.js';
export {
  TokenApiClient,
  type SessionCheckResult,
  type TokenApiClientOptions,
} from './session/token-api.js';
export {
  AUTHRIM_MANAGED_BROWSER_SESSION_PROFILE,
  assertNoBrowserTokenMaterial,
  hasBrowserTokenMaterial,
  type AuthrimHandoffMethod,
  type AuthrimLoginChallengeRuntimeMetadata,
  type AuthrimOidcPromptMetadata,
  type AuthrimSessionProfile,
  type AuthrimWebOriginRegistryEntry,
  type AuthrimWebOriginRegistryMetadata,
  type AuthrimWebSdkProfile,
} from './session/profiles.js';
export { SessionManager, type SessionManagerOptions } from './session/manager.js';
export {
  SessionStateCalculator,
  type SessionStateParams,
  type SessionStateResult,
  type SessionStateCalculatorOptions,
} from './session/session-state.js';
export {
  FrontChannelLogoutUrlBuilder,
  type FrontChannelLogoutUrlResult,
  type FrontChannelLogoutBuildParams,
  type FrontChannelLogoutValidationOptions,
  type FrontChannelLogoutValidationResult,
} from './session/front-channel-logout.js';

// Events
export { EventEmitter } from './events/emitter.js';
export type {
  // Base types
  BaseEventPayload,
  // auth:* events
  AuthInitEvent,
  AuthRedirectingEvent,
  AuthCallbackEvent,
  AuthCallbackProcessingEvent,
  AuthCallbackCompleteEvent,
  AuthLoginCompleteEvent,
  AuthLogoutCompleteEvent,
  AuthRequiredEvent,
  AuthPopupBlockedEvent,
  AuthFallbackEvent,
  // token:* events
  TokenRefreshingEvent,
  TokenRefreshedEvent,
  TokenRefreshFailedEvent,
  TokenExpiringEvent,
  TokenExpiredEvent,
  TokenErrorEvent,
  TokenExchangedEvent,
  // session:* events
  SessionStartedEvent,
  SessionEndedEvent,
  SessionChangedEvent,
  SessionSyncEvent,
  SessionLogoutBroadcastEvent,
  // state:* events
  AuthState as AuthStateType,
  AuthStateSnapshot,
  StateChangeEvent,
  // error:* events
  ErrorSeverity,
  ErrorEventPayload,
  ErrorEvent,
  ErrorRecoverableEvent,
  ErrorFatalEvent,
  // warning:* events
  WarningITPEvent,
  WarningStorageFallbackEvent,
  WarningPrivateModeEvent,
  // debug:* events
  TimelineEntry,
  DebugTimelineEvent,
  // Event utilities
  AuthrimEvents,
  AuthrimEventName,
  AuthrimEventHandler,
  CoreEventName,
  WebOnlyEventName,
} from './events/types.js';

// Debug
export {
  EventTimeline,
  createConsoleLogger,
  createDebugLogger,
  noopLogger,
  DebugContext,
  type DebugOptions,
  type DebugLogger,
  type DebugLogLevel,
  type RedactLevel,
  // Diagnostic Logger
  DiagnosticLogger,
  createDiagnosticLogger,
  type IDiagnosticLogger,
  type DiagnosticLogLevel,
  type TokenValidationStep,
  type BaseDiagnosticLogEntry,
  type TokenValidationLogEntry,
  type AuthDecisionLogEntry,
  type DiagnosticLogEntry,
  type DiagnosticLoggerOptions,
} from './debug/index.js';

// Types
export {
  AuthrimError,
  getErrorMeta,
  isAuthrimErrorCode,
  classifyError,
  isRetryableError,
  emitClassifiedError,
  type AuthrimErrorOptions,
  type AuthrimErrorCode,
  type AuthrimErrorMeta,
  type AuthrimErrorUserAction,
  type AuthrimErrorSeverity,
  type AuthrimErrorRemediation,
  type ErrorClassification,
  type Phase1ErrorDetails,
  type Phase1ErrorDetailSeverity,
  type Phase1ErrorDetailUserAction,
  type StepUpActionStatus,
  type StepUpErrorDetailCode,
  type StepUpErrorResponseBody,
  type StepUpInputState,
  type StepUpPreferredMethod,
  type StepUpStatusObject,
  type ErrorEventEmitter,
  type EmitClassifiedErrorOptions,
} from './types/errors.js';
export {
  DEFAULT_STEP_UP_POLICY,
  type StepUpAcceptableMethods,
  type StepUpActionResponse,
  type StepUpCompleteRequest,
  type StepUpFailureBody,
  type StepUpNextAction,
  type StepUpRequirement,
  type StepUpResendResponse,
  type StepUpStartRequest,
} from './types/step-up.js';
export type {
  StepUpClientOptions,
  StepUpIdempotentRequestOptions,
  StepUpRequestOptions,
} from './step-up/index.js';
export {
  CustomerProfileClient,
  type CustomerProfileClientOptions,
  type CustomerProfileDelegatedWriteOptions,
  type CustomerProfileDelegatedWriteResponse,
  type CustomerProfileElevationReadOptions,
  type CustomerProfileElevationReadResponse,
  type CustomerProfileFailureBody,
  type CustomerProfileRequestOptions,
  type CustomerProfileUpdateInput,
  type CustomerProfileView,
} from './product/index.js';
export type {
  OIDCDiscoveryDocument,
  UserInfo,
  StandardClaims,
  AddressClaim,
} from './types/oidc.js';
export {
  TOKEN_TYPE_URIS,
  type TokenSet,
  type TokenResponse,
  type TokenExchangeRequest,
  type NativeSSOTokenExchangeRequest,
  type TokenExchangeResponse,
  type TokenExchangeResult,
  type TokenTypeUri,
} from './types/token.js';

// Utils
export {
  base64urlEncode,
  base64urlDecode,
  stringToBase64url,
  base64urlToString,
} from './utils/base64url.js';
export {
  decodeJwt,
  decodeIdToken,
  isJwtExpired,
  getIdTokenNonce,
  type JwtHeader,
  type DecodedJwt,
} from './utils/jwt.js';
export { calculateDsHash } from './utils/hash.js';
export { timingSafeEqual } from './utils/timing-safe.js';
export {
  withAbortSignal,
  createCancellableOperation,
  isCancellationError,
  raceWithCancellation,
} from './utils/cancellation.js';
export {
  withRetry,
  createRetryFunction,
  calculateBackoffDelay,
  sleep,
  parseRetryAfterHeader,
  type RetryOptions,
} from './utils/retry.js';
export {
  assertValidIdempotencyKey,
  createIdempotencyKey,
  resolveIdempotencyKey,
  withIdempotencyKeyHeader,
  type IdempotencyKeyInput,
  type IdempotencyKeyOptions,
} from './utils/idempotency.js';
export {
  assertValidStepUpReceipt,
  createDelegatedWriteEnvelope,
  normalizeDelegatedWriteAudit,
  withStepUpReceiptHeader,
  type DelegatedWriteAudit,
  type DelegatedWriteEnvelope,
  type DelegatedWriteEnvelopeOptions,
} from './utils/delegated-write.js';

// Direct Auth
export type {
  // WebAuthn Types
  AuthenticatorTransportType,
  UserVerificationRequirementType,
  AuthenticatorAttachmentType,
  ResidentKeyRequirementType,
  AttestationConveyancePreferenceType,
  PublicKeyCredentialType,
  COSEAlgorithmIdentifier,
  PublicKeyCredentialParametersType,
  PublicKeyCredentialRpEntityType,
  AuthenticatorSelectionCriteriaType,
  AuthenticationExtensionsClientInputsType,
  // Common
  SocialProvider,
  MfaMethod,
  DirectAuthChannel,
  User,
  Session,
  NextAction,
  AuthResult,
  DirectAuthError,
  // Passkey
  PasskeyLoginOptions,
  PasskeySignUpOptions,
  PasskeyRegisterOptions,
  PasskeyCredential,
  // Email Code
  EmailCodeSendOptions,
  EmailCodeSendResult,
  EmailCodeVerifyOptions,
  // Social
  SocialLoginOptions,
  // Session
  DirectAuthLogoutScope,
  DirectAuthLogoutOptions,
  // Silent Login (Cross-Domain SSO)
  TrySilentLoginOptions,
  SilentLoginResult,
  SilentLoginStateData,
  // API Request/Response
  PasskeyLoginStartRequest,
  PasskeyLoginStartResponse,
  PasskeyLoginFinishRequest,
  PasskeyLoginFinishResponse,
  PasskeySignupStartRequest,
  PasskeySignupStartResponse,
  PasskeySignupFinishRequest,
  PasskeySignupFinishResponse,
  EmailCodeSendRequest,
  EmailCodeSendResponse,
  EmailCodeVerifyRequest,
  EmailCodeVerifyResponse,
  DirectAuthTokenRequest,
  DirectAuthTokenResponse,
  DirectAuthManagedSessionRequest,
  DirectAuthManagedSessionResponse,
  // WebAuthn JSON
  PublicKeyCredentialRequestOptionsJSON,
  PublicKeyCredentialCreationOptionsJSON,
  PublicKeyCredentialDescriptorJSON,
  PublicKeyCredentialUserEntityJSON,
  AuthenticatorAssertionResponseJSON,
  AuthenticatorAttestationResponseJSON,
  RegistrationResponseJSON,
  AuthenticationResponseJSON,
  // SDK Interface
  DirectAuthClientConfig,
  PasskeyAuth,
  EmailCodeAuth,
  SocialAuth,
  SessionAuth,
  DirectAuthClient,
} from './direct-auth/index.js';
export {
  DirectAuthBrowserSessionClient,
  type DirectAuthEmailCodeManagedSessionResult,
  type DirectAuthBrowserSessionClientOptions,
  type DirectAuthBrowserEmailCodeSendResponse,
  type DirectAuthRequestOptions,
  type DirectoryPasswordLoginInput,
  type DirectoryPasswordLoginResponse,
  type DirectoryPasswordMigrationEmailCodeSendInput,
  type DirectoryPasswordMigrationEmailCodeSendResponse,
  type DirectoryPasswordMigrationEmailCodeVerifyInput,
  type DirectoryPasswordMigrationPasskeyOptionsInput,
  type DirectoryPasswordMigrationPasskeyOptionsResponse,
  type DirectoryPasswordMigrationPasskeyVerifyInput,
  type DirectoryPasswordMigrationResponse,
  type DirectoryPasswordRecoveryResponse,
  type EmailCodeSendInput,
  type EmailCodeVerifyInput,
  type ManagedDirectAuthSessionOptions,
  type PasskeyFinishInput,
  type PasskeyLoginStartInput,
  type PasskeySignupStartInput,
  type TotpActivateSignupInput,
  type TotpCredential,
  type TotpLoginStartResponse,
  type TotpManagedSessionResponse,
  type TotpProfile,
  type TotpSignupOptionsInput,
  type TotpSignupOptionsResponse,
  type TotpStartLoginInput,
  type TotpVerifyLoginInput,
} from './direct-auth/index.js';

// Flow Runtime
export {
  FlowRuntimeClient,
  FlowRuntimeSession,
  type FlowRuntimeView,
  type FlowAuthenticationContext,
  type FinalFlowAuthentication,
  getExternalProviderHandleAliases,
  isRuntimeAuthStep,
  normalizeRuntimeOutputHandle,
  readStoredFlowRuntimeState,
  runtimeAllowsAuthenticationHandle,
  runtimeAllowsExternalProvider,
  type FlowRuntimeClientOptions,
  type FlowRuntimeRequestOptions,
  type PersistFlowRuntimeStateOptions,
} from './flow-runtime/index.js';
export type {
  FlowRuntimeComponent,
  FlowRuntimeInput,
  FlowRuntimeScreen,
  FlowRuntimeScreenField,
  FlowRuntimeConsentPolicyContent,
  FlowRuntimeConsentPolicyItem,
  FlowRuntimeConsentPolicyOption,
  FlowRuntimeContract,
  FlowRuntimeEmailVerificationChallenge,
  FlowRuntimeAuthenticationResult,
  FlowRuntimeFailureBody,
  FlowRuntimeInteraction,
  FlowRuntimeStartRequest,
  FlowRuntimeStartResponse,
  FlowRuntimeStep,
  FlowRuntimeSubmitRequest,
  FlowRuntimeSubmitResponse,
  FlowRuntimeBackRequest,
  FlowRuntimeCancelRequest,
  FlowRuntimeCancelResponse,
  RuntimeAuthMethod,
  RuntimeExternalProviderLike,
  StoredFlowRuntimeState,
} from './flow-runtime/index.js';

// Authorization: shared RBAC/ABAC/ReBAC contracts and disclosure-preserving snapshots.
export { AuthorizationClient, validatePermission } from './authorization/client.js';
export { normalizeAuthorizationClaims } from './authorization/claims.js';
export type {
  AuthorizationClaims,
  AuthorizationSnapshot,
  AuthorizationSource,
  PermissionInput,
  AuthorizationDecision,
  AuthorizationBatchResult,
  ServerAuthorizationCheck,
} from './authorization/types.js';
export type { SecurityProfile, JwtVerifier } from './client/config.js';

export { tokenResponseToTokenSet } from './token/response.js';
