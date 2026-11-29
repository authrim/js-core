# Core SDK scope

`@authrim/core` owns platform-independent protocol handling. Platform SDKs supply HTTP, crypto, storage, JWT verification, and browser/server integration.

## Authentication and security

Authorization Code uses S256 PKCE, state, and nonce automatically. Defaults for redirect URI, scopes, resource, and audience are resolved once, with explicit per-request values taking precedence. `transactionStorage` separates short-lived login transactions from token storage.

PAR is automatic when discovery requires it. JAR and JARM are integrated into the normal authorization flow when selected or required. Standalone protocol helpers remain available for advanced integrations.

`security` selects `standard`, `fapi2`, or `fapi2-message-signing`. FAPI requires a confidential client, a `private_key_jwt` signer, DPoP-capable crypto, a JWT verifier, HTTPS, and compatible discovery metadata. Message Signing additionally requires a request-object signer and uses JAR plus JARM. These are client implementation profiles, not OIDF certification. Server configuration, client registration, signing keys, and resource-server enforcement remain necessary.

DPoP applies to code exchange, refresh, token exchange, UserInfo, Check API, and configured resource requests. The same scoped key is reused, AS/RS nonces are separated, and nonce challenges receive one fresh proof retry. Client assertions are renewed on retries. Protected-resource mutations are replayed only with an idempotency key and a replayable body.

Core verifies JWTs through an injected `verifyJwt` provider. Web supplies a Web Crypto/JWKS implementation. Core's TLS-backchannel ID-token validation remains available to custom standard-profile providers; decoded access-token claims are display snapshots, not server-side authorization evidence.

## Tokens and sessions

Token state is shared within one client. Refresh requests are coalesced. Shared storage can provide `withLock` to coordinate instances; refresh re-reads that store under its lock. Logout or a newer login prevents an older refresh from restoring obsolete tokens.

Device authorization, client-credentials helpers, introspection/revocation, token exchange, RP-initiated logout, back-channel logout validation, and front-channel/session-management primitives remain supported. Environment-specific transport and UI belong to platform packages.

## Authorization

`AuthorizationClaims` and `normalizeAuthorizationClaims` preserve roles, scoped roles/permissions, groups, resource permissions, delegation, and disclosure boundaries. Missing fields stay absent. One surface is normalized at a time; ID Token, UserInfo, access-token, and introspection claims are not merged.

`client.authorization.check()` and `checkBatch()` use Authrim's unified Check API for RBAC, ABAC, and ReBAC. They send only permissions through the self contract. A configured Check audience may require token exchange; its token does not replace the application's primary token. Results retain denial reasons, resolution methods, cache hints, and skipped batch entries. Transport failures throw separately from authorization denials.

Trusted backends can use `AuthorizationClient.server(http, endpoint)` with an HTTP provider authenticated by a tenant-scoped Check key. Its input supports a subject, trusted ABAC resource context, and ReBAC parameters. Server-contract subjects are trusted account identifiers; never assume a pairwise token `sub` is an internal account ID. Forward the user's token through the self contract when that mapping is not available. Never use this server contract or API keys in browser code. Core does not duplicate the policy engine or relationship graph.

## Platform boundaries

Core does not implement DOM navigation, WebAuthn ceremonies, IndexedDB, cookies, CSRF cookie handling, popup windows, framework hooks, an mTLS transport, or resource-server middleware. Browsers own browser behavior; confidential backends own secrets, sessions, token validation, and enforcement. Browser snapshots must not become trusted request context without service-side validation.
