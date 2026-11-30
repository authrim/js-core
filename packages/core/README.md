# @authrim/core

Platform-agnostic core library for [Authrim](https://github.com/authrim) - a modern, developer-friendly Identity Provider.

## Overview

This is the core package that provides OAuth 2.0 / OpenID Connect functionality without platform-specific dependencies. For most applications, use a framework-specific package (e.g., `@authrim/react`, `@authrim/web`) which includes this as a dependency.

**Use this package directly if you're:**

- Building a custom integration
- Creating a new platform-specific package
- Need full control over HTTP, crypto, and storage implementations

## Installation

```bash
npm install @authrim/core
```

## Features

- **Authorization Code Flow with PKCE** - RFC 7636 compliant
- **DPoP lifecycle** - Automatic code/refresh/exchange/API proofs, scoped nonces, and sender-constrained tokens
- **Automatic Token Refresh** - With request coalescing for concurrent calls
- **Token Exchange** - RFC 8693 for delegation and cross-service scenarios
- **Token Introspection** - RFC 7662 server-side validation
- **Token Revocation** - RFC 7009 explicit invalidation
- **Silent Authentication** - prompt=none foundation
- **RP-Initiated Logout** - OIDC logout with optional token revocation
- **OIDC Discovery** - Automatic endpoint discovery with caching
- **Event System** - Subscribe to authentication lifecycle events
- **Error Recovery Metadata** - Guidance for retry logic and user actions

## Configured authentication and authorization

Set `redirectUri`, `scopes`, and `resource` once. `buildAuthorizationUrl()` applies S256 PKCE and server-required PAR automatically. Supply `transactionStorage` separately from token storage for redirect-based platforms. Enable `dpop.tokenRequests` with a DPoP-capable crypto provider to share the key across token operations and resource requests.

`client.authorization.get()` returns a disclosure-preserving display snapshot. `check(permission)` and `checkBatch(permissions)` call the unified RBAC/ABAC/ReBAC Check API. `checkResource` selects its audience; permitted token exchange does not replace the primary application token. Trusted backends can use `AuthorizationClient.server()` with a tenant-scoped Check key and trusted resource context. Never send such keys or server-contract checks from browser code.

`security: 'fapi2'` requires a confidential `clientAuthentication` signer and `verifyJwt` provider. `fapi2-message-signing` additionally requires an approved `requestObject` signer and applies JAR/JARM. Web supplies standard-profile browser providers; FAPI runs on a confidential backend. Local support does not imply OIDF certification.

`getUser()` uses standard UserInfo with the shared DPoP transport. A JWT already addressed to the issuer or UserInfo is used directly; an API-only JWT is exchanged for the UserInfo resource without replacing the API token. Permit that resource in `allowed_token_exchange_resources` when the server restricts exchange targets, along with the client's required grant/scope policy. Opaque tokens are sent to UserInfo directly. The authenticated `sub` remains the user identifier, including pairwise subjects.

Logout invalidates pending authorization state even when a storage adapter implements only `get`, `set` and `remove`. A scoped non-secret revocation marker lives in the token store, independently of the PKCE transaction store. Clients and tabs sharing that token store reject pending callbacks after logout, including responses that arrive during a token write. Custom shared stores can implement `withLock` to serialize credential writes.

Ordinary refresh does not cancel a pending new login. Refresh retries remain bound to the original credentials, so an old refresh cannot overwrite a newer login or emit an authentication-required event for it. Logout still clears local credentials if transaction cleanup or marker persistence fails; storage errors are returned to the caller.

## Usage

`FlowRuntimeClient` reads the existing Login Runtime API. `FlowRuntimeSession` binds it to one client and a transaction store, resumes signed state, validates the currently offered authentication method, and supplies a stable `FlowAuthenticationContext` for an attempt. `get()` returns `null` and clears only this service's stored attempt when the server definitively reports an expired or missing interaction (404 `interaction_not_found`). Starting another attempt remains an explicit `start()` call that uses the RP's assigned Flow; transport, signature and policy errors stay visible. It also exposes submit/back/cancel without making callers copy hashes and signatures. `authenticate(context, artifact, verifier)` establishes a temporary credential scoped to that exact Flow. Required consent, input and email-verification steps work on token-only platforms too; `onAuthenticated` receives the final one-time artifact only after completion. Configure `authenticationGeneration` to invalidate pending work on shared logout. Use `sendEmailCode`/`verifyEmailCode` for the current account's explicit address-verification step. `authenticationOnly` is deprecated and no longer restricts the Flow. Authrim enforces service method restrictions independently at Direct Auth token issuance.

When using `@authrim/core` directly, you must provide platform implementations:

```typescript
import { createAuthrimClient } from '@authrim/core';

const client = await createAuthrimClient({
  issuer: 'https://your-idp.com',
  clientId: 'your-client-id',
  crypto: yourCryptoProvider, // CryptoProvider interface
  storage: yourStorageProvider, // AuthrimStorage interface
  http: yourHttpProvider, // HttpClient interface
});

// Start login
const { url } = await client.buildAuthorizationUrl({
  redirectUri: 'https://your-app.com/callback',
});

// Handle callback
const tokens = await client.handleCallback(callbackUrl);

// Use tokens
const accessToken = await client.token.getAccessToken();
```

## API Reference

### Token Operations

```typescript
// Get access token (auto-refreshes if needed)
const accessToken = await client.token.getAccessToken();

// Get all tokens
const tokens = await client.token.getTokens();

// Token Exchange (RFC 8693)
const result = await client.token.exchange({
  subjectToken: currentToken,
  audience: 'https://api.other-service.com',
});

// Token Introspection (RFC 7662)
const info = await client.token.introspect({ token: accessToken });

// Token Revocation (RFC 7009)
await client.token.revoke({ token: accessToken });
```

### Session & Logout

```typescript
// Check authentication status
const isAuth = await client.isAuthenticated();

// Get user info
const user = await client.getUser();

// Logout with token revocation
const { logoutUrl } = await client.logout({
  revokeTokens: true,
  postLogoutRedirectUri: 'https://your-app.com',
});
```

### Events

```typescript
client.on('token:refreshed', ({ expiresAt }) => {
  console.log('Token refreshed');
});

client.on('token:error', ({ error }) => {
  if (error.meta.retryable) {
    // Retry after error.meta.retryAfterMs
  } else if (error.meta.userAction === 'reauthenticate') {
    // Redirect to login
  }
});

client.on('session:ended', ({ reason }) => {
  console.log('Session ended:', reason);
});
```

### Error Handling

All errors include recovery metadata:

```typescript
try {
  await client.token.getAccessToken();
} catch (error) {
  if (error instanceof AuthrimError) {
    console.log('Error code:', error.code);
    console.log('Retryable:', error.meta.retryable);
    console.log('User action:', error.meta.userAction);
    // 'retry' | 'reauthenticate' | 'contact_support' | 'check_network' | 'none'
  }
}
```

## Provider Interfaces

Implement these interfaces for your platform:

```typescript
interface CryptoProvider {
  randomBytes(length: number): Promise<Uint8Array>;
  sha256(data: string): Promise<Uint8Array>;
  generateCodeVerifier(): Promise<string>;
  generateCodeChallenge(verifier: string): Promise<string>;
}

interface AuthrimStorage {
  get(key: string): Promise<string | null>;
  set(key: string, value: string): Promise<void>;
  remove(key: string): Promise<void>;
  getAll?(): Promise<Record<string, string>>;
  clear?(): Promise<void>;
  withLock?<T>(key: string, operation: () => Promise<T>): Promise<T>;
}

interface HttpClient {
  fetch<T>(url: string, options?: HttpOptions): Promise<HttpResponse<T>>;
}
```

## Standards Compliance

| Standard                       | Status                  |
| ------------------------------ | ----------------------- |
| OAuth 2.0 (RFC 6749)           | Authorization Code Flow |
| PKCE (RFC 7636)                | S256 method             |
| Token Introspection (RFC 7662) | Full support            |
| Token Revocation (RFC 7009)    | Full support            |
| Token Exchange (RFC 8693)      | Full support            |
| OpenID Connect Core 1.0        | Core features           |
| OIDC Discovery                 | Full support            |
| OIDC RP-Initiated Logout       | Full support            |

## Related Packages

| Package              | Description                                 |
| -------------------- | ------------------------------------------- |
| `@authrim/web`       | Browser implementation                      |
| `@authrim/react`     | React hooks and components (planned)        |
| `@authrim/sveltekit` | SvelteKit integration                       |
| `@authrim/server`    | Server-side resource server and BFF helpers |

## Requirements

- Node.js >= 18
- TypeScript >= 5.0

## License

Apache-2.0
