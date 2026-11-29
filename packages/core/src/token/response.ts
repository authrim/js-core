import type { TokenEndpointResponse, TokenSet } from '../types/token.js';
import { AuthrimError } from '../types/errors.js';

/** Preserve token type and lifetimes consistently across grants. */
export function tokenResponseToTokenSet(
  response: TokenEndpointResponse,
  previous?: TokenSet | null
): TokenSet {
  if (
    !response ||
    typeof response.access_token !== 'string' ||
    !response.access_token ||
    !['Bearer', 'DPoP'].includes(response.token_type) ||
    (response.expires_in !== undefined &&
      (typeof response.expires_in !== 'number' ||
        !Number.isFinite(response.expires_in) ||
        response.expires_in < 0))
  )
    throw new AuthrimError('invalid_response', 'Invalid token endpoint response');
  const sameRefreshToken =
    !response.refresh_token || response.refresh_token === previous?.refreshToken;
  return {
    accessToken: response.access_token,
    tokenType: response.token_type as 'Bearer' | 'DPoP',
    expiresAt: Math.floor(Date.now() / 1000) + (response.expires_in ?? 3600),
    refreshToken: response.refresh_token ?? previous?.refreshToken,
    idToken: response.id_token ?? previous?.idToken,
    scope: response.scope ?? previous?.scope,
    refreshTokenExpiresAt:
      response.refresh_token_expires_at_unix ??
      (sameRefreshToken ? previous?.refreshTokenExpiresAt : undefined),
    refreshTokenExpiresIn:
      response.refresh_token_expires_in ??
      (sameRefreshToken ? previous?.refreshTokenExpiresIn : undefined),
    refreshTokenExpiresAtIso:
      response.refresh_token_expires_at ??
      (sameRefreshToken ? previous?.refreshTokenExpiresAtIso : undefined),
  };
}
