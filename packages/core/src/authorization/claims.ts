import type { AuthorizationSnapshot, AuthorizationSource } from './types.js';
import { AuthrimError } from '../types/errors.js';

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value);
}
function strings(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}
function freeze<T>(value: T): T {
  if (value && typeof value === 'object') {
    for (const child of Object.values(value)) freeze(child);
    Object.freeze(value);
  }
  return value;
}

/** Normalize one disclosure surface. Callers must validate tokens separately. */
export function normalizeAuthorizationClaims(
  claims: Record<string, unknown>,
  source: AuthorizationSource
): AuthorizationSnapshot {
  const result: Record<string, unknown> = { source };
  const fields: [string, string, (value: unknown) => boolean][] = [
    ['sub', 'subject', (v) => typeof v === 'string'],
    ['iss', 'issuer', (v) => typeof v === 'string'],
    ['tenant_id', 'tenantId', (v) => typeof v === 'string'],
    ['aud', 'audience', (v) => typeof v === 'string' || strings(v)],
    ['exp', 'expiresAt', (v) => typeof v === 'number' && Number.isFinite(v)],
    ['authrim_roles', 'roles', strings],
    ['authrim_permissions', 'permissions', strings],
    ['authrim_resource_permissions', 'resourcePermissions', strings],
    ['authrim_user_type', 'userType', (v) => typeof v === 'string'],
    [
      'authrim_scoped_roles',
      'scopedRoles',
      (v) =>
        Array.isArray(v) &&
        v.every(
          (r) =>
            object(r) &&
            typeof r.name === 'string' &&
            typeof r.scope === 'string' &&
            (r.scopeTarget === undefined || typeof r.scopeTarget === 'string')
        ),
    ],
    [
      'authrim_scoped_permissions',
      'scopedPermissions',
      (v) =>
        Array.isArray(v) &&
        v.every(
          (r) =>
            object(r) &&
            ['permission', 'scope_type', 'scope_target'].every((k) => typeof r[k] === 'string')
        ),
    ],
    [
      'authrim_groups',
      'groups',
      (v) =>
        Array.isArray(v) &&
        v.every(
          (r) => object(r) && ['id', 'key', 'name', 'kind'].every((k) => typeof r[k] === 'string')
        ),
    ],
    [
      'authrim_relationships_summary',
      'relationshipsSummary',
      (v) => object(v) && strings(v.children_ids) && strings(v.parent_ids),
    ],
    ['authorization_details', 'authorizationDetails', (v) => Array.isArray(v) && v.every(object)],
    ['cnf', 'confirmation', (v) => object(v) && (v.jkt === undefined || typeof v.jkt === 'string')],
    ['act', 'actor', object],
  ];
  for (const [wire, name, valid] of fields) {
    if (claims[wire] === undefined) continue;
    if (!valid(claims[wire]))
      throw new AuthrimError('invalid_response', `Invalid authorization claim: ${wire}`);
    result[name] = JSON.parse(JSON.stringify(claims[wire]));
  }
  return freeze(result) as unknown as AuthorizationSnapshot;
}
