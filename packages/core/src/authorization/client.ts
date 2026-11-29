import type { HttpClient, HttpOptions } from '../providers/http.js';
import { AuthrimError } from '../types/errors.js';
import type {
  AuthorizationDecision,
  AuthorizationBatchResult,
  PermissionInput,
  ServerAuthorizationCheck,
} from './types.js';

export function validatePermission(permission: PermissionInput): void {
  let resource: unknown, action: unknown, id: unknown;
  if (typeof permission === 'string') {
    const parts = permission.split(':');
    if (parts.length === 2) [resource, action] = parts;
    else if (parts.length === 3) [resource, id, action] = parts;
  } else if (permission && typeof permission === 'object') {
    if (Object.keys(permission).some((k) => !['resource', 'id', 'action'].includes(k)))
      throw new AuthrimError('invalid_request', 'Only resource, id and action are accepted');
    ({ resource, action, id } = permission);
  }
  const name = (v: unknown) => typeof v === 'string' && /^[a-z][a-z0-9_]*$/.test(v);
  if (
    !name(resource) ||
    !name(action) ||
    (id !== undefined &&
      (typeof id !== 'string' || !id || /[\s:\u0000-\u001f\u007f-\u009f]/u.test(id)))
  ) {
    throw new AuthrimError(
      'invalid_request',
      'Permission must name one concrete resource and action'
    );
  }
}

function decision(value: unknown): AuthorizationDecision {
  const v = value as Record<string, unknown>;
  if (
    !v ||
    typeof v.allowed !== 'boolean' ||
    !['allow', 'deny'].includes(String(v.final_decision)) ||
    v.allowed !== (v.final_decision === 'allow') ||
    !Array.isArray(v.resolved_via) ||
    !v.resolved_via.every((r) => typeof r === 'string')
  ) {
    throw new AuthrimError('invalid_response', 'Invalid Check API decision');
  }
  return {
    allowed: v.allowed,
    finalDecision: v.final_decision as 'allow' | 'deny',
    resolvedVia: v.resolved_via as string[],
    ...(typeof v.reason === 'string' && { reason: v.reason }),
    ...(typeof v.cache_ttl === 'number' &&
      Number.isFinite(v.cache_ttl) &&
      v.cache_ttl >= 0 && { cacheTtl: v.cache_ttl }),
    ...(v.debug !== null && typeof v.debug === 'object'
      ? { debug: v.debug as Record<string, unknown> }
      : {}),
  };
}

/** Self checks never accept subject, tenant, resource facts or relationship tuples. */
export class AuthorizationClient {
  constructor(
    private readonly http: HttpClient,
    private readonly endpoint: string
  ) {}

  private async post(body: unknown, batch = false, options: HttpOptions = {}): Promise<unknown> {
    const response = await this.http.fetch<Record<string, unknown>>(
      `${this.endpoint.replace(/\/$/, '')}${batch ? '/batch' : ''}`,
      {
        ...options,
        method: 'POST',
        headers: { ...options.headers, 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      }
    );
    if (!response.ok) {
      throw AuthrimError.fromOAuthError({
        error: typeof response.data?.error === 'string' ? response.data.error : 'oauth_error',
        error_description:
          typeof response.data?.error_description === 'string'
            ? response.data.error_description
            : `Check API failed (${response.status})`,
        error_uri:
          typeof response.data?.error_uri === 'string' ? response.data.error_uri : undefined,
        httpStatus: response.status,
        publicCode: typeof response.data?.code === 'string' ? response.data.code : undefined,
      });
    }
    return response.data;
  }

  async check(
    permission: PermissionInput,
    options?: Pick<HttpOptions, 'signal'>
  ): Promise<AuthorizationDecision> {
    validatePermission(permission);
    return decision(await this.post({ permission }, false, options));
  }

  async checkBatch(
    permissions: readonly PermissionInput[],
    options: { stopOnDeny?: boolean; signal?: AbortSignal } = {}
  ): Promise<AuthorizationBatchResult> {
    if (!permissions.length)
      throw new AuthrimError('invalid_request', 'At least one permission is required');
    permissions.forEach(validatePermission);
    return this.batch(
      await this.post(
        {
          checks: permissions.map((permission) => ({ permission })),
          stop_on_deny: options.stopOnDeny ?? false,
        },
        true,
        { signal: options.signal }
      ),
      permissions.length
    );
  }

  private batch(value: unknown, length: number): AuthorizationBatchResult {
    const v = value as { results?: unknown[]; summary?: Record<string, unknown> };
    if (!Array.isArray(v?.results) || !v.summary || v.results.length !== length)
      throw new AuthrimError('invalid_response', 'Invalid Check API batch');
    const results = v.results.map(decision);
    if (
      v.summary.total !== results.length ||
      v.summary.allowed !== results.filter((r) => r.allowed).length ||
      v.summary.denied !== results.filter((r) => !r.allowed).length
    )
      throw new AuthrimError('invalid_response', 'Inconsistent Check API summary');
    return {
      results,
      summary: {
        total: results.length,
        allowed: v.summary.allowed as number,
        denied: v.summary.denied as number,
        ...(typeof v.summary.evaluation_time_ms === 'number' && {
          evaluationTimeMs: v.summary.evaluation_time_ms,
        }),
      },
    };
  }

  /** Trusted backend only: provide an HTTP client authenticated with a tenant-scoped Check key. */
  static server(http: HttpClient, endpoint: string) {
    const client = new AuthorizationClient(http, endpoint);
    const wire = (check: ServerAuthorizationCheck) => {
      validatePermission(check.permission);
      if (!check.subjectId) throw new AuthrimError('invalid_request', 'subjectId is required');
      return {
        subject_id: check.subjectId,
        subject_type: check.subjectType,
        tenant_id: check.tenantId,
        permission: check.permission,
        resource_context: check.resourceContext,
        rebac: check.rebac,
      };
    };
    return {
      check: async (check: ServerAuthorizationCheck) => decision(await client.post(wire(check))),
      checkBatch: async (
        checks: readonly ServerAuthorizationCheck[],
        options: { stopOnDeny?: boolean } = {}
      ) => {
        if (!checks.length)
          throw new AuthrimError('invalid_request', 'At least one check is required');
        return client.batch(
          await client.post(
            { checks: checks.map(wire), stop_on_deny: options.stopOnDeny ?? false },
            true
          ),
          checks.length
        );
      },
    };
  }
}
