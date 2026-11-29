import { describe, expect, it } from 'vitest';
import { AuthorizationClient, validatePermission } from '../../src/authorization/client.js';
import { normalizeAuthorizationClaims } from '../../src/authorization/claims.js';
import { createMockHttp } from '../mocks/http.js';

describe('authorization contracts', () => {
  it('preserves RBAC scopes, groups, resource permissions and absent disclosure', () => {
    const claims = {
      sub: 'pairwise-user',
      authrim_roles: [],
      authrim_scoped_roles: [{ name: 'editor', scope: 'group', scopeTarget: 'g1' }],
      authrim_scoped_permissions: [
        { permission: 'documents:read', scope_type: 'group', scope_target: 'g1' },
      ],
      authrim_resource_permissions: ['documents:42:read'],
      authrim_groups: [{ id: 'g1', key: 'team', name: 'Team', kind: 'team' }],
    };
    const snapshot = normalizeAuthorizationClaims(claims, 'userinfo');
    expect(snapshot).toMatchObject({
      source: 'userinfo',
      subject: 'pairwise-user',
      roles: [],
      scopedRoles: claims.authrim_scoped_roles,
      scopedPermissions: claims.authrim_scoped_permissions,
    });
    expect(snapshot.permissions).toBeUndefined();
    expect(Object.isFrozen(snapshot.scopedRoles?.[0])).toBe(true);
    expect(Object.isFrozen(claims.authrim_scoped_roles[0])).toBe(false);
  });
  it('rejects malformed claims rather than widening their scope', () => {
    expect(() =>
      normalizeAuthorizationClaims(
        { authrim_scoped_permissions: [{ permission: '*', scope_type: 'group' }] },
        'access_token'
      )
    ).toThrow();
  });
  it.each([
    '*',
    '*:*',
    'documents:*',
    'Documents:read',
    'documents:bad id:read',
    'documents::read',
  ])('refuses non-concrete check %s', (permission) => {
    expect(() => validatePermission(permission)).toThrow();
  });
  it('does not send caller-injected self facts even from JavaScript', async () => {
    const http = createMockHttp();
    const client = new AuthorizationClient(http, 'https://auth.example/api/check');
    await expect(
      client.check({ resource: 'documents', action: 'read', owner_id: 'attacker' } as never)
    ).rejects.toThrow();
    expect(http.calls).toHaveLength(0);
  });
  it.each(['role', 'computed', 'rebac'])(
    'keeps the unified %s decision and deny distinct from errors',
    async (via) => {
      const http = createMockHttp();
      http.setHandler(() => ({
        ok: true,
        status: 200,
        data: {
          allowed: false,
          final_decision: 'deny',
          resolved_via: [via],
          reason: 'not_granted',
          cache_ttl: 0,
        },
      }));
      const client = new AuthorizationClient(http, 'https://auth.example/api/check');
      expect(await client.check('documents:42:read')).toEqual({
        allowed: false,
        finalDecision: 'deny',
        resolvedVia: [via],
        reason: 'not_granted',
        cacheTtl: 0,
      });
      expect(JSON.parse(String(http.calls[0].options?.body))).toEqual({
        permission: 'documents:42:read',
      });
      http.setHandler(() => ({
        ok: false,
        status: 503,
        data: { error: 'temporarily_unavailable' },
      }));
      await expect(client.check('documents:read')).rejects.toThrow();
    }
  );
  it('sends ABAC resource facts and ReBAC tuples only through the server contract', async () => {
    const http = createMockHttp();
    http.setHandler(() => ({
      ok: true,
      status: 200,
      data: { allowed: true, final_decision: 'allow', resolved_via: ['computed', 'rebac'] },
    }));
    const checks = AuthorizationClient.server(http, 'https://auth.example/api/check');
    await checks.check({
      subjectId: 'u1',
      tenantId: 't1',
      permission: { resource: 'documents', id: '42', action: 'read' },
      resourceContext: { owner_id: 'u1', attributes: { classification: 'internal' } },
      rebac: { relation: 'viewer', object: 'document:42' },
    });
    expect(JSON.parse(String(http.calls[0].options?.body))).toMatchObject({
      subject_id: 'u1',
      tenant_id: 't1',
      resource_context: { owner_id: 'u1', attributes: { classification: 'internal' } },
      rebac: { relation: 'viewer' },
    });
  });
  it('validates batch order and summary, including stop-on-deny', async () => {
    const http = createMockHttp();
    http.setHandler(() => ({
      ok: true,
      status: 200,
      data: {
        results: [
          { allowed: false, final_decision: 'deny', resolved_via: [] },
          {
            allowed: false,
            final_decision: 'deny',
            resolved_via: [],
            reason: 'skipped_due_to_stop_on_deny',
          },
        ],
        summary: { total: 2, allowed: 0, denied: 2 },
      },
    }));
    const client = new AuthorizationClient(http, 'https://auth.example/api/check');
    expect(
      (await client.checkBatch(['documents:read', 'documents:write'], { stopOnDeny: true }))
        .results[1].reason
    ).toBe('skipped_due_to_stop_on_deny');
    http.setHandler(() => ({
      ok: true,
      status: 200,
      data: { results: [], summary: { total: 2, allowed: 0, denied: 2 } },
    }));
    await expect(client.checkBatch(['documents:read', 'documents:write'])).rejects.toThrow();
  });
});
