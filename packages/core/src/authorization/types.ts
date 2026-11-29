/** Authorization data received from Authrim. Missing claims remain missing. */
export interface AuthorizationClaims {
  authrim_roles?: string[];
  authrim_scoped_roles?: { name: string; scope: string; scopeTarget?: string }[];
  authrim_permissions?: string[];
  authrim_scoped_permissions?: { permission: string; scope_type: string; scope_target: string }[];
  authrim_resource_permissions?: string[];
  authrim_groups?: { id: string; key: string; name: string; kind: string }[];
  authrim_user_type?: string;
  authrim_relationships_summary?: { children_ids: string[]; parent_ids: string[] };
  authorization_details?: Record<string, unknown>[];
  cnf?: { jkt?: string };
  act?: Record<string, unknown>;
}

export type AuthorizationSource =
  | 'access_token'
  | 'id_token'
  | 'userinfo'
  | 'introspection'
  | 'session';

/** A display snapshot, not proof that a request is authorized. */
export interface AuthorizationSnapshot {
  readonly source: AuthorizationSource;
  readonly subject?: string;
  readonly issuer?: string;
  readonly tenantId?: string;
  readonly audience?: string | readonly string[];
  readonly expiresAt?: number;
  readonly roles?: readonly string[];
  readonly scopedRoles?: ReadonlyArray<
    Readonly<NonNullable<AuthorizationClaims['authrim_scoped_roles']>[number]>
  >;
  readonly permissions?: readonly string[];
  readonly scopedPermissions?: ReadonlyArray<
    Readonly<NonNullable<AuthorizationClaims['authrim_scoped_permissions']>[number]>
  >;
  readonly resourcePermissions?: readonly string[];
  readonly groups?: ReadonlyArray<
    Readonly<NonNullable<AuthorizationClaims['authrim_groups']>[number]>
  >;
  readonly userType?: string;
  readonly relationshipsSummary?: Readonly<{
    children_ids: readonly string[];
    parent_ids: readonly string[];
  }>;
  readonly authorizationDetails?: ReadonlyArray<Readonly<Record<string, unknown>>>;
  readonly confirmation?: Readonly<{ jkt?: string }>;
  readonly actor?: Readonly<Record<string, unknown>>;
}

export type PermissionInput = string | { resource: string; id?: string; action: string };
export interface AuthorizationDecision {
  allowed: boolean;
  finalDecision: 'allow' | 'deny';
  resolvedVia: string[];
  reason?: string;
  cacheTtl?: number;
  debug?: Record<string, unknown>;
}
export interface AuthorizationBatchResult {
  results: AuthorizationDecision[];
  summary: { total: number; allowed: number; denied: number; evaluationTimeMs?: number };
}
export interface ServerAuthorizationCheck {
  subjectId: string;
  subjectType?: 'user' | 'service';
  tenantId?: string;
  permission: PermissionInput;
  resourceContext?: {
    type?: string;
    owner_id?: string;
    group_id?: string;
    attributes?: Record<string, unknown>;
  };
  rebac?: {
    relation: string;
    object: string;
    contextual_tuples?: { user_id: string; relation: string; object: string }[];
  };
}
